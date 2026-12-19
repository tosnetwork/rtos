"""One ordinary configuration change carried by the validators' own votes.

The proposal and the votes are ordinary masterchain traffic: the genesis
wallet pays the configuration contract to register a proposal that changes
basechain message forwarding prices (ConfigParam 25), and then forwards one
vote body per native member. Each body comes from that member's own
validator engine (`create-proposal-vote`), which signs it with the member's
consensus key. The members that vote hold more than three quarters of the
weight, so with the profile's one-win voting setup the contract installs the
new value in the masterchain block that carries the deciding vote.
"""

import asyncio
import shlex
import struct
import time
from pathlib import Path

from mixed_matrix import write

PARAM = 25
PROPOSAL_OP = 0x6E565052
PROPOSAL_STORE_SECONDS = 3600
FORWARD_PRICES_TAG = 0xEA


def read_address_file(path):
    """A Fift address file: 32-byte account id then the signed 32-bit workchain."""
    raw = Path(path).read_bytes()
    if len(raw) != 36:
        raise ValueError(f"{path}: an address file has 36 bytes")
    return struct.unpack(">i", raw[32:])[0], raw[:32]


def doubled_forward_prices(cell):
    """msg_forward_prices#ea with the lump and per-bit prices doubled."""
    from pytosiq_core import begin_cell

    cs = cell.begin_parse()
    if cs.load_uint(8) != FORWARD_PRICES_TAG:
        raise ValueError("ConfigParam 25 is not msg_forward_prices#ea")
    lump, bit, cell_price = cs.load_uint(64), cs.load_uint(64), cs.load_uint(64)
    ihr, first, nxt = cs.load_uint(32), cs.load_uint(16), cs.load_uint(16)
    if lump <= 0 or bit <= 0 or lump >= 1 << 62 or bit >= 1 << 62:
        raise ValueError("ConfigParam 25 prices are outside the doubling range")
    value = (
        begin_cell()
        .store_uint(FORWARD_PRICES_TAG, 8)
        .store_uint(lump * 2, 64)
        .store_uint(bit * 2, 64)
        .store_uint(cell_price, 64)
        .store_uint(ihr, 32)
        .store_uint(first, 16)
        .store_uint(nxt, 16)
        .end_cell()
    )
    return value, {"lump_price": [lump, lump * 2], "bit_price": [bit, bit * 2]}


def proposal_cell(param, value, current_hash):
    """cfg_proposal#f3 param_id:int32 param_value:(Maybe ^Cell) if_hash_equal:(Maybe uint256)."""
    from pytosiq_core import begin_cell

    return (
        begin_cell()
        .store_uint(0xF3, 8)
        .store_int(param, 32)
        .store_maybe_ref(value)
        .store_bit(1)
        .store_bytes(current_hash)
        .end_cell()
    )


def proposal_body(proposal, query_id):
    from pytosiq_core import begin_cell

    return (
        begin_cell()
        .store_uint(PROPOSAL_OP, 32)
        .store_uint(query_id, 64)
        .store_uint(PROPOSAL_STORE_SECONDS, 32)
        .store_ref(proposal)
        .store_bit(0)
        .end_cell()
    )


async def send_body(wallet, destination, body, amount, client, seqno_of, deadline):
    from pytosiq_core import Cell, InternalMsgInfo, MessageAny, WalletMessage

    seqno = await seqno_of(client, wallet.address, deadline)
    message = WalletMessage(
        send_mode=3,
        message=MessageAny(
            info=InternalMsgInfo(
                ihr_disabled=True,
                bounce=True,
                bounced=False,
                src=wallet.address,
                dest=destination,
                value=amount,
                ihr_fee=0,
                fwd_fee=0,
                created_lt=0,
                created_at=0,
            ),
            init=None,
            body=body if body is not None else Cell.empty(),
        ),
    )
    await wallet.send(message, seqno)
    while await seqno_of(client, wallet.address, deadline) == seqno:
        await asyncio.sleep(0.2)
    return seqno


async def console_vote(node, member, proposal_hash, directory):
    """Ask one native validator engine to sign its vote for the proposal."""
    from pytosiq_core import Cell

    path = directory / f"vote-{member}.boc"
    command = shlex.split(node.engine_console_cmd) + [
        "-r",
        "-t",
        "30",
        "-c",
        f"create-proposal-vote 0x{proposal_hash.hex()} {path}",
    ]
    process = await asyncio.create_subprocess_exec(
        *command,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await asyncio.wait_for(process.communicate(), 60)
    text = output.decode(errors="replace")
    if process.returncode or "success: validator=" not in text or not path.exists():
        raise RuntimeError(f"create-proposal-vote failed: {text[-600:]}")
    return Cell.one_from_boc(path.read_bytes()), text.strip().splitlines()[-1]


async def change_forward_prices(root, client, wallet, cpp_nodes, config_address_file,
                                seqno_of, tos, deadline):
    from pytosiq_core import Address

    directory = root / "governance"
    directory.mkdir()
    config = Address(read_address_file(config_address_file))
    current = await client.get_config_param(PARAM)
    value, change = doubled_forward_prices(current)
    proposal = proposal_cell(PARAM, value, current.hash)
    record = {
        "param": PARAM,
        "config_address": config.to_str(False),
        "old_value_hash": current.hash.hex(),
        "new_value_hash": value.hash.hex(),
        "proposal_hash": proposal.hash.hex(),
        "change": change,
        "voters": [],
    }
    record["proposal_wallet_seqno"] = await send_body(
        wallet, config, proposal_body(proposal, int(time.time())), tos(10),
        client, seqno_of, deadline,
    )
    write(directory / "governance.json", record)
    for member, node in enumerate(cpp_nodes):
        body, line = await console_vote(node, member, proposal.hash, directory)
        seqno = await send_body(wallet, config, body, tos(10), client, seqno_of, deadline)
        record["voters"].append(
            {"member": member, "console": line, "wallet_seqno": seqno, "body_hash": body.hash.hex()}
        )
        write(directory / "governance.json", record)
    async with asyncio.timeout_at(deadline):
        while (await client.get_config_param(PARAM)).hash != value.hash:
            await asyncio.sleep(0.5)
    info = await client.get_masterchain_info()
    record["observed_installed_at_masterchain"] = info.last.seqno
    record["status"] = "installed"
    write(directory / "governance.json", record)
    return record


async def exercise_config_change(root, workload, cpp_nodes, deadline):
    from roundtrip_fixture import wallet_seqno

    handles = workload.handles
    if handles is None:
        raise RuntimeError("The configuration change needs the finished roundtrip wallets")
    record = await change_forward_prices(
        root,
        handles["client"],
        handles["wallet"],
        cpp_nodes,
        root / "network" / "state" / "config-master.addr",
        wallet_seqno,
        handles["tos"],
        deadline,
    )
    await workload.traffic(
        handles["client"], handles["routes"], deadline, label="after-config-change"
    )
    record["follow_up_traffic"] = str(workload.root / "after-config-change.json")
    write(root / "governance" / "governance.json", record)
    return record
