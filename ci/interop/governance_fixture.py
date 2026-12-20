"""One configuration change carried by the validators' own votes.

The proposal and the votes are ordinary masterchain traffic: the genesis
wallet pays the configuration contract to register a proposal, and then
forwards one vote body per native member. Each body comes from that member's
own validator engine (`create-proposal-vote`), which signs it with the
member's consensus key. The members that vote hold more than three quarters
of the weight, so with the profile's one-win voting setup (the same for
ordinary and critical proposals) the contract installs the new value in the
masterchain block that carries the deciding vote.

Two changes are available:

- `forward-prices`: an ordinary proposal that doubles the basechain message
  forwarding prices (ConfigParam 25);
- `capabilities`: a critical proposal (ConfigParam 8 is in ConfigParam 10)
  that keeps the global version and clears the version-reporting capability,
  so that every block after the switch omits the creator's software version
  from its header.
"""

import asyncio
import shlex
import struct
import time
from pathlib import Path

from mixed_matrix import write

PROPOSAL_OP = 0x6E565052
PROPOSAL_STORE_SECONDS = 3600
FORWARD_PRICES_TAG = 0xEA
CAPABILITIES_TAG = 0xC4
CAP_REPORT_VERSION = 8
GEN_SOFTWARE_FLAG = 1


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


def report_version_dropped(cell):
    """capabilities#c4 with the same version and without capReportVersion."""
    from pytosiq_core import begin_cell

    cs = cell.begin_parse()
    if cs.load_uint(8) != CAPABILITIES_TAG:
        raise ValueError("ConfigParam 8 is not capabilities#c4")
    version, capabilities = cs.load_uint(32), cs.load_uint(64)
    if cs.remaining_bits or cs.remaining_refs:
        raise ValueError("ConfigParam 8 carries data after its capabilities")
    if not capabilities & CAP_REPORT_VERSION:
        raise ValueError("ConfigParam 8 does not report versions")
    cleared = capabilities & ~CAP_REPORT_VERSION
    value = (
        begin_cell()
        .store_uint(CAPABILITIES_TAG, 8)
        .store_uint(version, 32)
        .store_uint(cleared, 64)
        .end_cell()
    )
    return value, {
        "version": [version, version],
        "capabilities": [hex(capabilities), hex(cleared)],
    }


# change name -> (parameter, new value from the live one, critical proposal)
CHANGES = {
    "forward-prices": (25, doubled_forward_prices, False),
    "capabilities": (8, report_version_dropped, True),
}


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


def proposal_body(proposal, query_id, critical=False):
    """new_proposal: op query_id expire_in:uint32 ^proposal critical:Bool."""
    from pytosiq_core import begin_cell

    return (
        begin_cell()
        .store_uint(PROPOSAL_OP, 32)
        .store_uint(query_id, 64)
        .store_uint(PROPOSAL_STORE_SECONDS, 32)
        .store_ref(proposal)
        .store_bit(1 if critical else 0)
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


async def change_param(
    name, root, client, wallet, cpp_nodes, config_address_file, seqno_of, tos, deadline
):
    from pytosiq_core import Address

    if name not in CHANGES:
        raise ValueError(f"unknown configuration change {name!r}")
    param, transform, critical = CHANGES[name]
    directory = root / "governance"
    directory.mkdir()
    config = Address(read_address_file(config_address_file))
    proposed_at = (await client.get_masterchain_info()).last.seqno
    current = await client.get_config_param(param)
    value, change = transform(current)
    proposal = proposal_cell(param, value, current.hash)
    record = {
        "change_name": name,
        "param": param,
        "critical": critical,
        "proposed_at_masterchain": proposed_at,
        "config_address": config.to_str(False),
        "old_value_hash": current.hash.hex(),
        "new_value_hash": value.hash.hex(),
        "proposal_hash": proposal.hash.hex(),
        "change": change,
        "voters": [],
    }
    record["proposal_wallet_seqno"] = await send_body(
        wallet,
        config,
        proposal_body(proposal, int(time.time()), critical),
        tos(10),
        client,
        seqno_of,
        deadline,
    )
    write(directory / "governance.json", record)
    for member, node in enumerate(cpp_nodes):
        body, line = await console_vote(node, member, proposal.hash, directory)
        seqno = await send_body(
            wallet, config, body, tos(10), client, seqno_of, deadline
        )
        record["voters"].append(
            {
                "member": member,
                "console": line,
                "wallet_seqno": seqno,
                "body_hash": body.hash.hex(),
            }
        )
        write(directory / "governance.json", record)
    async with asyncio.timeout_at(deadline):
        while (await client.get_config_param(param)).hash != value.hash:
            await asyncio.sleep(0.5)
    info = await client.get_masterchain_info()
    record["observed_installed_at_masterchain"] = info.last.seqno
    record["status"] = "installed"
    write(directory / "governance.json", record)
    return record


def check_version_reports(name, flags_by_seqno, observed_at):
    """Which masterchain headers carry the creator's software version.

    For the capabilities change, the headers must carry it up to the key block
    that installs the new value, and omit it in every later block. The key
    block is itself collated under the old value, and it is at or before the
    block in which the new value was first observed.
    """
    seqnos = sorted(flags_by_seqno)
    carried = [seqno for seqno in seqnos if flags_by_seqno[seqno] & GEN_SOFTWARE_FLAG]
    omitted = [
        seqno for seqno in seqnos if not flags_by_seqno[seqno] & GEN_SOFTWARE_FLAG
    ]
    if name == "capabilities":
        if not carried or not omitted:
            raise RuntimeError(
                f"no switch of version reports: carried {carried}, omitted {omitted}"
            )
        if max(carried) > min(omitted):
            raise RuntimeError(
                f"version reports return after the switch: carried {carried}, omitted {omitted}"
            )
        if min(omitted) > observed_at + 1:
            raise RuntimeError(
                f"blocks after the switch at or before {observed_at} still report versions"
            )
    return {"carried": carried, "omitted": omitted}


async def masterchain_header_flags(client, first, last):
    flags = {}
    for seqno in range(first, last + 1):
        block = await client.lookup_block(-1, -(1 << 63), seqno=seqno)
        flags[seqno] = (await client.get_block_header(block)).flags
    return flags


async def exercise_config_change(
    root, workload, cpp_nodes, deadline, name="forward-prices"
):
    from roundtrip_fixture import wallet_seqno

    handles = workload.handles
    if handles is None:
        raise RuntimeError(
            "The configuration change needs the finished roundtrip wallets"
        )
    record = await change_param(
        name,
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
    last = (await handles["client"].get_masterchain_info()).last.seqno
    flags = await masterchain_header_flags(
        handles["client"], record["proposed_at_masterchain"], last
    )
    record["masterchain_version_reports"] = check_version_reports(
        name, flags, record["observed_installed_at_masterchain"]
    )
    write(root / "governance" / "governance.json", record)
    return record
