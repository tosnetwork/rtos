"""Submit external messages of chosen sizes through chosen nodes and record
which validators received each one and whether it was executed.

A node's simple overlay broadcast of an external message reaches its overlay
neighbours over QUIC. A reference node accepts a peer-opened QUIC stream only
up to its allowance for that peer, which for an ordinary neighbour is the
transport default; a broadcast larger than that is reset without a reply.
This phase measures that boundary on a live mixed network.

For every (submitting node, size) pair, one at a time:

1. a signed external message to the roundtrip's workchain simple wallet is
   built whose bag of cells is exactly the requested size (or the largest
   below it), padded inside the forwarded internal message body (a message
   to the wallet itself, 1 nanotos);
2. it is submitted with JSON-RPC `sendBocReturnHash` to that node only; a
   node that answers it is not yet in sync is asked again (it broadcast
   nothing), every other answer is final;
3. the phase waits, bounded, for the wallet sequence number to advance
   (execution in a block) and then for the logs to settle;
4. each validator's log written during that window is read:
   - a Rust validator logs `adding external message <hash>` when the message
     enters its pool (ext_messages debug target);
   - a native validator, run at debug verbosity, logs `Checked external
     message broadcast` when a broadcast enters its pool, and its QUIC
     transport logs `stream size limit exceeded` when it resets an oversized
     stream.

The result is written to `ext-sizes/result.json`. A message is never sent
twice; a timeout is recorded as not executed.
"""

import asyncio
import base64
import json
import re
import time
import urllib.request

from mixed_matrix import write

PAD_CELL_BYTES = 127
SETTLE_SECONDS = 4.0
EXECUTION_TIMEOUT = 60.0
SYNC_TIMEOUT = 240.0
NOT_SYNCED = ("node not synced", "out of sync")


def parse_sizes(text):
    sizes = []
    for item in text.split(","):
        value = int(item)
        if value < 256 or value > 65535:
            raise ValueError(f"external message size {value} outside 256..65535")
        sizes.append(value)
    if not sizes:
        raise ValueError("no external message sizes")
    return sizes


def broadcast_data_size(boc_size):
    """Bytes of the tosNode.externalMessageBroadcast carrying a bag of
    `boc_size` bytes: constructor, then a TL bytes field padded to 4."""
    if boc_size < 254:
        field = 1 + boc_size
    else:
        field = 4 + boc_size
    return 4 + field + (-field) % 4


def padding_chain(pad_bytes):
    from pytosiq_core import Builder, Cell

    if pad_bytes <= 0:
        return Cell.empty()
    chunks = []
    remaining = pad_bytes
    while remaining > 0:
        take = min(PAD_CELL_BYTES, remaining)
        chunks.append(take)
        remaining -= take
    cell = None
    for index, take in enumerate(reversed(chunks)):
        builder = Builder().store_bytes(bytes([0xA5 ^ (index & 0xFF)]) * take)
        if cell is not None:
            builder.store_ref(cell)
        cell = builder.end_cell()
    return cell


def external_message(wallet, seqno, pad_bytes):
    from pytosiq_core import (
        CurrencyCollection,
        ExternalMsgInfo,
        InternalMsgInfo,
        MessageAny,
        WalletMessage,
    )

    internal = MessageAny(
        info=InternalMsgInfo(
            ihr_disabled=True,
            bounce=False,
            bounced=False,
            src=wallet.address,
            dest=wallet.address,
            value=CurrencyCollection(tomis=1),
            ihr_fee=0,
            fwd_fee=0,
            created_lt=0,
            created_at=0,
        ),
        init=None,
        body=padding_chain(pad_bytes),
    )
    body = wallet.sign(WalletMessage(send_mode=3, message=internal), seqno)
    return MessageAny(
        info=ExternalMsgInfo(None, wallet.address, 0), init=None, body=body
    )


def boc_of(message):
    return message.serialize().to_boc()


def padding_for(wallet, target):
    """The padding whose external message bag of cells is `target` bytes, or
    the largest below it when no padding hits it exactly."""
    base = len(boc_of(external_message(wallet, 0, 0)))
    if target < base:
        raise ValueError(f"external message size {target} below the minimum {base}")
    # The size grows with the padding, by one byte or by a new cell's
    # framing, so the largest padding that fits is found by bisection.
    low, high = 0, target
    while low < high:
        middle = (low + high + 1) // 2
        if len(boc_of(external_message(wallet, 0, middle))) <= target:
            low = middle
        else:
            high = middle - 1
    return low, len(boc_of(external_message(wallet, 0, low)))


def post(url, method, params):
    body = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()
    request = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except Exception as error:  # noqa: BLE001 - recorded as the submission outcome
        return {"error": f"{type(error).__name__}: {error}"}


class LogWindow:
    """Bytes appended to one log file since the last mark."""

    def __init__(self, path):
        self.path = path
        self.offset = self._size()

    def _size(self):
        try:
            return self.path.stat().st_size
        except FileNotFoundError:
            return 0

    def take(self):
        size = self._size()
        if size <= self.offset:
            self.offset = size
            return ""
        with self.path.open("rb") as handle:
            handle.seek(self.offset)
            data = handle.read(size - self.offset)
        self.offset = size
        return data.decode("utf-8", errors="replace")


CPP_ACCEPTED = "Checked external message broadcast"
CPP_RESET = re.compile(r"stream size limit exceeded: max=(\d+) received=(\d+)")


def cpp_window(text):
    resets = [(int(m.group(1)), int(m.group(2))) for m in CPP_RESET.finditer(text)]
    return {
        "pool_accepted_broadcasts": text.count(CPP_ACCEPTED),
        "quic_stream_resets": len(resets),
        "quic_reset_limits": sorted({limit for limit, _ in resets}),
        "quic_reset_max_received": max((received for _, received in resets), default=0),
    }


def rust_window(text, message_hash):
    return {"pool_added": f"adding external message {message_hash}" in text}


async def exercise_ext_sizes(
    args, root, workload, submitters, cpp_validators, rust_validators, deadline
):
    """`submitters`: ordered {name: json-rpc url}; `cpp_validators`:
    {name: log path}; `rust_validators`: {name: log path}."""
    from roundtrip_fixture import wallet_seqno

    handles = workload.handles
    if handles is None:
        raise RuntimeError(
            "The external message sizes need the finished roundtrip wallets"
        )
    directory = root / "ext-sizes"
    directory.mkdir()
    client = handles["client"]
    # The workchain wallet: its messages travel the workchain overlay.
    wallet = next(route[1] for route in handles["routes"] if route[0] == "wc-to-mc")
    sizes = parse_sizes(args.ext_sizes)
    paddings = {size: padding_for(wallet, size) for size in sizes}
    windows = {
        **{name: LogWindow(path) for name, path in cpp_validators.items()},
        **{name: LogWindow(path) for name, path in rust_validators.items()},
    }
    rows = []
    started = time.time()
    for via, url in submitters.items():
        for size in sizes:
            pad, actual = paddings[size]
            for window in windows.values():
                window.take()
            seqno = await wallet_seqno(client, wallet.address, deadline)
            message = external_message(wallet, seqno, pad)
            boc = boc_of(message)
            message_hash = message.serialize().hash.hex()
            params = {"boc": base64.b64encode(boc).decode()}
            sync_deadline = time.monotonic() + SYNC_TIMEOUT
            while True:
                answer = await asyncio.to_thread(post, url, "sendBocReturnHash", params)
                text = json.dumps(answer.get("error", ""))
                if not any(marker in text for marker in NOT_SYNCED):
                    break
                if time.monotonic() > sync_deadline:
                    break
                await asyncio.sleep(2.0)
            submitted_at = time.time()
            executed = False
            executed_after = None
            # A node may pool a message it then fails to broadcast, so the
            # wait does not depend on its answer.
            try:
                async with asyncio.timeout(EXECUTION_TIMEOUT):
                    while await wallet_seqno(client, wallet.address, deadline) == seqno:
                        await asyncio.sleep(0.2)
                executed = True
                executed_after = round(time.time() - submitted_at, 3)
            except TimeoutError:
                executed = False
            await asyncio.sleep(SETTLE_SECONDS)
            receivers = {}
            for name in cpp_validators:
                receivers[name] = cpp_window(windows[name].take())
            for name in rust_validators:
                receivers[name] = rust_window(windows[name].take(), message_hash)
            row = {
                "via": via,
                "requested_boc_bytes": size,
                "boc_bytes": actual,
                "broadcast_data_bytes": broadcast_data_size(actual),
                "simple_broadcast": broadcast_data_size(actual) <= 4096,
                "message_hash": message_hash,
                "wallet_seqno": seqno,
                "submit_answer": answer.get("result", answer.get("error")),
                "executed": executed,
                "executed_after_seconds": executed_after,
                "receivers": receivers,
            }
            rows.append(row)
            write(directory / "rows.json", {"rows": rows})
            if not executed:
                # The unexecuted message keeps this sequence number; let it
                # expire from every pool before the next one reuses it.
                await asyncio.sleep(SETTLE_SECONDS)
    record = {
        "status": "ext_sizes_measured",
        "sizes": sizes,
        "submitters": list(submitters),
        "rows": rows,
        "started_at_unix": started,
        "finished_at_unix": time.time(),
    }
    write(directory / "result.json", record)
    return record
