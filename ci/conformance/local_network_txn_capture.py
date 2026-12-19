#!/usr/bin/env python3
"""Capture a window of real local-network masterchain blocks for transaction replay.

The native lite-client (`--lite-client`, the reference build) talks to the
local network named by `--global-config`. It looks up every masterchain block
of the window by seqno (the header proof binds each id), downloads each block
(the client checks the body against the id's file hash) and saves, for every
account that transacts in the window, its full account state at the block
before its first transaction (the client checks the account proof against
that block's state root). It also saves the configuration of the block before
the window. Nothing is written to the network.

The output directory feeds `local_network_txn_contexts` (rtos_executor
example), which replays every transaction from these inputs.
"""

import argparse
import json
import re
import subprocess
from pathlib import Path

MC = "-1:8000000000000000"
BLOCK_ID = re.compile(r"\(-1,8000000000000000,(\d+)\):([0-9A-F]{64}):([0-9A-F]{64})")
TRANSACTION = re.compile(
    r"^transaction #\d+: account ([0-9A-F]{64}) lt (\d+) hash ([0-9A-F]{64})"
)
LAST_TRANSACTION = re.compile(r"^last transaction lt = (\d+) hash = ([0-9A-F]{64})")
CELL = re.compile(r"^( *)x\{([0-9A-F]*_?)\}$")
MAX_WINDOW = 20000


def run(args, commands, extra=()):
    command = [
        str(args.lite_client),
        "-C",
        str(args.global_config),
        "-i",
        str(args.liteserver),
        "-v",
        "0",
        "-L",
        "10000000",
        *extra,
    ]
    for item in commands:
        command += ["-c", item]
    result = subprocess.run(
        command, check=False, capture_output=True, text=True, timeout=3600
    )
    if "fatal error" in result.stderr or "fatal error" in result.stdout:
        raise SystemExit(f"lite-client failed: {result.stderr[-2000:]}")
    return result.stdout


def block_ids(args, seqnos):
    ids = {}
    out = run(args, [f"byseqno {MC} {seqno}" for seqno in seqnos])
    for line in out.splitlines():
        if line.startswith("block header of "):
            match = BLOCK_ID.search(line)
            if match:
                ids[int(match[1])] = match[0]
    missing = [seqno for seqno in seqnos if seqno not in ids]
    if missing:
        raise SystemExit(f"blocks not found: {missing[:5]}")
    return ids


def cell_tree(lines):
    """Rebuild the account cell tree from the client's recursive cell print."""
    root, stack = None, []
    for line in lines:
        match = CELL.match(line)
        if not match:
            raise ValueError(f"unexpected cell line {line!r}")
        depth, node = len(match[1]), {"bits": match[2], "refs": []}
        if depth == 0:
            if root is not None:
                raise ValueError("two root cells")
            root, stack = node, [node]
            continue
        if depth > len(stack):
            raise ValueError("cell print skips a level")
        del stack[depth:]
        stack[-1]["refs"].append(node)
        if len(stack[-1]["refs"]) > 4:
            raise ValueError("more than four references")
        stack.append(node)
    if root is None:
        raise ValueError("no account cell")
    return root


def account_state(args, address, block_id):
    out = run(args, [f"getaccount -1:{address} {block_id}"])
    lines = out.splitlines()
    if any(line.startswith("account state is empty") for line in lines):
        return {"empty": True}
    start = next(
        i for i, line in enumerate(lines) if line.startswith("account state is (")
    )
    end = next(i for i, line in enumerate(lines) if LAST_TRANSACTION.match(line))
    # The typed print comes first; the cell tree starts at its root line.
    root = next(i for i in range(start, end) if lines[i].startswith("x{"))
    cells = [line for line in lines[root:end] if line.strip()]
    last = LAST_TRANSACTION.match(lines[end])
    return {
        "empty": False,
        "account": cell_tree(cells),
        "last_trans_lt": int(last[1]),
        "last_trans_hash": last[2],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lite-client", type=Path, required=True)
    parser.add_argument("--global-config", type=Path, required=True)
    parser.add_argument("--liteserver", type=int, default=4)
    parser.add_argument("--first", type=int, required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.count <= MAX_WINDOW or args.first < 1:
        parser.error(f"--count takes 1..{MAX_WINDOW} blocks after the zero state")
    if args.output.exists():
        parser.error("output must be a new directory")
    db = args.output / "blocks"
    db.mkdir(parents=True)

    seqnos = list(range(args.first - 1, args.first + args.count))
    ids = block_ids(args, seqnos)
    run(args, [f"getblock {ids[seqno]}" for seqno in seqnos[1:]], ("-D", str(db)))
    blocks = []
    for seqno in seqnos[1:]:
        file_hash = BLOCK_ID.search(ids[seqno])[3]
        parts = [file_hash[i : i + 2] for i in range(0, 8, 2)]
        path = db.joinpath(*parts, f"{file_hash}.boc")
        if not path.exists():
            raise SystemExit(f"block {seqno} was not saved")
        blocks.append(
            {
                "seqno": seqno,
                "id": ids[seqno],
                "file": str(path.relative_to(args.output)),
            }
        )

    # Every account transacting in the window, at the block before its first
    # transaction there.
    first_seen = {}
    listings = run(
        args, [f"listblocktrans {ids[seqno]} 100000" for seqno in seqnos[1:]]
    )
    # One listing per block, in window order, each closed by an end marker.
    window, transactions = iter(seqnos[1:]), 0
    current = next(window)
    closed = 0
    for line in listings.splitlines():
        match = TRANSACTION.match(line)
        if match:
            transactions += 1
            first_seen.setdefault(match[1], current)
        elif line.startswith("(end of block transaction list)"):
            closed += 1
            current = next(window, None)
    if closed != len(seqnos) - 1:
        raise SystemExit(f"{closed} block listings for {len(seqnos) - 1} blocks")
    accounts = {}
    for address, seqno in sorted(
        first_seen.items(), key=lambda item: (item[1], item[0])
    ):
        accounts[address] = {
            "before_seqno": seqno - 1,
            **account_state(args, address, ids[seqno - 1]),
        }
    config = args.output / "config-before-window.boc"
    run(args, [f"saveconfig {config} {ids[seqnos[0]]}"])
    if not config.exists():
        raise SystemExit("configuration was not saved")
    manifest = {
        "global_config": str(args.global_config),
        "block_before_window": ids[seqnos[0]],
        "config": config.name,
        "blocks": blocks,
        "transactions_listed": transactions,
        "accounts": accounts,
    }
    (args.output / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(
        json.dumps(
            {
                "blocks": len(blocks),
                "transactions": transactions,
                "accounts": len(accounts),
            }
        )
    )


if __name__ == "__main__":
    main()
