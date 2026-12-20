#!/usr/bin/env python3
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
"""Operator tool for the RTOS signing fence and the stop-signing proof.

The node reads `<configs>/pq-signing-anchors/signing-fence.json` when a
validator session opens its signing journal and again before every new signing
intent (see docs/operations.md). This tool writes that file safely and proves
that a node has stopped signing.

Commands:

  show          print the fence of a configs directory
  write         fence the sessions a previous signer may have entered:
                --observed WC:SHARD:CC per shard, the highest catchain seen
                after the previous signer stopped; --margin (default 2, as
                the reference node's own fence) is added. A fence is never
                lowered.
  stop          refuse every new signing decision (keeps any shard entries)
  resume        lift a stop; the shard entries stay in force
  prove-stopped show that no signature can be or was made: either no node
                process holds the configs directory, or a stop fence stands
                and no signing anchor advanced during --window seconds.
                Exit 0 only when proven.
  from-log      print the highest catchain per shard an RTOS node log shows
                (`SESSION_LIFECYCLE: created` lines), as --observed values.

Reads only the configs directory and, for from-log, the given log file.
Writes only the fence file (atomically: temporary file, fsync, rename, fsync of
the directory). Collects nothing else and sends nothing anywhere.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import sys
import time
from pathlib import Path

ANCHOR_DIR = "pq-signing-anchors"
FENCE_FILE = "signing-fence.json"
CONFIG_LOCK = "config.json.lock"
SCHEMA = 1
MAX_SHARDS = 256
MAX_FENCE_BYTES = 64 * 1024
MAX_U32 = 0xFFFFFFFF
SESSION_LINE = re.compile(
    r"SESSION_LIFECYCLE: created shard=(-?\d+):([0-9a-fA-F]{16}) cc_seqno=(\d+)"
)


class Refused(Exception):
    """An operation the tool refuses; the message says why."""


def fence_path(configs: Path) -> Path:
    return configs / ANCHOR_DIR / FENCE_FILE


def parse_validator(text: str) -> str:
    value = text.strip().lower().removeprefix("-1:")
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise Refused(f"validator must be 64 hex digits (optionally -1:<hex>): {text!r}")
    return value


def parse_shard(workchain: int, shard: str) -> tuple[int, str]:
    if len(shard) != 16:
        raise Refused(f"shard must be sixteen hex digits: {shard!r}")
    try:
        prefix = int(shard, 16)
    except ValueError as error:
        raise Refused(f"shard is not hex: {shard!r}") from error
    if prefix == 0:
        raise Refused(f"shard prefix {shard} has no tag bit")
    if not -(2**31) <= workchain < 2**31:
        raise Refused(f"workchain out of range: {workchain}")
    return workchain, f"{prefix:016x}"


def parse_observed(text: str) -> tuple[int, str, int]:
    parts = text.split(":")
    if len(parts) != 3:
        raise Refused(f"--observed takes WC:SHARD:CC, got {text!r}")
    try:
        workchain = int(parts[0])
        cc = int(parts[2])
    except ValueError as error:
        raise Refused(f"--observed takes WC:SHARD:CC, got {text!r}") from error
    if not 0 <= cc <= MAX_U32:
        raise Refused(f"catchain out of range: {cc}")
    workchain, shard = parse_shard(workchain, parts[1])
    return workchain, shard, cc


def validate(fence: dict) -> dict:
    """The checks the node applies; anything else is refused."""
    if not isinstance(fence, dict) or set(fence) != {"schema", "validator", "stop", "shards"}:
        raise Refused("fence must have exactly schema, validator, stop and shards")
    if fence["schema"] != SCHEMA:
        raise Refused(f"fence schema {fence['schema']} is not supported")
    parse_validator(fence["validator"])
    if not isinstance(fence["stop"], bool) or not isinstance(fence["shards"], list):
        raise Refused("fence stop must be a boolean and shards a list")
    if not fence["stop"] and not fence["shards"]:
        raise Refused("a fence that does not stop must list at least one shard")
    if len(fence["shards"]) > MAX_SHARDS:
        raise Refused(f"a fence lists at most {MAX_SHARDS} shards")
    seen = set()
    for entry in fence["shards"]:
        if not isinstance(entry, dict) or set(entry) != {"workchain", "shard", "catchain_seqno"}:
            raise Refused("each shard entry has exactly workchain, shard and catchain_seqno")
        key = parse_shard(entry["workchain"], entry["shard"])
        if entry["shard"] != key[1]:
            raise Refused(f"shard {entry['shard']} must be lowercase hex")
        if not isinstance(entry["catchain_seqno"], int) or not 0 <= entry["catchain_seqno"] <= MAX_U32:
            raise Refused("catchain_seqno must be a 32-bit unsigned integer")
        if key in seen:
            raise Refused(f"shard {key[0]}:{key[1]} is listed twice")
        seen.add(key)
    return fence


def read_fence(configs: Path) -> dict | None:
    path = fence_path(configs)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not path.is_file() or path.is_symlink():
        raise Refused(f"{path} is not a regular file")
    if info.st_size > MAX_FENCE_BYTES:
        raise Refused(f"{path} exceeds {MAX_FENCE_BYTES} bytes")
    try:
        return validate(json.loads(path.read_bytes()))
    except json.JSONDecodeError as error:
        raise Refused(f"{path} does not parse: {error}") from error


def write_fence_file(configs: Path, fence: dict) -> Path:
    validate(fence)
    directory = configs / ANCHOR_DIR
    if not directory.is_dir():
        raise Refused(
            f"{directory} does not exist: run `rtos --configs {configs} --check-config` first, "
            "which creates it owner-only"
        )
    path = directory / FENCE_FILE
    temporary = directory / f".{FENCE_FILE}.tmp"
    data = (json.dumps(fence, indent=1, sort_keys=True) + "\n").encode()
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    dir_fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return path


def merged(existing: dict | None, validator: str, entries: list[tuple[int, str, int]]) -> dict:
    """The new fence: never lower than the existing one for any shard."""
    fence = {"schema": SCHEMA, "validator": validator, "stop": False, "shards": []}
    if existing is not None:
        if existing["validator"] != validator:
            raise Refused(
                f"the existing fence is for validator {existing['validator']}; "
                "refusing to replace it with one for another validator"
            )
        fence["stop"] = existing["stop"]
        fence["shards"] = [dict(entry) for entry in existing["shards"]]
    for workchain, shard, cc in entries:
        current = next(
            (e for e in fence["shards"] if (e["workchain"], e["shard"]) == (workchain, shard)),
            None,
        )
        if current is None:
            fence["shards"].append({"workchain": workchain, "shard": shard, "catchain_seqno": cc})
        elif cc < current["catchain_seqno"]:
            raise Refused(
                f"refusing to lower the fence of {workchain}:{shard} from "
                f"{current['catchain_seqno']} to {cc}"
            )
        else:
            current["catchain_seqno"] = cc
    fence["shards"].sort(key=lambda e: (e["workchain"], e["shard"]))
    return fence


def anchor_state(configs: Path) -> dict[str, tuple[int, int]]:
    """Sequence and epoch of every signing anchor."""
    state = {}
    for path in sorted((configs / ANCHOR_DIR).glob("*.anchor")):
        record = json.loads(path.read_bytes())
        state[path.name] = (int(record["sequence"]), int(record["epoch"]))
    return state


def node_running(configs: Path) -> bool:
    """Whether a node process holds the configs directory's lock."""
    path = configs / CONFIG_LOCK
    if not path.exists():
        return False
    with open(path, "rb+") as handle:
        try:
            fcntl.lockf(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.lockf(handle, fcntl.LOCK_UN)
        return False


def prove_stopped(configs: Path, window: float) -> dict:
    fence = read_fence(configs)
    running = node_running(configs)
    before = anchor_state(configs)
    if running:
        time.sleep(window)
    after = anchor_state(configs)
    still_running = node_running(configs)
    stop_fence = fence is not None and fence["stop"]
    unchanged = before == after
    report = {
        "configs": str(configs),
        "node_running": running or still_running,
        "stop_fence": stop_fence,
        "anchors": {name: {"sequence": s, "epoch": e} for name, (s, e) in after.items()},
        "anchors_unchanged": unchanged,
        "window_seconds": window if running else 0,
    }
    if not running and not still_running:
        report["verdict"] = "stopped: no node process holds this configs directory"
    elif stop_fence and unchanged:
        report["verdict"] = (
            "stopped: a stop fence stands and no signing intent was recorded during the window"
        )
    else:
        report["verdict"] = "NOT PROVEN"
    return report


def from_log(path: Path) -> list[str]:
    highest: dict[tuple[int, str], int] = {}
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            match = SESSION_LINE.search(line)
            if match:
                key = (int(match.group(1)), match.group(2).lower())
                highest[key] = max(highest.get(key, 0), int(match.group(3)))
    return [f"{wc}:{shard}:{cc}" for (wc, shard), cc in sorted(highest.items())]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("show", "write", "stop", "resume", "prove-stopped"):
        command = sub.add_parser(name)
        command.add_argument("--configs", type=Path, required=True)
        if name in ("write", "stop"):
            command.add_argument("--validator", required=True)
        if name == "write":
            command.add_argument("--observed", action="append", required=True)
            command.add_argument("--margin", type=int, default=2)
        if name == "prove-stopped":
            command.add_argument("--window", type=float, default=30.0)
    log = sub.add_parser("from-log")
    log.add_argument("log", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "from-log":
            for value in from_log(args.log):
                print(value)
            return 0
        configs = args.configs
        if args.command == "show":
            print(json.dumps(read_fence(configs), indent=1, sort_keys=True))
            return 0
        if args.command == "prove-stopped":
            report = prove_stopped(configs, args.window)
            print(json.dumps(report, indent=1, sort_keys=True))
            return 0 if report["verdict"] != "NOT PROVEN" else 1
        existing = read_fence(configs)
        if args.command == "resume":
            if existing is None or not existing["stop"]:
                raise Refused("there is no stop fence to lift")
            existing["stop"] = False
            if not existing["shards"]:
                fence_path(configs).unlink()
                print("stop lifted; no fence remains")
                return 0
            print(f"stop lifted; shard entries stay: {write_fence_file(configs, existing)}")
            return 0
        validator = parse_validator(args.validator)
        if args.command == "stop":
            fence = merged(existing, validator, [])
            fence["stop"] = True
        else:
            if not 1 <= args.margin <= 1000:
                raise Refused("--margin must be between 1 and 1000")
            entries = []
            for text in args.observed:
                workchain, shard, cc = parse_observed(text)
                if cc + args.margin > MAX_U32:
                    raise Refused(f"catchain {cc} plus margin overflows")
                entries.append((workchain, shard, cc + args.margin))
            fence = merged(existing, validator, entries)
        print(f"wrote {write_fence_file(configs, fence)}")
        print(json.dumps(fence, indent=1, sort_keys=True))
        return 0
    except Refused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
