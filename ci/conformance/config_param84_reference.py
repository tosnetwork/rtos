#!/usr/bin/env python3
"""Generate structural verdicts; explorer semantic checks are a separate contract."""

import argparse
import base64
import hashlib
import json
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser(
    description="Capture ConfigParam84 generated-schema verdicts from the pinned native CLI"
)
parser.add_argument("--reference-cli", type=Path, required=True)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
cpp = str(args.reference_cli.resolve())
revision = "ae2f4f74cfd86293900e36b982a892ad5f9debe4"
info = json.loads(subprocess.check_output([cpp, "--info"], text=True))
if info["reference_commit"] != revision or info["dirty"] is not False:
    parser.error("requires the clean ae2f4f74 reference CLI")


def u(n, b):
    return f"{n:0{b}b}"


def cell(bits="", refs=()):
    return (bits, list(refs))


def boc(root):
    nodes = []

    def visit(n):
        i = len(nodes)
        nodes.append(None)
        children = [visit(c) for c in n[1]]
        nodes[i] = (n[0], children)
        return i

    visit(root)
    raw = b""
    for bits, refs in nodes:
        size = len(bits)
        pad = (bits + "1" + "0" * 7)[: ((size + 7) // 8) * 8] if size % 8 else bits
        data = int(pad, 2).to_bytes(len(pad) // 8, "big") if pad else b""
        raw += bytes([len(refs), size // 8 + (size + 7) // 8]) + data + bytes(refs)
    offset_bytes = max(1, (len(raw).bit_length() + 7) // 8)
    return base64.b64encode(
        bytes.fromhex("b5ee9c72")
        + bytes([1, offset_bytes, len(nodes), 1, 0])
        + len(raw).to_bytes(offset_bytes, "big")
        + bytes([0])
        + raw
    ).decode()


def value(
    status=1, kind=1, coins="0000", tag=1, origin_bits=456, tail="", extra_origin=False
):
    origin = cell(
        (u(kind, 8) + "0" * 448)[:origin_bits], [cell()] if extra_origin else []
    )
    record = u(tag, 8) + u(status, 8) + u(9, 8) + "0" * 512 + coins + tail
    return cell(u(1, 8) + "1", [cell("110" + u(256, 9) + record, [origin])])


def many_assets(count):
    record = value()[1][0]
    record_bits = record[0][12:]

    def dictionary(remaining, leaves):
        if leaves == 1:
            return cell(
                "110" + u(remaining, remaining.bit_length()) + record_bits, record[1]
            )
        left = leaves // 2
        return cell(
            "00",
            [dictionary(remaining - 1, left), dictionary(remaining - 1, leaves - left)],
        )

    return cell(u(1, 8) + "1", [dictionary(256, count)])


cases = [
    ("empty", cell(u(1, 8) + "0")),
    ("wrong-outer-tag", cell(u(0, 8) + "0")),
    ("missing-map-bit", cell(u(1, 8))),
    ("trailing-empty-bit", cell(u(1, 8) + "00")),
    ("extra-empty-ref", cell(u(1, 8) + "0", [cell()])),
    ("missing-map-ref", cell(u(1, 8) + "1")),
    ("one-zero-cap", value()),
    ("seventeen-assets", many_assets(17)),
    ("one-positive-cap", value(coins=u(1, 4) + u(1, 8))),
    ("one-noncanonical-coins", value(coins=u(2, 4) + u(1, 16))),
    ("one-status0", value(status=0)),
    ("one-status255", value(status=255)),
    ("one-origin-kind0", value(kind=0)),
    ("one-origin-kind255", value(kind=255)),
    ("wrong-record-tag", value(tag=2)),
    ("truncated-coins", value(coins=u(15, 4))),
    ("trailing-record", value(tail="0")),
    ("short-origin", value(origin_bits=455)),
    ("origin-extra-ref", value(extra_origin=True)),
]
rows = []
for name, root in cases:
    for budget in (
        [50, 51, 1024]
        if name == "seventeen-assets"
        else [1, 2, 3, 1024]
        if name in ["empty", "one-positive-cap"]
        else [1024]
    ):
        c = {"type": "ConfigParam", "n": 84, "boc": boc(root), "max_cells": budget}
        p = subprocess.run(
            [cpp, "codec"],
            input=json.dumps(c) + "\n",
            text=True,
            capture_output=True,
            check=True,
        )
        effect = json.loads(p.stdout)
        assert "harness_error" not in effect, effect
        rows.append(
            {
                "context": c,
                "effects": effect,
                "metadata": {
                    "harness": "codec",
                    "harness_version": 1,
                    "family": "rtos-config-param84",
                    "fixture_id": f"{name}-budget{budget}",
                    "reference_commit": "ae2f4f74cfd86293900e36b982a892ad5f9debe4",
                    "source": "authored",
                },
            }
        )
args.output.write_text(
    "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
)
args.output.with_suffix(".receipt.json").write_text(
    json.dumps(
        {
            "native_exe": cpp,
            "native_sha256": hashlib.sha256(Path(cpp).read_bytes()).hexdigest(),
            "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "cases": len(rows),
        },
        indent=2,
    )
    + "\n"
)
print(json.dumps({"cases": len(rows), "output": str(args.output)}))
