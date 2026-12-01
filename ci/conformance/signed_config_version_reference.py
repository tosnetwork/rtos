#!/usr/bin/env python3
"""Capture native transaction effects at the ConfigParam8 signed-version boundary."""

import argparse
import base64
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSIONS = (0, 1, 10, 11, 16, 17, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
PROGRAMS = {"accept": "f800", "nop": "0000", "gasconsumed": "f807", "getgasfee": "f836"}
SOURCE = (
    ROOT
    / "executor/src/tests/data/conformance/txn/fixtures/storage-hash-version-boundary.jsonl"
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-cli", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cpp = str(args.reference_cli.resolve())
    revision = (ROOT / "ci/conformance/REFERENCE").read_text().strip()
    info = json.loads(subprocess.check_output([cpp, "--info"], text=True))
    if info["reference_commit"] != revision or info["dirty"] is not False:
        parser.error(f"requires the clean {revision} native reference CLI")

    source = [json.loads(line) for line in SOURCE.read_text().splitlines()]
    by_id = {row["metadata"]["fixture_id"]: row for row in source}
    baseline = by_id["threshold3-v10"]
    control = by_id["threshold3-v11"]
    raw = base64.b64decode(baseline["context"]["config"], validate=True)
    # This known source BOC has no CRC/index and exactly one byte-aligned
    # GlobalVersion leaf. Replace only its uint32; lengths/references stay intact.
    pattern = bytes.fromhex("c40000000a")
    assert raw[:4] == bytes.fromhex("b5ee9c72") and raw[4] == 1
    assert raw.count(pattern) == 1
    offset = raw.index(pattern)
    assert raw[offset - 2 : offset] == b"\x00\x1a"  # no refs/hashes,13 bytes

    base_contexts = []
    for version in VERSIONS:
        context = dict(baseline["context"])
        patched = raw[: offset + 1] + version.to_bytes(4, "big") + raw[offset + 5 :]
        context["config"] = base64.b64encode(patched).decode()
        base_contexts.append(context)
    # Cross-check the mutation against the independently retained v11 fixture,
    # rather than merely searching an arbitrary byte pattern in a cell graph.
    assert base_contexts[VERSIONS.index(11)] == control["context"]
    shard = base64.b64decode(baseline["context"]["shard_account"], validate=True)
    code_leaf = bytes.fromhex("0004f800")
    assert shard[:4] == bytes.fromhex("b5ee9c72") and shard[4] == 1
    assert shard.count(code_leaf) == 1
    contexts = []
    cases = []
    for program, code in PROGRAMS.items():
        patched = shard.replace(code_leaf, bytes.fromhex("0004" + code))
        for version, base in zip(VERSIONS, base_contexts, strict=True):
            context = dict(base)
            context["shard_account"] = base64.b64encode(patched).decode()
            contexts.append(context)
            cases.append((program, version))
    wire = "".join(json.dumps(context) + "\n" for context in contexts)
    result = subprocess.run(
        [cpp, "txn"], input=wire, capture_output=True, text=True, check=True
    )
    effects = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(effects) == len(contexts)
    assert effects[VERSIONS.index(10)] == baseline["effects"]
    assert effects[VERSIONS.index(11)] == control["effects"]
    rows = []
    for (program, version), context, effect in zip(
        cases, contexts, effects, strict=True
    ):
        assert effect["outcome"] in ("accepted", "rejected")
        if effect["outcome"] == "accepted":
            assert all(
                len(effect[key]) == 64
                for key in ("transaction_hash", "account_hash", "shard_account_hash")
            )
        else:
            assert isinstance(effect["vm_exit_code"], int)
        rows.append(
            {
                "metadata": {
                    "harness": "txn",
                    "harness_version": 1,
                    "family": args.output.stem,
                    "fixture_id": f"{program}-config-v{version:08x}",
                    "reference_commit": revision,
                    "source": "authored",
                    "note": (
                        f"threshold3-v10 context; ConfigParam8 uint32 version and "
                        f"same-width {program} code leaf; native effects, not authored"
                    ),
                },
                "context": context,
                "effects": effect,
            }
        )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        "".join(
            json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
            for row in rows
        )
    )
    provenance = {
        "reference": info,
        "generator": Path(__file__).name,
        "generator_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "source_fixture": SOURCE.name,
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        "fixture_sha256": hashlib.sha256(args.output.read_bytes()).hexdigest(),
        "versions": VERSIONS,
        "programs": PROGRAMS,
        "cases": len(rows),
        "mutation": "32bit version in known13byte leaf and16bit code in known2byte leaf",
    }
    args.output.with_suffix(".provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n"
    )
    print(f"captured {len(rows)} native transaction cases at {revision}")


if __name__ == "__main__":
    main()
