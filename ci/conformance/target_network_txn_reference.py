#!/usr/bin/env python3
"""Capture native transaction effects under the pinned target network configuration.

Input rows come from the `target_network_txn_contexts` example, which reads the
pinned zero state and refuses a file or root hash that differs from the pin.
Each row is executed by the clean native reference CLI. The fixture keeps the
context without its configuration BOC: the Rust test rebuilds the configuration
from the pinned zero state (patching only ConfigParam8 for control rows) and
checks the recorded configuration root hash before executing.
"""

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VARIANTS = ("authentic", "control-without-bounce-body", "control-previous-version")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-cli", type=Path, required=True)
    parser.add_argument("--rows", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    cpp = str(args.reference_cli.resolve())
    revision = (ROOT / "ci/conformance/VECTOR_REFERENCE").read_text().strip()
    info = json.loads(subprocess.check_output([cpp, "--info"], text=True))
    if info["reference_commit"] != revision or info["dirty"] is not False:
        parser.error(f"requires the clean {revision} native reference CLI")
    if args.output.exists():
        parser.error("output must be a new file")

    rows = [json.loads(line) for line in args.rows.read_text().splitlines()]
    if not rows or {row["variant"] for row in rows} != set(VARIANTS):
        parser.error("rows must contain every variant")
    wire = "".join(json.dumps(row["context"]) + "\n" for row in rows)
    result = subprocess.run(
        [cpp, "txn"], input=wire, capture_output=True, text=True, check=True
    )
    effects = [json.loads(line) for line in result.stdout.splitlines()]
    if len(effects) != len(rows):
        raise SystemExit("reference returned a different number of effects")

    authentic = {}
    out = []
    for row, effect in zip(rows, effects, strict=True):
        if effect["outcome"] != "accepted":
            raise SystemExit(f"{row['id']}: reference outcome {effect['outcome']}")
        case = row["id"].split("/", 1)[1]
        if row["variant"] == "authentic":
            authentic[case] = effect
        context = dict(row["context"])
        del context["config"]
        out.append(
            {
                "id": row["id"],
                "variant": row["variant"],
                "param8": row["param8"],
                "config_root_hash": row["config_root_hash"],
                "context": context,
                "effects": effect,
                "reference_commit": revision,
            }
        )
    # Every control must change at least one effect: otherwise it would not show
    # that ConfigParam8 decides execution.
    for variant in VARIANTS[1:]:
        changed = [
            row["id"]
            for row in out
            if row["variant"] == variant
            and row["effects"] != authentic[row["id"].split("/", 1)[1]]
        ]
        if not changed:
            raise SystemExit(f"{variant} changes no effect")
    args.output.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in out)
    )


if __name__ == "__main__":
    main()
