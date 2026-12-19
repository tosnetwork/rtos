#!/usr/bin/env python3
"""Capture native effects for the transaction phase combination matrix.

Input rows come from the executor test `phase_combinations_match_the_native_reference`
run with `RTOS_PHASE_MATRIX_EXPORT=<contexts.jsonl>`. Each row carries a case id,
the digest the test binds to the context, and the native transaction harness
context. Every context is executed by the clean native reference CLI. The output
TSV keeps, per case, the id, the digest and the native effects:
`accepted <transaction hash> <account hash>`, `rejected <exit code> -` or
`error - -`.

The reference CLI runs the transaction emulator, which creates a missing
account with `Account::init_new` and so never marks it special. The collator
and validator instead unpack every ShardAccount, account_none included, with
the ConfigParam31 flag. `--node-path-cli` names a probe build of the same
reference whose emulator entry point unpacks missing accounts the way the
collator does; the rows where it differs from the emulator are written to
`--node-path-output`. Only missing accounts may differ.
"""

import argparse
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def effects_text(effect):
    outcome = effect.get("outcome")
    if outcome == "accepted":
        return f"accepted\t{effect['transaction_hash']}\t{effect['account_hash']}"
    if outcome == "rejected":
        return f"rejected\t{int(effect['vm_exit_code'])}\t-"
    if outcome == "error":
        return "error\t-\t-"
    raise SystemExit(f"unexpected reference effect {effect}")


def check_cli(parser, cli, revision):
    info = json.loads(subprocess.check_output([cli, "--info"], text=True))
    if info["reference_commit"] != revision or info["dirty"] is not False:
        parser.error(f"{cli} is not built from the clean {revision} reference")


def run(cli, rows, jobs):
    chunks = [rows[i::jobs] for i in range(jobs)]

    def one(chunk):
        wire = "".join(json.dumps(row["context"]) + "\n" for row in chunk)
        result = subprocess.run(
            [cli, "txn"], input=wire, capture_output=True, text=True, check=True
        )
        effects = [json.loads(line) for line in result.stdout.splitlines()]
        if len(effects) != len(chunk):
            raise SystemExit("reference returned a different number of effects")
        return effects

    with ThreadPoolExecutor(jobs) as pool:
        results = list(pool.map(one, chunks))
    out = {}
    for chunk, effects in zip(chunks, results, strict=True):
        for row, effect in zip(chunk, effects, strict=True):
            if "harness_error" in effect:
                raise SystemExit(
                    f"{row['id']}: reference refused {effect['harness_error']}"
                )
            out[row["id"]] = effects_text(effect)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-cli", type=Path, required=True)
    parser.add_argument("--contexts", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--node-path-cli", type=Path)
    parser.add_argument("--node-path-output", type=Path)
    parser.add_argument("--jobs", type=int, default=16)
    args = parser.parse_args()
    if (args.node_path_cli is None) != (args.node_path_output is None):
        parser.error("--node-path-cli and --node-path-output go together")
    revision = (ROOT / "ci/conformance/VECTOR_REFERENCE").read_text().strip()
    cpp = str(args.reference_cli.resolve())
    check_cli(parser, cpp, revision)
    for output in (args.output, args.node_path_output):
        if output is not None and output.exists():
            parser.error(f"{output} must be a new file")

    rows = [json.loads(line) for line in args.contexts.read_text().splitlines()]
    if not rows:
        parser.error("no contexts")
    ids = [row["id"] for row in rows]
    if len(set(ids)) != len(ids):
        parser.error("duplicate case ids")
    native = run(cpp, rows, args.jobs)
    args.output.write_text(
        "".join(f"{row['id']}\t{row['digest']}\t{native[row['id']]}\n" for row in rows)
    )
    if args.node_path_cli is not None:
        node_cli = str(args.node_path_cli.resolve())
        check_cli(parser, node_cli, revision)
        node = run(node_cli, rows, args.jobs)
        differs = [row for row in rows if node[row["id"]] != native[row["id"]]]
        for row in differs:
            if "/none/" not in row["id"]:
                raise SystemExit(
                    f"{row['id']}: node path differs for an existing account"
                )
        args.node_path_output.write_text(
            "".join(
                f"{row['id']}\t{row['digest']}\t{node[row['id']]}\n" for row in differs
            )
        )


if __name__ == "__main__":
    main()
