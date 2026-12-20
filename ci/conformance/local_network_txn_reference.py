#!/usr/bin/env python3
"""Check replayed local-network transactions against the native reference.

Input is the output of `local_network_txn_replay` (rtos_executor example):
every transaction of a captured window of real local-network masterchain
blocks as a `txn` context, with the effects of the Rust transaction target,
whose transaction hashes already equal the hashes in the blocks. This script
runs every context through the clean native reference CLI; each effect must be
identical, so the block, the reference and the Rust target agree on every
transaction.

With `--fixture`, it also writes the `local-network-blocks` txn family: every
ordinary transaction and every transaction of a key block, plus the first
block's transactions. The full window stays as evidence.

With `--variants DIR` instead of `--replay`/`--capture`, the input is the
output of `local_network_txn_variants`: contexts built on the window's real
accounts that the window does not contain. Every one must have identical
reference effects, and `--fixture` writes them all as the
`local-network-variants` family.

With `--variants DIR --family contract-corpus --base-fixture FAMILY.jsonl`,
the input is the output of `contract_corpus_variants`, built on the replayed
rows of that family. `--fixture` then writes the family again: its replayed
rows unchanged, followed by the variants as authored rows, with one blob
sidecar and a provenance that records both.
"""

import argparse
import base64
import hashlib
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FAMILY = "local-network-blocks"
VARIANTS_FAMILY = "local-network-variants"
# Window families: the network the blocks come from and how a row is named.
# The shared runner accepts only authored, fuzz, replay and migrated:* as a
# row source; a window row replays a real block transaction.
WINDOW_FAMILIES = {
    FAMILY: {
        "network": "local TOS network, validator.zero_state root "
        "WCIZX65RGA7G+3ngDW6c8ko3z/xakDf+y+DPmaXIo1o=",
        "note": "Real local-network masterchain transaction",
        "source": "replay",
    },
    "contract-corpus": {
        "network": "same-Genesis mixed run (testnet-v17-local-network.json, two "
        "native and two Rust validators), masterchain zero state root "
        "plw9udcs7FpmMn2ms88Ca7dcUj947rWsV6DVvArLyXk=",
        "note": "Real masterchain transaction of the target-contract corpus "
        "(ci/interop/contract_corpus_fixture.py)",
        "source": "replay",
    },
}


def expand(context, blobs):
    out = dict(context)
    for key, value in context.items():
        if isinstance(value, dict) and "blob" in value:
            out[key] = blobs[value["blob"]]
    return out


def reference_effects(cli, contexts):
    wire = "".join(json.dumps(context) + "\n" for context in contexts)
    result = subprocess.run(
        [cli, "txn"], input=wire, capture_output=True, text=True, check=True
    )
    effects = [json.loads(line) for line in result.stdout.splitlines()]
    if len(effects) != len(contexts):
        raise SystemExit("reference returned a different number of effects")
    return effects


def write_family(fixture, lines, used):
    for key, value in used.items():
        if hashlib.sha256(base64.b64decode(value)).hexdigest() != key:
            raise SystemExit(f"blob {key} does not match its content")
    fixture.write_text("\n".join(lines) + "\n")
    sidecar = fixture.with_name(fixture.name[: -len(".jsonl")] + ".blobs.json")
    sidecar.write_text(json.dumps(used, sort_keys=True, indent=0) + "\n")
    return sidecar


def check_variants(args, cli, revision):
    rows = [json.loads(line) for line in (args.variants / "contexts.jsonl").open()]
    blobs = json.loads((args.variants / "contexts.blobs.json").read_text())
    summary = json.loads((args.variants / "summary.json").read_text())
    if not rows or summary["variants"] != len(rows):
        raise SystemExit("the variants summary does not match its rows")
    effects = reference_effects(cli, [expand(row["context"], blobs) for row in rows])
    mismatches = [
        {"id": row["id"], "rust": row["effects"], "reference": effect}
        for row, effect in zip(rows, effects, strict=True)
        if effect != row["effects"]
    ]
    report = {
        "reference_commit": revision,
        "variants": len(rows),
        "identical_to_reference": len(rows) - len(mismatches),
        "variant_combinations": summary["variant_combinations"],
        "combinations_not_in_the_window": summary["combinations_not_in_the_window"],
        "mismatches": mismatches,
    }
    args.report.write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "mismatches"}))
    if mismatches:
        raise SystemExit(f"{len(mismatches)} variants differ from the reference")
    if args.fixture is None:
        return
    family = VARIANTS_FAMILY if args.base_fixture is None else args.family
    used = {}
    lines = []
    if args.base_fixture is not None:
        base_lines = args.base_fixture.read_text().splitlines()
        base_blobs = json.loads(
            args.base_fixture.with_name(
                args.base_fixture.name[: -len(".jsonl")] + ".blobs.json"
            ).read_text()
        )
        replayed = 0
        for line in base_lines:
            row = json.loads(line)
            meta = row["metadata"]
            if meta["family"] != family:
                raise SystemExit("the base fixture belongs to another family")
            if meta["source"] != "replay":
                continue
            replayed += 1
            for value in row["context"].values():
                if isinstance(value, dict) and "blob" in value:
                    used[value["blob"]] = base_blobs[value["blob"]]
            lines.append(line)
        if replayed != summary["real_rows"]:
            raise SystemExit("the variants were built on another set of replayed rows")
    for row in rows:
        for value in row["context"].values():
            if isinstance(value, dict) and "blob" in value:
                used[value["blob"]] = blobs[value["blob"]]
        phases = row["phases"]
        lines.append(
            json.dumps(
                {
                    "context": row["context"],
                    "effects": row["effects"],
                    "metadata": {
                        "family": family,
                        "fixture_id": row["id"],
                        "harness": "txn",
                        "harness_version": 1,
                        "note": f"{row['note']}. Phases: "
                        + ", ".join(
                            f"{k}={v if isinstance(v, str) else json.dumps(v)}"
                            for k, v in sorted(phases.items())
                        ),
                        "reference_commit": revision,
                        "source": "authored",
                    },
                },
                sort_keys=True,
            )
        )
    sidecar = write_family(args.fixture, lines, used)
    if args.base_fixture is not None:
        provenance_path = args.base_fixture.with_name(
            args.base_fixture.name[: -len(".jsonl")] + ".provenance.json"
        )
        provenance = json.loads(provenance_path.read_text())
        provenance["cases"] = len(lines)
        provenance["replayed_cases"] = summary["real_rows"]
        provenance["authored_variants"] = {
            "cases": len(rows),
            "example": "executor/examples/contract_corpus_variants.rs",
            "base": "configuration, accounts, logical time and seed of the replayed "
            "rows; block time moved to the deadline each variant tests",
            "variant_combinations": summary["variant_combinations"],
            "combinations_not_in_the_replayed_rows": summary[
                "combinations_not_in_the_window"
            ],
        }
        provenance["reference_commit"] = revision
        provenance["fixture_sha256"] = hashlib.sha256(
            args.fixture.read_bytes()
        ).hexdigest()
        provenance["blob_sidecar_sha256"] = hashlib.sha256(
            sidecar.read_bytes()
        ).hexdigest()
        args.fixture.with_name(
            args.fixture.name[: -len(".jsonl")] + ".provenance.json"
        ).write_text(json.dumps(provenance, indent=2) + "\n")
        return
    provenance = {
        "family": VARIANTS_FAMILY,
        "cases": len(rows),
        "base": "configuration, accounts, block time, logical time and seed of "
        "real transactions in the local-network-blocks window",
        "variant_combinations": summary["variant_combinations"],
        "combinations_not_in_the_window": summary["combinations_not_in_the_window"],
        "reference_commit": revision,
        "fixture_sha256": hashlib.sha256(args.fixture.read_bytes()).hexdigest(),
        "blob_sidecar_sha256": hashlib.sha256(sidecar.read_bytes()).hexdigest(),
    }
    args.fixture.with_name(
        args.fixture.name[: -len(".jsonl")] + ".provenance.json"
    ).write_text(json.dumps(provenance, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-cli", type=Path, required=True)
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--capture", type=Path)
    parser.add_argument("--variants", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--family", choices=sorted(WINDOW_FAMILIES), default=FAMILY)
    parser.add_argument("--base-fixture", type=Path)
    args = parser.parse_args()
    revision = (ROOT / "ci/conformance/VECTOR_REFERENCE").read_text().strip()
    cli = str(args.reference_cli.resolve())
    info = json.loads(subprocess.check_output([cli, "--info"], text=True))
    if info["reference_commit"] != revision or info["dirty"] is not False:
        parser.error(f"requires the clean {revision} native reference CLI")
    if args.report.exists() or (args.fixture and args.fixture.exists()):
        parser.error("report and fixture must be new files")
    if args.variants is not None:
        if args.replay is not None or args.capture is not None:
            parser.error("--variants excludes --replay and --capture")
        if (args.base_fixture is None) != (args.family == FAMILY):
            parser.error(
                "--variants of a window family other than local-network-blocks "
                "takes --base-fixture, and only those do"
            )
        if (
            args.fixture is not None
            and args.fixture.name
            != f"{args.family if args.base_fixture else VARIANTS_FAMILY}.jsonl"
        ):
            parser.error("--fixture must be named after its family")
        check_variants(args, cli, revision)
        return
    if args.replay is None or args.capture is None:
        parser.error("--replay and --capture are required without --variants")

    rows = [json.loads(line) for line in (args.replay / "contexts.jsonl").open()]
    blobs = json.loads((args.replay / "contexts.blobs.json").read_text())
    summary = json.loads((args.replay / "summary.json").read_text())
    manifest = json.loads((args.capture / "manifest.json").read_text())
    if not rows or summary["stopped_accounts"]:
        raise SystemExit("the replay is incomplete")
    if summary["transactions_matching_the_blocks"] != len(rows):
        raise SystemExit("the replay summary does not match its rows")
    if manifest["transactions_listed"] != len(rows):
        raise SystemExit("the window lists another number of transactions")

    wire = "".join(json.dumps(expand(row["context"], blobs)) + "\n" for row in rows)
    result = subprocess.run(
        [cli, "txn"], input=wire, capture_output=True, text=True, check=True
    )
    effects = [json.loads(line) for line in result.stdout.splitlines()]
    if len(effects) != len(rows):
        raise SystemExit("reference returned a different number of effects")
    mismatches = [
        {"index": i, "block": row["block"], "rust": row["effects"], "reference": effect}
        for i, (row, effect) in enumerate(zip(rows, effects, strict=True))
        if effect != row["effects"]
    ]
    kinds = {}
    for row in rows:
        kind = row["block"]["kind"]
        kinds[kind] = kinds.get(kind, 0) + 1
    report = {
        "reference_commit": revision,
        "window": [rows[0]["block"]["seqno"], rows[-1]["block"]["seqno"]],
        "blocks": summary["blocks"],
        "key_blocks": summary["key_blocks"],
        "transactions": len(rows),
        "kinds": kinds,
        "identical_to_block_rust_and_reference": len(rows) - len(mismatches),
        "mismatches": mismatches[:50],
    }
    args.report.write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "mismatches"}))
    if mismatches:
        raise SystemExit(f"{len(mismatches)} contexts differ from the reference")

    if args.fixture is None:
        return
    family = WINDOW_FAMILIES[args.family]
    first = rows[0]["block"]["seqno"]
    selected = [
        row
        for row in rows
        if row["block"]["kind"] == "ordinary"
        or row["block"]["key_block"]
        or row["block"]["seqno"] == first
    ]
    used = {}
    lines = []
    for index, row in enumerate(selected):
        for value in row["context"].values():
            if isinstance(value, dict) and "blob" in value:
                used[value["blob"]] = blobs[value["blob"]]
        block = row["block"]
        lines.append(
            json.dumps(
                {
                    "context": row["context"],
                    "effects": row["effects"],
                    "metadata": {
                        "family": args.family,
                        "fixture_id": f"mc{block['seqno']}-{index:04d}-{block['kind']}",
                        "harness": "txn",
                        "harness_version": 1,
                        "note": (
                            f"{family['note']} "
                            f"(block {block['seqno']}"
                            f"{', key block' if block['key_block'] else ''}); "
                            "the effects equal the transaction in the block."
                        ),
                        "reference_commit": revision,
                        "source": family["source"],
                    },
                },
                sort_keys=True,
            )
        )
    for key, value in used.items():
        if hashlib.sha256(base64.b64decode(value)).hexdigest() != key:
            raise SystemExit(f"blob {key} does not match its content")
    args.fixture.write_text("\n".join(lines) + "\n")
    sidecar = args.fixture.with_name(
        args.fixture.name[: -len(".jsonl")] + ".blobs.json"
    )
    sidecar.write_text(json.dumps(used, sort_keys=True, indent=0) + "\n")
    provenance = {
        "family": args.family,
        "cases": len(selected),
        "global_config": family["network"],
        "block_before_window": manifest["block_before_window"],
        "window_transactions": len(rows),
        "window_blocks": summary["blocks"],
        "selection": "ordinary transactions, key-block transactions, first block",
        "reference_commit": revision,
        "fixture_sha256": hashlib.sha256(args.fixture.read_bytes()).hexdigest(),
        "blob_sidecar_sha256": hashlib.sha256(sidecar.read_bytes()).hexdigest(),
    }
    args.fixture.with_name(
        args.fixture.name[: -len(".jsonl")] + ".provenance.json"
    ).write_text(json.dumps(provenance, indent=2) + "\n")


if __name__ == "__main__":
    main()
