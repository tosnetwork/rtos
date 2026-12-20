#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""The strict-encoding ledger of the codec-schema-mutations family.

The `codec-schema-mutations` codec family (written by the
`codec_schema_mutations` executor example and filled by the clean native
reference) holds real cells of every typed carrier the codec harness decodes,
each with single mutations: a trailing bit or reference, a flipped constructor
bit, a truncated root, the same two faults one level down, swapped references
and an extra bag root. Its effects are the reference's, and the shared runner
requires the Rust codec to produce the same.

This script turns the family into the ledger of verdicts, per type (and per
configuration parameter) and mutation: how many samples the reference
accepted, and at which stage it refused the others (`boc`, `roots`, `tlb`,
`handwritten`, `semantic`). An accepted mutation is listed with its sample, so
every leniency of the encoding (a constructor bit that a field without a tag
absorbs, a dictionary that tolerates a swapped branch) is named rather than
implied.

Every accepted mutation must also have a judgement in `JUDGEMENTS`: why the
TL-B schema admits it. `--out LEDGER` writes the ledger with those
judgements; `--check LEDGER` requires the committed ledger to equal the
family's, so a new leniency, or a judged one that disappears, fails it.
"""

import argparse
import json
import sys
from pathlib import Path

MUTATIONS = [
    "canonical",
    "trailing-bit",
    "trailing-ref",
    "tag-flip",
    "truncated",
    "nested-trailing-bit",
    "nested-truncated",
    "ref-swap",
    "extra-root",
]


# Why the schema admits each accepted mutation, per type and mutation.
JUDGEMENTS = {
    ("Account", "nested-trailing-bit"): "the first child is an untyped code, data or "
    "library cell of the account's state",
    ("Account", "nested-truncated"): "the first child is an untyped code, data or "
    "library cell of the account's state",
    ("Account", "ref-swap"): "the swapped children are the state's code and data, "
    "both ^Cell",
    ("AccountStorage", "nested-trailing-bit"): "the first child is an untyped code, "
    "data or library cell",
    ("AccountStorage", "nested-truncated"): "the first child is an untyped code, data "
    "or library cell",
    ("AccountStorage", "ref-swap"): "the swapped children are code and data, both "
    "^Cell",
    ("AccountStorage", "tag-flip"): "AccountStorage starts with last_trans_lt:uint64; "
    "its first bit is part of an integer, not a constructor tag",
    ("BlockInfo", "ref-swap"): "the swapped children (the masterchain and previous "
    "block references) both hold one ExtBlkRef of the same layout",
    ("ConfigParam 0", "tag-flip"): "config_addr:bits256 has no tag",
    ("ConfigParam 1", "tag-flip"): "elector_addr:bits256 has no tag",
    ("ConfigParam 2", "tag-flip"): "minter_addr:bits256 has no tag",
    ("ConfigParam 9", "ref-swap"): "mandatory_params is a dictionary whose two "
    "branches swap into another valid dictionary",
    ("ConfigParam 10", "ref-swap"): "critical_params is a dictionary whose two "
    "branches swap into another valid dictionary",
    ("ConfigParam 11", "ref-swap"): "normal_params and critical_params are both "
    "^ConfigProposalSetup",
    ("ConfigParam 15", "tag-flip"): "the election timing is four untagged uint32 "
    "fields",
    ("ConfigParam 16", "tag-flip"): "the validator counts are untagged uint16 fields",
    ("ConfigParam 19", "tag-flip"): "global_id is an untagged int32",
    ("Message", "trailing-bit"): "an inline body (Either X ^X, X = Any) absorbs the "
    "extra bit",
    ("Message", "trailing-ref"): "an inline body (X = Any) absorbs the extra reference",
    ("Message", "truncated"): "a nonempty inline body (X = Any) loses its last bit; "
    "a message whose last bit belongs to the header is refused",
    ("Message", "nested-trailing-bit"): "the first child is the body or state init "
    "code, an untyped cell",
    ("Message", "nested-truncated"): "the first child is the body or state init code, "
    "an untyped cell",
    ("Message", "ref-swap"): "both children are untyped (state init parts or body)",
    ("ShardAccount", "tag-flip"): "the root's first bit is part of "
    "last_trans_hash:bits256; the account itself is the reference",
    ("StateInit", "nested-trailing-bit"): "code and data are untyped ^Cell",
    ("StateInit", "nested-truncated"): "code and data are untyped ^Cell",
    ("StateInit", "ref-swap"): "code and data are both untyped ^Cell",
    ("ValidatorDescr", "nested-trailing-bit"): "the first child holds stored "
    "post-quantum key bytes, which the TL-B validator does not decode",
    ("ValidatorDescr", "nested-truncated"): "the first child holds stored "
    "post-quantum key bytes, which the TL-B validator does not decode",
}


def ledger(family):
    rows = [json.loads(line) for line in family.read_text().splitlines()]
    if not rows:
        raise SystemExit("empty family")
    types = {}
    for row in rows:
        meta, context, effects = row["metadata"], row["context"], row["effects"]
        if meta["family"] != "codec-schema-mutations":
            raise SystemExit(f"{meta['fixture_id']}: another family")
        # Longest first: "nested-trailing-bit" also ends in "-trailing-bit".
        mutation = next(
            (
                m
                for m in sorted(MUTATIONS, key=len, reverse=True)
                if meta["fixture_id"].endswith("-" + m)
            ),
            None,
        )
        if mutation is None:
            raise SystemExit(f"{meta['fixture_id']}: unknown mutation")
        name = context["type"]
        if "n" in context:
            name = f"{name} {context['n']}"
        verdict = (
            "accepted"
            if effects["outcome"] == "accepted"
            else f"rejected:{effects.get('reason', '?')}"
        )
        entry = types.setdefault(name, {}).setdefault(
            mutation, {"verdicts": {}, "accepted_samples": []}
        )
        entry["verdicts"][verdict] = entry["verdicts"].get(verdict, 0) + 1
        if verdict == "accepted" and mutation != "canonical":
            entry["accepted_samples"].append(meta["fixture_id"])
    missing = []
    for name, mutations in types.items():
        for mutation, entry in mutations.items():
            if entry["accepted_samples"]:
                judgement = JUDGEMENTS.get((name, mutation))
                if judgement is None:
                    missing.append(f"{name} {mutation}")
                entry["judgement"] = judgement
    stale = sorted(
        f"{name} {mutation}"
        for name, mutation in JUDGEMENTS
        if not types.get(name, {}).get(mutation, {}).get("accepted_samples")
    )
    if missing or stale:
        raise SystemExit(
            f"accepted mutations without a judgement: {missing}; "
            f"judgements without an accepted mutation: {stale}"
        )
    summary = {}
    for name, mutations in types.items():
        for mutation, entry in mutations.items():
            refused_all = "accepted" not in entry["verdicts"]
            key = (
                "canonical accepted"
                if mutation == "canonical"
                else ("refused" if refused_all else "accepted at least once")
            )
            if (
                mutation == "canonical"
                and not refused_all
                and len(entry["verdicts"]) > 1
            ):
                key = "canonical partly refused"
            if mutation == "canonical" and refused_all:
                key = "canonical refused"
            summary.setdefault(mutation, {}).setdefault(key, 0)
            summary[mutation][key] += 1
    return {
        "family": "codec-schema-mutations",
        "rows": len(rows),
        "types": dict(sorted(types.items())),
        "summary_by_mutation": summary,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("family", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path)
    mode.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = ledger(args.family)
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if args.out is not None:
        if args.out.exists():
            parser.error("--out must be a new file")
        args.out.write_text(text)
        print(json.dumps(result["summary_by_mutation"], indent=1, sort_keys=True))
        return 0
    if args.check.read_text() != text:
        print("the ledger differs from the family", file=sys.stderr)
        return 1
    print(f"ledger matches {result['rows']} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
