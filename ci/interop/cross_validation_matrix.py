#!/usr/bin/env python3
"""Two-way candidate validation over every finalized block of a mixed run.

A completed `mixed_matrix.py` run (two native and two Rust members) leaves the
finalized chain in each member's archive packages. This driver replays that
chain offline and puts every masterchain and workchain block through both
implementations' `ValidateQuery` on byte-identical inputs:

- the reference `conformance-validate-export` rebuilds each candidate's
  validation context from the archive (previous states, referenced masterchain
  state, collated data) with the native validator;
- the reference `conformance-ref-cli validate` and the Rust
  `validate_conformance` example then validate the same context lines, and
  their verdict lines must be byte-identical;
- the context set exported from a Rust member's own archive must equal the one
  exported from a native member's archive;
- every block is attributed to the implementation of its `created_by` key and
  classified by the message kinds it carries (external, internal, cross-
  workchain, own-queue dequeue, no transaction at all);
- for every (producer implementation, workchain) cell a few genuine candidates
  are corrupted with the exporter's fixed defect table; both validators must
  refuse every corrupted candidate with the same reason class.

The driver only reads the run directory; it writes into a new output
directory.
"""

import argparse
import base64
import hashlib
import json
import re
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

PACKAGE_MAGIC = 0xAE8FDD01
ENTRY_TAG = 0x1E8B
MAX_PACKAGE_ENTRY = 64 << 20
BLOCK_ENTRY = re.compile(r"^block_\((-?\d+),([0-9a-fA-F]{16}),(\d+)\)")
MASTERCHAIN = -1

# Defects applicable to every block that has a predecessor in its chain.
UNIVERSAL_MUTATIONS = (
    "prev_state_altered",
    "fees_collected_plus_one",
    "gen_utime_earlier",
    "gen_utime_header_only",
    "gen_utime_ms_mismatch",
    "start_lt_unaligned",
    "lt_delta_oversize",
    "state_update_noop",
    "gen_catchain_seqno_other",
    "gen_validator_list_hash_other",
    "candidate_file_hash",
    "candidate_shard_other",
    "created_by_other",
)
SEQNO_MUTATIONS = ("prev_block_other",)
TRANSACTION_MUTATIONS = (
    "account_block_removed",
    "transaction_duplicated",
    "transaction_fees_plus_one",
)
OUT_MESSAGE_MUTATIONS = ("out_msg_removed",)
SHARD_MUTATIONS = ("mc_state_missing",)

KINDS = ("empty", "transactions", "external", "internal", "cross_workchain")
IMPLEMENTATIONS = ("cpp", "rust")
CHAINS = ("masterchain", "workchain")


def sha256_file(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def package_blocks(path):
    """Return (workchain, shard, seqno) of every block entry of one package."""
    data = Path(path).read_bytes()
    if len(data) < 4 or struct.unpack_from("<I", data, 0)[0] != PACKAGE_MAGIC:
        raise ValueError(f"{path}: not an archive package")
    offset, found = 4, []
    while offset < len(data):
        if len(data) - offset < 8:
            raise ValueError(f"{path}: truncated entry header at {offset}")
        tag, name_len, data_len = struct.unpack_from("<HHI", data, offset)
        if (
            tag != ENTRY_TAG
            or name_len == 0
            or data_len > MAX_PACKAGE_ENTRY
            or len(data) - offset - 8 < name_len + data_len
        ):
            raise ValueError(f"{path}: invalid entry at {offset}")
        name = data[offset + 8 : offset + 8 + name_len].decode("ascii", "replace")
        if match := BLOCK_ENTRY.match(name):
            found.append(
                (int(match[1]), match[2].lower(), int(match[3]))
            )
        offset += 8 + name_len + data_len
    return found


def archive_packages(archive):
    packs = sorted(
        p for p in Path(archive).glob("packages/*/*.pack") if p.is_file()
    )
    if not packs:
        raise ValueError(f"{archive}: no archive packages")
    return packs


def masterchain_top(packs):
    seqnos = {
        seqno
        for pack in packs
        for workchain, _, seqno in package_blocks(pack)
        if workchain == MASTERCHAIN
    }
    if not seqnos:
        raise ValueError("No masterchain block in the archive packages")
    top = max(seqnos)
    missing = sorted(set(range(1, top + 1)) - seqnos)
    if missing:
        raise ValueError(f"Masterchain blocks missing from the packages: {missing[:8]}")
    return top


def zerostates(run):
    states = sorted(Path(run).glob("network/node*/archive/states"))
    for directory in states:
        masterchain = sorted(directory.glob("zerostate_-1_*"))
        workchain = sorted(directory.glob("zerostate_0_*"))
        if len(masterchain) == 1 and len(workchain) == 1:
            return masterchain[0], workchain[0]
    raise ValueError(f"{run}: no native archive holds both zero states")


def creator_languages(run):
    languages = {}
    for name in ("creators.json", "workchain-creators.json"):
        for key, value in json.loads((Path(run) / name).read_text()).items():
            language = value.get("language")
            if language not in IMPLEMENTATIONS:
                raise ValueError(f"{name}: creator {key} has language {language!r}")
            if languages.setdefault(key, language) != language:
                raise ValueError(f"Creator {key} has two languages")
    if Counter(languages.values()) != Counter({"cpp": 2, "rust": 2}):
        raise ValueError("The run must have two native and two Rust creators")
    return languages


def run_exporter(exporter, packs, states, output, scratch, extra):
    list_file = scratch / f"{output.stem}.packs"
    list_file.write_text("".join(f"{p}\n" for p in packs))
    log = scratch / f"{output.stem}.log"
    command = [
        str(exporter),
        "--packs",
        str(list_file),
        "--zerostate",
        str(states[0]),
        "--basestate",
        str(states[1]),
        *extra,
        "--out",
        str(output),
    ]
    with log.open("w") as stream:
        code = subprocess.run(command, stdout=stream, stderr=stream, check=False).returncode
    return code, log.read_text(errors="replace")


def read_contexts(path):
    fixtures = []
    for line in Path(path).read_text().splitlines():
        if line.strip():
            fixtures.append(json.loads(line))
    return fixtures


def chain_seqno(fixture_id):
    """`<chain>-<seqno>` exporter ids, such as mc-12 or base-40."""
    chain, _, seqno = fixture_id.rpartition("-")
    if not chain or not seqno.isdigit():
        raise ValueError(f"Unexpected context id {fixture_id!r}")
    return chain, int(seqno)


def state_blocks(context):
    return [entry.get("block") for entry in context.get("states", [])]


def compare_archive_contexts(native, rust):
    """Contexts from the two archives must name the same candidates and inputs.

    Only the collated data may differ: the exporter rebuilds a masterchain
    block's shard top descriptions from the proof links each archive kept.
    For the same reason the prior-state proofs may be pruned differently, but
    they must prove states of the same blocks.
    """
    native_ids = [f["fixture_id"] for f in native]
    rust_by_id = {f["fixture_id"]: f for f in rust}
    common = set(native_ids) & set(rust_by_id)
    if not common:
        raise ValueError("The archives hold no common candidate")
    # A member stopped a moment later may have applied a few more blocks of a
    # chain than the other did. Only such a trailing run may be one-sided.
    tails = {"native_only_tail": [], "rust_only_tail": []}
    for name, ids in (("native_only_tail", native_ids), ("rust_only_tail", list(rust_by_id))):
        for fixture_id in ids:
            if fixture_id in common:
                continue
            chain, seqno = chain_seqno(fixture_id)
            if any(
                chain_seqno(other)[0] == chain and chain_seqno(other)[1] > seqno
                for other in common
            ):
                raise ValueError(
                    f"The archives hold different candidates: {fixture_id} is not a trailing block"
                )
            tails[name].append(fixture_id)
    collated, pruned, other = [], [], []
    for fixture in native:
        if fixture["fixture_id"] not in common:
            continue
        mine = fixture["context"]
        theirs = rust_by_id[fixture["fixture_id"]]["context"]
        fields = sorted(k for k in set(mine) | set(theirs) if mine.get(k) != theirs.get(k))
        if fields == ["collated_data"]:
            collated.append(fixture["fixture_id"])
        elif "states" in fields and set(fields) <= {"collated_data", "states"} and state_blocks(mine) == state_blocks(
            theirs
        ):
            pruned.append(fixture["fixture_id"])
        elif fields:
            other.append({"fixture_id": fixture["fixture_id"], "fields": fields})
    return {
        "candidates": len(common),
        **tails,
        "collated_data_differs": collated,
        "state_proofs_differ": pruned,
        "other_differences": other,
    }


def run_validator(command, contexts, log):
    payload = "".join(json.dumps(c["context"], sort_keys=True) + "\n" for c in contexts)
    with open(log, "w") as stream:
        result = subprocess.run(
            command, input=payload, stdout=subprocess.PIPE, stderr=stream, text=True, check=False
        )
    if result.returncode:
        raise RuntimeError(f"{command[0]} exited {result.returncode}; see {log}")
    lines = result.stdout.splitlines()
    if len(lines) != len(contexts):
        raise RuntimeError(
            f"{command[0]} answered {len(lines)} lines for {len(contexts)} contexts"
        )
    return lines


def message_workchain(prefix):
    if not isinstance(prefix, str) or ":" not in prefix:
        return None
    return int(prefix.split(":", 1)[0])


def classify_block(summary):
    """Message and transaction facts of one decoded block summary."""
    kinds = set()
    in_types = Counter(e.get("msg_type_name") for e in summary.get("in_msg_descr", []))
    out_types = Counter(e.get("msg_type_name") for e in summary.get("out_msg_descr", []))
    transactions = int(summary.get("tr_count", 0))
    kinds.add("transactions" if transactions else "empty")
    if in_types.get("external"):
        kinds.add("external")
    internal_in = sum(
        n for name, n in in_types.items() if name not in ("external", None)
    )
    internal_out = sum(
        n for name, n in out_types.items() if name not in ("external", None)
    )
    if internal_in or internal_out:
        kinds.add("internal")
    for entry in summary.get("in_msg_descr", []) + summary.get("out_msg_descr", []):
        message = entry.get("in_msg") or entry.get("out_msg") or {}
        source = message_workchain(message.get("src_prefix"))
        destination = message_workchain(message.get("dst_prefix"))
        if source is not None and destination is not None and source != destination:
            kinds.add("cross_workchain")
    return {
        "kinds": sorted(kinds),
        "transactions": transactions,
        "in_msg_types": dict(sorted((str(k), v) for k, v in in_types.items())),
        "out_msg_types": dict(sorted((str(k), v) for k, v in out_types.items())),
        "out_messages": sum(out_types.values()),
    }


def decode_summary(printer, block_b64, scratch):
    path = scratch / "inventory.boc"
    path.write_bytes(base64.b64decode(block_b64, validate=True))
    result = subprocess.run(
        [str(printer), "--boc", str(path), "--path", str(scratch / "no-db")],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    marker = result.stdout.find("Block: ")
    if marker < 0:
        raise RuntimeError("Block inventory printer did not decode a block")
    summary, _ = json.JSONDecoder().raw_decode(result.stdout[marker + len("Block: ") :])
    return summary


def block_key(block_id):
    return (int(block_id["workchain"]), int(block_id["seqno"]))


def chain_name(workchain):
    return "masterchain" if workchain == MASTERCHAIN else "workchain"


def producer(context, languages):
    key = base64.b64encode(bytes.fromhex(context["created_by"])).decode()
    if key not in languages:
        raise ValueError(f"Block creator {key} is not a run member")
    return languages[key]


def applicable_mutations(record):
    names = list(UNIVERSAL_MUTATIONS)
    if record["seqno"] >= 2:
        names += SEQNO_MUTATIONS
    if record["transactions"]:
        names += TRANSACTION_MUTATIONS
    if record["out_messages"]:
        names += OUT_MESSAGE_MUTATIONS
    if record["workchain"] != MASTERCHAIN:
        names += SHARD_MUTATIONS
    return names


def select_targets(records, per_cell):
    """Pick genuine candidates of each producer/chain cell to corrupt.

    Every key block after Genesis is a target: a configuration switch is
    decided there. Then blocks with outbound messages and transactions come
    first so the message and transaction defects are reached; ties keep
    chain order.
    """
    targets = [r for r in records if r["key_block"] and r["seqno"] >= 2]
    for implementation in IMPLEMENTATIONS:
        for chain in CHAINS:
            cell = [
                r
                for r in records
                if r["producer"] == implementation
                and r["chain"] == chain
                and r["seqno"] >= 2
            ]
            cell.sort(
                key=lambda r: (
                    -min(r["out_messages"], 1),
                    -min(r["transactions"], 1),
                    -len(r["kinds"]),
                    r["seqno"],
                )
            )
            targets += [r for r in cell if not r["key_block"]][:per_cell]
    return targets


def compare_outcomes(cpp_line, rust_line):
    cpp, rust = json.loads(cpp_line), json.loads(rust_line)
    return {
        "cpp": cpp,
        "rust": rust,
        "identical": cpp_line == rust_line,
    }


def verdict(effect):
    outcome = effect.get("outcome")
    if outcome == "accepted":
        return "accepted"
    if outcome in ("rejected", "error"):
        return "refused"
    return "harness_error"


def coverage(records, mutants):
    cells = {}
    for implementation in IMPLEMENTATIONS:
        for chain in CHAINS:
            own = [
                r
                for r in records
                if r["producer"] == implementation and r["chain"] == chain
            ]
            refused = [
                m
                for m in mutants
                if m["producer"] == implementation
                and m["chain"] == chain
                and m["both_refused_same_class"]
            ]
            cells[f"{implementation}/{chain}"] = {
                "accepted_by_both": sum(1 for r in own if r["both_accepted"]),
                "blocks": len(own),
                "kinds": {
                    kind: sum(1 for r in own if kind in r["kinds"]) for kind in KINDS
                },
                "mutants_refused_by_both": len(refused),
                "mutation_kinds": sorted({m["mutation"] for m in refused}),
            }
    return cells


def missing_cells(cells, required_kinds):
    missing = []
    for name, cell in cells.items():
        if cell["blocks"] == 0 or cell["accepted_by_both"] != cell["blocks"]:
            missing.append(f"{name}: not every block accepted by both")
        if cell["mutants_refused_by_both"] == 0:
            missing.append(f"{name}: no corrupted candidate refused by both")
    for name in required_kinds:
        implementation_chain, kind = name.rsplit("/", 1)
        if cells[implementation_chain]["kinds"].get(kind, 0) == 0:
            missing.append(f"{name}: no such block")
    return missing


def build_mutants(args, packs, states, targets, scratch):
    mutants, inapplicable = [], []
    for record in targets:
        for name in applicable_mutations(record):
            spec = scratch / f"mutation-{record['workchain']}-{record['seqno']}-{name}.txt"
            spec.write_text(f"{record['workchain']} {record['seqno']} {name}\n")
            output = scratch / f"mutant-{record['workchain']}-{record['seqno']}-{name}.jsonl"
            code, log = run_exporter(
                args.exporter,
                packs,
                states,
                output,
                scratch,
                ["--mutations", str(spec)],
            )
            if code:
                inapplicable.append(
                    {
                        "workchain": record["workchain"],
                        "seqno": record["seqno"],
                        "mutation": name,
                        "exporter": log.strip().splitlines()[-1:],
                    }
                )
                continue
            contexts = read_contexts(output)
            if len(contexts) != 1:
                raise RuntimeError(f"{output}: expected one mutated context")
            mutants.append((record, name, contexts[0]))
    return mutants, inapplicable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--exporter", type=Path, required=True)
    parser.add_argument("--cpp-validator", type=Path, required=True)
    parser.add_argument("--rust-validator", type=Path, required=True)
    parser.add_argument("--printer", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--targets-per-cell", type=int, default=2)
    parser.add_argument(
        "--require-kind",
        action="append",
        default=[],
        help="IMPLEMENTATION/CHAIN/KIND that must occur, e.g. rust/workchain/external",
    )
    args = parser.parse_args()
    run = args.run.resolve()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    scratch = root / "work"
    scratch.mkdir()
    for name in args.require_kind:
        parts = name.split("/")
        if len(parts) != 3 or parts[0] not in IMPLEMENTATIONS or parts[1] not in CHAINS or parts[2] not in KINDS:
            parser.error(f"Unknown required kind {name}")

    source = json.loads((run / "source.json").read_text())
    result = json.loads((run / "result.json").read_text())
    if result.get("status") != "all_four_creators_accepted_with_matching_states":
        raise SystemExit("The mixed run did not complete")
    languages = creator_languages(run)
    states = zerostates(run)
    native_archives = sorted(run.glob("network/node*/archive"))
    native_archives = [a for a in native_archives if list(a.glob("packages/*/*.pack"))]
    rust_archives = sorted(run.glob("rust-*/node_db/archive"))
    if not native_archives or not rust_archives:
        raise SystemExit("Both a native and a Rust archive are required")
    native_packs = archive_packages(native_archives[0])
    rust_packs = archive_packages(rust_archives[0])
    top = min(masterchain_top(native_packs), masterchain_top(rust_packs))
    extra = ["--range", f"1-{top}"]

    native_out = root / "contexts-native-archive.jsonl"
    code, log = run_exporter(args.exporter, native_packs, states, native_out, scratch, extra)
    if code:
        raise SystemExit(f"Export from the native archive failed: {log[-400:]}")
    rust_out = scratch / "contexts-rust-archive.jsonl"
    code, log = run_exporter(args.exporter, rust_packs, states, rust_out, scratch, extra)
    if code:
        raise SystemExit(f"Export from the Rust archive failed: {log[-400:]}")
    contexts = read_contexts(native_out)
    if not contexts:
        raise SystemExit("No context exported")
    archive = compare_archive_contexts(contexts, read_contexts(rust_out))
    rebuilt = archive["collated_data_differs"] + archive["state_proofs_differ"]
    if rebuilt:
        # Rebuilt shard top descriptions come from each archive's own proof
        # links. Where they differ, the Rust archive's contexts must get the
        # same verdict from both validators as well.
        rust_archive = {f["fixture_id"]: f for f in read_contexts(rust_out)}
        extra = [rust_archive[i] for i in rebuilt]
        cpp_extra = run_validator(
            [str(args.cpp_validator), "validate"], extra, scratch / "cpp-rust-archive.log"
        )
        rust_extra = run_validator(
            [str(args.rust_validator), "validate"], extra, scratch / "rust-rust-archive.log"
        )
        archive["rust_archive_contexts_accepted_by_both"] = all(
            a == b and verdict(json.loads(a)) == "accepted"
            for a, b in zip(cpp_extra, rust_extra)
        )
    else:
        archive["rust_archive_contexts_accepted_by_both"] = True
    cpp_lines = run_validator(
        [str(args.cpp_validator), "validate"], contexts, scratch / "cpp-genuine.log"
    )
    rust_lines = run_validator(
        [str(args.rust_validator), "validate"], contexts, scratch / "rust-genuine.log"
    )

    records = []
    for fixture, cpp_line, rust_line in zip(contexts, cpp_lines, rust_lines):
        context = fixture["context"]
        block_id = context["block_id"]
        summary = decode_summary(args.printer, context["block"], scratch)
        facts = classify_block(summary)
        compared = compare_outcomes(cpp_line, rust_line)
        records.append(
            {
                "fixture_id": fixture["fixture_id"],
                "workchain": int(block_id["workchain"]),
                "seqno": int(block_id["seqno"]),
                "root_hash": block_id["root_hash"],
                "file_hash": block_id["file_hash"],
                "chain": chain_name(int(block_id["workchain"])),
                "producer": producer(context, languages),
                "key_block": bool(summary.get("key_block")),
                **facts,
                "cpp": compared["cpp"],
                "rust": compared["rust"],
                "identical": compared["identical"],
                "both_accepted": compared["identical"]
                and verdict(compared["cpp"]) == "accepted",
            }
        )

    targets = select_targets(records, args.targets_per_cell)
    built, inapplicable = build_mutants(args, native_packs, states, targets, scratch)
    mutant_contexts = [context for _, _, context in built]
    mutants = []
    if mutant_contexts:
        cpp_mutant = run_validator(
            [str(args.cpp_validator), "validate"], mutant_contexts, scratch / "cpp-mutants.log"
        )
        rust_mutant = run_validator(
            [str(args.rust_validator), "validate"], mutant_contexts, scratch / "rust-mutants.log"
        )
        for (record, name, _), cpp_line, rust_line in zip(built, cpp_mutant, rust_mutant):
            compared = compare_outcomes(cpp_line, rust_line)
            same_class = (
                verdict(compared["cpp"]) == "refused"
                and verdict(compared["rust"]) == "refused"
                and compared["cpp"].get("reason") == compared["rust"].get("reason")
                and compared["cpp"].get("outcome") == compared["rust"].get("outcome")
            )
            mutants.append(
                {
                    "workchain": record["workchain"],
                    "seqno": record["seqno"],
                    "chain": record["chain"],
                    "producer": record["producer"],
                    "mutation": name,
                    "cpp": compared["cpp"],
                    "rust": compared["rust"],
                    "both_refused_same_class": same_class,
                }
            )

    cells = coverage(records, mutants)
    disagreements = [r["fixture_id"] for r in records if not r["identical"]]
    not_accepted = [r["fixture_id"] for r in records if not r["both_accepted"]]
    mutant_disagreements = [
        f"{m['workchain']}:{m['seqno']}:{m['mutation']}"
        for m in mutants
        if not m["both_refused_same_class"]
    ]
    missing = missing_cells(cells, args.require_kind)
    if archive["other_differences"]:
        missing.append("contexts from the native and Rust archives differ in their inputs")
    if not archive["rust_archive_contexts_accepted_by_both"]:
        missing.append("a context from the Rust archive is not accepted by both")
    status = (
        "two_way_validation_matrix_complete"
        if not (disagreements or not_accepted or mutant_disagreements or missing)
        else "incomplete"
    )
    write_json(root / "blocks.json", records)
    write_json(root / "mutants.json", {"mutants": mutants, "inapplicable": inapplicable})
    write_json(
        root / "receipt.json",
        {
            "status": status,
            "run": str(run),
            "cpp_revision": source["cpp_snapshot"]["cpp_source_commit"],
            "rust_revision": source.get("rust_revision"),
            "masterchain_top": top,
            "blocks": len(records),
            "archive_comparison": {
                "candidates": archive["candidates"],
                "native_only_tail": archive["native_only_tail"],
                "rust_only_tail": archive["rust_only_tail"],
                "collated_data_differs": len(archive["collated_data_differs"]),
                "state_proofs_differ": archive["state_proofs_differ"],
                "other_differences": archive["other_differences"],
                "rust_archive_contexts_accepted_by_both": archive[
                    "rust_archive_contexts_accepted_by_both"
                ],
            },
            "native_archive": str(native_archives[0]),
            "rust_archive": str(rust_archives[0]),
            "contexts_sha256": sha256_file(native_out),
            "verdict_disagreements": disagreements,
            "not_accepted": not_accepted,
            "mutants": len(mutants),
            "mutant_disagreements": mutant_disagreements,
            "inapplicable_mutations": len(inapplicable),
            "cells": cells,
            "missing": missing,
            "tools": {
                str(p): sha256_file(p)
                for p in (args.exporter, args.cpp_validator, args.rust_validator, args.printer)
            },
            "driver_sha256": sha256_file(Path(__file__)),
        },
    )
    print(json.dumps({"status": status, "missing": missing, "cells": cells}, indent=2))
    return 0 if status == "two_way_validation_matrix_complete" else 1


if __name__ == "__main__":
    sys.exit(main())
