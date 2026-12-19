#!/usr/bin/env python3
"""Instructions of the target network's contracts that no differential vector contains.

1. `cargo run --release -p rtos_executor --example target_contract_opcodes -- OUT
   zerostate Z ... code C ... -- VECTORS...` writes the target contract codes
   and every code cell of the vector rows under OUT.
2. `target_contract_opcodes.py --codes OUT --fift FIFT --fift-lib LIB --output R`
   disassembles every cell with the reference Fift disassembler, which decodes
   with the reference VM's own instruction table and follows `DICTPUSHCONST`
   dictionaries and nested continuations, and writes per target code its
   mnemonics and those no vector code contains.

A code the disassembler cannot finish (a library or pruned cell in its tree)
keeps the mnemonics printed before the stop and is listed as partial. The check
is static: an instruction present in a vector's code need not run there; the
reference handler coverage gate covers execution.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
from pathlib import Path

BATCH = 400
MARK = "==== "
MNEMONIC = re.compile(r"^[A-Z0-9_#]*[A-Z_#][A-Z0-9_#]*(:<\{|\}?)$")
FIFT_SCRIPT = """"Disasm.fif" include
std-disasm
{ ."==== " dup $() type cr $() file>B B>boc <s disasm } : dis1
1 { dup dis1 1+ } $# times drop
"""


def mnemonics(lines: list[str]) -> set[str]:
    names = set()
    for line in lines:
        token = line.strip().split(" ", 1)[0].rstrip(",")
        if token.startswith("}>") and token.endswith("<{") or MNEMONIC.match(token):
            names.add(token)
    return names


def disassemble(
    fift: str, lib: str, files: list[Path]
) -> tuple[dict[str, set[str]], set[str]]:
    """Mnemonics per file name, and the names of files the disassembler stopped in."""
    result: dict[str, set[str]] = {}
    partial: set[str] = set()
    with tempfile.TemporaryDirectory() as scratch:
        script = Path(scratch) / "many.fif"
        script.write_text(FIFT_SCRIPT)
        pending = list(files)
        while pending:
            batch, pending = pending[:BATCH], pending[BATCH:]
            run = subprocess.run(
                [fift, "-I", lib, "-s", str(script), *map(str, batch)],
                check=False,
                capture_output=True,
                text=True,
                timeout=3600,
            )
            current = None
            lines: dict[str, list[str]] = {}
            for line in run.stdout.splitlines():
                if line.startswith(MARK):
                    current = Path(line[len(MARK) :]).name
                    lines[current] = []
                elif current is not None:
                    lines[current].append(line)
            for name, body in lines.items():
                result[name] = mnemonics(body)
            if run.returncode != 0:
                if current is None:
                    raise SystemExit(
                        f"fift failed before any code: {run.stderr[-2000:]}"
                    )
                partial.add(current)
                done = [path.name for path in batch].index(current)
                pending = batch[done + 1 :] + pending
    return result, partial


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codes", type=Path, required=True)
    parser.add_argument("--fift", required=True)
    parser.add_argument("--fift-lib", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    meta = json.loads((args.codes / "targets.json").read_text())
    targets = sorted((args.codes / "target").glob("*.boc"))
    vectors = sorted((args.codes / "vector").glob("*.boc"))
    target_names, target_partial = disassemble(args.fift, args.fift_lib, targets)
    vector_names, vector_partial = disassemble(args.fift, args.fift_lib, vectors)
    covered = set().union(*vector_names.values()) if vector_names else set()
    report = {}
    missing_all: set[str] = set()
    for path in targets:
        names = target_names.get(path.name, set())
        missing = names - covered
        missing_all |= missing
        report[path.stem] = {
            "owners": meta["owners"].get(path.stem, []),
            "partial": path.name in target_partial,
            "mnemonics": sorted(names),
            "missing": sorted(missing),
        }
    summary = {
        "target_codes": report,
        "libraries": meta["libraries"],
        "vector_files": len(meta["vector_files"]),
        "vector_rows": sum(meta["vector_files"].values()),
        "vector_codes": len(vectors),
        "partial_vector_codes": len(vector_partial),
        "vector_mnemonics": sorted(covered),
        "missing": sorted(missing_all),
    }
    args.output.write_text(json.dumps(summary, indent=1) + "\n")
    print(
        json.dumps(
            {
                "target_codes": len(report),
                "partial_targets": sorted(target_partial),
                "vector_codes": len(vectors),
                "vector_mnemonics": len(covered),
                "missing": sorted(missing_all),
            }
        )
    )


if __name__ == "__main__":
    main()
