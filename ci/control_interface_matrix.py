#!/usr/bin/env python3
"""Build or check the control-interface matrix in docs/control-interface-matrix.md.

The reference column is read from the reference engine source
(validator-engine/validator-engine.cpp): for every
`ValidatorEngine::run_control_query(engine_validator_<name> ...)` overload,
the permission bit its first check requires. The RTOS columns are read from
this tree: the control server's permission table, the console's query
imports and the control client's query constructions.

    control_interface_matrix.py --reference <tos source> [--check | --write]

`--check` exits 1 when the document differs from what the sources give;
`--write` rewrites the table in place. The Rust ledger test
`control_interface_matrix_tests` checks the RTOS columns without the
reference source.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs/control-interface-matrix.md"
BEGIN = "<!-- control-matrix:begin -->"
END = "<!-- control-matrix:end -->"
BITS = {"VEP_DEFAULT": "default", "VEP_MODIFY": "modify", "VEP_UNSAFE": "unsafe"}


def reference_permissions(source: Path) -> dict[str, str]:
    text = (source / "validator-engine/validator-engine.cpp").read_text()
    out: dict[str, str] = {}
    pattern = re.compile(
        r"void ValidatorEngine::run_control_query\(\s*\w+::\w+::engine_validator_(\w+)\s*&"
        r"(.*?)\n}\n",
        re.DOTALL,
    )
    for match in pattern.finditer(text):
        name, body = match.group(1), match.group(2)
        bit = re.search(r"ValidatorEnginePermissions::vep_(\w+)", body)
        if bit is None:
            raise SystemExit(f"reference query {name} has no permission check")
        out[name] = bit.group(1)
    if not out:
        raise SystemExit("no reference control queries found")
    return out


def type_to_query(type_name: str) -> str:
    return type_name[:1].lower() + type_name[1:]


def rtos_server() -> dict[str, str]:
    text = (ROOT / "rtos/src/network/control.rs").read_text()
    body = text.split("    table!(", 1)[1].split(");", 1)[0]
    out = {}
    for name, bits in re.findall(r"(\w+)\s*=>\s*(VEP_\w+)", body):
        out[type_to_query(name)] = BITS[bits]
    return out


def console_queries() -> set[str]:
    text = (ROOT / "rtos/bin/console.rs").read_text()
    block = text.split("rpc::engine::validator::{", 1)[1].split("}", 1)[0]
    names = {name for name in re.findall(r"\b([A-Z]\w+)\b", block)}
    names.discard("ControlQuery")
    return {type_to_query(name) for name in names}


def client_queries() -> set[str]:
    text = (ROOT / "rtosctl/control-client/src/client_adnl.rs").read_text()
    production = text.split("#[cfg(test)]", 1)[0]
    names = set(re.findall(r"rpc::engine::validator::([A-Z]\w+)", production))
    names.discard("ControlQuery")
    return {type_to_query(name) for name in names}


def schema_functions() -> set[str]:
    text = (ROOT / "tl/rtos_api/tl/ton_api.tl").read_text()
    out: set[str] = set()
    for part in text.split("---functions---")[1:]:
        section = part.split("---types---", 1)[0]
        out |= set(re.findall(r"^engine\.validator\.(\w+)", section, re.MULTILINE))
    return out


def table(reference: dict[str, str]) -> str:
    server = rtos_server()
    schema = schema_functions()
    console = console_queries()
    client = client_queries()
    unknown = (set(server) | console | client) - set(reference)
    unknown |= (set(server) | console | client) - schema
    if unknown:
        raise SystemExit(
            f"RTOS names queries the reference does not serve: {sorted(unknown)}"
        )
    lines = [
        "| Query | Reference | RTOS schema | RTOS server | console | rtosctl |",
        "|---|---|---|---|---|---|",
    ]
    for name in sorted(reference, key=str.lower):
        lines.append(
            f"| `engine.validator.{name}` | {reference[name]} "
            f"| {'known' if name in schema else 'unknown'} | {server.get(name, 'unsupported')} "
            f"| {'yes' if name in console else '-'} | {'yes' if name in client else '-'} |"
        )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = parser.parse_args()
    expected = table(reference_permissions(args.reference))
    doc = DOC.read_text()
    head, rest = doc.split(BEGIN, 1)
    current, tail = rest.split(END, 1)
    if args.write:
        DOC.write_text(f"{head}{BEGIN}\n{expected}\n{END}{tail}")
        return 0
    if current.strip() != expected.strip():
        print(
            "docs/control-interface-matrix.md differs from the sources", file=sys.stderr
        )
        return 1
    print(f"matrix matches: {expected.count(chr(10)) - 1} reference queries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
