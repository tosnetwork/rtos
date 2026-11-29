#!/usr/bin/env python3
# Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
"""Fail when a bin or example runs contract code on a thread of unknown stack.

Contract execution may still recurse in proportion to cell depth and needs a
larger stack than the thread default (see CONTRACT_EXECUTION_STACK_BYTES). The VM, executor, emulator and
sandbox libraries own their threads where they can; a binary or example that
calls a raw entry point below must have a `main` that consists of nothing but
`run_with_execution_stack("<name>", serve)` (optionally followed by `?`,
`.unwrap()` or `.expect("...")`), or be listed in ALLOWED with the mechanism
that sizes its threads, which this guard also checks. A criterion bench
(`criterion_main!`, `harness = false`) is a target too: its generated `main`
runs on the main thread, so it must spell `main` out in that form.

The scan is conservative: any target whose module closure names an entry point
must satisfy the rule, even when the call sits in a module the target shares.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ENTRY_POINTS = {
    "execute_with_params": r"\bexecute_with_params\s*\(",
    "execute_with_libs_and_params": r"\bexecute_with_libs_and_params\s*\(",
    "execute_with_history": r"\bexecute_with_history\s*\(",
    "run_smc_method": r"\brun_smc_method\w*\s*\(",
    "Engine::with_capabilities": r"\bEngine::with_capabilities\s*\(",
    "Collator::new": r"\bCollator::new\s*\(",
    "ValidateQuery::new": r"\bValidateQuery::new\s*\(",
    "offline validation": r"\boffline::run\s*\(",
    "fabric queries": r"\brun_(validate_query\w*|collate_query|accept_block_query)\s*\(",
}
VM_CRATE = "rtos_vm"
WRAPPED_MAIN = re.compile(
    r'^\{\s*(?://[^\n]*\n\s*)*(?P<path>rtos_vm::)?run_with_execution_stack\(\s*"[^"]*"\s*,\s*serve\s*,?\s*\)'
    r'\s*(?:\?|\.unwrap\(\)|\.expect\(\s*"[^"]*"\s*\))?\s*;?\s*\}$'
)
# A bare `run_with_execution_stack` must be the VM crate's, imported by name.
WRAPPER_IMPORT = re.compile(
    r"\buse\s+rtos_vm::(?:run_with_execution_stack|\{[^}]*\brun_with_execution_stack\b[^}]*\})\s*;"
)
CRITERION_MAIN = re.compile(r"^[^/\n]*\bcriterion_main!\s*\(", re.MULTILINE)
TARGET_DIRS = ("examples", "bin", "benches")
MOD_DECL = re.compile(r'(?:#\[path\s*=\s*"([^"]+)"\]\s*)?\bmod\s+(\w+)\s*;')
MAIN = re.compile(r"\bfn\s+main\s*\(")


def main_body(text: str) -> str | None:
    match = MAIN.search(text)
    if not match:
        return None
    start = text.find("{", match.end())
    if start < 0:
        return None
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return None


def module_files(root: Path) -> list[Path]:
    seen: list[Path] = []
    pending = [(root, True)]
    while pending:
        path, is_root = pending.pop()
        path = path.resolve()
        if path in seen or not path.is_file():
            continue
        seen.append(path)
        base = path.parent if is_root or path.name == "mod.rs" else path.parent / path.stem
        for explicit, name in MOD_DECL.findall(path.read_text(errors="replace")):
            if explicit:
                pending.append((path.parent / explicit, False))
            else:
                for candidate in (base / f"{name}.rs", base / name / "mod.rs"):
                    if candidate.is_file():
                        pending.append((candidate, False))
                        break
    return seen


def target_roots(repo: Path, files: list[str]) -> list[Path]:
    roots = []
    for name in files:
        path = repo / name
        parts = Path(name).parts
        is_target = name.endswith("src/main.rs") or any(part in TARGET_DIRS for part in parts[:-1])
        if not is_target or path.suffix != ".rs":
            continue
        text = path.read_text(errors="replace")
        if MAIN.search(text) or CRITERION_MAIN.search(text):
            roots.append(path)
    return sorted(roots)


def check(repo: Path, files: list[str], allowed: dict[str, list[str]]) -> tuple[list[str], list[str]]:
    report, failures = [], []
    for root in target_roots(repo, files):
        relative = root.relative_to(repo).as_posix()
        calls = []
        for module in module_files(root):
            text = module.read_text(errors="replace")
            for label, pattern in ENTRY_POINTS.items():
                for match in re.finditer(pattern, text):
                    line = text.count("\n", 0, match.start()) + 1
                    calls.append(f"{module.relative_to(repo).as_posix()}:{line} {label}")
        if not calls:
            continue
        text = root.read_text(errors="replace")
        body = main_body(text) or ""
        if relative in allowed:
            missing = [needle for needle in allowed[relative] if needle not in text]
            verdict = "allowed" if not missing else f"ALLOWED BUT MISSING {missing}"
        elif CRITERION_MAIN.search(text):
            verdict = "UNWRAPPED (criterion_main! runs the benches on the main thread)"
        else:
            wrapped = WRAPPED_MAIN.match(body)
            if wrapped and not wrapped.group("path") and not WRAPPER_IMPORT.search(text):
                wrapped = None
            verdict = "wrapped" if wrapped else "UNWRAPPED"
        report.append(f"{relative}: {verdict}")
        report.extend(f"    {call}" for call in calls)
        if verdict not in ("wrapped", "allowed"):
            failures.append(f"{relative}: {verdict}")
    for relative in allowed:
        if not (repo / relative).is_file():
            failures.append(f"{relative}: allowlisted but absent")
    return report, failures


def self_test() -> int:
    with tempfile.TemporaryDirectory() as directory:
        repo = Path(directory)
        (repo / "a/examples/shared").mkdir(parents=True)
        (repo / "a/examples/shared/mod.rs").write_text("fn go() { exec.execute_with_params(x); }\n")
        (repo / "a/examples/good.rs").write_text(
            "mod shared;\nfn main() { rtos_vm::run_with_execution_stack(\"t\", serve).unwrap() }\n"
        )
        (repo / "a/examples/bad.rs").write_text(
            '#[path = "shared/mod.rs"]\nmod inner;\nfn main() { serve() }\n'
        )
        (repo / "a/examples/sized.rs").write_text("fn main() { run_smc_method(a); thread_stack_size(B) }\n")
        (repo / "a/examples/clean.rs").write_text("fn main() { println!(\"no vm\") }\n")
        # The wrapper is named but the work runs on the main thread first.
        (repo / "a/examples/probe.rs").write_text(
            "mod shared;\nfn main() -> Result<()> {\n    serve()?;\n"
            "    rtos_vm::run_with_execution_stack(\"txn-conformance\", || ())?;\n    Ok(())\n}\n"
        )
        (repo / "a/examples/wrapped.rs").write_text(
            "mod shared;\nfn main() -> Result<()> {\n    // Runs on the execution stack.\n"
            "    rtos_vm::run_with_execution_stack(\"t\", serve)?\n}\nfn serve() -> Result<()> { Ok(()) }\n"
        )
        # A look-alike wrapper from another module.
        (repo / "a/examples/fake.rs").write_text(
            "mod shared;\nmod fake { pub fn run_with_execution_stack<F>(_: &str, f: F) {} }\n"
            "fn main() -> Result<()> {\n    fake::run_with_execution_stack(\"txn-conformance\", serve)?\n}\n"
        )
        # A bare name without importing the VM crate's wrapper.
        (repo / "a/examples/bare.rs").write_text(
            "mod shared;\nfn main() -> Result<()> {\n    run_with_execution_stack(\"t\", serve)?\n}\n"
        )
        # A bare name imported from the VM crate is the real wrapper.
        (repo / "a/examples/imported.rs").write_text(
            "mod shared;\nuse rtos_vm::{run_with_execution_stack, Other};\n"
            "fn main() -> Result<()> {\n    run_with_execution_stack(\"t\", serve)?\n}\n"
        )
        (repo / "a/benches").mkdir()
        (repo / "a/benches/bench.rs").write_text(
            "fn b(c: &mut C) { Engine::with_capabilities(0); }\ncriterion_group!(benches, b);\ncriterion_main!(benches);\n"
        )
        files = sorted(p.relative_to(repo).as_posix() for p in repo.rglob("*.rs"))
        _, failures = check(repo, files, {"a/examples/sized.rs": ["thread_stack_size(B)"]})
        expected = [
            "a/benches/bench.rs: UNWRAPPED (criterion_main! runs the benches on the main thread)",
            "a/examples/bad.rs: UNWRAPPED",
            "a/examples/bare.rs: UNWRAPPED",
            "a/examples/fake.rs: UNWRAPPED",
            "a/examples/probe.rs: UNWRAPPED",
        ]
        if failures != expected:
            print(f"self-test failed: {failures} != {expected}", file=sys.stderr)
            return 1
        _, failures = check(repo, files, {"a/examples/sized.rs": ["thread_stack_size(C)"]})
        if not any("ALLOWED BUT MISSING" in failure for failure in failures):
            print("self-test failed: a stale allowlist entry passed", file=sys.stderr)
            return 1
    print("EXECUTION_STACK_GUARD_SELF_TEST_OK")
    return 0


def run(repo: Path, rust_root: str, allowed: dict[str, list[str]]) -> int:
    files = subprocess.run(
        ["git", "-C", str(repo), "ls-files", "--", f"{rust_root}*.rs" if rust_root else "*.rs"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    report, failures = check(repo, files, allowed)
    print("\n".join(report))
    if failures:
        print("\nContract execution outside a sized thread:", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("EXECUTION_STACK_GUARD_OK")
    return 0


# Targets that size their threads another way; each listed string must still
# appear in the file.
ALLOWED = {
    # The node: every runtime thread gets the contract execution stack.
    "rtos/src/main.rs": [".thread_stack_size(rtos_vm::CONTRACT_EXECUTION_STACK_BYTES)"],
    # Collation runs as a task on a runtime whose threads are sized.
    "rtos/bin/hardfork.rs": [
        ".thread_stack_size(rtos_vm::CONTRACT_EXECUTION_STACK_BYTES)",
        "runtime.block_on(runtime.spawn(run(args)))",
    ],
}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    options = parser.parse_args()
    if options.self_test:
        sys.exit(self_test())
    sys.exit(run(Path(__file__).resolve().parents[1], "", ALLOWED))
