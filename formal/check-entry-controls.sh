#!/usr/bin/env bash
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the source extraction and proof in an isolated copy of HEAD.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
inputs=(formal/action ':(glob)executor/src/*.rs' block/src/{lib,out_actions}.rs)
git diff --quiet HEAD -- "${inputs[@]}"
git archive HEAD "${inputs[@]}" | tar -xf - -C "$tmp"
cd "$tmp/formal/action"
export CARGO_TARGET_DIR="$tmp/target"
python3 - <<'PY'
from pathlib import Path
import subprocess

source = Path("../../executor/src/transaction_executor.rs")
original = source.read_text()
observed = "phase.observed =="
rejected = "phase.observed.is_none() && !phase.fallback && result == Err(code)"
changes = [
    ("        mode,\n        msg,\n        acc_balance,",
     "        mode & !16,\n        msg,\n        acc_balance,", observed),
    ("        had_extra,", "        false,", observed),
    ("return check_skip_invalid(RESULT_CODE_INVALID_EXTRA_FLAGS);",
     "return Err(RESULT_CODE_INVALID_EXTRA_FLAGS);", rejected),
    ("if src != acc_addr {", "if src == acc_addr {", rejected),
    ("if extras_count > max_extras {", "if extras_count >= max_extras {", observed),
    ("int_header.fwd_fee = Coins::zero();", "int_header.fwd_fee = Coins(1);", observed),
    ("        return outcome;", "        return Err(37);",
     "result == response.unwrap_or(Err(0))"),
]


def verify():
    return subprocess.run(
        ["cargo", "kani", "-Z", "stubbing", "--harness", "validation_entry",
         "--output-format=terse"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


for before, after, expected in changes:
    if original.count(before) != 1:
        raise ValueError(before)
    source.write_text(original.replace(before, after))
    run = verify()
    lines = run.stdout.splitlines()
    if (run.returncode != 1
            or "Failed Checks: assertion failed: " + expected not in lines
            or "Verification failed for - entry::validation_entry" not in lines
            or "Complete - 0 successfully verified harnesses, 1 failures, 1 total." not in lines):
        raise RuntimeError(run.stdout)
    print("Rejected", repr(after), flush=True)
source.write_text(original)
restored = verify()
if (restored.returncode or "6 of 6 cover properties satisfied" not in restored.stdout
        or "Complete - 1 successfully verified harnesses, 0 failures, 1 total." not in restored.stdout):
    raise RuntimeError(restored.stdout)
print("PASS validation entry restored")
PY
