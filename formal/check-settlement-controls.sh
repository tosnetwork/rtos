#!/usr/bin/env bash
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
# Run from a clean revision. All planted errors live in a disposable copy.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Include the sibling modules used by the adapter and field proofs when present.
inputs=(formal/kani formal/rules ':(glob)executor/src/*.rs'
        block/src/quorum.rs rtos/simplex/src/{decision_rule,parent_rule}.rs)
git diff --quiet HEAD -- "${inputs[@]}"
git archive HEAD "${inputs[@]}" | tar -xf - -C "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path

p = Path("executor/src/settlement.rs")
s = p.read_text()
for old, new in (
    ("first_part(p, fee)?, fine)", "first_part(p, fee)?.min(u128::from(fee >> 1)), fine)"),
    ("Reading::ToPack(Amounts {\n            debit,", "Reading::ToPack(Amounts {\n            debit: debit.max(1),"),
):
    if s.count(old) != 1:
        raise ValueError(f"review mutation site: {old}")
    s = s.replace(old, new)
p.write_text(s)
PY
cd formal/kani
export CARGO_TARGET_DIR="$tmp/target"
if cargo kani -Z stubbing -j 2 --output-format=terse \
  --harness reading_ends_by_the_rule --harness settle_joins_the_pieces >"$tmp/check" 2>&1; then
  echo 'Expected both proof obligations to fail' >&2
  exit 1
fi
cat "$tmp/check"
grep -Fx 'Failed Checks: assertion failed: got == Some(rule)' "$tmp/check"
grep -Fx 'Failed Checks: assertion failed: got == settle_fee(&r, u128::from(fee), u128::from(mine), fine)' "$tmp/check"
grep -Fx 'Complete - 0 successfully verified harnesses, 2 failures, 2 total.' "$tmp/check"
