#!/usr/bin/env bash
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
# Plants one error at a time in the source that the proofs over blocks read, and
# requires the named proof to fail on the named assertion.
# Run from a clean revision, with an empty directory. The errors live in a copy there.
set -euo pipefail
tmp=$(realpath "${1:?an empty directory for the copy}")
test -z "$(ls -A "$tmp")"
cd "$(dirname "$0")/.."
inputs=(formal block/src rtos/src/validator)
git diff --quiet HEAD -- "${inputs[@]}"
git archive HEAD "${inputs[@]}" | tar -xf - -C "$tmp"
export CARGO_TARGET_DIR="$tmp/target"
export PYTHONUNBUFFERED=1
python3 - "$tmp" <<'PY'
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
QUERY = "rtos/src/validator/validate_query.rs"
SUMS = "rtos/src/validator/descr_augmentation.rs"
FLOW = "block/src/blocks.rs"
TYPES = "block/src/types.rs"
PRICES = "block/src/config_params.rs"
REFUSED = "a block that is accepted has the flow of the rules"
HONEST = "a block with the flow of the rules is not refused"
# What is planted, the crate and the proof that must fail, on what, and where.
CONTROLS = [
    ("an entry of nothing in the flow", "block", "shard", REFUSED, QUERY,
     "if !base.value_flow_unpacked || !value_flow_is_valid(&base.value_flow) {", "if !base.value_flow_unpacked {"),
    ("one value of the flow is not looked at", "block", "shard", REFUSED, QUERY,
     "        &flow.recovered,\n", ""),
    ("the fees from shards stand for what came", "block", "shard", REFUSED, FLOW,
     "        ok &= lhs.add(&self.imported)?;\n", "        lhs.add(&self.fees_imported)?;\n"),
    ("the burned part is not on the other side", "block", "masterchain", REFUSED, FLOW,
     "        ok &= rhs.add(&self.burned)?;\n", ""),
    ("a shard recovers fees", "block", "shard", REFUSED, QUERY,
     "if !base.shard().is_masterchain() && !base.value_flow.recovered.is_zero()? {", "if false {"),
    ("what is minted is not compared", "block", "masterchain", REFUSED, QUERY,
     "if base.value_flow.minted != to_mint {", "if false {"),
    ("any reward for the block", "block", "shard", REFUSED, QUERY,
     "if base.value_flow.created != create_fee {", "if false {"),
    ("any balance before the block", "block", "shard", REFUSED, QUERY,
     "if cc != &base.value_flow.from_prev_blk {", "if false {"),
    ("any value of messages that went", "block", "shard", REFUSED, QUERY,
     "if cc != &base.value_flow.exported {", "if false {"),
    ("the import fees are not collected", "block", "shard", REFUSED, QUERY,
     "        expected_fees.add(&fees_import)?;\n", ""),
    ("the burned part is collected", "block", "masterchain", REFUSED, QUERY,
     "        expected_fees.sub(&expected_fee_burned)?;\n", ""),
    ("what an account destroyed is left out", "block", "masterchain", HONEST, QUERY,
     "        if base.value_flow.burned != expected_burned {",
     "        if base.value_flow.burned != expected_burned || expected_burned.coins != Coins(0) {"),
    ("the shards made more than they hand on", "block", "masterchain", REFUSED, TYPES,
     "                if a >= b {\n                    a.sub(&b)?;\n                    self.other.set(&key, &a)?;\n                    return Ok(true);\n                }\n",
     "                let _ = a.sub(&b)?;\n                self.other.set(&key, &a)?;\n                return Ok(true);\n"),
    ("any debt to the validators", "block", "shard", REFUSED, QUERY,
     "        if new != old {\n            reject_query!(\n                \"new state declares total validator fees",
     "        if false {\n            reject_query!(\n                \"new state declares total validator fees"),
    ("any fees from the shards", "block", "masterchain", REFUSED, QUERY,
     "if fees_imported != base.value_flow.fees_imported {", "if false {"),
    ("the total of the fees from the shards is taken as it stands", "block", "masterchain", REFUSED, QUERY,
     "if check_shard_fees(&extra) != DescrCheck::Valid {", "if false {"),
    ("without a burned part the shards make what they like", "block", "masterchain", REFUSED, QUERY,
     "        let mut imported_base = base.value_flow.fees_imported.clone();\n",
     "        if base.config_params.config(5)?.is_none() {\n            return Ok(Default::default());\n        }\n        let mut imported_base = base.value_flow.fees_imported.clone();\n"),
    ("a message leaves out what it has left to pay", "block", "a_message_that_came", "what came with a message", SUMS,
     "    value.coins.add_checked(remaining).then_some(value)", "    let _ = remaining;\n    Some(value)"),
    ("a message that passes through pays too much", "block", "a_message_that_came", "which records are counted", SUMS,
     "if x.transit_fee() > env.fwd_fee_remaining() {", "if false {"),
    ("a message that waited pays to go on", "block", "a_message_that_came", "the fees of a message that came", SUMS,
     "import_through(&x.read_in_envelope_message()?, Coins::default(), global_version)?",
     "import_through(&x.read_in_envelope_message()?, *x.read_in_envelope_message()?.fwd_fee_remaining(), global_version)?"),
    ("a message out of a queue counts again", "block", "a_message_that_went", "what went with a message", SUMS,
     "        OutMsg::New(x) => x.read_out_message()?,\n",
     "        OutMsg::New(_) => return Ok(Some(CurrencyCollection::default())),\n"),
    ("nothing is burned of small fees", "block", "what_is_burned", "what is burned", PRICES,
     "if self.fee_burn_num == 0 || value == 0 {", "if self.fee_burn_num == 0 || value < 1000 {"),
]
for name, crate, proof, assertion, path, old, new in CONTROLS:
    file = root / path
    source = file.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"review the place of this control: {name}")
    file.write_text(source.replace(old, new))
    run = subprocess.run(
        ["cargo", "kani", "--output-format=terse", "--harness", proof],
        cwd=root / "formal" / crate,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    file.write_text(source)
    failed = [line for line in run.stdout.splitlines() if line.startswith("Failed Checks:")]
    ended = ", 1 total." in run.stdout or ", 2 total." in run.stdout
    if run.returncode == 0 or not ended or not any(assertion in line for line in failed):
        raise SystemExit(f"{run.stdout[-4000:]}\nnot caught as expected: {name}")
    print(f"caught: {name}: {failed[0]}")
PY
