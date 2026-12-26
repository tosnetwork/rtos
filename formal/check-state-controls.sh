#!/usr/bin/env bash
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
# Plants one error at a time in the source that the proofs over blocks read, and
# requires the named proof to fail on the named assertion.
# Run from a clean revision, with an empty directory. The errors live in a copy there.
set -euo pipefail
tmp=$(realpath "${1:?an empty directory for the copy}")
test -z "$(ls -A "$tmp")"
cd "$(dirname "$0")/.."
inputs=(formal block/src rtos/src/validator rtos/src/types)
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
SHARD = "block/src/shard.rs"
TREE = "block/src/dictionary/mod.rs"
CELL = "block/src/cell/mod.rs"
QUEUE = "rtos/src/validator/out_msg_queue.rs"
MESSAGE = "rtos/src/types/messages.rs"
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
    ("the shards make more of a currency than they hand on", "block", "masterchain", REFUSED, TYPES,
     "                if a >= b {\n                    a.sub(&b)?;\n", "                if a.sub(&b)? {\n"),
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
    ("a message counts as it goes and not as it came", "block", "a_message_that_came", "what came with a message", SUMS,
     "let env = x.read_in_message()?;", "let env = x.read_out_message()?;"),
    ("a message that waited pays to go on", "block", "a_message_that_came", "the fees of a message that came", SUMS,
     "import_through(&x.read_in_envelope_message()?, Coins::default(), global_version)?",
     "import_through(&x.read_in_envelope_message()?, *x.read_in_envelope_message()?.fwd_fee_remaining(), global_version)?"),
    ("a message out of a queue counts again", "block", "a_message_that_went", "what went with a message", SUMS,
     "        OutMsg::New(x) => x.read_out_message()?,\n",
     "        OutMsg::New(_) => return Ok(Some(CurrencyCollection::default())),\n"),
    ("nothing is burned of small fees", "block", "what_is_burned", "what is burned", PRICES,
     "if self.fee_burn_num == 0 || value == 0 {", "if self.fee_burn_num == 0 || value < 1000 {"),
    ("a shard is a part of a smaller one", "queue", "shards", "which shard was split into which", SHARD,
     "        x >= y && ", "        y > 0 && "),
    ("an address elsewhere is in the shard", "queue", "shards", "which addresses a shard has", SHARD,
     "        let x = Self::lower_bits(parent);\n        ((parent ^ child)", "        let x = Self::lower_bits(parent) << 1;\n        ((parent ^ child)"),
    ("a message at the last time counts", "queue", "one_record", "what a record counts", QUEUE,
     "        if enq.lt() > self.last_msg_lt {", "        if enq.lt() > self.last_msg_lt && enq.lt() > 1 {"),
    ("a message counts by its place in another workchain", "queue", "one_record", "what a record counts", MESSAGE,
     "self.cur_prefix().workchain_id == self.next_prefix().workchain_id", "true"),
    ("the end of the shard that the message goes to", "queue", "one_record", "what a record counts", QUEUE,
     "self.compute_shard_end_lt(enq.cur_prefix())?", "self.compute_shard_end_lt(enq.next_prefix())?"),
    ("a record covers one of a later block", "queue", "one_record", "what a record covers", QUEUE,
     "            && self.seqno >= other.seqno\n", ""),
    ("a message for elsewhere counts", "queue", "some_record", "what a shard has processed", QUEUE,
     "        if self.shard().contains_full_prefix(enq.next_prefix()) {\n            for entry in &self.entries {\n                if entry.already_processed(enq)? {",
     "        if true {\n            for entry in &self.entries {\n                if entry.already_processed(enq)? {"),
    ("an update may drop a record", "queue", "update", "which update is taken", QUEUE,
     "        if !self.contains(other) {\n", "        if false {\n"),
    ("two of the same records both go", "queue", "compacted", "what is left covers every record", QUEUE,
     "if i != j && !mark[j] && entries", "if i != j && entries"),
    ("only one direction is looked at", "queue", "reduced", "whether one record covers another", QUEUE,
     "if entries[i].contains(&entries[j]) || entries[j].contains(&entries[i]) {", "if entries[i].contains(&entries[j]) {"),
    ("a message with another key", "queue", "one_message", "which messages of a queue pass", QUERY,
     "        if key != &enq.out_msg_key() {", "        if false {"),
    ("a message with another time", "queue", "one_message", "which messages of a queue pass", QUERY,
     "        if own_lt != Some(enq.lt()) {", "        if false {"),
    ("one that came before comes again", "queue", "one_message", "which messages of a queue pass", QUERY,
     "            if in_msg.is_some() {\n                reject_query!(\n                    \"have an InMsg entry for processing again",
     "            if false {\n                reject_query!(\n                    \"have an InMsg entry for processing again"),
    ("an own message leaves with another envelope", "queue", "one_message", "which messages of a queue pass", QUERY,
     "if deq_hash != enq.envelope_hash() {", "if false {"),
    ("a message comes with another envelope", "queue", "one_message", "which messages of a queue pass", QUERY,
     "            if hash != enq.envelope_hash() {", "            if false {"),
    ("a message comes that does not count", "queue", "one_message", "which messages of a queue pass", QUERY,
     "if matches!(in_msg, Some(InMsg::Final(_) | InMsg::Transit(_))) {", "if false {"),
    ("the queues for another shard are read", "queue", "walk", "whose queues are read", QUERY,
     "manager.merge_out_queue_iter(base.shard())?", "manager.merge_out_queue_iter(&ShardIdent { prefix: 1, ..*base.shard() })?"),
    ("the walk ends with the last import", "queue", "walk", "brought each message that counts", QUERY,
     "if remaining_messages_count == 0 && claimed_proc_lt == 0 {", "if remaining_messages_count == 0 {"),
    ("the walk ends at any time of the claim", "queue", "walk", "brought each message that counts", QUERY,
     "                && msg_key.hash == claimed_proc_hash\n", ""),
    ("a half keeps the record of the whole shard", "queue", "after_split", "the part of a record for this half", QUEUE,
     "                entry.shard =\n                    ShardIdent::shard_intersection(entry.shard, subshard.shard_prefix_with_tag());\n", ""),
    ("a record of a smaller shard is lost", "queue", "after_split", "the part of a record for this half", QUEUE,
     "            if ShardIdent::shard_intersects(entry.shard, subshard.shard_prefix_with_tag()) {",
     "            if ShardIdent::is_ancestor(entry.shard, subshard.shard_prefix_with_tag()) {"),
    ("the records of the other half are lost", "queue", "after_merge", "the records of both halves", QUEUE,
     "            self.entries.push(entry.clone());\n", ""),
    ("a message that passes through is not counted", "queue", "walk", "brought each message that counts", QUERY,
     "                fwd_fee = info.transit_fee;\n                base.total_imported_msgs.fetch_add(1, Ordering::Relaxed);\n",
     "                fwd_fee = info.transit_fee;\n"),
    ("an import that is in no queue", "queue", "walk", "brought each message that counts", QUERY,
     "        if remaining_messages_count != 0 {", "        if false {"),
    ("a short label of one bit is counted", "written", "a_label", "the length", TREE,
     "    if len > 1 && k < 2 * len - 1 {", "    if len > 1 && k <= 2 * len - 1 {"),
    ("the other bit is repeated", "written", "a_label", "one bit and how many of it", TREE,
     "        b.append_bits(same as usize, 1)?;", "        b.append_bits(!same as usize, 1)?;"),
    ("a length as a number where ones are as short", "written", "a_label", "the length and the label", TREE,
     "    if k < len {\n        // hml_long\n        b", "    if k <= len {\n        // hml_long\n        b"),
    ("a byte too many for an amount", "written", "an_amount_of_coins", "which amounts are written", TYPES,
     "                let bytes = ((0 as $tt).leading_zeros() / 8 - self.0.leading_zeros() / 8) as usize;\n                if bytes > $N {",
     "                let bytes = ((0 as $tt).leading_zeros() / 8 - self.0.leading_zeros() / 9) as usize;\n                if bytes > $N {"),
    ("a longer length for the amount of storage", "written", "an_amount_of_storage", "the length in bytes, and the bytes", TYPES,
     "                cell.append_bits(bytes, bits as usize)?;\n", "                cell.append_bits(bytes, 4)?;\n"),
    ("a shorter length for other currencies", "written", "an_amount_of_others", "the length in bytes, and the bytes", TYPES,
     "                cell.append_bits(len, Self::get_len_len())?;\n", "                cell.append_bits(len, 4)?;\n"),
    ("the mark of a special cell", "written", "a_text", "the first two bytes", CELL,
     "        | ((cell_type != CellType::Ordinary) as u8 * EXOTIC_D1_FLAG)\n", ""),
    ("the length of a full cell", "written", "a_cell", "the second byte", CELL,
     "+ !data_bit_len.is_multiple_of(8) as u8", "+ !data_bit_len.is_multiple_of(4) as u8"),
    ("the last bits are not filled up", "written", "a_last_byte", "the last bits are filled up", CELL,
     "        last_byte |= 1;\n", ""),
    ("the depths in the other order of bytes", "written", "a_text", "how deep the cells in it are", CELL,
     "hasher.update(child_depth.to_be_bytes());", "hasher.update(child_depth.to_le_bytes());"),
    ("one hash for all cells", "written", "a_text", "the hashes of the cells in it", CELL,
     "let (child_hash, child_depth) = refs.hash_depth(r_idx, i + is_merkle as usize);",
     "let child_depth = refs.depth(r_idx, i + is_merkle as usize);\n                let child_hash = refs.hash(0, i + is_merkle as usize);"),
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
    ended = ", 1 total." in run.stdout or ", 2 total." in run.stdout or ", 3 total." in run.stdout
    if run.returncode == 0 or not ended or not any(assertion in line for line in failed):
        raise SystemExit(f"{run.stdout[-4000:]}\nnot caught as expected: {name}")
    print(f"caught: {name}: {failed[0]}")
PY
