#!/usr/bin/env bash
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
# Exercise the source extraction and proof in an isolated copy of HEAD.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
inputs=(formal/action ':(glob)executor/src/*.rs' block/src/{lib,shard,dictionary/mod,messages,out_actions,types,cell/slice,cell/builder,cell/builder_operations,cell/mod}.rs)
git diff --quiet HEAD -- "${inputs[@]}"
git archive HEAD "${inputs[@]}" | tar -xf - -C "$tmp"
cd "$tmp/formal/action"
export CARGO_TARGET_DIR="$tmp/target"
python3 - <<'PY'
import subprocess
from pathlib import Path

source = Path("../../executor/src/transaction_executor.rs")
observed = "phase.observed == handoff"
rejected = "phase.observed.is_none() && !phase.fallback && result == Err(code)"


def concrete():
    return subprocess.run(
        ["cargo", "test", "--offline", "--test", "storage"],
        check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


def check_libraries():
    return subprocess.run(
        ["cargo", "test", "--offline", "--test", "libraries"],
        check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


validator = "fn validate_send_message_libraries("
budget_test = "library_budget"
shape_test = "concrete_libraries"
push = """            pending.push((rest.reference(1)?, key_bits - 1));
            pending.push((rest.reference(0)?, key_bits - 1));"""
edits = [
    (source, validator, "msg.serialization_params().1", "msg.serialization_params().0", budget_test),
    (source, validator, "remaining_cells == 0", "remaining_cells == 1", budget_test),
    (source, validator, "remaining_cells -= 1", "remaining_cells -= 0", budget_test),
    (source, validator, "256usize", "255usize", shape_test),
    (source, validator, "cell.bit_length() == 0", "false", shape_test),
    (source, validator, "cell.cell_type() != rtos_block::CellType::Ordinary", "false", shape_test),
    (source, validator, "rest.remaining_bits() != 1", "rest.remaining_bits() != 2", shape_test),
    (source, validator, "rest.remaining_references() != 1", "rest.remaining_references() != 0", shape_test),
    (source, validator, "rest.remaining_bits() != 0", "rest.remaining_bits() > 1", shape_test),
    (source, validator, "rest.remaining_references() != 2", "rest.remaining_references() < 2", shape_test),
    (source, validator, push, "\n".join(reversed(push.splitlines())), shape_test),
    (source, validator, "rest.reference(0)?, key_bits - 1", "rest.reference(0)?, key_bits", shape_test),
    (Path("../../block/src/dictionary/mod.rs"), "pub fn skip_label(",
     "while self.cursor.get_next_bit()? {", "if self.cursor.get_next_bit()? {", shape_test),
    (Path("../../block/src/cell/slice.rs"), "pub fn get_next_size(",
     "let bits = 16 -", "let bits = 17 -", shape_test),
]
for target, marker, before, after, test in edits:
    original = target.read_text()
    if original.count(marker) != 1:
        raise ValueError(marker)
    start = original.index(marker)
    stop = original.index("\n}", start) if target == source else original.index("\n    }", start)
    part = original[start:stop]
    if part.count(before) != 1:
        raise ValueError(before)
    try:
        target.write_text(original[:start] + part.replace(before, after) + original[stop:])
        result = check_libraries()
        if (result.returncode != 101 or f"test libraries::{test} ... FAILED" not in result.stdout
                or "assertion `left == right` failed" not in result.stdout):
            raise RuntimeError(result.stdout)
        print("Rejected library", repr(before), flush=True)
    finally:
        target.write_text(original)
result = check_libraries()
if result.returncode or any(f"test libraries::{test} ... ok" not in result.stdout
                            for test in (shape_test, budget_test)):
    raise RuntimeError(result.stdout)
print("Restored libraries", flush=True)


storage_edits = [
    ("if count_root {\n                        if let Some(depth)", "if true {\n                        if let Some(depth)", "stat.seen.get(&(i as u8)).copied() == spec.memo[i]"),
    ("if self.cells > self.limit", "if self.cells >= self.limit", "stat.cells() == spec.cells"),
    ("self.bits += cell.bit_length() as u64;", "self.bits += 1;", "stat.bits() == spec.bits"),
    ("self.max_merkle_depth.max(depth)", "self.max_merkle_depth.min(depth)", "stat.max_merkle_depth() == spec.depth"),
    ("self.seen.insert(hash, depth);", "self.seen.insert(hash, 0);", "stat.seen.get(&(i as u8)).copied() == spec.memo[i]"),
    ("(0..slice.remaining_references()).rev() {\n                        pending.push", "(0..slice.remaining_references()) {\n                        pending.push", "stat.seen.get(&(i as u8)).copied() == spec.memo[i]"),
    ("let slice = SliceData::load_cell(cell.clone())?;", "let Ok(slice) = SliceData::load_cell(cell.clone()) else {return Ok(None)};", "actual.is_ok() == expected.is_ok()"),
]
original = source.read_text()
for before, after, expected in storage_edits:
    if original.count(before) != 1:
        raise ValueError(before)
    try:
        source.write_text(original.replace(before, after))
        result = concrete()
        if (result.returncode != 101 or "test storage::concrete_storage ... FAILED" not in result.stdout
                or "assertion failed: " + expected not in result.stdout):
            raise RuntimeError(result.stdout)
        print("Rejected storage", repr(after), flush=True)
    finally:
        source.write_text(original)
result = concrete()
if result.returncode or "test storage::concrete_storage ... ok" not in result.stdout:
    raise RuntimeError(result.stdout)
print("Restored storage", flush=True)


destination = [
    ("addr_len >= min_addr_len", "addr_len > min_addr_len", "actual == expected"),
    ("addr_len <= max_addr_len", "addr_len < max_addr_len", "actual == expected"),
    ("|| (addr_len == max_addr_len)", "|| false", "actual == expected"),
    ("addr_len_step != 0", "addr_len_step > 1", "actual == expected"),
    ("(addr_len - min_addr_len).is_multiple_of", "addr_len.is_multiple_of", "actual == expected"),
    ("dst.workchain_id >= -128", "dst.workchain_id > -128", "actual == expected"),
    ("dst.workchain_id < 128", "dst.workchain_id < 127", "actual == expected"),
    ("if !wc.accept_msgs", "if wc.accept_msgs", "actual == expected"),
    ("(256, 256, 0)", "(255, 256, 0)", "actual == expected"),
    ("IncorrectCheckRewrite::WrongWorkchain", "IncorrectCheckRewrite::Other", "actual == expected"),
    ("} else if addr_len != 256", "} else if addr_len < 256", "actual == expected"),
    ("if anycast_opt.is_some()", "if anycast_opt.is_none()", "actual == expected"),
    ("workchain_id as i8, address.clone()", "workchain_id as i8, 0", "actual == expected"),
]

layout = [
    ("header_bits + state_bits + body_bits <= MAX_DATA_BITS",
     "header_bits + state_bits + body_bits < MAX_DATA_BITS",
     "(x, y) == (br, ir)"),
    ("header_refs + state_refs + body_refs <= MAX_REFERENCES_COUNT",
     "header_refs + state_refs + body_refs < MAX_REFERENCES_COUNT",
     "(x, y) == (br, ir)"),
    ("header_refs + body_refs < MAX_REFERENCES_COUNT",
     "header_refs + body_refs <= MAX_REFERENCES_COUNT",
     "got.is_ok() == success"),
    ("header_refs + state_refs < MAX_REFERENCES_COUNT",
     "header_refs + state_refs <= MAX_REFERENCES_COUNT",
     "got.is_ok() == success"),
    ("(body_to_ref, init_to_ref)\n            } else if header_bits",
     "(init_to_ref, body_to_ref)\n            } else if header_bits",
     "(x, y) == (br, ir)"),
    ("append_bit_zero()?; //either bit  x:X", "append_bit_one()?; //either bit  x:X",
     "out.trace == trace"),
    ("if !init_to_ref {", "if init_to_ref {",
     "out.trace == trace"),
    ("builder.append_builder(&init_builder)?;", "let _ = init_builder;",
     "out.trace == trace"),
    ("builder.checked_append_reference(body.clone().into_cell()?)?;", "let _ = body;",
     "out.part.bits == bits && out.part.refs == refs"),
    ("Ok((builder, body_to_ref, init_to_ref))", "Ok((builder, init_to_ref, body_to_ref))",
     "(x, y) == (br, ir)"),
    ("header_bits += 1;", "header_bits += 0;",
     "got.is_ok() == success"),
]

image = [
    ("self.0 |= rhs.0;", "self.0 = rhs.0;", "buf[0] as usize == 32 * mask as usize + count"),
    ("data.push(0x80);", "data.push(0x40);", "buf.len() == len + 2"),
    ("last_byte |= 1;", "last_byte |= 3;", "actual == expected"),
    ("buf.push(d1);", "buf.push(d1 ^ 32);", "buf[0] as usize == 32 * mask as usize + count"),
    ("d2: raw[1], data: cell_data(raw)", "d2: raw[1] ^ 1, data: cell_data(raw)",
     "info.d1 == buf[0] && info.d2 == buf[1]"),
    ("bit_len: bits_len }", "bit_len: bits_len + 1 }", "info.bit_len == bit_len(buf)"),
]
finalize = [
    ("self.references.as_slice(), Some(max_depth)", "&[], Some(max_depth)",
     "refs_count(buf) == refs.len()"),
    ("self.finalize(MAX_SAFE_DEPTH)", "self.finalize(MAX_SAFE_DEPTH - 1)",
     "!unbounded && bound == Some(1024) && extra.is_none()"),
]
rebuild = [
    ("VarUInteger16::try_from(flags)?", "VarUInteger16::try_from(flags ^ 1)?",
     "out.observed == want"),
    ("Coins::zero().write_to(&mut rebuilt)?", "Coins(1).write_to(&mut rebuilt)?",
     "out.length_in_bits == end"),
    ("rebuilt.append_builder(&rest.as_builder()?)?;", "rebuilt.append_builder(&prefix.as_builder()?)?;",
     "result.is_ok() == fits"),
]
coin = [
    ("cell.append_bits(bytes, bits as usize)?;", "cell.append_bits(bytes ^ 1, bits as usize)?;",
     "out.observed == want"),
    ("let be_bytes = self.0.to_be_bytes();", "let be_bytes = self.0.to_le_bytes();",
     "out.observed == want"),
]
join = [
    ("self.append_raw(data.data(), data.length_in_bits())?;",
     "self.append_raw(data.data(), 0)?;", "out.length_in_bits == end"),
    ("self.checked_append_reference(data.references()[i].clone())?;",
     "self.checked_append_reference(data.references()[0].clone())?;", "out.references.slots[j] == id"),
]
capacity = [
    ("self.bits_free() >= x.bits_used()", "self.bits_free() > x.bits_used()", "result.is_ok() == fits"),
    ("self.references_free() >= x.references_used()", "self.references_free() > x.references_used()",
     "result.is_ok() == fits"),
]
append = [
    ("if slice.len() * 8 < bits {", "if slice.len() * 8 <= bits {",
     "ok == (count <= n * 8 && count <= 1023 - prefix)"),
    ("if dst_len + bits > capacity {", "if dst_len + bits >= capacity {",
     "ok == (count <= n * 8 && count <= 1023 - prefix)"),
    ("if dst_len + bits > capacity {", "if dst_len + bits > capacity { self.update_length_in_bits(1);",
     "b.length_in_bits == size"),
    ("dst[full_bytes] &= mask;", "dst[full_bytes] |= 1;", "actual == expected"),
    ("let offset = self.length_in_bits() / 8;",
     "let offset = self.length_in_bits() / 8; let offset = offset.min(1);", "actual == expected"),
    ("let mut x = (dst[0] as u16) >> (8 - shift);", "let mut x = 0u16;",
     "actual == expected"),
    ("x = (x << 8) | (dst[i + 1] as u16);", "x = (x << 7) | (dst[i + 1] as u16);",
     "actual == expected"),
    ("dst[i] = (x >> shift) as u8;", "dst[i] = x as u8;", "actual == expected"),
    ("dst[full_bytes] &= mask\n                    }", "dst[full_bytes] |= 1\n                    }", "actual == expected"),
    ("self.push(&[x as u8], bits);", "self.push(&[0u8], bits);", "actual == expected"),
    ("self.push(&slice[..full_bytes], full_bytes * 8 + bits)",
     "self.push(&slice[..full_bytes], full_bytes * 8)", "b.length_in_bits == size"),
]
copy_slice = [
    ("smallvec::SmallVec::from_slice(&cell.data()[start..]),",
     "smallvec::SmallVec::from_slice(cell.data()),", "bit == expected"),
    ("data[0] <<= trailing;", "data[0] >>= trailing;", "bit == expected"),
    ("builder.append_raw(&cell.data()[start + 1..], bits)?;",
     "builder.append_raw(&cell.data()[start..], bits)?;", "bit == expected"),
    ("builder.append_raw(&cell.data()[start + 1..], bits)?;",
     "builder.append_raw(&cell.data()[start + 1..], 0)?;", "output.length_in_bits + extra == width"),
    ("data[0] = data[start] << trailing;\n            BuilderData::with_raw",
     "data[0] = data[0] << trailing;\n            BuilderData::with_raw", "bit == expected"),
]
copy_builder = [
    ("*last_byte = (*last_byte >> (8 - data_shift)) << (8 - data_shift);",
     "*last_byte |= 1;", "last << used == 0"),
]
windows = [
    ("self.data_window.end = other.data_window.start", "self.data_window.end = other.data_window.end",
     "slice.data_window == bits"),
    ("self.references_window.end = other.references_window.start",
     "self.references_window.end = other.references_window.end", "slice.references_window == refs"),
    ("self.references_window.start += 1;", "self.references_window.start = 1;",
     "header.references_window.start == cut + present as usize"),
    ("return cell.reference(self.references_window.start - 1);", "return cell.reference(0);",
     "c.token == input.children[cut]"),
    ("return cell.reference(self.references_window.start + i);", "return cell.reference(i);",
     "out.slots[i] == input.children[refs.start + i]"),
    ("refs.push(slice.reference(i)?);", "refs.push(slice.reference(self.remaining_references() - 1 - i)?);",
     "out.slots[i] == input.children[refs.start + i]"),
    ("builder.cell_type = cell_type;", "builder.cell_type = 0;", "builder.cell_type == input.kind"),
]
wire = [
    (".map(u32::from_be_bytes)", ".map(u32::from_le_bytes)",
     "field(&input, start, 32, tag as u64)"),
    ("self.data_window.start += 8;", "self.data_window.start += 7;",
     "slice.data_window.start == start + consumed"),
    ("let bit = self.get_bit(0)?;", "let bit = !self.get_bit(0)?;",
     "field(&input, start, 1, bit as u64)"),
    ("u16::from_be_bytes([data[q], data[q + 1]])", "u16::from_be_bytes([data[q], 0])",
     "field(&input, start, 8, byte as u64)"),
    ("if bits > self.remaining_bits() {", "if bits >= self.remaining_bits() {",
     "mode.is_ok() == (left >= 40)"),
    ("Ok(u64::from_be_bytes(buffer) >> (64 - bits))",
     "Ok(u64::from_be_bytes(buffer) >> (64 - bits) ^ 1)",
     "field(&input, start, width, number)"),
]
changes = [
    ("            .values_are_valid(ExtraCurrencyEncoding::Strict, CURRENCY_VALIDATION_BUDGET)",
     "            .values_are_valid(ExtraCurrencyEncoding::Structural, CURRENCY_VALIDATION_BUDGET)",
     "encoding == ExtraCurrencyEncoding::Strict"),
    ("            .values_are_valid(ExtraCurrencyEncoding::Strict, CURRENCY_VALIDATION_BUDGET)",
     "            .values_are_valid(ExtraCurrencyEncoding::Strict, CURRENCY_VALIDATION_BUDGET - 1)",
     "budget == 1024"),
    ("            return Err(RESULT_CODE_UNSUPPORTED);\n        }\n        if config.block_version() >= 12",
     "            return check_skip_invalid(RESULT_CODE_UNSUPPORTED);\n        }\n        if config.block_version() >= 12",
     rejected),
    ("Ok(new_dst) => int_header.dst = new_dst,", "Ok(_) => (),", observed),
    ("if !wc.accept_msgs {", "if wc.accept_msgs {", rejected),
    ("if anycast_opt.is_some() {", "if anycast_opt.is_none() {", rejected),
    ("dst.workchain_id >= -128", "dst.workchain_id > -128", observed),
    ("workchain_id as i8, address.clone()", "workchain_id as i8, 0", observed),
    ("match check_rewrite_dest_addr(&int_header.dst, config) {",
     "match Ok(int_header.dst.clone()) {", "cfg.checked.get() == early.is_none()"),
    ("Ok(new_dst) => int_header.dst = new_dst,",
     "Ok(new_dst) => { let _ = check_rewrite_dest_addr(&int_header.dst, config); int_header.dst = new_dst; },",
     "!cfg.checked.replace(true)"),
    ("        mode,\n        msg,\n        acc_balance,",
     "        mode & !16,\n        msg,\n        acc_balance,", observed),
    ("        had_extra,", "        false,", observed),
    ("return check_skip_invalid(RESULT_CODE_INVALID_EXTRA_FLAGS);",
     "return Err(RESULT_CODE_INVALID_EXTRA_FLAGS);", rejected),
    ("if src != acc_addr {", "if src == acc_addr {", "cfg.checked.get() == early.is_none()"),
    ("if extras_count > max_extras {", "if extras_count >= max_extras {", observed),
    ("int_header.fwd_fee = Coins::zero();", "int_header.fwd_fee = Coins(1);", observed),
    ("        return outcome;", "        return Err(37);",
     "result == response.unwrap_or(Err(0))"),
]


preprocessing = [
    ("if message.get_next_int(2)? == 2 {", "if message.get_next_int(2)? == 3 {",
     "context.called.get() == accepted"),
    ("if !remainder.is_empty_cell() {", "if remainder.is_empty_cell() {",
     "context.called.get() == accepted"),
    ("CURRENCY_VALIDATION_BUDGET.saturating_sub(visited)",
     "CURRENCY_VALIDATION_BUDGET.saturating_sub(visited).saturating_sub(1)",
     "budget == if self.visited > 1024 { 0 } else { 1024 - self.visited }"),
    ("if self.config().block_version() >= 8\n                    && header.get_next_u32()",
     "if self.config().block_version() > 8\n                    && header.get_next_u32()",
     "p.valid == !rejected && p.success == committed && !p.no_funds"),
    ("} else if mode.bit(SENDMSG_BOUNCE_IF_FAIL) {\n                            bounce = true;",
     "} else if mode.bit(SENDMSG_BOUNCE_IF_FAIL) {\n                            bounce = false;",
     "bounce == if rejected { can_skip && mode & 16 != 0 } else { !limits_ok }"),
    ("} else if mode.bit(SENDMSG_BOUNCE_IF_FAIL) {\n                            bounce = true;",
     "} else if mode.bit(SENDMSG_BOUNCE_IF_FAIL | SENDMSG_IGNORE_ERROR) {\n                            bounce = true;",
     "bounce == if rejected { can_skip && mode & 16 != 0 } else { !limits_ok }"),
]


decode_failure = [
    ("bounce = true;\n                            }\n                            err.to_string()",
     "bounce = false;\n                            }\n                            err.to_string()",
     "bounce == (!limits_ok || (reject_cell && mode & 16 != 0))"),
    ("if rest.get_next_bit()? {\n            return", "if !rest.get_next_bit()? {\n            return",
     "cell.pos == cell.msg.expected_pos"),
    ("                    RESULT_CODE_UNSUPPORTED\n                }\n            };",
     "                    RESULT_CODE_SKIPPED\n                }\n            };",
     "p.result_code == expected"),
    ("err_code = RESULT_CODE_UNKNOWN_OR_INVALID_ACTION;",
     "err_code = RESULT_CODE_NOT_ENOUGH_COINS;",
     "p.result_code == expected"),
    ("                    RESULT_CODE_UNSUPPORTED\n                }\n            };",
     "                    bounce = true;\n                    RESULT_CODE_UNSUPPORTED\n                }\n            };",
     "bounce == (!limits_ok || (reject_cell && mode & 16 != 0))"),
    ("                    RESULT_CODE_UNSUPPORTED\n                }\n            };",
     "                    acc_balance.coins = 0;\n                    RESULT_CODE_UNSUPPORTED\n                }\n            };",
     "cash.coins == initial && msg.coins == incoming && acc.0 == delivered as u8"),
]


decode_adapter = [
    ("slice.prefix.unwrap() == 3,", "false,",
     "constructed == Some(if external { 3 } else { 14 })"),
    ("slice.fee_len,", "0,", "bytes == fee_len"),
]


dispatch = [
    ("                        mode,\n                        &mut out_msg,",
     "                        mode & !2,\n                        &mut out_msg,",
     "mode == config.mode"),
    ("                        &mut acc_remaining_balance,\n                        msg_remaining_balance,",
     "                        msg_remaining_balance,\n                        &mut acc_remaining_balance,",
     "acc_balance.coins == config.initial && msg_balance.coins == config.incoming"),
    ("                        self.config(),\n                        is_special,\n                        my_addr,",
     "                        self.config(),\n                        !is_special,\n                        my_addr,",
     "*msg == 41 && !is_special && !*account_deleted"),
    ("out_msgs.push(out_msg);", "out_msgs.push(41);",
     "m.len() == delivered as usize && (!delivered || m[0] == 42)"),
    ("phase.skipped_actions += 1;\n                }\n            } else if err_code != 0",
     "phase.skipped_actions += 2;\n                }\n            } else if err_code != 0",
     "p.msgs_created == sent as i16 && p.skipped_actions == skipped as i16"),
    ("&mut fail_action_fine,\n                    );\n                    match result",
     "&mut 0,\n                    );\n                    match result",
     "p.action_fine == if delivered { 0 } else { fine }"),
]


def verify(harness):
    return subprocess.run(
        ["cargo", "kani", "-Z", "stubbing", "--harness", harness,
         "--output-format=terse"],
        check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )


decoder = [
    ("let flags = if version < 12", "let flags = if version <= 12", "out.flags == expected"),
    ("i == 0 && byte == 0", "i == 0 && byte == 1", "out.flags == expected"),
    ("value = (value << 8)", "value = (value << 7)", "out.flags == expected"),
    ("Coins::zero().write_to(&mut rebuilt)", "Coins(1).write_to(&mut rebuilt)", "out.fee == 0"),
    ("OutAction::new_send(mode, message)", "OutAction::new_send(mode & !2, message)",
     "sent == mode"),
    ("fail!(BlockError::OutActionError(err, mode))", "fail!(BlockError::OutActionError(err, mode & !2))",
     "actual == Err(BlockError::Tagged(mode))"),
]


traversal = [
    ("Reading::Refused { why, fine } => End::Refused { why, fine },",
     "Reading::Refused { why, fine } => { if index == 0 { continue; } End::Refused { why, fine } },",
     "matches!(LAST.get(), Some(Reading::ToPack(_)))"),
    ("append_cell(cell, init_ref)", "append_cell(cell, body_ref)",
     "obs.init == init.map(|part| (part, i))"),
    ("append_cell(cell, body_ref)", "append_cell(cell, init_ref)",
     "obs.body == body.map(|part| (part, b))"),
    ("let seen = plain_fields::counts(&stat);",
     "let mut seen = plain_fields::counts(&stat); seen.cells = seen.bits;",
     "seen.cells == obs.raw.cells"),
    ("let seen = plain_fields::counts(&stat);",
     "let mut seen = plain_fields::counts(&stat); seen.depth = 0;",
     "seen.depth == obs.raw.depth"),
]


paired = [
    ("parsed_actions.into_iter().enumerate()", "parsed_actions.into_iter().take(1).enumerate()",
     "context.calls.get() == if decode_error { 1 } else { 2 }"),
    ("out_msgs.push(out_msg);", "out_msgs.push(out_msg); if i == 1 { out_msgs.swap(0, 1); }",
     "out[0] == 42 && (!both || out[1] == 43)"),
    ("let mut init_balance = acc_remaining_balance.clone();",
     "if i == 1 { acc_remaining_balance = *acc_balance; } let mut init_balance = acc_remaining_balance.clone();",
     "book == config.expected.get()"),
    ("phase.result_arg = Some(i as i32);\n            let mut init_balance",
     "phase.result_arg = Some(0);\n            let mut init_balance",
     "phase.valid && phase.result_arg == Some(index as i32)"),
    ("phase.action_fine += fail_action_fine;\n            if self.config().block_version() >= 14",
     "phase.action_fine += 0;\n            if self.config().block_version() >= 14",
     "p.action_fine == if committed { immediate } else { rollback }"),
]


layouts = [
    ("cell.references_count() >= 2", "cell.references_count() >= 1",
     "obs.init == init.map(|part| (part, i))"),
    ("layouts.push((body_to_ref, true));", "layouts.push((true, true));",
     "obs.body == body.map(|part| (part, b))"),
    ("body_to_ref || msg.body().is_some(), init_to_ref || large_init",
     "body_to_ref || msg.body().is_some(), init_to_ref",
     "obs.init == init.map(|part| (part, i))"),
]


projection = [
    ("*fail_action_fine = next.reserve;", "*fail_action_fine = 0;", "reserve == held.0"),
    ("phase.fees = next.collected;", "phase.fees = 0;", "phase.fees == published.action.0"),
    ("*msg = 42;", "*msg = 41;", "token == if reply.is_ok() { 42 } else { 41 }"),
]


extras = [
    ("return true;", "return false;", "actual == expected"),
    ("else {\n            return false;", "else {\n            return true;", "actual == expected"),
    ("saturating_mul(2)", "saturating_mul(1)", "actual == expected"),
    ("saturating_sub(1)", "saturating_sub(0)", "actual == expected"),
    ("> budget", ">= budget", "actual == expected"),
    ("into_iter().all", "into_iter().any", "actual == expected"),
    ("== ExtraCurrencyEncoding::Strict", "!= ExtraCurrencyEncoding::Strict", "actual == expected"),
    ("len == 0", "len == 1", "actual == expected"),
    ("first == 0", "first == 1", "actual == expected"),
    ("len as usize * 8", "len as usize * 7", "actual == expected"),
    (" && leaf.is_empty_cell()", "", "actual == expected"),
]
subprocess.run(["cargo", "test", "--offline", "--test", "extras"], check=True)

for harness, mutations, count, target in [
    ("extras::extra_values", extras, 22, Path("../../block/src/types.rs")),
    ("destination::send_destination", destination, 20, source),
    ("layout::send_layout", layout, 19, Path("../../block/src/messages.rs")),
    ("image::short_image", image, 2, Path("../../block/src/cell/mod.rs")),
    ("image::short_image", finalize, 2, Path("../../block/src/cell/builder.rs")),
    ("rebuild::send_rebuild", rebuild, 14, source),
    ("rebuild::send_rebuild", coin, 14, Path("../../block/src/types.rs")),
    ("rebuild::send_rebuild", join, 14, Path("../../block/src/cell/builder_operations.rs")),
    ("rebuild::send_rebuild", capacity, 14, Path("../../block/src/cell/builder.rs")),
    ("append::short_append", append, 3, Path("../../block/src/cell/builder.rs")),
    ("copy::send_copy", copy_slice, 13, Path("../../block/src/cell/slice.rs")),
    ("copy::send_copy", copy_builder, 13, Path("../../block/src/cell/builder.rs")),
    ("windows::send_windows", windows, 12, Path("../../block/src/cell/slice.rs")),
    ("wire::send_fields", wire, 11, Path("../../block/src/cell/slice.rs")),
    ("decoder::send_decode", decoder, 8, source),
    ("entry::validation_entry", changes, 31, source),
    ("outer::preprocessing", preprocessing, 7, source),
    ("outer::decode_completion", decode_failure, 4, source),
    ("outer::decode_completion", decode_adapter, 4, Path("src/outer.rs")),
    ("outer::action_tail", dispatch, 5, source),
    ("outer::pair::paired_sends", paired, 10, source),
    ("publish", traversal, 11, Path("../../executor/src/plain_send.rs")),
    ("publish", layouts, 11, source),
    ("publish", projection, 11, Path("src/handler.in")),
]:
    original = target.read_text()
    start, stop = 0, len(original)
    if harness == "extras::extra_values":
        start = original.index("    pub fn values_are_valid(")
        stop = original.index("impl Serializable for CurrencyCollection {", start)
    if harness == "destination::send_destination":
        start = original.index("fn is_valid_addr_len(")
        storage_start = original.index("struct ActionMessageStorage {", start)
        stop = original.rindex("\n}\n", start, storage_start) + 3
    if harness == "layout::send_layout":
        start = original.index("pub fn serialize_with_params(")
        stop = original.index("pub fn normalize_external_inbound(", start)
    section = original[start:stop]
    for before, after, expected in mutations:
        if section.count(before) != 1:
            raise ValueError(before)
        target.write_text(original[:start] + section.replace(before, after) + original[stop:])
        run = verify(harness)
        lines = run.stdout.splitlines()
        if (run.returncode != 1
                or "Failed Checks: assertion failed: " + expected not in lines
                or "Verification failed for - " + harness not in lines
                or "Complete - 0 successfully verified harnesses, 1 failures, 1 total." not in lines):
            raise RuntimeError(run.stdout)
        print("Rejected", harness, repr(after), flush=True)
    target.write_text(original)
    restored = verify(harness)
    lines = restored.stdout.splitlines()
    if (restored.returncode
            or f" ** {count} of {count} cover properties satisfied" not in lines
            or "Complete - 1 successfully verified harnesses, 0 failures, 1 total." not in lines):
        raise RuntimeError(restored.stdout)
    print("PASS", harness, "restored", flush=True)
PY
