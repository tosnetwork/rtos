#!/usr/bin/env bash
# Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
# Plants one error at a time in the source the receiving proofs read, and
# requires the named proof to fail on the named assertion.
# Run from a clean revision, with an empty directory. The errors live in a copy there.
set -euo pipefail
tmp=$(realpath "${1:?an empty directory for the copy}")
test -z "$(ls -A "$tmp")"
cd "$(dirname "$0")/.."
inputs=(formal/receive formal/rules block/src/{accounts,config_params,lib,messages}.rs
        executor/src/{transaction_executor,ordinary_transaction}.rs)
git diff --quiet HEAD -- "${inputs[@]}"
git archive HEAD "${inputs[@]}" | tar -xf - -C "$tmp"
export CARGO_TARGET_DIR="$tmp/target"
export PYTHONUNBUFFERED=1
python3 - "$tmp" <<'PY'
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
PHASES = "executor/src/transaction_executor.rs"
ORDINARY = "executor/src/ordinary_transaction.rs"
PRICES = "block/src/config_params.rs"
MESSAGES = "block/src/messages.rs"
ACCOUNTS = "block/src/accounts.rs"
# What is planted, where, the proof that must fail and on what.
CONTROLS = [
    (
        "a fine above the value pays for a free bounce",
        PHASES,
        "if fine_above_value || remaining_msg_balance",
        "if remaining_msg_balance",
        "a_fine_and_a_bounce",
        "end.sent.count == sent",
    ),
    (
        "gas is not taken from the returned value",
        PHASES,
        "        remaining_msg_balance.coins.sub(&compute_phase_fees)?;\n",
        "",
        "a_failure_and_a_bounce",
        "end.sent.last.value",
    ),
    (
        "the fine is taken twice from the value",
        PHASES,
        "            msg_remaining_balance.coins.clear();\n        }\n",
        "            msg_remaining_balance.coins.clear();\n        }\n"
        "        msg_remaining_balance.coins.sub_checked(&phase.action_fine);\n",
        "a_fine_and_a_bounce",
        "end.sent",
    ),
    (
        "the old debt is forgotten",
        PHASES,
        "            fee.add(due_payment)?;\n",
        "",
        "no_contract_and_no_bounce",
        "end.storage",
    ),
    (
        "a value is credited twice",
        ORDINARY,
        "        if !description.credit_first && !is_ext_msg {",
        "        if !is_ext_msg {",
        "no_contract_and_no_bounce",
        "end.",
    ),
    (
        "the old balance does not come back",
        ORDINARY,
        "                acc_balance = original_acc_balance;\n",
        "",
        "a_fine_and_a_bounce",
        "end.balance",
    ),
    (
        "a contract is frozen at the limit for deletion",
        PHASES,
        "fee > self.config().get_gas_config(is_masterchain).freeze_due_limit;",
        "fee > self.config().get_gas_config(is_masterchain).delete_due_limit;",
        "a_failure_and_no_bounce",
        "AccStatusChange::Frozen) == freezes",
    ),
    (
        "an account is deleted with its extra currencies",
        PHASES,
        "                && acc_balance.other.is_empty()\n                && fee >",
        "                && fee >",
        "no_contract_and_no_bounce",
        "AccStatusChange::Deleted) == deletes",
    ),
    (
        "an account is frozen with what its state omits",
        PHASES,
        "                    normalize_account_state_options(acc);\n                    acc.try_freeze()?;",
        "                    acc.try_freeze()?;",
        "a_failure_and_no_bounce",
        "self.normalized && !self.frozen",
    ),
    (
        "the limit of the other chain is read",
        PHASES,
        "fee > self.config().get_gas_config(is_masterchain).freeze_due_limit;",
        "fee > self.config().get_gas_config(!is_masterchain).freeze_due_limit;",
        "a_failure_and_no_bounce",
        "AccStatusChange::Frozen) == freezes",
    ),
    (
        "the transaction does not tell of the deletion",
        ORDINARY,
        ".is_some_and(|phase| deleted_for_debt(self.config.block_version(), phase));",
        ".is_some_and(|phase| !deleted_for_debt(self.config.block_version(), phase));",
        "no_contract_and_no_bounce",
        "end.destroyed == (deletes || gone)",
    ),
    (
        "an account is said to be deleted and stays",
        PHASES,
        "                acc.delete();\n                acc_balance.other",
        "                acc_balance.other",
        "no_contract_and_no_bounce",
        "account.deleted == (deletes ||",
    ),
    (
        "what is reserved is lost",
        PHASES,
        "        if !total_reserved_value.is_zero() {",
        "        if total_reserved_value.is_zero() {",
        "a_success_that_could_bounce",
        "end.balance",
    ),
    (
        "the fines of skipped sends are not booked",
        PHASES,
        "        phase.add_action_fine();\n        let fee = phase.total_action_fees();\n"
        "        log::debug!(target: \"executor\", \"Total action fees",
        "        let fee = phase.total_action_fees();\n"
        "        log::debug!(target: \"executor\", \"Total action fees",
        "a_success_that_could_not",
        "phase.fees.0 ==",
    ),
    (
        "the fees of the actions are not collected",
        PHASES,
        "        tr.add_fee_coins(&fee)?;\n\n        // Reset result_arg",
        "        // Reset result_arg",
        "a_success_that_could_not",
        "end.fees",
    ),
    (
        "the fines are told twice",
        PHASES,
        "        tr.add_fee_coins(&fee)?;\n\n        // Reset result_arg",
        "        tr.add_fee_coins(&fee)?;\n        phase.add_action_fine();\n        // Reset result_arg",
        "a_success_that_could_not",
        "phase.fees.0 ==",
    ),
    (
        "a success is told as an invalid list of actions",
        PHASES,
        "        phase.valid = true;\n\n        if let Some(new_code) = pending_code {",
        "        phase.valid = false;\n\n        if let Some(new_code) = pending_code {",
        "a_success_that_could_not",
        "|| phase.valid",
    ),
    (
        "the new code is lost",
        PHASES,
        "            acc_copy.set_code(new_code);\n",
        "            let _ = new_code;\n",
        "a_success_that_could_not",
        "account.coded ==",
    ),
    (
        "the balance from before the actions stays",
        PHASES,
        "        *acc_balance = acc_remaining_balance;\n",
        "",
        "a_success_that_could_not",
        "end.balance",
    ),
    (
        "a state above its limits does not send the message back",
        PHASES,
        "                    acc_balance,\n                    true,\n",
        "                    acc_balance,\n                    false,\n",
        "a_state_too_large_and_a_bounce",
        "!(bounce && returned)",
    ),
    (
        "a state above its limits is not fined for the sends before",
        PHASES,
        "            phase.action_fine += fail_action_fine;\n            if self",
        "            if self",
        "a_state_too_large_and_no_bounce",
        "phase.action_fine.0 ==",
    ),
    (
        "an account that asks for its deletion stays",
        PHASES,
        "        account.delete();\n    } else {",
        "        account.uninit_account();\n    } else {",
        "a_success_that_could_not",
        "account.deleted ==",
    ),
    (
        "cells are charged as bits",
        PRICES,
        "u128::from(MsgPrices::from(self).compute_fwd_fees(cells, bits))",
        "u128::from(MsgPrices::from(self).compute_fwd_fees(bits, cells))",
        "a_message_costs_what_the_rule_says",
        "calc_fwd_fee",
    ),
    (
        "gas is rounded down",
        PRICES,
        "* amount + 0xffff) >> 16)",
        "* amount) >> 16)",
        "gas_costs_what_the_rule_says",
        "compute_gas_price",
    ),
    (
        "a message is rounded down",
        PRICES,
        "            .wrapping_add(0xffff);",
        "            .wrapping_add(0);",
        "a_message_costs_what_the_rule_says",
        "calc_fwd_fee",
    ),
    (
        "a price is charged past the start of the next",
        PRICES,
        "Some(next) => now.min(next.utime_since),",
        "Some(_) => now,",
        "every_second_is_charged_at_the_price_in_force",
        "held == seconds as i128",
    ),
    (
        "a period is free when the next one has its price",
        PRICES,
        "        if upto < valid_until {",
        "        let same = next.is_some_and(|n| n.bit_price_ps == period.bit_price_ps\n"
        "            && n.cell_price_ps == period.cell_price_ps);\n"
        "        if upto < valid_until && !same {",
        "every_second_is_charged_at_the_price_in_force",
        "held == seconds as i128",
    ),
    (
        "a later period is free when its cells cost nothing",
        PRICES,
        "        if upto < valid_until {",
        "        let of_cells = BigInt::from(cells as i64) * BigInt::from(period.cell_price_ps as i64);\n"
        "        if upto < valid_until && !(index > 0 && of_cells == BigInt::default()) {",
        "every_second_is_charged_at_the_price_in_force",
        "a product is used as a number",
    ),
    (
        "an account that never paid owes from the start",
        PRICES,
        "now <= last_paid || last_paid == 0 || is_special",
        "now <= last_paid || is_special",
        "every_second_is_charged_at_the_price_in_force",
        "asked == unsafe { COUNT }",
    ),
    (
        "two prices with one start are taken",
        PRICES,
        "if earlier.utime_since >= later.utime_since {",
        "if earlier.utime_since > later.utime_since {",
        "every_second_is_charged_at_the_price_in_force",
        "fee.is_ok() == ordered",
    ),
    (
        "the rent is rounded down",
        PRICES,
        "Some((total + BigInt::from(0xffffu32)) >> 16u8)",
        "Some(total >> 16u8)",
        "every_second_is_charged_at_the_price_in_force",
        "fee.number() == rules::round_up(total)",
    ),
    (
        "a masterchain account pays the other price for bits",
        PRICES,
        "(period.mc_bit_price_ps, period.mc_cell_price_ps)",
        "(period.bit_price_ps, period.mc_cell_price_ps)",
        "a_price_comes_to_what_the_rule_says",
        "fee == rules::round_up(total)",
    ),
    (
        "the second flag alone asks for the new form",
        PHASES,
        "extra_flags.bit(EXTRA_FLAG_NEW_BOUNCE_FORMAT)",
        "extra_flags.bit(EXTRA_FLAG_FULL_BODY_BOUNCE)",
        "the_second_flag_alone_changes_nothing",
        "the cells below are paid for",
    ),
    (
        "the root of the body comes back as all of it",
        PHASES,
        "if extra_flags.bit(EXTRA_FLAG_FULL_BODY_BOUNCE) {",
        "if !extra_flags.bit(EXTRA_FLAG_FULL_BODY_BOUNCE) {",
        "the_root_and_it_did_not_run",
        "the body that came",
    ),
    (
        "the reason of a contract that did not run loses its sign",
        PHASES,
        "-(skipped.reason as i32)",
        "skipped.reason as i32",
        "the_root_and_it_did_not_run",
        "the code",
    ),
    (
        "failed actions are told with the code of the contract",
        PHASES,
        "action.result_code, Some(compute)",
        "phase.exit_code, Some(compute)",
        "the_whole_and_its_actions_failed",
        "the code",
    ),
    (
        "the start of the body is one bit short",
        PHASES,
        "body_copy.shrink_data(0..256)",
        "body_copy.shrink_data(0..255)",
        "the_start_and_it_did_not_run",
        "the size of the body",
    ),
    (
        "a returned message names its sender as the account it is from",
        PHASES,
        "        int_header.set_src(my_addr.clone());\n",
        "",
        "nothing_and_it_did_not_run",
        "it is from the account",
    ),
    (
        "the extra currencies are paid for one version longer",
        PHASES,
        "!extra_currency_v2 || version < 13",
        "!extra_currency_v2 || version < 14",
        "nothing_and_it_did_not_run",
        "the cells below are paid for",
    ),
    (
        "a cell below the body is not paid for",
        PHASES,
        "for cell in body.references() {",
        "for cell in body.references().iter().skip(1) {",
        "the_root_and_it_did_not_run",
        "the cells below are paid for",
    ),
    (
        "the whole price goes with the message",
        PHASES,
        "int_header.fwd_fee = fwd_fees;",
        "int_header.fwd_fee = fwd_full_fees;",
        "nothing_and_it_did_not_run",
        "the fee that goes with it",
    ),
    (
        "a value that just pays is not sent back",
        PHASES,
        "remaining_msg_balance.coins < fwd_full_fees",
        "remaining_msg_balance.coins <= fwd_full_fees",
        "nothing_and_it_did_not_run",
        "it is not sent for want of funds",
    ),
    (
        "the price of the other chain is taken",
        PHASES,
        "let is_masterchain = msg.is_masterchain();\n        let fwd_prices",
        "let is_masterchain = false;\n        let fwd_prices",
        "nothing_and_it_did_not_run",
        "master == self.master",
    ),
    (
        "a message has the time of its transaction",
        PHASES,
        "msg.set_at_and_lt(tr.now(), lt);",
        "msg.set_at_and_lt(tr.now(), lt - 1);",
        "nothing_and_it_did_not_run",
        "the logical time",
    ),
    (
        "a body that does not fit stays in the root",
        MESSAGES,
        "            } else if header_bits + state_bits + body_bits <= MAX_DATA_BITS\n                &&",
        "            } else if header_bits + state_bits <= MAX_DATA_BITS\n                &&",
        "the_start_and_it_did_not_run",
        "BITS[at] + bits <= MAX_DATA_BITS",
    ),
    (
        "the code is written before how far it got",
        MESSAGES,
        "        (self.bounced_by_phase as u8).write_to(cell)?;\n        self.exit_code.write_to(cell)?;\n",
        "        self.exit_code.write_to(cell)?;\n        (self.bounced_by_phase as u8).write_to(cell)?;\n",
        "the_root_and_it_did_not_run",
        "how far it got",
    ),
    (
        "the time that came is written before the logical time",
        MESSAGES,
        "        self.value.write_to(cell)?;\n        self.created_lt.write_to(cell)?;\n        self.created_at.write_to(cell)?;\n        Ok(())",
        "        self.value.write_to(cell)?;\n        self.created_at.write_to(cell)?;\n        self.created_lt.write_to(cell)?;\n        Ok(())",
        "the_root_and_it_did_not_run",
        "the logical time that came",
    ),
    (
        "the gas is told in place of the steps",
        MESSAGES,
        "        self.gas_used.write_to(cell)?;\n        self.vm_steps.write_to(cell)?;\n",
        "        self.gas_used.write_to(cell)?;\n        self.gas_used.write_to(cell)?;\n",
        "the_whole_and_it_failed",
        "the steps",
    ),
    (
        "an account without anything in it is kept",
        ORDINARY,
        "\"delete uninitialized account with zero balance\");\n            account.delete();",
        "\"delete uninitialized account with zero balance\");\n",
        "an_account_without_a_state",
        "what is told",
    ),
    (
        "what a deleted account gets is lost",
        ORDINARY,
        "} else if account.is_none() && !acc_balance.is_zero()? {",
        "} else if account.is_none() && acc_balance.is_zero()? {",
        "a_deleted_account",
        "what is told",
    ),
    (
        "the debt of a deleted account is forgotten",
        ACCOUNTS,
        "stuff.storage_info.due_payment = self.debt.take();",
        "stuff.storage_info.due_payment = None;",
        "a_deleted_account",
        "the debt stays",
    ),
    (
        "the debt told of an account that is gone is dropped",
        ACCOUNTS,
        "        } else {\n            self.debt = due_payment\n        }",
        "        }",
        "a_deleted_account",
        "the debt stays",
    ),
    (
        "a new account keeps the time of nothing",
        ORDINARY,
        "Account::uninit(account_address, acc_balance.clone(), 0, last_paid)",
        "Account::uninit(account_address, acc_balance.clone(), 0, 0)",
        "a_deleted_account",
        "when it paid",
    ),
    (
        "an active account loses its state",
        PHASES,
        "    if account.frozen_hash().is_some_and(|hash| account_id",
        "    if account.frozen_hash().is_none_or(|hash| account_id",
        "an_active_account",
        "what is left",
    ),
    (
        "an account frozen to its address is told as frozen",
        PHASES,
        "        if version >= 13 {\n            return account.status();",
        "        if version >= 14 {\n            return account.status();",
        "an_account_that_was_frozen",
        "what is told",
    ),
    (
        "a prefix of nothing is frozen with the state",
        PHASES,
        "pub(crate) fn normalize_account_state_options(account: &mut Account) {\n    if let Some(state) = account.state_init_mut() {\n        if state.fixed_prefix_length().is_some_and(|n| n.as_u32() == 0)",
        "pub(crate) fn normalize_account_state_options(account: &mut Account) {\n    if let Some(state) = account.state_init_mut() {\n        if state.fixed_prefix_length().is_some_and(|n| n.as_u32() == 1)",
        "an_account_that_froze",
        "whether it has a prefix",
    ),
    (
        "a special account forgets one of its flags",
        PHASES,
        "!flags.tick && !flags.tock",
        "!flags.tick || !flags.tock",
        "an_active_account",
        "whether it is special",
    ),
    (
        "the balance is left as it was",
        ORDINARY,
        "        account.set_balance(acc_balance);\n",
        "",
        "an_active_account",
        "its balance",
    ),
    (
        "the account has the time of the start",
        ORDINARY,
        "        account.set_last_tr_time(lt);\n",
        "",
        "an_active_account",
        "the time of its last transaction",
    ),
    (
        "an account keeps the address it had",
        ORDINARY,
        "                account.set_addr(account_address);\n",
        "",
        "an_active_account",
        "its address",
    ),
    (
        "the debt is written before the time",
        ACCOUNTS,
        "        cell.append_u32(self.last_paid)?;\n        self.due_payment.write_to(cell)?;\n",
        "        self.due_payment.write_to(cell)?;\n        cell.append_u32(self.last_paid)?;\n",
        "an_account_that_was_frozen",
        "when it paid",
    ),
    (
        "a frozen account is written as one without a state",
        ACCOUNTS,
        "cell.append_bits(0b01, 2)?; // prefix AccountFrozen",
        "cell.append_bits(0b00, 2)?; // prefix AccountFrozen",
        "an_account_that_was_frozen",
        "it has no state",
    ),
    (
        "the data are written before the code",
        MESSAGES,
        "        self.code.write_to(cell)?;\n        self.data.write_to(cell)?;\n        self.library.write_to(cell)?;\n        Ok(())",
        "        self.data.write_to(cell)?;\n        self.code.write_to(cell)?;\n        self.library.write_to(cell)?;\n        Ok(())",
        "an_account_that_froze",
        "the cell",
    ),
    (
        "what is left is told as the value that came",
        PHASES,
        "                    value: int_header.value.clone(),\n",
        "                    value: remaining_msg_balance.clone(),\n",
        "the_root_and_its_actions_failed",
        "Piece::Amount(came_value)",
    ),
]
for name, path, old, new, proof, assertion in CONTROLS:
    file = root / path
    source = file.read_text()
    if source.count(old) != 1:
        raise SystemExit(f"review the place of this control: {name}")
    file.write_text(source.replace(old, new))
    run = subprocess.run(
        ["cargo", "kani", "--output-format=terse", "--harness", proof],
        cwd=root / "formal/receive",
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    file.write_text(source)
    failed = [line for line in run.stdout.splitlines() if line.startswith("Failed Checks:")]
    ended = "Complete - 0 successfully verified harnesses, 1 failures, 1 total." in run.stdout
    if run.returncode == 0 or not ended or not any(assertion in line for line in failed):
        raise SystemExit(f"{run.stdout[-4000:]}\nnot caught as expected: {name}")
    print(f"caught: {name}: {failed[0]}")
PY
