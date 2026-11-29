/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2022-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use criterion::{criterion_group, Criterion};
use rtos_executor::{
    BlockchainConfig, ExecuteParams, ExecutorError, OrdinaryTransactionExecutor,
    TickTockTransactionExecutor, TransactionExecutor,
};

#[path = "../src/tests/common/mod.rs"]
mod common;
use common::{mc_state_proof_cell_with_config, read_config, replay_transaction};

fn replay_transaction_by_files(
    c: Option<(&mut Criterion, &str)>,
    acc: &str,
    acc_after: &str,
    tr: &str,
    config: &str,
) {
    let config = read_config(config).unwrap();
    let mc_state_proof = mc_state_proof_cell_with_config(config, None);
    replay_transaction(c, acc, acc_after, tr, "", mc_state_proof);
}

fn bench_simple_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "real_transaction")),
        "real_boc/simple_account_old.boc",
        "real_boc/simple_account_new.boc",
        "real_boc/simple_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_real_deploy_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "real_deploy_transaction")),
        "real_boc/deploy_account_old.boc",
        "real_boc/deploy_account_new.boc",
        "src/tests/data/deploy-metadata/deploy_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_init_account_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "init_account_transaction")),
        "real_boc/empty_account.boc",
        "real_boc/init_account_new.boc",
        "real_boc/init_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_execute_bounced_message(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_execute_bounced_message")),
        "real_boc/bounce_msg_account_old.boc",
        "real_boc/bounce_msg_account_new.boc",
        "real_boc/bounce_msg_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_execute_out_message_with_body_in_ref(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_execute_out_message_with_body_in_ref")),
        "real_boc/msg_body_ref_account_old.boc",
        "real_boc/msg_body_ref_account_new.boc",
        "real_boc/msg_body_ref_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_execute_uninit_account(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_execute_uninit_account")),
        "real_boc/uninit_account_old.boc",
        "real_boc/uninit_account_new.boc",
        "real_boc/uninit_account_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_send_remainig_msg_balance(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_send_remainig_msg_balance")),
        "real_boc/send_remainig_msg_balance_account_old.boc",
        "real_boc/send_remainig_msg_balance_account_new.boc",
        "real_boc/send_remainig_msg_balance_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_out_of_gas_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_out_of_gas_transaction")),
        "real_boc/out_of_gas_account_old.boc",
        "real_boc/out_of_gas_account_new.boc",
        "real_boc/out_of_gas_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_wrong_skip_reason(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_wrong_skip_reason")),
        "real_boc/wrong_skip_reason_account_old.boc",
        "real_boc/wrong_skip_reason_account_new.boc",
        "real_boc/wrong_skip_reason_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_wrong_compute_phase(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_wrong_compute_phase")),
        "real_boc/wrong_compute_phase_account_old.boc",
        "real_boc/wrong_compute_phase_account_new.boc",
        "real_boc/wrong_compute_phase_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_check_nofunds_to_send_message_without_error(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "check_nofunds_to_send_message_without_error")),
        "real_boc/nofunds_without_error_account_old.boc",
        "real_boc/nofunds_without_error_account_new.boc",
        "real_boc/nofunds_without_error_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_bounce_message_to_new_account(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "bounce_message_to_new_account")),
        "real_boc/empty_account.boc",
        "real_boc/bounce_message_to_new_account_account_new.boc",
        "src/tests/data/deploy-metadata/bounce_message_to_new_account_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_out_of_gas_in_cmd(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "out_of_gas_in_cmd")),
        "real_boc/empty_account.boc",
        "real_boc/bounce_message_to_new_account_account_new.boc",
        "src/tests/data/deploy-metadata/bounce_message_to_new_account_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_freeze_account(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "freeze_account")),
        "real_boc/freeze_account_old.boc",
        "real_boc/freeze_account_new.boc",
        "real_boc/freeze_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_send_to_frozen_account(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "send_to_frozen_account")),
        "real_boc/send_to_frozen_account_old.boc",
        "real_boc/send_to_frozen_account_new.boc",
        "real_boc/send_to_frozen_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_unfreeze_account(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "unfreeze_account")),
        "real_boc/unfreeze_account_old.boc",
        "real_boc/unfreeze_account_new.boc",
        "src/tests/data/deploy-metadata/unfreeze_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_bounce_to_empty_account(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "bounce_to_empty_account")),
        "real_boc/bounce_to_empty_account_old.boc",
        "real_boc/bounce_to_empty_account_new.boc",
        "real_boc/bounce_to_empty_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_bounce_to_low_balance_account(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "bounce_to_low_balance_account")),
        "real_boc/bounce_to_low_balance_account_old.boc",
        "real_boc/bounce_to_low_balance_account_new.boc",
        "real_boc/bounce_to_low_balance_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_depool_balance_check(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "depool_balance_check")),
        "real_boc/depool_balance_check_account_old.boc",
        "real_boc/depool_balance_check_account_new.boc",
        "real_boc/depool_balance_check_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_no_balance_to_send_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "no_balance_to_send_transaction")),
        "real_boc/no_balance_to_send_account_old.boc",
        "real_boc/no_balance_to_send_account_new.boc",
        "real_boc/no_balance_to_send_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_int_message_to_elector_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "int_message_to_elector_transaction")),
        "real_boc/int_message_to_elector_account_old.boc",
        "real_boc/int_message_to_elector_account_new.boc",
        "real_boc/int_message_to_elector_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_int_message_to_elector2_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "int_message_to_elector2_transaction")),
        "real_boc/int_message_to_elector2_account_old.boc",
        "real_boc/int_message_to_elector2_account_new.boc",
        "real_boc/int_message_to_elector2_transaction.boc",
        "real_boc/config.boc",
    )
}

fn bench_tick_tock_message(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "tick_tock_message")),
        "real_boc/tick_tock_acc_old.boc",
        "real_boc/tick_tock_acc_new.boc",
        "real_boc/tick_tock_tx.boc",
        "real_boc/config.boc",
    )
}

fn bench_count_steps_vm(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "count_steps_vm")),
        "real_boc/count_steps_acc_old.boc",
        "real_boc/count_steps_acc_new.boc",
        "real_boc/count_steps_tx.boc",
        "real_boc/config.boc",
    )
}

fn bench_not_aborted_accepted_transaction(c: &mut Criterion) {
    replay_transaction_by_files(
        Some((c, "not_aborted_accepted_transaction")),
        "real_boc/not_abort_accept_account_account_old.boc",
        "real_boc/not_abort_accept_account_account_new.boc",
        "real_boc/not_abort_accept_account_transaction.boc",
        "real_boc/config.boc",
    )
}

// block 9278c99e55994a1636d4343b651c09beceb684cdb3a3a173f2c844feeef541ba
criterion_group!(
    benches,
    bench_simple_transaction,
    bench_real_deploy_transaction,
    bench_init_account_transaction,
    bench_check_execute_bounced_message,
    bench_check_execute_out_message_with_body_in_ref,
    bench_check_execute_uninit_account,
    bench_check_send_remainig_msg_balance,
    bench_check_out_of_gas_transaction,
    bench_check_wrong_skip_reason,
    bench_check_wrong_compute_phase,
    bench_check_nofunds_to_send_message_without_error,
    bench_bounce_message_to_new_account,
    bench_out_of_gas_in_cmd,
    bench_freeze_account,
    bench_send_to_frozen_account,
    bench_unfreeze_account,
    bench_bounce_to_empty_account,
    bench_bounce_to_low_balance_account,
    bench_depool_balance_check,
    bench_no_balance_to_send_transaction,
    bench_int_message_to_elector_transaction,
    bench_int_message_to_elector2_transaction,
    bench_tick_tock_message,
    bench_count_steps_vm,
    bench_not_aborted_accepted_transaction,
);
// The criterion main for `benches`, spelled out: the benches run contracts, so they run
// on a thread with the contract execution stack rather than on the main thread.
fn main() {
    rtos_vm::run_with_execution_stack("executor-benchmarks", serve).expect("benchmark thread")
}
fn serve() {
    benches();
    Criterion::default().configure_from_args().final_summary();
}
