// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The phases of a transaction as a stable description, shared by the
//! transaction replay and variant examples.
use anyhow::{bail, Result};
use rtos_block::{
    AccountStatus, Cell, Deserializable, TrBouncePhase, TrComputePhase, Transaction,
    TransactionDescr,
};
use serde_json::{json, Value};

fn status(status: &AccountStatus) -> &'static str {
    match status {
        AccountStatus::AccStateUninit => "uninit",
        AccountStatus::AccStateFrozen => "frozen",
        AccountStatus::AccStateActive => "active",
        AccountStatus::AccStateNonexist => "nonexist",
    }
}

/// The phases of a transaction, as a stable description.
pub fn phases(cell: &Cell) -> Result<Value> {
    let transaction = Transaction::construct_from_cell(cell.clone())?;
    let statuses =
        format!("{}->{}", status(&transaction.orig_status), status(&transaction.end_status));
    let out_msgs = transaction.msg_count();
    Ok(match transaction.read_description()? {
        TransactionDescr::Ordinary(descr) => {
            let compute = match &descr.compute_ph {
                TrComputePhase::Skipped(skipped) => format!("skipped:{:?}", skipped.reason),
                TrComputePhase::Vm(vm) => format!(
                    "vm:{}:exit{}{}",
                    if vm.success { "ok" } else { "fail" },
                    vm.exit_code,
                    if vm.account_activated { ":activated" } else { "" }
                ),
            };
            let action = match &descr.action {
                None => "none".to_string(),
                Some(action) if action.success => {
                    format!("ok:{}msgs", action.msgs_created)
                }
                Some(action) => format!(
                    "fail:{}{}{}",
                    action.result_code,
                    if action.no_funds { ":nofunds" } else { "" },
                    if action.valid { "" } else { ":invalid" }
                ),
            };
            let bounce = match &descr.bounce {
                None => "none",
                Some(TrBouncePhase::Negfunds) => "negfunds",
                Some(TrBouncePhase::Nofunds(_)) => "nofunds",
                Some(TrBouncePhase::Ok(_)) => "ok",
            };
            let storage = match &descr.storage_ph {
                None => "none".to_string(),
                Some(storage) => format!(
                    "{}{}:{:?}",
                    if storage.storage_fees_collected.is_zero() { "free" } else { "fees" },
                    if storage.storage_fees_due.is_some() { ":due" } else { "" },
                    storage.status_change
                ),
            };
            json!({
                "kind": "ordinary",
                "credit_first": descr.credit_first,
                "credit": descr.credit_ph.is_some(),
                "storage": storage,
                "compute": compute,
                "action": action,
                "bounce": bounce,
                "aborted": descr.aborted,
                "destroyed": descr.destroyed,
                "out_msgs": out_msgs,
                "status": statuses,
            })
        }
        TransactionDescr::TickTock(descr) => {
            let compute = match &descr.compute_ph {
                TrComputePhase::Skipped(skipped) => format!("skipped:{:?}", skipped.reason),
                TrComputePhase::Vm(vm) => {
                    format!("vm:{}:exit{}", if vm.success { "ok" } else { "fail" }, vm.exit_code)
                }
            };
            json!({
                "kind": format!("{:?}", descr.tt).to_lowercase(),
                "compute": compute,
                "action": descr.action.as_ref().map(|a| a.success),
                "aborted": descr.aborted,
                "out_msgs": out_msgs,
                "status": statuses,
            })
        }
        other => bail!("unexpected transaction kind {other:?}"),
    })
}

