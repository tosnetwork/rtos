// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Runs `txn` conformance contexts and prints what the node produced, not only
//! its hashes: one JSON context per input line, one result per output line with
//! the transaction and the resulting `ShardAccount` as BOCs. The transfer
//! replay of the reference repository (`formal/transfer`) feeds each client its
//! own output through this.
#[allow(dead_code)]
#[path = "txn_conformance.rs"]
mod txn;

use anyhow::{ensure, Result};
use rtos_block::{base64_encode, write_boc};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

const MAX_LINE: u64 = 16 << 20;

fn execute(line: &str) -> Result<Value> {
    Ok(match txn::execute_context(&serde_json::from_str(line)?)? {
        txn::Outcome::Accepted { transaction, shard_account, account_hash } => json!({
            "outcome": "accepted",
            "transaction": base64_encode(write_boc(&transaction)?),
            "shard_account": base64_encode(write_boc(&shard_account)?),
            "transaction_hash": format!("{:X}", transaction.repr_hash()),
            "account_hash": format!("{account_hash:X}"),
            "shard_account_hash": format!("{:X}", shard_account.repr_hash()),
        }),
        txn::Outcome::Rejected(code) => json!({"outcome": "rejected", "vm_exit_code": code}),
        txn::Outcome::Error(txn::Failure::NotImported) => json!({"outcome": "not_imported"}),
        txn::Outcome::Error(txn::Failure::Other(reason)) => {
            json!({"outcome": "error", "reason": reason})
        }
    })
}

fn serve() -> Result<()> {
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut line = String::new();
        if input.by_ref().take(MAX_LINE).read_line(&mut line)? == 0 {
            return Ok(());
        }
        ensure!(line.ends_with('\n'), "context too large or not terminated");
        serde_json::to_writer(&mut output, &execute(&line)?)?;
        writeln!(output)?;
        output.flush()?;
    }
}

fn main() -> Result<()> {
    rtos_vm::run_with_execution_stack("txn-execute", serve)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtos_block::{read_single_root_boc, Deserializable, Transaction, UInt15};
    use std::collections::HashMap;

    const DAY: u64 = 86400;
    const LT_STEP: u64 = 1_000_000;
    const HASHES: [&str; 3] = ["transaction_hash", "account_hash", "shard_account_hash"];

    fn out_message(result: &Value) -> Option<String> {
        let bytes = rtos_block::base64_decode(result["transaction"].as_str().unwrap()).unwrap();
        let transaction =
            Transaction::construct_from_cell(read_single_root_boc(bytes).unwrap()).unwrap();
        assert!(transaction.msg_count() <= 1);
        let message = transaction.out_msgs.get_ref(&UInt15(0)).unwrap()?;
        Some(base64_encode(write_boc(&message).unwrap()))
    }

    /// The results are those of the proved rules and of the reference node on
    /// the same cases. Every step runs on what this node produced before.
    #[test]
    fn transfers_match_the_proved_results() {
        let document: Value =
            serde_json::from_str(include_str!("../../formal/transfer/cases.json")).unwrap();
        let results: HashMap<String, Vec<Value>> =
            serde_json::from_str(include_str!("../../formal/transfer/results.json")).unwrap();
        let cases = document["cases"].as_array().unwrap();
        assert_eq!((cases.len(), results.len()), (43, 43));
        let (mut transactions, mut refusals) = (0, 0);
        for case in cases {
            let id = case["id"].as_str().unwrap();
            let mut accounts = case["accounts"].clone();
            let mut message = case["external"].as_str().map(str::to_owned);
            for (step, expected) in results[id].iter().enumerate() {
                let owner = expected["self"].as_str().unwrap();
                let context = json!({
                    "config": document["config"],
                    "shard_account": accounts[owner],
                    "message": message.take().unwrap_or_else(|| panic!("{id} ends before {step}")),
                    "now": case["now"].as_u64().unwrap() + step as u64 * DAY,
                    "lt": case["lt"].as_u64().unwrap() + step as u64 * LT_STEP,
                    "rand_seed": "2a".repeat(32),
                });
                let result = execute(&context.to_string()).unwrap();
                if expected["outcome"] == "refused" {
                    // A refusal counts only with its recorded reason.
                    let refusal = match case["observed"][step]["phases"].as_str().unwrap() {
                        "refused import" => json!({"outcome": "not_imported"}),
                        exit => json!({
                            "outcome": "rejected",
                            "vm_exit_code":
                                exit.strip_prefix("refused ").unwrap().parse::<i32>().unwrap(),
                        }),
                    };
                    assert_eq!(result, refusal, "{id} step {step}");
                    refusals += 1;
                    continue;
                }
                assert_eq!(result["outcome"], "accepted", "{id} step {step}: {result}");
                transactions += 1;
                for hash in HASHES {
                    assert!(expected[hash].is_string(), "{id} step {step} {hash}");
                    assert_eq!(result[hash], expected[hash], "{id} step {step} {hash}");
                }
                accounts[owner] = result["shard_account"].clone();
                message = out_message(&result);
            }
            assert!(message.is_none(), "{id} does not settle");
        }
        assert_eq!((transactions, refusals), (73, 6));
    }

    /// A message with a state, to an address that has an account without a state or has
    /// none, that asks for its value back or not. The expected results are those of the
    /// reference node, which has the same uninitialized account in both places: the state
    /// in the message is judged only by the compute phase.
    #[test]
    fn a_state_in_a_message_makes_an_account_as_in_the_reference() {
        let document: Value =
            serde_json::from_str(include_str!("../src/tests/data/new_account_state.json")).unwrap();
        let cases = document["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 36);
        for case in cases {
            let context = json!({
                "config": document["config"],
                "shard_account": case["shard_account"],
                "message": case["message"],
                "now": document["now"],
                "lt": document["lt"],
                "rand_seed": document["rand_seed"],
            });
            let result = execute(&context.to_string()).unwrap();
            assert_eq!(result["outcome"], case["expected"]["outcome"], "{}: {result}", case["id"]);
            for hash in HASHES {
                assert!(case["expected"][hash].is_string(), "{} {hash}", case["id"]);
                assert_eq!(result[hash], case["expected"][hash], "{} {hash}", case["id"]);
            }
        }
    }
}
