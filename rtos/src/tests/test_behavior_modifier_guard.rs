// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The CHKSIG bypass never reaches a production executor.
//!
//! `BehaviorModifiers { chksig_always_succeed }` makes every signature check
//! succeed. It may be set on exactly two paths, both of which run on a copy of
//! one account and never produce a block:
//!
//! - the emulator and its `rtos-sandbox` experiment command
//!   (`emulator/src/sandbox.rs`), and
//! - the JSON-RPC `estimateFee` handler (`rtos/src/rpc_server/handlers.rs`).
//!
//! The collator, `validate_query` and `transaction_config` build their
//! `ExecuteParams` from the default, whose modifiers are `None`. This test
//! scans every production source file in the workspace and requires the set
//! of files that name the modifiers to equal the list below exactly.

use crate::merkle_consumer_ledger_tests::{
    enclosing_fn, production_lines, source_files, workspace_root,
};
use rtos_executor::ExecuteParams;
use rtos_vm::executor::BehaviorModifiers;
use std::collections::{BTreeMap, BTreeSet};

/// Files that may name the modifiers, and why.
const ALLOWED: &[(&str, &str)] = &[
    ("vm/src/executor/engine/core.rs", "definition and engine setter"),
    ("vm/src/executor/crypto.rs", "the CHKSIG instructions that honour the flag"),
    ("executor/src/transaction_executor.rs", "ExecuteParams field passed to the engine"),
    ("emulator/src/sandbox.rs", "emulator ABI and rtos-sandbox experiments"),
    ("rtos/src/rpc_server/handlers.rs", "estimateFee on an account copy"),
];

/// The executors that produce or check blocks.
const PRODUCTION_EXECUTORS: &[&str] = &[
    "rtos/src/validator/collator.rs",
    "rtos/src/validator/validate_query.rs",
    "rtos/src/validator/transaction_config.rs",
];

/// The only RPC handler allowed to set the modifiers.
const RPC_HANDLER_FILE: &str = "rtos/src/rpc_server/handlers.rs";
const RPC_HANDLER_FN: &str = "estimate_fee";

fn tokens() -> Vec<String> {
    let join = |parts: &[&str]| parts.concat();
    vec![
        join(&["Behavior", "Modifiers"]),
        join(&["behavior_", "modifiers"]),
        join(&["modify_", "behavior"]),
        join(&["chksig_always_", "succeed"]),
    ]
}

fn code(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

/// Line numbers (1-based, within production lines) that name a modifier.
fn modifier_lines(text: &str) -> Vec<usize> {
    let tokens = tokens();
    production_lines(text)
        .iter()
        .enumerate()
        .filter(|(_, line)| tokens.iter().any(|token| code(line).contains(token.as_str())))
        .map(|(index, _)| index.saturating_add(1))
        .collect()
}

/// Every production file that names the modifiers.
fn findings(files: &[(String, String)]) -> BTreeMap<String, Vec<usize>> {
    files
        .iter()
        .filter_map(|(path, text)| {
            let lines = modifier_lines(text);
            (!lines.is_empty()).then(|| (path.clone(), lines))
        })
        .collect()
}

/// The function each modifier line of `text` sits in.
fn enclosing_functions(text: &str) -> BTreeSet<Option<String>> {
    let tokens = tokens();
    let mut current = None;
    let mut out = BTreeSet::new();
    for line in production_lines(text) {
        if let Some(name) = enclosing_fn(code(line)) {
            current = Some(name);
        }
        let is_import = code(line).trim_start().starts_with("use ");
        if !is_import && tokens.iter().any(|token| code(line).contains(token.as_str())) {
            out.insert(current.clone());
        }
    }
    out
}

fn workspace_sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root, &root, &mut files);
    files
        .into_iter()
        .filter_map(|(relative, path)| {
            std::fs::read_to_string(&path).ok().map(|text| (relative, text))
        })
        .collect()
}

/// The violations a tree would have; empty when the guard holds.
fn violations(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let found = findings(files);
    let allowed: BTreeSet<&str> = ALLOWED.iter().map(|(path, _)| *path).collect();
    for (path, lines) in &found {
        if !allowed.contains(path.as_str()) {
            out.push(format!("{path}: names the CHKSIG bypass on production lines {lines:?}"));
        }
    }
    for path in &allowed {
        if !found.contains_key(*path) {
            out.push(format!("{path}: listed as a modifier user but no longer names it"));
        }
    }
    for executor in PRODUCTION_EXECUTORS {
        match files.iter().find(|(path, _)| path == executor) {
            None => out.push(format!("{executor}: production executor not found")),
            Some((_, text)) => {
                if !text.contains("ExecuteParams {") {
                    out.push(format!("{executor}: no longer builds ExecuteParams"));
                }
            }
        }
    }
    for path in found.keys() {
        if path.starts_with("rtos/src/validator/") {
            out.push(format!("{path}: validator code names the CHKSIG bypass"));
        }
    }
    if let Some((_, text)) = files.iter().find(|(path, _)| path == RPC_HANDLER_FILE) {
        let functions = enclosing_functions(text);
        let expected = BTreeSet::from([Some(RPC_HANDLER_FN.to_string())]);
        if functions != expected {
            out.push(format!(
                "{RPC_HANDLER_FILE}: modifiers named outside {RPC_HANDLER_FN}: {functions:?}"
            ));
        }
    }
    out
}

#[test]
fn production_executors_never_set_behavior_modifiers() {
    let files = workspace_sources();
    assert!(files.len() > 100, "workspace scan found only {} files", files.len());
    let problems = violations(&files);
    assert!(problems.is_empty(), "CHKSIG bypass guard failed:\n{}", problems.join("\n"));
}

#[test]
fn default_execute_params_carry_no_modifiers() {
    assert!(ExecuteParams::default().behavior_modifiers.is_none());
    assert!(!BehaviorModifiers::default().chksig_always_succeed);
}

#[test]
fn estimate_fee_runs_on_an_account_copy() {
    let files = workspace_sources();
    let Some((_, text)) = files.iter().find(|(path, _)| path == RPC_HANDLER_FILE) else {
        panic!("{RPC_HANDLER_FILE} not found");
    };
    let lines = production_lines(text);
    let start = lines
        .iter()
        .position(|line| code(line).contains(&format!("async fn {RPC_HANDLER_FN}(")))
        .unwrap_or_else(|| panic!("{RPC_HANDLER_FN} not found"));
    let body: Vec<&str> = lines[start..]
        .iter()
        .skip(1)
        .take_while(|line| enclosing_fn(code(line)).is_none())
        .map(|line| code(line))
        .collect();
    let body = body.join("\n");
    assert!(body.contains("let mut account = acc_ctx.read_account()?"), "account is not a copy");
    for forbidden in ["write_account", "set_shard_account", "store_shard_state", "apply_"] {
        assert!(!body.contains(forbidden), "{RPC_HANDLER_FN} calls {forbidden}");
    }
}

/// Red control: the scan must catch a production executor that sets the flag.
#[test]
fn guard_catches_a_production_executor_that_sets_the_flag() {
    let mut files = workspace_sources();
    let Some(collator) = files.iter_mut().find(|(path, _)| path == PRODUCTION_EXECUTORS[0]) else {
        panic!("collator not found");
    };
    let field =
        [tokens()[1].as_str(), ": Some(", tokens()[0].as_str(), " { ", &tokens()[3], ": true }),"]
            .concat();
    let mutated = collator.1.replacen(
        "..ExecuteParams::default()",
        &format!("{field}\n..ExecuteParams::default()"),
        1,
    );
    assert_ne!(mutated, collator.1, "mutation point not found in the collator");
    collator.1 = mutated;
    let problems = violations(&files);
    assert!(
        problems.iter().any(|problem| problem.starts_with(PRODUCTION_EXECUTORS[0])),
        "guard missed the mutated collator: {problems:?}"
    );
}

/// Red control: a second RPC handler that sets the flag is caught.
#[test]
fn guard_catches_the_flag_outside_estimate_fee() {
    let mut files = workspace_sources();
    let Some(handlers) = files.iter_mut().find(|(path, _)| path == RPC_HANDLER_FILE) else {
        panic!("{RPC_HANDLER_FILE} not found");
    };
    handlers.1.push_str(&format!(
        "\nasync fn run_get_method_unchecked() {{ let _m = {}::default(); }}\n",
        tokens()[0]
    ));
    let problems = violations(&files);
    assert!(
        problems.iter().any(|problem| problem.contains("outside estimate_fee")),
        "guard missed a second handler: {problems:?}"
    );
}
