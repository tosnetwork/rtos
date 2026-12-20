// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A consumer that requires a proof never downgrades to unproven data.
//!
//! The consumers listed under "Consumers that require a proof" in
//! `docs/authentication-levels.md` must be exactly the production files that
//! call `require_proof` or `require_final`. In each of them:
//!
//! - every such call propagates its failure with `?` at once; a missing proof
//!   is never turned into `None`, a default or another value with `.ok()`,
//!   `unwrap_or*`, `or_else`, `map_or*` or by matching on the result;
//! - nothing reaches the JSON-RPC (T2) client or accepts an unproven value, so
//!   a failed proof cannot be filled from an endpoint's bare answer.
//!
//! The elections runner is a listed consumer as a whole: its task and runner
//! files must not reach the JSON-RPC path either, and the task must read the
//! elector through the proven provider, whose get-methods run locally over
//! proven state.

use crate::merkle_consumer_ledger_tests::{production_lines, source_files, workspace_root};
use std::collections::BTreeSet;

const DOC: &str = include_str!("../../../docs/authentication-levels.md");
const SECTION: &str = "## Consumers that require a proof";

fn requirements() -> [String; 2] {
    [["require_", "proof()"].concat(), ["require_", "final()"].concat()]
}

/// Identifiers that reach the unproven JSON-RPC path.
fn downgrade_paths() -> Vec<String> {
    let join = |parts: &[&str]| parts.concat();
    vec![
        join(&["ClientJson", "Rpc"]),
        join(&["rtos_http_", "api_client"]),
        join(&["contract_", "provider!"]),
        join(&["ContractProvider", "Impl"]),
        join(&["run_get_", "method("]),
        join(&["get_address_", "information("]),
        join(&["get_extended_address_", "information("]),
        join(&["get_wallet_", "information("]),
        join(&["accept_", "unproven("]),
    ]
}

/// Ways to swallow a failed requirement.
fn swallowers() -> Vec<String> {
    let join = |parts: &[&str]| parts.concat();
    vec![
        join(&[".", "ok()"]),
        join(&[".unwrap_", "or"]),
        join(&[".or_", "else("]),
        join(&[".map_", "or"]),
        join(&[".", "is_ok()"]),
        join(&[".", "is_err()"]),
    ]
}

fn code(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

fn documented_consumers(doc: &str) -> BTreeSet<String> {
    let section = doc.split(SECTION).nth(1).unwrap_or("");
    let section = section.split("\n## ").next().unwrap_or("");
    section
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|path| path.ends_with(".rs") && !path.contains("/tests/"))
        .map(str::to_string)
        .collect()
}

fn violations(files: &[(String, String)], doc: &str) -> Vec<String> {
    let requirements = requirements();
    let mut out = Vec::new();
    let mut consumers = BTreeSet::new();
    for (path, text) in files {
        let lines = production_lines(text);
        let calls: Vec<&str> = lines
            .iter()
            .map(|line| code(line))
            .filter(|line| requirements.iter().any(|req| line.contains(req.as_str())))
            .collect();
        if calls.is_empty() {
            continue;
        }
        consumers.insert(path.clone());
        for call in &calls {
            for req in &requirements {
                let Some(at) = call.find(req.as_str()) else { continue };
                let after = &call[at + req.len()..];
                if !after.starts_with('?') {
                    out.push(format!(
                        "{path}: {req} result not propagated with ?: {}",
                        call.trim()
                    ));
                }
            }
            for swallow in swallowers() {
                if call.contains(swallow.as_str()) {
                    out.push(format!(
                        "{path}: {} swallows a failed proof: {}",
                        swallow,
                        call.trim()
                    ));
                }
            }
        }
        for line in &lines {
            for path_token in downgrade_paths() {
                if code(line).contains(path_token.as_str()) {
                    out.push(format!("{path}: proof consumer reaches {path_token}"));
                }
            }
        }
    }
    for path in ELECTIONS_RUNNER {
        let Some((_, text)) = files.iter().find(|(p, _)| p == path) else {
            out.push(format!("{path}: elections runner file not found"));
            continue;
        };
        for line in production_lines(text) {
            for path_token in downgrade_paths() {
                if code(&line).contains(path_token.as_str()) {
                    out.push(format!("{path}: elections runner reaches {path_token}"));
                }
            }
        }
    }
    let task = files.iter().find(|(p, _)| p == ELECTION_TASK).map(|(_, t)| t.as_str());
    if !task.is_some_and(|text| text.contains("ProvenContractProvider::new(")) {
        out.push(format!("{ELECTION_TASK}: the elector is not read through the proven provider"));
    }
    let documented = documented_consumers(doc);
    if documented != consumers {
        out.push(format!(
            "documented consumers {documented:?} differ from the sources {consumers:?}"
        ));
    }
    out
}

fn rtosctl_sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root.join("rtosctl"), &root, &mut files);
    source_files(&root.join("rtos/src"), &root, &mut files);
    files
        .into_iter()
        .filter_map(|(relative, path)| {
            std::fs::read_to_string(path).ok().map(|text| (relative, text))
        })
        .collect()
}

#[test]
fn proof_consumers_never_downgrade() {
    let files = rtosctl_sources();
    assert!(files.len() > 100, "scan found only {} files", files.len());
    let consumers = documented_consumers(DOC);
    assert_eq!(consumers.len(), 3, "{consumers:?}");
    assert!(consumers.contains(PROVEN_ELECTOR), "{consumers:?}");
    let problems = violations(&files, DOC);
    assert!(problems.is_empty(), "proof consumers:\n{}", problems.join("\n"));
}

fn mutate(files: &mut [(String, String)], path: &str, from: &str, to: &str) {
    let Some((_, text)) = files.iter_mut().find(|(p, _)| p == path) else {
        panic!("{path} not found");
    };
    let mutated = text.replacen(from, to, 1);
    assert_ne!(&mutated, text, "mutation point not found in {path}");
    *text = mutated;
}

const ELECTIONS: &str = "rtosctl/service/src/elections/providers/default.rs";
const VOTING: &str = "rtosctl/service/src/voting/voting_provider.rs";
const PROVEN_ELECTOR: &str = "rtosctl/service/src/elections/providers/proven_elector.rs";
const ELECTION_TASK: &str = "rtosctl/service/src/elections/election_task.rs";
const ELECTIONS_RUNNER: [&str; 2] = [ELECTION_TASK, "rtosctl/service/src/elections/runner.rs"];

/// Red control: a missing proof turned into `None`.
#[test]
fn guard_catches_a_swallowed_proof_failure() {
    let mut files = rtosctl_sources();
    mutate(
        &mut files,
        ELECTIONS,
        "get_config_param(15).await?.require_proof()?",
        "get_config_param(15).await?.require_proof().ok().unwrap_or_default()",
    );
    let problems = violations(&files, DOC);
    assert!(problems.iter().any(|p| p.contains("not propagated")), "{problems:?}");
    assert!(problems.iter().any(|p| p.contains("swallows a failed proof")), "{problems:?}");
}

/// Red control: a fallback to the endpoint's unproven answer.
#[test]
fn guard_catches_a_t2_fallback() {
    let mut files = rtosctl_sources();
    let fallback = [
        "fn param34_fallback(c: &rtos_http_api_client::v2::client_json_rpc::",
        "ClientJsonRpc) {}\n",
    ]
    .concat();
    mutate(&mut files, VOTING, "use ", &format!("{fallback}use "));
    let problems = violations(&files, DOC);
    assert!(problems.iter().any(|p| p.starts_with(VOTING)), "{problems:?}");
}

/// Red control: a new proof consumer without a row in the document.
#[test]
fn guard_catches_an_unlisted_consumer() {
    let mut files = rtosctl_sources();
    files.push((
        "rtosctl/service/src/new_consumer.rs".to_string(),
        format!("fn f() -> R {{ let v = c.get_config_param(1).await?.{}?; }}\n", requirements()[0]),
    ));
    let problems = violations(&files, DOC);
    assert!(problems.iter().any(|p| p.contains("documented consumers")), "{problems:?}");
}

/// Red control: the elections runner reads the elector through the JSON-RPC
/// endpoint's execution again.
#[test]
fn guard_catches_an_elector_read_through_json_rpc() {
    let mut files = rtosctl_sources();
    let unproven = ["contract_", "provider!(runtime_cfg.rpc_client())"].concat();
    mutate(
        &mut files,
        ELECTION_TASK,
        "Arc::new(ProvenContractProvider::new(elector_nodes)?)",
        &unproven,
    );
    let problems = violations(&files, DOC);
    assert!(
        problems
            .iter()
            .any(|p| p.starts_with(ELECTION_TASK) && p.contains("elections runner reaches")),
        "{problems:?}"
    );
    assert!(
        problems.iter().any(|p| p.contains("not read through the proven provider")),
        "{problems:?}"
    );
}

/// Red control: the proven elector provider fills a failed proof from the
/// endpoint's unproven account answer.
#[test]
fn guard_catches_a_swallowed_elector_proof() {
    let mut files = rtosctl_sources();
    mutate(
        &mut files,
        PROVEN_ELECTOR,
        "client.get_method_state(address).await?.require_proof()?",
        "client.get_method_state(address).await?.require_proof().unwrap_or_else(|_| todo())",
    );
    let problems = violations(&files, DOC);
    assert!(
        problems.iter().any(|p| p.starts_with(PROVEN_ELECTOR) && p.contains("not propagated")),
        "{problems:?}"
    );
    assert!(problems.iter().any(|p| p.contains("swallows a failed proof")), "{problems:?}");
}
