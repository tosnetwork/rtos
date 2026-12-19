// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Every production function that opens a Merkle proof must have a row in
//! `docs/merkle-proof-consumers.md`, and every row there must name such a
//! function. A new proof consumer therefore cannot land without a recorded
//! root source, pruning rule, resource bound and downstream use.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const LEDGER: &str = include_str!("../../../docs/merkle-proof-consumers.md");

/// Calls that turn a pruned Merkle proof cell into readable data.
const OPENERS: &[&str] = &[
    "MerkleProof::construct_from",
    ".virtualize_block()",
    ".virtual_root()",
    "proof.virtualize()",
    "check_block_info_proof(",
    "check_transaction_proof(",
    "check_message_proof(",
    "check_account_proof(",
];

pub(crate) fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().map(Path::to_path_buf).unwrap_or_default()
}

pub(crate) fn is_test_path(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    relative.split('/').any(|part| matches!(part, "tests" | "examples" | "benches" | "target"))
        || name.starts_with("test_")
        || name.ends_with("_tests.rs")
        || name == "tests.rs"
}

pub(crate) fn source_files(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(relative) = path.strip_prefix(root) else { continue };
        let relative = relative.to_string_lossy().replace('\\', "/");
        if relative.split('/').any(|part| part.starts_with('.') || part == "target") {
            continue;
        }
        if path.is_dir() {
            source_files(&path, root, out);
        } else if relative.ends_with(".rs") && !is_test_path(&relative) {
            out.push((relative, path));
        }
    }
}

/// Production lines of a file: items under `#[cfg(test)]` are dropped.
pub(crate) fn production_lines(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.trim() != "#[cfg(test)]" {
            out.push(line);
            continue;
        }
        let mut depth = 0i64;
        let mut opened = false;
        for item in lines.by_ref() {
            let code = item.split("//").next().unwrap_or("");
            depth += code.matches('{').count() as i64;
            depth -= code.matches('}').count() as i64;
            opened |= code.contains('{');
            if (opened && depth <= 0) || (!opened && code.trim_end().ends_with(';')) {
                break;
            }
        }
    }
    out
}

pub(crate) fn enclosing_fn(line: &str) -> Option<String> {
    let at = line.find("fn ")?;
    if at > 0 && line.as_bytes()[at - 1].is_ascii_alphanumeric() {
        return None;
    }
    let name: String =
        line[at + 3..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

fn proof_openers() -> BTreeSet<String> {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root, &root, &mut files);
    let mut found = BTreeSet::new();
    for (relative, path) in files {
        let text = fs::read_to_string(&path).unwrap_or_default();
        let mut current: Option<String> = None;
        for line in production_lines(&text) {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if let Some(name) = enclosing_fn(code) {
                current = Some(name);
                // The definitions of the openers themselves are not uses.
                if OPENERS.iter().any(|opener| {
                    let bare = opener.trim_start_matches('.').trim_end_matches(['(', ')']);
                    code.contains(&format!("fn {bare}("))
                }) {
                    continue;
                }
            }
            if OPENERS.iter().any(|opener| code.contains(opener)) {
                let function = current.clone().unwrap_or_else(|| "<module>".to_string());
                found.insert(format!("{relative}::{function}"));
            }
        }
    }
    found
}

/// Ledger rows: the first cell is a backquoted `path::function`, and every
/// one of the four following cells must say something.
fn ledger_rows() -> BTreeSet<String> {
    let mut rows = BTreeSet::new();
    for line in LEDGER.lines() {
        let Some(rest) = line.strip_prefix("| `") else { continue };
        let Some((key, _)) = rest.split_once('`') else { continue };
        if !key.contains(".rs::") {
            continue;
        }
        let cells: Vec<&str> = line.trim().trim_matches('|').split(" | ").collect();
        assert!(
            cells.len() >= 5 && cells.iter().all(|cell| !cell.trim().is_empty()),
            "ledger row for {key} must record root source, pruning, resource bound and use"
        );
        assert!(rows.insert(key.to_string()), "ledger row for {key} is duplicated");
    }
    rows
}

#[test]
fn every_merkle_proof_opener_is_in_the_consumer_ledger() {
    let found = proof_openers();
    let rows = ledger_rows();
    assert!(found.len() > 20, "the source scan found too few proof openers: {found:?}");
    let unlisted: Vec<_> = found.difference(&rows).collect();
    let stale: Vec<_> = rows.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "docs/merkle-proof-consumers.md is out of date\n  unlisted openers: {unlisted:#?}\n  \
         rows without an opener: {stale:#?}"
    );
}

#[test]
fn ledger_scan_skips_test_items_and_definitions() {
    let text = "fn real() { let _ = proof.virtualize_block()?; }\n\
                #[cfg(test)]\nfn fake() {\n    proof.virtualize_block();\n}\n\
                #[cfg(test)]\nmod tests {\n    fn inner() { MerkleProof::construct_from_cell(c); }\n}\n\
                fn after() {}\n";
    let lines = production_lines(text);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("fn real()"));
    assert!(lines[1].contains("fn after()"));
    assert_eq!(
        enclosing_fn("    pub(crate) async fn load_it(x: u8) {").as_deref(),
        Some("load_it")
    );
    assert_eq!(enclosing_fn("let xfn y = 1;"), None);
    assert!(is_test_path("rtos/src/full_node/finality/bounded_download_tests.rs"));
    assert!(is_test_path("tl/rtos_api/examples/consensus/link.rs"));
    assert!(!is_test_path("rtos/src/block_proof.rs"));
}

/// Test names in the "Enforcing tests" cell of each transport row.
fn transport_rows() -> Vec<(String, Vec<String>)> {
    let Some((_, table)) = LEDGER.split_once("## Budgets by transport") else {
        return Vec::new();
    };
    let table = table.split("\n## ").next().unwrap_or("");
    let mut rows = Vec::new();
    for line in table.lines().filter(|line| line.starts_with("| ")) {
        let cells: Vec<&str> = line.trim().trim_matches('|').split(" | ").collect();
        let (Some(transport), Some(tests)) = (cells.first(), cells.last()) else { continue };
        if cells.len() < 4 || transport.trim() == "Transport" {
            continue;
        }
        let names = tests
            .split('`')
            .skip(1)
            .step_by(2)
            .map(|name| name.rsplit("::").next().unwrap_or(name).to_string())
            .collect();
        rows.push((transport.trim().to_string(), names));
    }
    rows
}

/// Every transport row names at least one enforcing test, and every named
/// test exists, so a bound cannot lose its test without the ledger changing.
#[test]
fn every_transport_bound_names_an_existing_enforcing_test() {
    fn all_sources(dir: &Path, out: &mut String) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || name == "target" {
                continue;
            }
            if path.is_dir() {
                all_sources(&path, out);
            } else if name.ends_with(".rs") {
                out.push_str(&fs::read_to_string(&path).unwrap_or_default());
            }
        }
    }
    let rows = transport_rows();
    assert!(rows.len() >= 9, "the transport table has {} rows", rows.len());
    let mut sources = String::new();
    all_sources(&workspace_root(), &mut sources);
    let mut missing = Vec::new();
    for (transport, tests) in &rows {
        if tests.is_empty() {
            missing.push(format!("{transport}: no enforcing test"));
        }
        for test in tests {
            if !sources.contains(&format!("fn {test}(")) {
                missing.push(format!("{transport}: {test} does not exist"));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "docs/merkle-proof-consumers.md transport table:\n{}",
        missing.join("\n")
    );
}
