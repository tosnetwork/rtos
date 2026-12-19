// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Every production function that calls a history authentication primitive,
//! and every function in the sync, archive, boot and recovery modules that
//! reads a block handle flag, must have a row in
//! `docs/history-authority-consumers.md`. Each row names an enforcing test
//! that must exist. A new consumer therefore cannot take peer, RPC or cached
//! history without recording which authority admits it.

use crate::merkle_consumer_ledger_tests::{
    enclosing_fn, production_lines, source_files, workspace_root,
};
use std::{collections::BTreeSet, fs, path::Path};

const LEDGER: &str = include_str!("../../../docs/history-authority-consumers.md");

/// Calls that authenticate history or check a proof against an anchor.
const PRIMITIVES: &[&str] = &[
    "check_block_proof_pair(",
    "check_applied_masterchain(",
    ".check_proof(",
    ".check_proof_link()",
    ".check_proof_as_link()",
    ".check_trusted_checkpoint(",
    ".authenticate_block(",
    ".authenticate_block_with_budget(",
    ".advance_key_block(",
    ".advance_key_block_with_budget(",
    ".validate_mc_proof(",
    ".authenticate_mc_proof(",
    "from_checkpoint(",
    "from_checkpoint_with_budget(",
    "from_zerostate(",
    "from_zerostate_with_budget(",
    "check_masterchain_proof(",
    "check_masterchain_proof_bounded(",
    ".authenticate_current_state(",
    ".authenticate_state(",
    "verify_zerostate(",
    RAW_ANCHOR[0],
    RAW_ANCHOR[1],
    RAW_ANCHOR[2],
];

/// Checks whose anchor the caller supplies and must authenticate itself.
const RAW_ANCHOR: [&str; 3] = [
    ".check_with_master_state(",
    ".check_with_master_state_bounded(",
    ".check_with_prev_key_block_proof(",
];

/// Block handle flags: cache entries that must never act as authority.
const FLAGS: &[&str] = &[
    ".is_applied()",
    ".has_proof()",
    ".has_proof_link()",
    "has_proof_or_link(",
    ".has_state()",
    ".has_data()",
    ".has_saved_state()",
    ".has_persistent_state()",
];

/// Modules whose flag reads are audited.
const FLAG_SCOPE: &[&str] = &[
    "rtos/src/sync.rs",
    "rtos/src/startup_sync",
    "rtos/src/archive_import/",
    "rtos/src/boot.rs",
    "rtos/src/historical_recovery",
];

/// Whether `code` contains `pattern` as a call, not as the tail of a longer
/// identifier such as `boot_from_zerostate(`.
fn calls(code: &str, pattern: &str) -> bool {
    code.match_indices(pattern).any(|(at, _)| {
        pattern.starts_with('.')
            || at == 0
            || !code[..at].chars().last().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// `path::function` keys of production functions in `text` that use one of
/// `patterns`. A line that defines a pattern's own function is not a use.
fn scan(relative: &str, text: &str, patterns: &[&str], found: &mut BTreeSet<String>) {
    let mut current: Option<String> = None;
    for line in production_lines(text) {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        let mut code = code.to_string();
        if let Some(name) = enclosing_fn(&code) {
            let definition = format!("fn {name}(");
            code = code.replacen(&definition, "", 1);
            current = Some(name);
        }
        if patterns.iter().any(|pattern| calls(&code, pattern)) {
            let function = current.clone().unwrap_or_else(|| "<module>".to_string());
            found.insert(format!("{relative}::{function}"));
        }
    }
}

fn scan_workspace(patterns: &[&str], scope: Option<&[&str]>) -> BTreeSet<String> {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root, &root, &mut files);
    let mut found = BTreeSet::new();
    for (relative, path) in files {
        if scope.is_some_and(|scope| !scope.iter().any(|prefix| relative.starts_with(prefix))) {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        scan(&relative, &text, patterns, &mut found);
    }
    found
}

/// Rows of one ledger section: the backquoted key of the first cell, and the
/// backquoted test names of the last cell.
fn section(heading: &str) -> Vec<(String, Vec<String>)> {
    let Some((_, rest)) = LEDGER.split_once(heading) else {
        return Vec::new();
    };
    let table = rest.split("\n## ").next().unwrap_or("");
    let mut rows = Vec::new();
    for line in table.lines() {
        let Some(after) = line.strip_prefix("| `") else { continue };
        let Some((key, _)) = after.split_once('`') else { continue };
        if !key.contains(".rs::") {
            continue;
        }
        let cells: Vec<&str> = line.trim().trim_matches('|').split(" | ").collect();
        assert!(
            cells.len() >= 4 && cells.iter().all(|cell| !cell.trim().is_empty()),
            "ledger row for {key} must record its input or flag, authority and test"
        );
        let tests = cells
            .last()
            .map(|cell| cell.split('`').skip(1).step_by(2).map(str::to_string).collect())
            .unwrap_or_default();
        rows.push((key.to_string(), tests));
    }
    rows
}

fn keys(rows: &[(String, Vec<String>)]) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for (key, _) in rows {
        assert!(keys.insert(key.clone()), "ledger row for {key} is duplicated");
    }
    keys
}

fn assert_matches(name: &str, found: BTreeSet<String>, rows: BTreeSet<String>) {
    let unlisted: Vec<_> = found.difference(&rows).collect();
    let stale: Vec<_> = rows.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "docs/history-authority-consumers.md {name} is out of date\n  unlisted: {unlisted:#?}\n  \
         rows without a use: {stale:#?}"
    );
}

#[test]
fn every_history_authentication_entry_is_in_the_authority_ledger() {
    let found = scan_workspace(PRIMITIVES, None);
    assert!(found.len() > 30, "the source scan found too few entries: {found:?}");
    assert_matches("authentication entries", found, keys(&section("## Authentication entries")));
}

#[test]
fn every_sync_archive_and_boot_flag_read_is_in_the_authority_ledger() {
    let found = scan_workspace(FLAGS, Some(FLAG_SCOPE));
    assert!(found.len() >= 8, "the flag scan found too few reads: {found:?}");
    assert_matches(
        "cache and flag reads",
        found,
        keys(&section("## Cache and flag reads in sync, archive, boot and recovery")),
    );
}

/// The only production caller of a check whose anchor the caller supplies is
/// the startup successor probe, which passes the node's own applied state.
#[test]
fn raw_anchor_checks_have_only_the_recorded_caller() {
    let found = scan_workspace(&RAW_ANCHOR, None);
    let expected: BTreeSet<String> =
        ["rtos/src/network/full_node_overlay_client.rs::verify_startup_successor".to_string()]
            .into_iter()
            .collect();
    assert_eq!(found, expected, "a new raw-anchor caller needs an authenticated anchor");
}

#[test]
fn every_authority_row_names_an_existing_enforcing_test() {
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
    let mut sources = String::new();
    all_sources(&workspace_root(), &mut sources);
    let mut missing = Vec::new();
    for heading in
        ["## Authentication entries", "## Cache and flag reads in sync, archive, boot and recovery"]
    {
        let rows = section(heading);
        assert!(!rows.is_empty(), "ledger section {heading} is missing");
        for (key, tests) in rows {
            if tests.is_empty() {
                missing.push(format!("{key}: no enforcing test"));
            }
            for test in tests {
                if !sources.contains(&format!("fn {test}(")) {
                    missing.push(format!("{key}: {test} does not exist"));
                }
            }
        }
    }
    assert!(missing.is_empty(), "docs/history-authority-consumers.md:\n{}", missing.join("\n"));
}

/// Red control for the scanner itself: a cursor move guarded only by an
/// applied flag, and a peer proof stored after a raw-anchor check, are both
/// found, while definitions, longer identifiers and test items are not.
#[test]
fn authority_scan_finds_flag_shortcuts_and_skips_definitions() {
    let text = "async fn skip(h: H) { if h.is_applied() { save_cursor(); } }\n\
                fn probe(p: P, s: S) { p.check_with_master_state(&s)?; store(p); }\n\
                pub(crate) fn from_zerostate(pin: &B) -> R { todo() }\n\
                fn boot() { let x = config.boot_from_zerostate(); }\n\
                #[cfg(test)]\nfn fake() {\n    h.is_applied();\n}\n";
    let mut flags = BTreeSet::new();
    scan("rtos/src/sync.rs", text, FLAGS, &mut flags);
    assert_eq!(flags.into_iter().collect::<Vec<_>>(), vec!["rtos/src/sync.rs::skip"]);
    let mut entries = BTreeSet::new();
    scan("rtos/src/sync.rs", text, PRIMITIVES, &mut entries);
    assert_eq!(entries.into_iter().collect::<Vec<_>>(), vec!["rtos/src/sync.rs::probe"]);
}
