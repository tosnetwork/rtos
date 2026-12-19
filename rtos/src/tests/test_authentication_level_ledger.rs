// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! `docs/authentication-levels.md` must match the client sources:
//!
//! - every public entry of the control client, its `ClientAPI` trait and the
//!   JSON-RPC client has a row; a row that returns chain data names a level,
//!   and the entry's return type carries one (`Leveled` or `LiteAnswer`);
//! - every production call that takes a value at whatever level it has
//!   (`accept_unproven`) has a row that states the trust choice;
//! - every node query entry of `docs/capability-sources.md` has a row;
//! - every named test exists.

use crate::merkle_consumer_ledger_tests::{
    enclosing_fn, production_lines, source_files, workspace_root,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

const LEDGER: &str = include_str!("../../../docs/authentication-levels.md");
const CAPABILITIES: &str = include_str!("../../../docs/capability-sources.md");

/// Files whose public functions are client entries.
const ENTRY_FILES: &[&str] = &[
    "rtosctl/control-client/src/client_adnl.rs",
    "rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs",
];
/// The trait whose methods are client entries, and its file.
const ENTRY_TRAIT: (&str, &str) = ("rtosctl/control-client/src/client_api.rs", "ClientAPI");

/// Levels a row may name; `not chain data` marks an entry that returns no
/// chain data at all.
const LEVELS: &[&str] = &[
    "parsed",
    "downloaded",
    "executed-by-endpoint",
    "executed-locally",
    "proven-to-caller-anchor",
    "proven-to-endpoint-reported-anchor",
    "final-authenticated",
];
const NOT_CHAIN_DATA: &str = "not chain data";

/// Rows of a section as their cells, raw and backquoted.
fn section(doc: &str, heading: &str) -> Vec<Vec<String>> {
    let Some((_, rest)) = doc.split_once(heading) else {
        return Vec::new();
    };
    let table = rest.split("\n## ").next().unwrap_or("");
    table
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            line.trim().trim_matches('|').split(" | ").map(|c| c.trim().to_string()).collect()
        })
        .collect()
}

fn ticked(cell: &str) -> Vec<String> {
    cell.split('`').skip(1).step_by(2).map(str::to_string).collect()
}

fn key(cells: &[String]) -> String {
    cells.first().and_then(|cell| ticked(cell).into_iter().next()).unwrap_or_default()
}

/// The signature text of the function declared at `lines[at]`: up to the
/// opening brace or the semicolon of a trait declaration.
fn signature(lines: &[&str], at: usize) -> String {
    let mut text = String::new();
    for line in &lines[at..] {
        let code = line.split("//").next().unwrap_or("");
        if let Some((head, _)) = code.split_once('{') {
            text.push_str(head);
            break;
        }
        text.push_str(code);
        if code.trim_end().ends_with(';') {
            break;
        }
        text.push(' ');
    }
    text
}

fn return_type(signature: &str) -> String {
    signature.rsplit_once("->").map_or(String::new(), |(_, ty)| ty.trim().to_string())
}

/// Public functions of a file, with their return types.
pub(crate) fn public_fns(text: &str) -> BTreeMap<String, String> {
    let lines = production_lines(text);
    let mut out = BTreeMap::new();
    for (at, line) in lines.iter().enumerate() {
        let code = line.trim_start();
        if !(code.starts_with("pub fn ") || code.starts_with("pub async fn ")) {
            continue;
        }
        if let Some(name) = enclosing_fn(code) {
            out.insert(name, return_type(&signature(&lines, at)));
        }
    }
    out
}

/// Methods declared in `trait name`, with their return types.
pub(crate) fn trait_fns(text: &str, name: &str) -> BTreeMap<String, String> {
    let lines = production_lines(text);
    let mut out = BTreeMap::new();
    let Some(start) = lines.iter().position(|line| line.contains(&format!("trait {name}"))) else {
        return out;
    };
    let mut depth = 0i64;
    for (at, line) in lines.iter().enumerate().skip(start) {
        let code = line.split("//").next().unwrap_or("");
        if at > start && depth == 1 {
            if let Some(name) = enclosing_fn(code.trim_start()) {
                out.insert(name, return_type(&signature(&lines, at)));
            }
        }
        depth += code.matches('{').count() as i64;
        depth -= code.matches('}').count() as i64;
        if at > start && depth <= 0 {
            break;
        }
    }
    out
}

/// Client entries found in the sources: `path::name` and return type.
fn entries() -> BTreeMap<String, String> {
    let root = workspace_root();
    let mut out = BTreeMap::new();
    for file in ENTRY_FILES {
        let text = fs::read_to_string(root.join(file)).unwrap_or_default();
        for (name, ty) in public_fns(&text) {
            out.insert(format!("{file}::{name}"), ty);
        }
    }
    let (file, name) = ENTRY_TRAIT;
    let text = fs::read_to_string(root.join(file)).unwrap_or_default();
    for (method, ty) in trait_fns(&text, name) {
        out.insert(format!("{file}::{method}"), ty);
    }
    out
}

/// Production functions that call `accept_unproven`, as `path::function`.
pub(crate) fn unproven_acceptors(files: &[(String, String)]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (relative, text) in files {
        let mut current: Option<String> = None;
        for line in production_lines(text) {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if let Some(name) = enclosing_fn(code) {
                current = Some(name);
                if code.contains("fn accept_unproven(") {
                    continue;
                }
            }
            if code.contains("accept_unproven") {
                let function = current.clone().unwrap_or_else(|| "<module>".to_string());
                found.insert(format!("{relative}::{function}"));
            }
        }
    }
    found
}

fn rtosctl_sources() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root.join("rtosctl"), &root, &mut files);
    files
        .into_iter()
        .map(|(relative, path)| (relative, fs::read_to_string(path).unwrap_or_default()))
        .collect()
}

fn all_test_names() -> BTreeSet<String> {
    let root = workspace_root();
    let mut names = BTreeSet::new();
    let mut stack = vec![root.join("rtosctl"), root.join("rtos")];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name.starts_with('.') || name == "target" {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if name.ends_with(".rs") {
                let text = fs::read_to_string(&path).unwrap_or_default();
                for line in text.lines() {
                    if let Some(name) = enclosing_fn(line.trim_start()) {
                        names.insert(name);
                    }
                }
            }
        }
    }
    names
}

#[test]
fn every_client_entry_has_a_level_row_and_carries_its_level() {
    let found = entries();
    assert!(found.len() >= 30, "the scan found too few client entries: {found:?}");
    let mut rows = BTreeMap::new();
    for cells in section(LEDGER, "## Client entries") {
        assert_eq!(cells.len(), 4, "a client entry row has four cells: {cells:?}");
        assert!(cells.iter().all(|cell| !cell.is_empty()), "empty cell: {cells:?}");
        assert!(rows.insert(key(&cells), cells.clone()).is_none(), "duplicated row {cells:?}");
    }
    let names: BTreeSet<_> = found.keys().cloned().collect();
    let listed: BTreeSet<_> = rows.keys().cloned().collect();
    let unlisted: Vec<_> = names.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&names).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "docs/authentication-levels.md client entries are out of date\n  unlisted: \
         {unlisted:#?}\n  rows without an entry: {stale:#?}"
    );
    let tests = all_test_names();
    for (entry, cells) in &rows {
        let level = cells[1].trim_matches('`');
        let ty = &found[entry];
        let carries = ty.contains("Leveled<") || ty.contains("LiteAnswer<");
        if level == NOT_CHAIN_DATA {
            assert!(!carries, "{entry} is listed as not chain data but returns {ty}");
        } else {
            assert!(LEVELS.contains(&level), "{entry} names an unknown level {level}");
            assert!(carries, "{entry} returns chain data without a level: {ty}");
        }
        for test in ticked(&cells[3]) {
            assert!(tests.contains(&test), "{entry} names a missing test {test}");
        }
    }
}

#[test]
fn every_unproven_acceptance_states_its_trust_choice() {
    let found = unproven_acceptors(&rtosctl_sources());
    assert!(found.len() >= 10, "the scan found too few acceptors: {found:?}");
    let mut rows = BTreeSet::new();
    for cells in section(LEDGER, "## Trust choices") {
        assert_eq!(cells.len(), 3, "a trust choice row has three cells: {cells:?}");
        assert!(cells.iter().all(|cell| !cell.is_empty()), "empty cell: {cells:?}");
        let level = cells[1].trim_matches('`');
        assert!(LEVELS.contains(&level), "{cells:?} names an unknown level");
        assert!(rows.insert(key(&cells)), "duplicated row {cells:?}");
    }
    let unlisted: Vec<_> = found.difference(&rows).collect();
    let stale: Vec<_> = rows.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "docs/authentication-levels.md trust choices are out of date\n  unlisted: \
         {unlisted:#?}\n  rows without a call: {stale:#?}"
    );
}

#[test]
fn every_node_query_entry_has_a_level_row() {
    let capability_queries: BTreeSet<_> =
        section(CAPABILITIES, "## Query entries").iter().map(|cells| key(cells)).collect();
    assert!(capability_queries.len() >= 2, "{capability_queries:?}");
    let rows = section(LEDGER, "## Node answers");
    let listed: BTreeSet<_> = rows.iter().map(|cells| key(cells)).collect();
    let missing: Vec<_> = capability_queries.difference(&listed).collect();
    assert!(missing.is_empty(), "node query entries without a level row: {missing:#?}");
    let root = workspace_root();
    let tests = all_test_names();
    for cells in &rows {
        assert_eq!(cells.len(), 4, "a node answer row has four cells: {cells:?}");
        let entry = key(cells);
        let (file, function) = entry.split_once("::").unwrap_or_default();
        let text = fs::read_to_string(root.join(file)).unwrap_or_default();
        assert!(
            production_lines(&text)
                .iter()
                .any(|line| enclosing_fn(line.trim_start()).as_deref() == Some(function)),
            "{entry} names no function"
        );
        for level in ticked(&cells[1]) {
            assert!(LEVELS.contains(&level.as_str()), "{entry} names an unknown level {level}");
        }
        for test in ticked(&cells[3]) {
            assert!(tests.contains(&test), "{entry} names a missing test {test}");
        }
    }
}

/// Red controls: the scanners see a new entry, a typed trait method and an
/// acceptance, and skip test items.
#[test]
fn level_ledger_scanners_find_new_entries_and_acceptances() {
    let text = "impl C {\n    pub async fn fresh(&self) -> anyhow::Result<Account> {\n    }\n\
                    pub async fn typed(\n        &self,\n    ) -> anyhow::Result<Leveled<Cell>> {\n    }\n}\n\
                #[cfg(test)]\nmod tests {\n    pub fn hidden() -> u8 { 1 }\n}\n";
    let fns = public_fns(text);
    assert_eq!(fns.len(), 2, "{fns:?}");
    assert_eq!(fns["fresh"], "anyhow::Result<Account>");
    assert_eq!(fns["typed"], "anyhow::Result<Leveled<Cell>>");
    let api =
        "pub trait Api: Send {\n    async fn read(&mut self) -> anyhow::Result<Leveled<u8>>;\n\
                   async fn sign(\n        &mut self,\n    ) -> anyhow::Result<Vec<u8>>;\n}\n\
               pub trait Other {\n    async fn outside(&self) -> u8;\n}\n";
    let methods = trait_fns(api, "Api");
    assert_eq!(methods.len(), 2, "{methods:?}");
    assert_eq!(methods["sign"], "anyhow::Result<Vec<u8>>;");
    let caller = "fn shown() {\n    let v = client.read().await?.accept_unproven();\n}\n\
                  fn proven() {\n    let v = client.read().await?.require_proof()?;\n}\n\
                  #[cfg(test)]\nmod tests {\n    fn t() { x.accept_unproven(); }\n}\n";
    let found = unproven_acceptors(&[("a.rs".to_string(), caller.to_string())]);
    assert_eq!(found.into_iter().collect::<Vec<_>>(), vec!["a.rs::shown".to_string()]);
}
