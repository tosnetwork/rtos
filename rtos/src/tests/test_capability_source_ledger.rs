// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! `docs/capability-sources.md` must match the workspace sources:
//! capability types are built only by their mint functions, typed entries
//! require their capability in the signature, every applied-flag writer and
//! every signing call has a row, and every named test exists.

use crate::merkle_consumer_ledger_tests::{
    enclosing_fn, production_lines, source_files, workspace_root,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

const LEDGER: &str = include_str!("../../../docs/capability-sources.md");

/// Calls that mark a block applied.
const APPLY: &[&str] =
    &[".set_applied(", "store_block_applied(", ".set_block_applied()", "BlockMeta::for_import("];

/// Calls that produce a signature with a node key.
const SIGN: &[&str] = &[
    ".sign_consensus(",
    ".sign_consensus_with(",
    ".sign_config_vote(",
    ".sign_election(",
    ".sign_within_deadline(",
    ".sign_data(",
    ".sign_overlay_certificate(",
    ".sign_overlay_certificate_wire(",
    ".sign_shard_overlay_certificate(",
    ".sign_shard_overlay_certificate_wire(",
    ".sign_local(",
    ".sign_with(",
    "native_sign(",
];

fn ident_before(code: &str, at: usize) -> bool {
    code[..at].chars().last().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn calls(code: &str, pattern: &str) -> bool {
    code.match_indices(pattern)
        .any(|(at, _)| pattern.starts_with('.') || at == 0 || !ident_before(code, at))
}

/// The type an `impl` header line is for, if the line is one.
fn impl_target(code: &str) -> Option<String> {
    let rest = code.strip_prefix("impl")?;
    if !rest.starts_with([' ', '<']) {
        return None;
    }
    let header = rest.split('{').next().unwrap_or(rest);
    let header = header.rsplit(" for ").next().unwrap_or(header);
    let header = header.split(" where").next().unwrap_or(header);
    let mut name = header.trim();
    if let Some(stripped) = name.strip_prefix('<') {
        // Generic parameters of the impl itself.
        let mut depth = 1;
        let mut end = 0;
        for (i, c) in stripped.char_indices() {
            match c {
                '<' => depth += 1,
                '>' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                end = i + 1;
                break;
            }
        }
        name = stripped[end..].trim();
    }
    let name = name.split('<').next().unwrap_or(name);
    let name = name.rsplit("::").next().unwrap_or(name);
    let name: String =
        name.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// Whether a production line builds a value of `ty` with a struct literal.
fn builds(code: &str, ty: &str, current_impl: Option<&str>) -> bool {
    if code.contains("struct ")
        || code.starts_with("impl")
        || code.contains("fn ")
        || code.starts_with(&format!("let {ty} {{"))
        || code.starts_with("let Self {")
    {
        return false;
    }
    let literal = format!("{ty} {{");
    code.match_indices(&literal).any(|(at, _)| !ident_before(code, at))
        || (current_impl == Some(ty)
            && code.match_indices("Self {").any(|(at, _)| !ident_before(code, at)))
}

struct Sources {
    files: Vec<(String, String)>,
}

impl Sources {
    fn load() -> Self {
        let root = workspace_root();
        let mut paths = Vec::new();
        source_files(&root, &root, &mut paths);
        let files = paths
            .into_iter()
            .map(|(relative, path)| (relative, fs::read_to_string(path).unwrap_or_default()))
            .collect();
        Self { files }
    }

    /// `path::function` of every production line that `matches`.
    fn scan(&self, mut matches: impl FnMut(&str, Option<&str>) -> bool) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for (relative, text) in &self.files {
            // Functions by indentation, so that a nested `fn` ends where its
            // closing brace returns to the indentation it was declared at.
            let mut functions: Vec<(String, usize)> = Vec::new();
            let mut current_impl: Option<String> = None;
            for line in production_lines(text) {
                let code = line.trim_start();
                let indent = line.len() - code.len();
                if code.starts_with("//") {
                    continue;
                }
                if !line.starts_with([' ', '\t', '}']) && !line.is_empty() {
                    current_impl = impl_target(code);
                }
                let mut code = code.to_string();
                if let Some(name) = enclosing_fn(&code) {
                    code = code.replacen(&format!("fn {name}("), "fn (", 1);
                    functions.retain(|(_, open)| *open < indent);
                    let opens = code.matches('{').count();
                    let one_line = opens > 0 && opens == code.matches('}').count();
                    if !one_line && !code.trim_end().ends_with(';') {
                        functions.push((name.clone(), indent));
                    }
                    if matches(&code, current_impl.as_deref()) {
                        found.insert(format!("{relative}::{name}"));
                    }
                    continue;
                }
                if matches(&code, current_impl.as_deref()) {
                    let function = functions.last().map_or("<module>", |(name, _)| name.as_str());
                    found.insert(format!("{relative}::{function}"));
                }
                if code == "}" && functions.last().is_some_and(|(_, open)| *open == indent) {
                    functions.pop();
                }
            }
        }
        found
    }

    fn calls_to(&self, patterns: &[&str]) -> BTreeSet<String> {
        self.scan(|code, _| patterns.iter().any(|pattern| calls(code, pattern)))
    }

    fn text(&self, relative: &str) -> &str {
        self.files.iter().find(|(path, _)| path == relative).map_or("", |(_, text)| text)
    }

    /// The signature of `function` in `relative`, from `fn name(` to its body.
    fn signature(&self, relative: &str, function: &str) -> Option<String> {
        let text = self.text(relative);
        let start = text.find(&format!("fn {function}("))?;
        let end = text[start..].find('{').map_or(text.len(), |end| start + end);
        Some(text[start..end].to_string())
    }
}

/// Rows of a ledger section as their backquoted cells.
fn section(heading: &str) -> Vec<Vec<Vec<String>>> {
    let Some((_, rest)) = LEDGER.split_once(heading) else {
        return Vec::new();
    };
    let table = rest.split("\n## ").next().unwrap_or("");
    let mut rows = Vec::new();
    for line in table.lines().filter(|line| line.starts_with("| `")) {
        let cells: Vec<Vec<String>> = line
            .trim()
            .trim_matches('|')
            .split(" | ")
            .map(|cell| cell.split('`').skip(1).step_by(2).map(str::to_string).collect())
            .collect();
        assert!(
            line.trim().trim_matches('|').split(" | ").all(|cell| !cell.trim().is_empty()),
            "ledger row has an empty cell: {line}"
        );
        rows.push(cells);
    }
    rows
}

fn raw_cells(heading: &str, key: &str) -> Vec<String> {
    let table = LEDGER.split_once(heading).map_or("", |(_, rest)| rest);
    table
        .lines()
        .find(|line| line.starts_with(&format!("| `{key}`")))
        .map(|line| line.trim().trim_matches('|').split(" | ").map(str::to_string).collect())
        .unwrap_or_default()
}

fn keyed(heading: &str) -> BTreeMap<String, Vec<Vec<String>>> {
    let mut rows = BTreeMap::new();
    for cells in section(heading) {
        let key = cells.first().and_then(|cell| cell.first()).cloned().unwrap_or_default();
        assert!(rows.insert(key.clone(), cells).is_none(), "ledger row {key} is duplicated");
    }
    rows
}

fn assert_same(name: &str, found: BTreeSet<String>, rows: BTreeSet<String>) {
    let unlisted: Vec<_> = found.difference(&rows).collect();
    let stale: Vec<_> = rows.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "docs/capability-sources.md {name} is out of date\n  unlisted: {unlisted:#?}\n  \
         rows without a use: {stale:#?}"
    );
}

const TYPES: &str = "## Capability types";
const TYPED: &str = "## Typed entries";
const APPLY_ROWS: &str = "## Apply entries";
const SIGN_ROWS: &str = "## Sign entries";
const QUERY_ROWS: &str = "## Query entries";
const NEGATIVE_ROWS: &str = "## Negative tests by substitute";

#[test]
fn capability_types_are_built_only_by_their_mint_functions() {
    let sources = Sources::load();
    let rows = keyed(TYPES);
    assert!(rows.len() >= 15, "the capability table has {} rows", rows.len());
    for (ty, cells) in &rows {
        let mints: BTreeSet<String> =
            cells.get(1).cloned().unwrap_or_default().into_iter().collect();
        assert!(!mints.is_empty(), "{ty} names no mint function");
        let found = sources.scan(|code, current_impl| builds(code, ty, current_impl));
        assert_same(&format!("mint functions of {ty}"), found, mints);
    }
}

#[test]
fn private_capability_fields_cannot_be_set_from_outside() {
    let sources = Sources::load();
    for (ty, _) in keyed(TYPES) {
        let fields = raw_cells(TYPES, &ty).get(3).cloned().unwrap_or_default();
        if fields.trim() != "Private" {
            continue;
        }
        let definition = sources
            .files
            .iter()
            .find_map(|(path, text)| {
                text.lines()
                    .position(|line| {
                        let line = line.trim_start();
                        line.contains(&format!("struct {ty} {{"))
                            || line.contains(&format!("struct {ty}<"))
                    })
                    .map(|at| (path.clone(), text.lines().skip(at + 1).collect::<Vec<_>>()))
            })
            .unwrap_or_else(|| panic!("no definition of {ty}"));
        let public: Vec<_> = definition
            .1
            .iter()
            .take_while(|line| !line.starts_with('}'))
            .filter(|line| line.trim_start().starts_with("pub"))
            .collect();
        assert!(public.is_empty(), "{ty} in {} has public fields: {public:?}", definition.0);
    }
}

#[test]
fn typed_entries_require_their_capability_in_the_signature() {
    let sources = Sources::load();
    let types = keyed(TYPES);
    let rows = keyed(TYPED);
    assert!(rows.len() >= 10, "the typed entry table has {} rows", rows.len());
    for (key, cells) in rows {
        let required = cells.get(2).and_then(|cell| cell.first()).cloned().unwrap_or_default();
        assert!(types.contains_key(&required), "{key} requires an unlisted type {required}");
        let (path, function) = key.split_once("::").unwrap_or((&key, ""));
        let signature = sources
            .signature(path, function)
            .unwrap_or_else(|| panic!("{key} does not exist in the sources"));
        assert!(
            signature.contains(&required),
            "{key} no longer requires {required} in its signature: {signature}"
        );
    }
}

#[test]
fn every_applied_flag_writer_is_in_the_capability_ledger() {
    let found = Sources::load().calls_to(APPLY);
    assert!(found.len() >= 10, "the apply scan found too few writers: {found:?}");
    assert_same("apply entries", found, keyed(APPLY_ROWS).into_keys().collect());
}

#[test]
fn every_signing_call_is_in_the_capability_ledger() {
    let found = Sources::load().calls_to(SIGN);
    assert!(found.len() >= 8, "the sign scan found too few callers: {found:?}");
    assert_same("sign entries", found, keyed(SIGN_ROWS).into_keys().collect());
}

#[test]
fn query_entries_exist_and_every_named_test_exists() {
    let sources = Sources::load();
    for key in keyed(QUERY_ROWS).keys() {
        let (path, function) = key.split_once("::").unwrap_or((key, ""));
        assert!(sources.signature(path, function).is_some(), "{key} does not exist");
    }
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
    let mut everything = String::new();
    all_sources(&workspace_root(), &mut everything);
    let mut missing = Vec::new();
    assert_eq!(keyed(NEGATIVE_ROWS).len(), 3, "each substitute kind needs a row");
    for heading in [TYPES, APPLY_ROWS, SIGN_ROWS, QUERY_ROWS, NEGATIVE_ROWS] {
        for (key, cells) in keyed(heading) {
            let tests = cells.last().cloned().unwrap_or_default();
            if tests.is_empty() {
                missing.push(format!("{key}: no enforcing test"));
            }
            for test in tests {
                if !everything.contains(&format!("fn {test}(")) {
                    missing.push(format!("{key}: {test} does not exist"));
                }
            }
        }
    }
    assert!(missing.is_empty(), "docs/capability-sources.md:\n{}", missing.join("\n"));
}

/// Red control for the scanner: a capability assembled outside its mint
/// function, through a literal or `Self`, is found; definitions,
/// destructuring and return types are not.
#[test]
fn capability_scan_finds_forged_literals() {
    let text = "pub(crate) struct Receipt {\n    value: u8,\n}\n\
                impl Receipt {\n    fn mint() -> Self {\n        Self { value: 1 }\n    }\n\
                \x20   fn get(&self) -> Receipt {\n        let Self { value } = self;\n    }\n}\n\
                fn forge() {\n    let fake = Receipt { value: 2 };\n}\n\
                impl Other {\n    fn new() -> Self {\n        Self { value: 3 }\n    }\n}\n\
                fn outer() {\n    fn helper() {}\n    let built = Receipt { value: 4 };\n}\n";
    let sources = Sources { files: vec![("x.rs".to_string(), text.to_string())] };
    let found = sources.scan(|code, current_impl| builds(code, "Receipt", current_impl));
    assert_eq!(
        found.into_iter().collect::<Vec<_>>(),
        vec!["x.rs::forge", "x.rs::mint", "x.rs::outer"]
    );
    assert_eq!(
        impl_target("impl<T: Send> Trait for crate::a::Receipt<T> {").as_deref(),
        Some("Receipt")
    );
    assert_eq!(impl_target("impl std::fmt::Debug for Receipt {").as_deref(), Some("Receipt"));
    assert_eq!(impl_target("implement()"), None);
}
