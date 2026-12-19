// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Every production function that decodes a BOC or decompresses data must
//! have a row in `docs/boc-decode-budgets.md`, and every row there must name
//! such a function. A new decoder therefore cannot land without a recorded
//! input source, byte bound, decoding bound and enforcing test.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const LEDGER: &str = include_str!("../../../docs/boc-decode-budgets.md");

/// Calls that decode a bag of cells or expand compressed bytes.
const DECODERS: &[&str] = &[
    "read_boc(",
    "read_single_root_boc(",
    "read_boc_root(",
    "BocReader::new()",
    "read_boc_file(",
    "read_single_root_boc_file(",
    "construct_from_bytes(",
    "construct_from_base64(",
    "construct_from_file(",
    "lz4_decompress(",
    "lz4::block::decompress(",
    "boc_decompress(",
    "boc_decompress_bounded(",
    "boc_decompress_with_state(",
    "decompress_raw(",
    "decompress_raw_bounded(",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().map(Path::to_path_buf).unwrap_or_default()
}

fn is_test_path(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    relative
        .split('/')
        .any(|part| matches!(part, "tests" | "examples" | "benches" | "target" | "fuzz"))
        || name.starts_with("test_")
        || name.ends_with("_tests.rs")
        || name == "tests.rs"
}

fn source_files(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) {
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
        } else if relative.ends_with(".rs") {
            out.push((relative, path));
        }
    }
}

/// Files a test module pulls in with `#[path = "..."]`: they are test code
/// whatever their name.
fn path_included_by_tests(files: &[(String, PathBuf)]) -> BTreeSet<String> {
    let mut included = BTreeSet::new();
    for (relative, path) in files {
        if !is_test_path(relative) {
            continue;
        }
        let dir = relative.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
        for line in fs::read_to_string(path).unwrap_or_default().lines() {
            let Some(rest) = line.trim().strip_prefix("#[path = \"") else { continue };
            let Some((target, _)) = rest.split_once('"') else { continue };
            included.insert(normalize(&format!("{dir}/{target}")));
        }
    }
    included
}

fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// Production lines of a file: items under `#[cfg(test)]` are dropped.
fn production_lines(text: &str) -> Vec<&str> {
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

fn enclosing_fn(line: &str) -> Option<String> {
    let at = line.find("fn ")?;
    if at > 0 && line.as_bytes()[at - 1].is_ascii_alphanumeric() {
        return None;
    }
    let name: String =
        line[at + 3..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

/// The decoder a line calls, if any; a definition of a decoder is not a call.
fn decoder_call(code: &str) -> bool {
    let defines = DECODERS.iter().any(|decoder| {
        let bare = decoder.trim_end_matches('(').rsplit("::").next().unwrap_or(decoder);
        code.contains(&format!("fn {bare}("))
    });
    !defines && DECODERS.iter().any(|decoder| code.contains(decoder))
}

fn decoders_in(relative: &str, text: &str, found: &mut BTreeSet<String>) {
    let mut current: Option<String> = None;
    for line in production_lines(text) {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        if let Some(name) = enclosing_fn(code) {
            current = Some(name);
        }
        if decoder_call(code) {
            let function = current.clone().unwrap_or_else(|| "<module>".to_string());
            found.insert(format!("{relative}::{function}"));
        }
    }
}

fn production_decoders() -> BTreeSet<String> {
    let root = workspace_root();
    let mut files = Vec::new();
    source_files(&root, &root, &mut files);
    let test_includes = path_included_by_tests(&files);
    let mut found = BTreeSet::new();
    for (relative, path) in files {
        if is_test_path(&relative) || test_includes.contains(&relative) {
            continue;
        }
        decoders_in(&relative, &fs::read_to_string(&path).unwrap_or_default(), &mut found);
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
            "ledger row for {key} must record input, byte bound, decoding bound and test"
        );
        assert!(rows.insert(key.to_string()), "ledger row for {key} is duplicated");
    }
    rows
}

#[test]
fn every_boc_decoder_and_decompressor_is_in_the_budget_ledger() {
    let found = production_decoders();
    let rows = ledger_rows();
    assert!(found.len() > 80, "the source scan found too few decoders: {found:?}");
    let unlisted: Vec<_> = found.difference(&rows).collect();
    let stale: Vec<_> = rows.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "docs/boc-decode-budgets.md is out of date\n  unlisted decoders: {unlisted:#?}\n  \
         rows without a decoder: {stale:#?}"
    );
}

#[test]
fn budget_scan_finds_calls_and_skips_tests_and_definitions() {
    let text = "pub fn read_boc(data: &[u8]) -> R {\n    BocReader::new().read(data)\n}\n\
                fn real() { let _ = read_single_root_boc(&b)?; }\n\
                fn expand() { lz4_decompress(&b, mode)?; }\n\
                #[cfg(test)]\nfn fake() {\n    read_boc(&b);\n}\n\
                #[cfg(test)]\nmod tests {\n    fn inner() { boc_decompress(&b, 1); }\n}\n\
                fn after() {}\n";
    let mut found = BTreeSet::new();
    decoders_in("x/src/a.rs", text, &mut found);
    let expected: BTreeSet<String> =
        ["x/src/a.rs::read_boc", "x/src/a.rs::real", "x/src/a.rs::expand"]
            .into_iter()
            .map(String::from)
            .collect();
    assert_eq!(found, expected);
    assert!(is_test_path("block/fuzz/fuzz_targets/fuzz_boc_read.rs"));
    assert!(is_test_path("rtos/src/full_node/finality/inclusion_tests.rs"));
    assert!(!is_test_path("rtos/src/ext_messages.rs"));
    assert_eq!(normalize("rtos/src/a/../b/./c.rs"), "rtos/src/b/c.rs");
}
