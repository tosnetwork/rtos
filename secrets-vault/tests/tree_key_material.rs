/*
 * Copyright (C) 2026 RTOS contributors.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! The source tree carries no real secret and no imported wallet key tooling.
//!
//! `docs/key-material.md` lists every private key literal and every key-bearing
//! fixture in the tree, each with its public origin. This test walks the whole
//! workspace and requires the tree and that list to agree exactly, and refuses
//! private key blocks, stateful LMS signer code and mnemonic seed derivation.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const RECORD: &str = "docs/key-material.md";
const LITERALS_BEGIN: &str = "<!-- key-literals:begin -->";
const LITERALS_END: &str = "<!-- key-literals:end -->";
const FIXTURES_BEGIN: &str = "<!-- key-fixtures:begin -->";
const FIXTURES_END: &str = "<!-- key-fixtures:end -->";

#[derive(Debug, Default, PartialEq, Eq)]
struct Findings {
    /// (kind, literal) pairs: `pvt_key` base64 and `master_key` hex values.
    literals: BTreeSet<(String, String)>,
    /// Files holding hex seeds or private keys in JSON fields.
    fixtures: BTreeSet<String>,
    /// Refused content, as "path: reason".
    refused: Vec<String>,
}

fn workspace_root() -> PathBuf {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().map(Path::to_path_buf).unwrap_or_else(|| manifest.to_path_buf())
}

/// Markers are assembled at run time so this file does not match itself.
fn refused_markers() -> Vec<(String, &'static str)> {
    let join = |parts: &[&str]| parts.concat();
    vec![
        (join(&["PRIVATE", " KEY-----"]), "PEM private key block"),
        (join(&["tos_wallet_lms_fee_", "sign"]), "stateful LMS signer entry point"),
        (join(&["tos_wallet_lms_fee_", "bind_seed"]), "LMS seed binding entry point"),
        (join(&["tos_wallet_lms_", "tree"]), "LMS tree builder entry point"),
        (join(&["hss_generate_", "private_key"]), "HSS private key generation"),
        (join(&["hss_seed_", "derive"]), "HSS seed derivation"),
        (join(&["lm_ots_generate_", "signature"]), "LM-OTS signing"),
        (join(&["TOS default", " seed"]), "mnemonic seed derivation salt"),
        (join(&["TOS seed", " version"]), "mnemonic seed derivation salt"),
        (join(&["TOS fast seed", " version"]), "mnemonic seed derivation salt"),
    ]
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return Vec::new();
    }
    haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(index, window)| (window == needle).then_some(index))
        .collect()
}

fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/' || byte == b'='
}

/// The value written after a key name: skip quotes, escapes, separators and
/// spaces, then take the run of value bytes.
fn value_after(content: &[u8], start: usize, accept: fn(u8) -> bool) -> Option<&[u8]> {
    let rest = content.get(start..)?;
    let skip = rest
        .iter()
        .take(8)
        .take_while(|byte| matches!(byte, b'"' | b'\'' | b'\\' | b':' | b'=' | b' ' | b'\t'))
        .count();
    let value = rest.get(skip..)?;
    let length = value.iter().take_while(|byte| accept(**byte)).count();
    value.get(..length)
}

/// Whether a BIP39-style word list starts here: "abandon", then "ability",
/// then "able", separated only by punctuation or whitespace.
fn word_list_at(content: &[u8], start: usize) -> bool {
    let mut position = start;
    for word in [&b"abandon"[..], b"ability", b"able"] {
        let Some(rest) = content.get(position..) else { return false };
        let skip = rest.iter().take(8).take_while(|byte| !byte.is_ascii_alphabetic()).count();
        let Some(candidate) = rest.get(skip..skip + word.len()) else { return false };
        if candidate != word {
            return false;
        }
        position = position.saturating_add(skip).saturating_add(word.len());
    }
    true
}

fn scan_file(relative: &str, content: &[u8], findings: &mut Findings) {
    for (marker, reason) in refused_markers() {
        if !find_all(content, marker.as_bytes()).is_empty() {
            findings.refused.push(format!("{relative}: {reason}"));
        }
    }
    if find_all(content, b"abandon").into_iter().any(|start| word_list_at(content, start)) {
        findings.refused.push(format!("{relative}: mnemonic word list"));
    }
    // A tagged ML-DSA-65/87 consensus seed file has this exact size and header.
    if content.len() == 40 && content.starts_with(b"TOSPQ\x02") {
        findings.refused.push(format!("{relative}: consensus seed file"));
    }
    for start in find_all(content, b"pvt_key") {
        if let Some(value) = value_after(content, start + b"pvt_key".len(), is_base64) {
            if value.len() == 44 && value.ends_with(b"=") {
                let literal = String::from_utf8_lossy(value).into_owned();
                findings.literals.insert(("pvt_key".to_string(), literal));
            }
        }
    }
    for start in find_all(content, b"master_key=") {
        if let Some(value) =
            value_after(content, start + b"master_key=".len(), |byte| byte.is_ascii_hexdigit())
        {
            if value.len() == 64 {
                let literal = String::from_utf8_lossy(value).into_owned();
                findings.literals.insert(("master_key".to_string(), literal));
            }
        }
    }
    for field in [&b"\"seed\""[..], b"\"private_key\"", b"\"secret_key\"", b"\"secret\""] {
        let hex_value = find_all(content, field).into_iter().any(|start| {
            value_after(content, start + field.len(), |byte| byte.is_ascii_hexdigit())
                .is_some_and(|value| value.len() >= 64)
        });
        if hex_value {
            findings.fixtures.insert(relative.to_string());
        }
    }
}

fn skipped_directory(path: &Path) -> bool {
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
    name == "target" || name == ".git" || path.join("CACHEDIR.TAG").exists()
}

fn scan_tree(root: &Path, skip_file: Option<&Path>) -> Result<Findings, String> {
    let mut findings = Findings::default();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries =
            fs::read_dir(&directory).map_err(|e| format!("{}: {e}", directory.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("{}: {e}", directory.display()))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|e| format!("{}: {e}", path.display()))?;
            if kind.is_dir() {
                if !skipped_directory(&path) {
                    pending.push(path);
                }
                continue;
            }
            if !kind.is_file() || Some(path.as_path()) == skip_file {
                continue;
            }
            let content = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let relative = path
                .strip_prefix(root)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            scan_file(&relative, &content, &mut findings);
        }
    }
    findings.refused.sort();
    Ok(findings)
}

fn section<'a>(record: &'a str, begin: &str, end: &str) -> Result<&'a str, String> {
    let start = record.find(begin).ok_or_else(|| format!("{RECORD} lacks {begin}"))?;
    let rest = &record[start + begin.len()..];
    let stop = rest.find(end).ok_or_else(|| format!("{RECORD} lacks {end}"))?;
    Ok(&rest[..stop])
}

/// Code spans of the table rows in a section, in column order.
fn table_spans(section: &str) -> Vec<Vec<String>> {
    section
        .lines()
        .filter(|line| line.trim_start().starts_with('|'))
        .map(|line| line.split('`').skip(1).step_by(2).map(str::to_string).collect::<Vec<String>>())
        .filter(|spans| !spans.is_empty())
        .collect()
}

fn recorded(record: &str) -> Result<Findings, String> {
    let mut expected = Findings::default();
    for spans in table_spans(section(record, LITERALS_BEGIN, LITERALS_END)?) {
        match spans.as_slice() {
            [kind, literal, ..] => {
                expected.literals.insert((kind.clone(), literal.clone()));
            }
            _ => return Err(format!("{RECORD}: literal row without kind and value: {spans:?}")),
        }
    }
    for spans in table_spans(section(record, FIXTURES_BEGIN, FIXTURES_END)?) {
        if let Some(path) = spans.first() {
            expected.fixtures.insert(path.clone());
        }
    }
    Ok(expected)
}

#[test]
fn tree_key_material_matches_the_record() -> Result<(), String> {
    let root = workspace_root();
    let record = fs::read_to_string(root.join(RECORD)).map_err(|e| format!("{RECORD}: {e}"))?;
    let expected = recorded(&record)?;
    assert!(!expected.literals.is_empty(), "the record lists no key literals");
    let this_file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/tree_key_material.rs");
    let found = scan_tree(&root, Some(&this_file))?;
    assert_eq!(found.refused, Vec::<String>::new(), "refused key material in the tree");
    assert_eq!(found.literals, expected.literals, "key literals differ from {RECORD}");
    assert_eq!(found.fixtures, expected.fixtures, "key-bearing fixtures differ from {RECORD}");
    Ok(())
}

#[test]
fn scanner_detects_each_refused_form() -> Result<(), String> {
    let mut findings = Findings::default();
    let begin = ["-----BEGIN", " PRIVATE", " KEY-----"].concat();
    scan_file("pem", begin.as_bytes(), &mut findings);
    let lms = ["int ", "tos_wallet_lms_fee_", "sign_reserved(void);"].concat();
    scan_file("lms", lms.as_bytes(), &mut findings);
    scan_file("words", b"[\"abandon\", \"ability\", \"able\", \"about\"]", &mut findings);
    scan_file("words-lines", b"abandon\nability\nable\n", &mut findings);
    let salt = ["pbkdf2(entropy, \"TOS default", " seed\")"].concat();
    scan_file("salt", salt.as_bytes(), &mut findings);
    let mut seed = b"TOSPQ\x02\x05\x00".to_vec();
    seed.extend_from_slice(&[7; 32]);
    scan_file("seed", &seed, &mut findings);
    let reasons: Vec<&str> = findings.refused.iter().map(String::as_str).collect();
    assert_eq!(
        reasons,
        [
            "pem: PEM private key block",
            "lms: stateful LMS signer entry point",
            "words: mnemonic word list",
            "words-lines: mnemonic word list",
            "salt: mnemonic seed derivation salt",
            "seed: consensus seed file",
        ]
    );
    // Prose that merely names a word is not a list.
    let mut prose = Findings::default();
    scan_file("prose", b"abandon the ability to be able", &mut prose);
    assert!(prose.refused.is_empty(), "{:?}", prose.refused);
    Ok(())
}

#[test]
fn scanner_collects_literals_and_fixtures() -> Result<(), String> {
    let mut findings = Findings::default();
    let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    scan_file("json", format!("{{\"pvt_key\": \"{key}\"}}").as_bytes(), &mut findings);
    scan_file("rust", format!("let pvt_key = \"{key}\";").as_bytes(), &mut findings);
    scan_file("escaped", format!("\\\"pvt_key\\\":\\\"{key}\\\"").as_bytes(), &mut findings);
    scan_file("template", b"\"pvt_key\": \"${CTL_KEY}\"", &mut findings);
    let master = "0".repeat(64);
    scan_file("url", format!("file:///v.json?master_key={master}").as_bytes(), &mut findings);
    scan_file(
        "fixture",
        format!("{{\"seed\": \"{}\"}}", "ab".repeat(32)).as_bytes(),
        &mut findings,
    );
    scan_file("name", b"{\"secret\": \"wallet0-key\"}", &mut findings);
    let expected: BTreeSet<(String, String)> =
        [("pvt_key".to_string(), key.to_string()), ("master_key".to_string(), master)]
            .into_iter()
            .collect();
    assert_eq!(findings.literals, expected);
    assert_eq!(findings.fixtures, ["fixture".to_string()].into_iter().collect());
    assert!(findings.refused.is_empty());
    Ok(())
}

#[test]
fn record_parser_reads_both_tables() -> Result<(), String> {
    let record = format!(
        "{LITERALS_BEGIN}\n| Kind | Value | Origin |\n|---|---|---|\n| `pvt_key` | `K=` | upstream |\n{LITERALS_END}\n{FIXTURES_BEGIN}\n| `a/b.json` | public KAT |\n{FIXTURES_END}\n"
    );
    let parsed = recorded(&record)?;
    assert_eq!(parsed.literals, [("pvt_key".to_string(), "K=".to_string())].into_iter().collect());
    assert_eq!(parsed.fixtures, ["a/b.json".to_string()].into_iter().collect());
    assert!(recorded("no markers").is_err());
    Ok(())
}
