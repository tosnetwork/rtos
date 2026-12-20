// Copyright 2026 RTOS contributors. SPDX-License-Identifier: LGPL-2.0-or-later
//! RTOS ships no post-quantum signing: this crate verifies and nothing more.
//!
//! Wallet PQ signing belongs to the wallet tooling outside this repository;
//! consensus signing goes through the custody signer. This test fails if a
//! signing or key generation capability enters an RTOS artifact:
//!
//! - every native archive the build script produced exports only verifier
//!   symbols, read from the archive symbol index itself;
//! - each ML-DSA backend configuration keeps the key pair, signing and
//!   randomized APIs compiled out;
//! - the crate's Rust surface declares no signing or key generation function;
//! - no PQ signing crate is a dependency anywhere in the workspace lock file.

use std::{fs, path::Path};

/// Substrings that mark a signing or key generation symbol or function.
const SIGNING_MARKERS: &[&str] =
    &["sign", "keypair", "key_pair", "keygen", "privkey", "secret_key", "secretkey"];

/// Packages that provide PQ signing.
const SIGNING_PACKAGES: &[&str] = &[
    "pqcrypto",
    "oqs",
    "liboqs",
    "ml-dsa",
    "slh-dsa",
    "fips204",
    "fips205",
    "pqc_dilithium",
    "crystals-dilithium",
    "dilithium",
    "falcon",
    "sphincs",
    "lms-signature",
    "hbs-lms",
];

/// Macros that compile the ML-DSA backend down to verification.
const MLDSA_VERIFY_ONLY: &[&str] =
    &["MLD_CONFIG_NO_KEYPAIR_API", "MLD_CONFIG_NO_SIGN_API", "MLD_CONFIG_NO_RANDOMIZED_API"];

fn manifest_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn signing_marker(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    SIGNING_MARKERS.iter().copied().find(|marker| lower.contains(marker))
}

fn be_u32(bytes: &[u8], at: usize) -> Option<usize> {
    let raw: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    usize::try_from(u32::from_be_bytes(raw)).ok()
}

fn be_u64(bytes: &[u8], at: usize) -> Option<usize> {
    let raw: [u8; 8] = bytes.get(at..at.checked_add(8)?)?.try_into().ok()?;
    usize::try_from(u64::from_be_bytes(raw)).ok()
}

/// The defined global symbols an `ar` archive's symbol index lists.
fn archive_symbols(archive: &[u8]) -> Result<Vec<String>, String> {
    const MAGIC: &[u8] = b"!<arch>\n";
    const HEADER: usize = 60;
    if !archive.starts_with(MAGIC) {
        return Err("not an ar archive".into());
    }
    let header = archive.get(MAGIC.len()..MAGIC.len() + HEADER).ok_or("truncated header")?;
    let name = std::str::from_utf8(&header[..16]).map_err(|_| "bad member name")?.trim_end();
    let size: usize = std::str::from_utf8(&header[48..58])
        .map_err(|_| "bad member size")?
        .trim()
        .parse()
        .map_err(|_| "bad member size")?;
    let start = MAGIC.len() + HEADER;
    let index = archive
        .get(start..start.checked_add(size).ok_or("size overflow")?)
        .ok_or("truncated symbol index")?;
    let (count, width) = match name {
        "/" => (be_u32(index, 0).ok_or("bad symbol count")?, 4usize),
        "/SYM64/" => (be_u64(index, 0).ok_or("bad symbol count")?, 8usize),
        other => return Err(format!("archive has no symbol index (first member {other:?})")),
    };
    let names_at = count
        .checked_add(1)
        .and_then(|entries| entries.checked_mul(width))
        .ok_or("symbol count overflow")?;
    let names = index.get(names_at..).ok_or("truncated symbol names")?;
    let symbols: Vec<String> = names
        .split(|byte| *byte == 0)
        .take(count)
        .map(|raw| String::from_utf8_lossy(raw).into_owned())
        .collect();
    if symbols.len() != count {
        return Err(format!("symbol index lists {count} symbols but holds {}", symbols.len()));
    }
    Ok(symbols)
}

fn native_archives() -> Vec<(String, Vec<String>)> {
    let out_dir = Path::new(env!("OUT_DIR"));
    let mut archives: Vec<(String, Vec<String>)> = fs::read_dir(out_dir)
        .unwrap_or_else(|err| panic!("cannot list {}: {err}", out_dir.display()))
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "a"))
        .map(|path| {
            let bytes = fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            let symbols =
                archive_symbols(&bytes).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
            (
                path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                symbols,
            )
        })
        .collect();
    archives.sort();
    archives
}

fn signing_symbols(archives: &[(String, Vec<String>)]) -> Vec<String> {
    archives
        .iter()
        .flat_map(|(archive, symbols)| {
            symbols.iter().filter_map(move |symbol| {
                signing_marker(symbol).map(|marker| format!("{archive}: {symbol} ({marker})"))
            })
        })
        .collect()
}

#[test]
fn native_archives_export_only_verifiers() {
    let archives = native_archives();
    let names: Vec<&str> = archives.iter().map(|(name, _)| name.as_str()).collect();
    for expected in [
        "librtos_mldsa44_verify.a",
        "librtos_mldsa65_verify.a",
        "librtos_mldsa87_verify.a",
        "librtos_falcon512_verify.a",
        "librtos_slhdsa128s_verify.a",
    ] {
        assert!(names.contains(&expected), "build produced no {expected}: {names:?}");
    }
    for (archive, symbols) in &archives {
        assert!(!symbols.is_empty(), "{archive}: empty symbol index");
        let verifies = symbols.iter().any(|symbol| symbol.contains("verify"));
        let support = archive.contains("sha256");
        assert!(verifies || support, "{archive}: neither a verifier nor a hash backend");
    }
    let found = signing_symbols(&archives);
    assert!(found.is_empty(), "signing capability linked into RTOS:\n{}", found.join("\n"));
}

#[test]
fn mldsa_backends_compile_out_signing() {
    for parameter_set in [44, 65, 87] {
        let path = manifest_dir().join(format!("native/mldsa{parameter_set}-config.h"));
        let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{path:?}: {err}"));
        for name in MLDSA_VERIFY_ONLY {
            let defined = text
                .lines()
                .any(|line| line.split_whitespace().collect::<Vec<_>>() == ["#define", name]);
            assert!(defined, "mldsa{parameter_set}-config.h does not define {name}");
        }
    }
}

/// Function names declared in Rust source, `extern` blocks included.
fn declared_functions(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .filter_map(|line| {
            let at = line.find("fn ")?;
            if at > 0 && line.as_bytes()[at - 1].is_ascii_alphanumeric() {
                return None;
            }
            let name: String = line[at + 3..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

#[test]
fn rust_surface_declares_no_signing() {
    let src = manifest_dir().join("src");
    let mut checked = 0usize;
    let mut found = Vec::new();
    for entry in fs::read_dir(&src).unwrap().flatten() {
        let path = entry.path();
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if !name.ends_with(".rs") || name == "tests.rs" {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        for function in declared_functions(&text) {
            checked = checked.saturating_add(1);
            if let Some(marker) = signing_marker(&function) {
                found.push(format!("src/{name}: fn {function} ({marker})"));
            }
        }
    }
    assert!(checked > 10, "found only {checked} functions in src");
    assert!(found.is_empty(), "signing function in pq-crypto:\n{}", found.join("\n"));
}

#[test]
fn workspace_has_no_pq_signing_dependency() {
    let lock = manifest_dir().join("../Cargo.lock");
    let text = fs::read_to_string(&lock).unwrap();
    let packages: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .filter_map(|rest| rest.strip_suffix('"'))
        .collect();
    assert!(packages.len() > 100, "lock file lists only {} packages", packages.len());
    assert!(packages.contains(&"rtos_pq_crypto"));
    let found: Vec<&str> = packages
        .iter()
        .copied()
        .filter(|package| {
            SIGNING_PACKAGES.iter().any(|prefix| {
                package == prefix
                    || package.starts_with(&format!("{prefix}-"))
                    || package.starts_with(&format!("{prefix}_"))
            })
        })
        .collect();
    assert!(found.is_empty(), "PQ signing crates in the workspace: {found:?}");

    let manifest = fs::read_to_string(manifest_dir().join("Cargo.toml")).unwrap();
    let dependencies: Vec<&str> = manifest
        .split("[dependencies]")
        .nth(1)
        .unwrap_or("")
        .split("\n[")
        .next()
        .unwrap_or("")
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name.trim()))
        .collect();
    assert_eq!(dependencies, ["sha2"], "pq-crypto runtime dependencies changed");
}

/// Red control: the symbol scan catches a signing export.
#[test]
fn symbol_scan_catches_a_signing_export() {
    let mut archives = native_archives();
    let before = signing_symbols(&archives).len();
    let Some((_, symbols)) = archives.iter_mut().find(|(name, _)| name.contains("mldsa44")) else {
        panic!("no ML-DSA-44 archive");
    };
    symbols.push("rtos_mldsa44_native_signature".into());
    symbols.push("rtos_mldsa44_native_keypair".into());
    assert_eq!(signing_symbols(&archives).len(), before.saturating_add(2));
}

/// Red control: the archive reader rejects input it cannot vouch for.
#[test]
fn archive_reader_refuses_unindexed_input() {
    assert!(archive_symbols(b"not an archive").is_err());
    let mut unindexed = b"!<arch>\n".to_vec();
    unindexed.extend_from_slice(
        format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "a.o/", 0, 0, 0, 644, 0).as_bytes(),
    );
    assert!(archive_symbols(&unindexed).is_err());
}
