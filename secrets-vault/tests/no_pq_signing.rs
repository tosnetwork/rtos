/*
 * Copyright (C) 2026 RTOS contributors.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! The vault holds no post-quantum algorithm and so can sign nothing PQ.
//!
//! Wallet PQ signing is provided by the wallet tooling outside RTOS. The
//! vault's algorithms are exactly `None`, `Aes256Gcm` and `Ed25519`; the enum
//! is `#[non_exhaustive]`, so its source is read as well as its runtime list,
//! and no PQ algorithm name parses or deserializes.

use secrets_vault::types::algorithm::Algorithm;
use std::path::Path;

const EXPECTED: &[&str] = &["None", "Aes256Gcm", "Ed25519"];

const PQ_NAMES: &[&str] = &[
    "ml-dsa-44",
    "mldsa44",
    "MlDsa44",
    "ml-dsa-65",
    "ml-dsa-87",
    "falcon512",
    "falcon-512",
    "Falcon512",
    "slh-dsa-sha2-128s",
    "slhdsa128s",
    "SlhDsa128s",
    "dilithium2",
    "sphincs+",
    "lms",
    "hss",
];

const PQ_MARKERS: &[&str] = &["dsa", "falcon", "dilithium", "sphincs", "lms", "hss", "pq"];

/// The variant names written in the `Algorithm` enum body.
fn enum_variants(source: &str) -> Vec<String> {
    let Some(start) = source.find("pub enum Algorithm {") else { return Vec::new() };
    let body = &source[start + "pub enum Algorithm {".len()..];
    let body = body.split('}').next().unwrap_or("");
    body.lines()
        .map(|line| line.split("//").next().unwrap_or("").trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.trim_end_matches(',').to_string())
        .collect()
}

fn pq_variants(variants: &[String]) -> Vec<String> {
    variants
        .iter()
        .filter(|variant| {
            let lower = variant.to_ascii_lowercase();
            PQ_MARKERS.iter().any(|marker| lower.contains(marker))
        })
        .cloned()
        .collect()
}

fn algorithm_source() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/types/algorithm.rs");
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn vault_algorithms_are_exactly_the_classical_three() {
    let supported: Vec<&str> = Algorithm::all_supported().iter().map(Algorithm::as_str).collect();
    assert_eq!(supported, EXPECTED);
    let variants = enum_variants(&algorithm_source());
    assert_eq!(variants, EXPECTED, "Algorithm enum variants changed");
    assert!(pq_variants(&variants).is_empty());
    let signers: Vec<&str> = Algorithm::all_supported()
        .iter()
        .filter(|algorithm| algorithm.can_sign())
        .map(Algorithm::as_str)
        .collect();
    assert_eq!(signers, ["Ed25519"], "the vault signs with Ed25519 only");
}

#[test]
fn pq_algorithm_names_are_refused() {
    for name in PQ_NAMES {
        assert!(name.parse::<Algorithm>().is_err(), "{name} parsed as a vault algorithm");
        let json = format!("\"{name}\"");
        assert!(
            serde_json::from_str::<Algorithm>(&json).is_err(),
            "{name} deserialized as a vault algorithm"
        );
    }
}

#[test]
fn vault_does_not_link_pq_crypto() {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    for crate_name in ["rtos_pq_crypto", "pq-crypto", "pq-consensus", "pqcrypto", "oqs"] {
        assert!(!manifest.contains(crate_name), "secrets-vault depends on {crate_name}");
    }
}

/// Red control: a PQ variant added to the enum source is caught.
#[test]
fn variant_scan_catches_a_pq_algorithm() {
    let mutated =
        algorithm_source().replacen("    Ed25519,\n}", "    Ed25519,\n    MlDsa44,\n}", 1);
    assert_ne!(mutated, algorithm_source(), "mutation point not found");
    let variants = enum_variants(&mutated);
    assert_ne!(variants, EXPECTED);
    assert_eq!(pq_variants(&variants), ["MlDsa44"]);
}
