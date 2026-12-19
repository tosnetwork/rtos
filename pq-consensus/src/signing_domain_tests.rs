// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Pinned signing-domain vectors of the native reference node.
//!
//! `testdata/signing-domains.json` was produced by the reference node's own
//! code: its Simplex `dataToSign` and elector/configuration preimage
//! serializers, its seed-derived consensus keys for all three suites, and
//! randomized signatures of its custody signer under each of the three frozen
//! consensus contexts (Simplex, validator election, validator configuration
//! vote). The `rust_signatures` are randomized signatures this crate made over
//! the same preimages; the reference verifier accepted each under its own
//! context only (`reference_verdicts_on_rust_signatures`).
//!
//! Randomized signatures are never compared byte for byte: each is checked by
//! verification under its key, preimage and context.
use super::*;
use rtos_block::{MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID};
use rtos_pq_crypto::{elector, VerifyError};
use serde_json::Value;

const FIXTURE: &str = include_str!("testdata/signing-domains.json");
const ADMIN_CONTEXT: &[u8] = b"TOS-CONFIG-ADMIN-v1";
const DOMAINS: [(&str, &[u8]); 3] = [
    ("simplex", SIMPLEX_CONTEXT),
    ("election", ELECTION_CONTEXT),
    ("config_vote", CONFIG_VOTE_CONTEXT),
];

type Verify = fn(&[u8], &[u8], &[u8], &[u8]) -> Result<bool, VerifyError>;

fn fixture() -> Value {
    serde_json::from_str(FIXTURE).unwrap()
}
fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}
fn array32(value: &Value) -> [u8; 32] {
    bytes(value).try_into().unwrap()
}
fn verifier(algorithm: u16) -> Verify {
    match algorithm {
        MLDSA44_ALGORITHM_ID => rtos_pq_crypto::verify,
        MLDSA65_ALGORITHM_ID => rtos_pq_crypto::mldsa65::verify,
        MLDSA87_ALGORITHM_ID => rtos_pq_crypto::mldsa87::verify,
        other => panic!("unexpected suite {other}"),
    }
}
fn context_of(domain: &str) -> &'static [u8] {
    DOMAINS.iter().find(|(name, _)| *name == domain).unwrap().1
}
fn sign(store: &ConsensusKeyStore, domain: &str, message: &[u8]) -> ConsensusSignature {
    match domain {
        "simplex" => store.sign_consensus(message),
        "election" => store.sign_election(message),
        "config_vote" => store.sign_config_vote(message),
        other => panic!("unexpected domain {other}"),
    }
    .unwrap()
}

/// The election and configuration preimages this crate's callers sign, built
/// from the fixture's structured inputs.
fn rebuilt_preimage(inputs: &Value, name: &str) -> Option<Vec<u8>> {
    let global_id = inputs["global_id"].as_i64().unwrap() as i32;
    let u32_of = |field: &str| inputs[field].as_u64().unwrap() as u32;
    let index = inputs["index"].as_u64().unwrap() as u16;
    match name {
        "election_stake" => Some(elector::stake_preimage(
            global_id,
            u32_of("stake_at"),
            u32_of("max_factor"),
            &array32(&inputs["source"]),
            &array32(&inputs["adnl"]),
        )),
        "election_complaint" => Some(elector::complaint_vote_preimage(
            global_id,
            &array32(&inputs["validator_set"]),
            &array32(&inputs["validator"]),
            index,
            u32_of("election_id"),
            &array32(&inputs["complaint"]),
        )),
        "config_vote" => Some(elector::config_vote_preimage(
            global_id,
            &array32(&inputs["validator_set"]),
            &array32(&inputs["validator"]),
            index,
            &array32(&inputs["proposal"]),
        )),
        _ => None,
    }
}

/// A signature verifies under its own key, preimage and context, and under no
/// other consensus, administrative, wallet or empty context, nor over a
/// changed preimage or with a changed signature.
fn assert_bound_to_its_domain(
    verify: Verify,
    public_key: &[u8],
    preimage: &[u8],
    domain: &str,
    signature: &[u8],
    what: &str,
) {
    let own = context_of(domain);
    assert_eq!(verify(preimage, own, signature, public_key), Ok(true), "{what}");
    for other in DOMAINS.iter().map(|(_, context)| *context).chain([
        ADMIN_CONTEXT,
        b"tos.pq.wallet.v1".as_slice(),
        b"".as_slice(),
    ]) {
        if other != own {
            assert_eq!(verify(preimage, other, signature, public_key), Ok(false), "{what}");
        }
    }
    let mut changed = preimage.to_vec();
    changed[0] ^= 1;
    assert_eq!(verify(&changed, own, signature, public_key), Ok(false), "{what}: preimage");
    let mut forged = signature.to_vec();
    forged[9] ^= 1;
    assert_eq!(verify(preimage, own, &forged, public_key), Ok(false), "{what}: signature");
}

#[test]
fn reference_contexts_keys_and_domain_preimages_are_pinned() {
    let data = fixture();
    for (domain, context) in DOMAINS {
        assert_eq!(bytes(&data["contexts"][domain]), context, "{domain}");
    }
    // Three distinct domains, none a prefix of another.
    for (i, (_, a)) in DOMAINS.iter().enumerate() {
        for (_, b) in &DOMAINS[i + 1..] {
            assert!(!a.starts_with(b) && !b.starts_with(a));
        }
    }
    let inputs = &data["inputs"];
    let cases = data["cases"].as_array().unwrap();
    let mut per_domain = std::collections::BTreeMap::<&str, usize>::new();
    let mut rebuilt = 0;
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let domain = case["domain"].as_str().unwrap();
        *per_domain.entry(domain).or_default() += 1;
        if let Some(preimage) = rebuilt_preimage(inputs, name) {
            assert_eq!(preimage, bytes(&case["preimage"]), "{name}");
            rebuilt += 1;
        }
    }
    assert_eq!(rebuilt, 3, "stake, complaint and configuration vote preimages");
    assert_eq!(
        per_domain,
        [("config_vote", 1), ("election", 2), ("simplex", 4)].into_iter().collect(),
        "four Simplex, two election and one configuration-vote preimage"
    );
    let suites = data["suites"].as_array().unwrap();
    let algorithms: Vec<u16> =
        suites.iter().map(|suite| suite["algorithm"].as_u64().unwrap() as u16).collect();
    assert_eq!(algorithms, [MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID]);
    for suite in suites {
        let algorithm = suite["algorithm"].as_u64().unwrap() as u16;
        let seed = [suite["seed_byte"].as_u64().unwrap() as u8; SEED_BYTES];
        let store = ConsensusKeyStore::from_seed_for_suite(algorithm, &seed, 0).unwrap();
        assert_eq!(store.consensus_key().algorithm_id, algorithm);
        assert_eq!(store.consensus_key().public_key, bytes(&suite["public_key"]), "{algorithm}");
        assert_eq!(store.consensus_key().key_id.as_array(), &array32(&suite["key_id"]));
    }
}

/// Reference signatures verify here, signatures made here verified at the
/// reference, and each signature is bound to its one domain, in all suites.
#[test]
fn randomized_signatures_cross_verify_with_the_reference_in_each_domain() {
    let data = fixture();
    let cases = data["cases"].as_array().unwrap();
    let mut checked = 0;
    for suite in data["suites"].as_array().unwrap() {
        let algorithm = suite["algorithm"].as_u64().unwrap() as u16;
        let verify = verifier(algorithm);
        let public_key = bytes(&suite["public_key"]);
        let seed = [suite["seed_byte"].as_u64().unwrap() as u8; SEED_BYTES];
        let store = ConsensusKeyStore::from_seed_for_suite(algorithm, &seed, 0).unwrap();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let domain = case["domain"].as_str().unwrap();
            let preimage = bytes(&case["preimage"]);
            let reference = bytes(&suite["reference_signatures"][name]);
            let ours = bytes(&suite["rust_signatures"][name]);
            assert_ne!(reference, ours);
            for (origin, signature) in [("reference", &reference), ("rust", &ours)] {
                assert_eq!(
                    signature.len(),
                    rtos_block::consensus_signature_bytes(algorithm).unwrap()
                );
                assert_bound_to_its_domain(
                    verify,
                    &public_key,
                    &preimage,
                    domain,
                    signature,
                    &format!("{origin} {algorithm} {name}"),
                );
                checked += 1;
            }
            // A fresh randomized signature by the production signer verifies
            // the same way; it is never required to equal an earlier one.
            let fresh = sign(&store, domain, &preimage);
            assert_eq!(fresh.algorithm_id, algorithm);
            assert_bound_to_its_domain(
                verify,
                &public_key,
                &preimage,
                domain,
                &fresh.bytes,
                &format!("fresh {algorithm} {name}"),
            );
        }
    }
    assert_eq!(checked, 3 * 7 * 2);
    // The reference verifier saw every pinned Rust signature valid under its
    // own context only and invalid over a changed preimage.
    let verdicts = data["reference_verdicts_on_rust_signatures"].as_array().unwrap();
    assert_eq!(verdicts.len(), 3 * 7);
    for line in verdicts {
        let line = line.as_str().unwrap();
        let fields: Vec<&str> = line.split('\t').collect();
        let name = fields[0].split(':').nth(1).unwrap();
        let domain =
            cases.iter().find(|case| case["name"] == name).unwrap()["domain"].as_str().unwrap();
        for (other, _) in DOMAINS {
            let expected = if other == domain { "V" } else { "I" };
            assert!(fields.contains(&format!("{other}={expected}").as_str()), "{line}");
        }
        assert_eq!(fields.last(), Some(&"tampered=III"), "{line}");
    }
}

/// Live check against the native reference verifier: fresh randomized
/// signatures made here, in every suite and domain, are handed to the
/// reference probe named by `RTOS_NATIVE_SIGNING_PROBE`, which must accept each
/// under its own context only. Needs the probe, so it is not run by default.
#[test]
#[ignore = "needs the native reference probe named by RTOS_NATIVE_SIGNING_PROBE"]
fn fresh_signatures_verify_at_the_native_reference() {
    let probe = std::env::var("RTOS_NATIVE_SIGNING_PROBE").expect("RTOS_NATIVE_SIGNING_PROBE");
    let data = fixture();
    let cases = data["cases"].as_array().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let rows_path = directory.path().join("rust-signatures.tsv");
    let mut rows = String::new();
    let mut expected = Vec::new();
    for suite in data["suites"].as_array().unwrap() {
        let algorithm = suite["algorithm"].as_u64().unwrap() as u16;
        let seed = [suite["seed_byte"].as_u64().unwrap() as u8; SEED_BYTES];
        let store = ConsensusKeyStore::from_seed_for_suite(algorithm, &seed, 0).unwrap();
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let domain = case["domain"].as_str().unwrap();
            let preimage = bytes(&case["preimage"]);
            let signature = sign(&store, domain, &preimage);
            rows.push_str(&format!(
                "{algorithm}:{name}\t{algorithm}\t{}\t{}\t{}\n",
                hex::encode(&store.consensus_key().public_key),
                hex::encode(&preimage),
                hex::encode(&signature.bytes)
            ));
            let verdicts: Vec<String> = DOMAINS
                .iter()
                .map(|(other, _)| format!("{other}={}", if *other == domain { "V" } else { "I" }))
                .collect();
            expected.push(format!("{algorithm}:{name}\t{}\ttampered=III", verdicts.join("\t")));
        }
    }
    std::fs::write(&rows_path, rows).unwrap();
    let output = std::process::Command::new(&probe).arg("verify").arg(&rows_path).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let actual: Vec<String> =
        String::from_utf8(output.stdout).unwrap().lines().map(str::to_owned).collect();
    if let Ok(path) = std::env::var("RTOS_NATIVE_SIGNING_ROWS_OUT") {
        std::fs::copy(&rows_path, &path).unwrap();
    }
    eprintln!("NATIVE_REFERENCE_VERDICTS\n{}", actual.join("\n"));
    assert_eq!(actual, expected);
}
