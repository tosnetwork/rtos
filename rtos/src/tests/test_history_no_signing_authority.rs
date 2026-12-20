// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Historical eligibility never becomes signing authority.
//!
//! A node signs consensus votes only through a `SessionSigner`, and production
//! builds one only in `admit_validator_group`, from the exact consensus key
//! the session committee records for this node and that the node custodies
//! unexpired. History authorities (key-block walks, verified masterchain
//! proofs and states, retired-session identities, historical broadcast and
//! publication contexts) prove what a past committee was; none of them may
//! reach the signer. This scan pins both halves over every production file
//! of the workspace, and a red control shows it flags a function that would
//! turn a history authority into a signer.
//!
//! The behaviour half is covered by tests that drive real objects: a key in
//! the previous set (Param32) yields only an observer group
//! (`observers_are_selected_by_custody_outside_the_committee`), a retired
//! session runtime opens no signing journal for an observer, and the
//! `rotation_authority_tests` refuse every certificate of a committee outside
//! its own epoch.

use super::merkle_consumer_ledger_tests::{
    enclosing_fn, production_lines, source_files, workspace_root,
};
use std::{collections::BTreeSet, fs};

/// Types and calls that carry authority derived from history.
const HISTORY_AUTHORITY: &[&str] = &[
    "BootstrapAuthority",
    "VerifiedMasterchainProof",
    "VerifiedMasterchainState",
    "AuthenticatedRetiredSession",
    "authenticate_retired_session",
    "historical_pq_broadcast_context",
    "historical_pq_publication_context",
    "governing_authority",
    "retired_history::",
];

/// Calls that create or use a consensus signing capability.
const SIGNING: &[&str] = &[
    "from_custody_match(",
    ".sign_consensus(",
    ".sign_config_vote(",
    "get_matching_store(",
    "pq_signer_for_set(",
    "SigningBinding::production(",
    "Signer::Custody(",
];

/// Files and functions compiled only for tests or the isolated adversary
/// test feature (`#[cfg(any(test, feature = "isolated-consensus-signing"))]`),
/// never into a production node.
const TEST_ONLY: &[(&str, Option<&str>)] = &[
    ("rtos/simplex/src/adversary_test_control.rs", None),
    ("rtos/simplex/src/signing_coordinator.rs", Some("from_test_custody")),
];

/// The only production functions allowed to use each signing primitive:
/// (file, function, primitive).
const SIGNING_OWNERS: &[(&str, &str, &str)] = &[
    ("rtos/src/validator/validator_manager.rs", "admit_validator_group", "from_custody_match("),
    // Configuration votes: signed only for the current set read from the
    // node's own applied state (Param34).
    ("rtos/src/network/control/governance.rs", "authorize_governance_vote", "pq_signer_for_set("),
    ("rtos/src/network/control/governance.rs", "authorize_governance_vote", ".sign_config_vote("),
    ("pq-consensus/src/membership.rs", "pq_signer_for_set", "get_matching_store("),
    ("rtos/simplex/src/signing_coordinator.rs", "from_custody_match", "get_matching_store("),
    ("rtos/simplex/src/signing_coordinator.rs", "open", "SigningBinding::production("),
    ("rtos/simplex/src/signing_coordinator.rs", "open", "Signer::Custody("),
];

/// Every (file, function, needle) where a production function uses one of
/// `needles`; `.sign_consensus(` inside the signing coordinator and the key
/// store itself is the signing implementation and is reported separately.
fn uses(files: &[(String, String)], needles: &[&str]) -> BTreeSet<(String, String, String)> {
    let mut found = BTreeSet::new();
    for (relative, text) in files {
        let mut current = String::new();
        for line in production_lines(text) {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if let Some(name) = enclosing_fn(code) {
                current = name;
            }
            for needle in needles {
                let bare = needle.trim_start_matches('.').trim_end_matches('(');
                if code.contains(needle) && !code.contains(&format!("fn {bare}")) {
                    found.insert((relative.clone(), current.clone(), (*needle).to_string()));
                }
            }
        }
    }
    found
}

/// Functions that reference a history authority and also use a signing
/// primitive.
fn violations(files: &[(String, String)]) -> BTreeSet<(String, String)> {
    let history: BTreeSet<_> =
        uses(files, HISTORY_AUTHORITY).into_iter().map(|(file, func, _)| (file, func)).collect();
    uses(files, SIGNING)
        .into_iter()
        .map(|(file, func, _)| (file, func))
        .filter(|key| history.contains(key))
        .collect()
}

fn workspace_files() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut paths = Vec::new();
    source_files(&root, &root, &mut paths);
    paths
        .into_iter()
        .map(|(relative, path)| (relative, fs::read_to_string(path).unwrap_or_default()))
        .collect()
}

#[test]
fn history_authority_never_reaches_a_consensus_signer() {
    let files = workspace_files();
    assert!(files.len() > 200, "workspace scan found only {} files", files.len());
    assert!(
        uses(&files, HISTORY_AUTHORITY).len() > 20,
        "the history-authority scan no longer finds its consumers"
    );
    assert_eq!(violations(&files), BTreeSet::new());

    // Every use of a signing primitive outside the signing implementation is
    // in its single owner.
    let signing: BTreeSet<_> = uses(&files, SIGNING)
        .into_iter()
        .filter(|(file, func, _)| {
            !TEST_ONLY
                .iter()
                .any(|(only, scope)| file == only && scope.is_none_or(|scope| scope == func))
        })
        .filter(|(file, _, needle)| {
            !(needle == ".sign_consensus("
                && (file == "rtos/simplex/src/signing_coordinator.rs"
                    || file.starts_with("rtos/pq-consensus/")
                    || file.starts_with("crypto/")))
        })
        .collect();
    let owners: BTreeSet<_> = SIGNING_OWNERS
        .iter()
        .map(|(file, func, needle)| (file.to_string(), func.to_string(), needle.to_string()))
        .collect();
    assert_eq!(signing, owners, "a new signing primitive use needs review");
    // The owner admits a signer from the session committee it is handed and
    // nothing else: it reads no history authority.
    let manager = files
        .iter()
        .find(|(file, _)| file == "rtos/src/validator/validator_manager.rs")
        .map(|(_, text)| text.as_str())
        .unwrap_or_default();
    let body: String = production_lines(manager)
        .into_iter()
        .skip_while(|line| !line.contains("fn admit_validator_group("))
        .take_while(|line| !line.contains("fn admit_session_group("))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(body.contains("committee: &[ValidatorDescr]"), "{body}");
    for needle in HISTORY_AUTHORITY {
        assert!(!body.contains(needle), "admit_validator_group reads {needle}");
    }
    let governance = files
        .iter()
        .find(|(file, _)| file == "rtos/src/network/control/governance.rs")
        .map(|(_, text)| text.as_str())
        .unwrap_or_default();
    assert!(governance.contains("config.raw_config_cell(34)"));
    assert!(!governance.contains("raw_config_cell(32)") && !governance.contains("prev_validator"));
    for needle in HISTORY_AUTHORITY {
        assert!(!governance.contains(needle), "governance vote reads {needle}");
    }
    // The test-only exemptions stay compiled out of production.
    let simplex = files
        .iter()
        .find(|(file, _)| file == "rtos/simplex/src/lib.rs")
        .map(|(_, text)| text.as_str())
        .unwrap_or_default();
    assert!(simplex.contains(
        "#[cfg(any(test, feature = \"isolated-consensus-signing\"))]\nmod adversary_test_control;"
    ));
    let coordinator = files
        .iter()
        .find(|(file, _)| file == "rtos/simplex/src/signing_coordinator.rs")
        .map(|(_, text)| text.as_str())
        .unwrap_or_default();
    assert!(coordinator.contains(
        "#[cfg(any(test, feature = \"isolated-consensus-signing\"))]\n    pub(crate) fn from_test_custody("
    ));
}

/// Red control: a function that turns a retired session or a key-block walk
/// into a signer is flagged, and so is a new signing owner.
#[test]
fn history_signing_guard_flags_a_history_derived_signer() {
    let planted = vec![(
        "rtos/src/validator/planted.rs".to_string(),
        r#"
fn sign_from_history(engine: &E, record: &R, custody: &C) -> Result<()> {
    let retired = authenticate_retired_session(engine, record).await?;
    let member = &retired.runtime().committee()[0];
    let signer = simplex::SessionSigner::from_custody_match(custody, &id, member, 0)?;
    Ok(())
}
fn sign_with_walk(authority: &BootstrapAuthority, store: &Store) {
    let _ = store.sign_consensus(&authority.config().unwrap().serialize());
}
fn honest(committee: &[ValidatorDescr]) {}
"#
        .to_string(),
    )];
    assert_eq!(
        violations(&planted),
        [
            ("rtos/src/validator/planted.rs".to_string(), "sign_from_history".to_string()),
            ("rtos/src/validator/planted.rs".to_string(), "sign_with_walk".to_string()),
        ]
        .into_iter()
        .collect()
    );
    let mut files = workspace_files();
    files.extend(planted);
    let signing: BTreeSet<_> =
        uses(&files, &["from_custody_match("]).into_iter().map(|(_, func, _)| func).collect();
    assert!(signing.contains("sign_from_history"));
    assert!(!violations(&files).is_empty());
}
