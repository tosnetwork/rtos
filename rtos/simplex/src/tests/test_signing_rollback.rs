// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Restoring an old copy of a signing journal, or an old copy of its anchor,
//! never restores signing authority.
//!
//! Each counterexample copies the session database at a time T, signs more,
//! puts the copy back and restarts in a fresh process with the production
//! signer. With the rollback anchor the restart refuses to open the journal;
//! the same restart without an anchor signs a decision that conflicts with
//! one already released, which is the equivocation the anchor prevents.
use super::*;
use crate::{
    authenticated_fixture::{runtime_with_members_at_key, TestDirectory},
    signing_anchor::{SigningAnchor, ANCHOR_FAULT},
    simplex_state::{FinalizeVote, NotarizeVote, SkipVote},
};
use consensus_common::session_runtime::AuthenticatedSessionRuntime;
use rtos_pq_consensus::{ConsensusKeyStore, PqConsensusCustody};
use std::{path::PathBuf, sync::Arc};

const VALIDATOR: [u8; 32] = [2; 32];
const CHILD: &str = "RTOS_SIGNING_ROLLBACK_CHILD";
const CHILD_ANCHOR: &str = "RTOS_SIGNING_ROLLBACK_ANCHOR";
const CHILD_SEED: &str = "RTOS_SIGNING_ROLLBACK_SEED";
const HASH: [u8; 32] = [0x5a; 32];
const OTHER_HASH: [u8; 32] = [0xa5; 32];

struct Node {
    store: Arc<ConsensusKeyStore>,
    custody: PqConsensusCustody,
}
fn node(seed: u8, anchor: Option<&Path>) -> Node {
    let store = Arc::new(ConsensusKeyStore::from_seed(&[seed; 32], 0).unwrap());
    let mut custody = PqConsensusCustody::default();
    custody.install(UInt256::from(VALIDATOR), store.clone(), 0, 0).unwrap();
    if let Some(anchor) = anchor {
        custody.set_signing_anchor_dir(anchor.to_path_buf());
    }
    Node { store, custody }
}
fn runtime(store: &ConsensusKeyStore) -> Arc<AuthenticatedSessionRuntime> {
    let (mut nodes, keys) = crate::pq_fixture::members();
    nodes[1] = crate::SimplexSessionNode::from_descriptor(&super::tests::custody_descriptor(store))
        .unwrap();
    let members = nodes.iter().map(|node| node.descriptor.clone().unwrap()).collect();
    runtime_with_members_at_key(members, keys[1].clone(), ShardIdent::masterchain(), 0, true).0
}
fn open(node: &Node, path: &Path) -> (SimplexDbPtr, Result<Arc<SigningCoordinator>>) {
    let runtime = runtime(&node.store);
    let db = crate::database::SimplexDb::open(path, "production").unwrap();
    let signer = SessionSigner::from_custody_match(
        &node.custody,
        &UInt256::from(VALIDATOR),
        &runtime.committee()[1],
        1,
    )
    .unwrap();
    let coordinator = signer.open(&runtime, db.clone());
    (db, coordinator)
}
fn notarize(slot: u32, hash: [u8; 32]) -> Vote {
    Vote::Notarize(NotarizeVote { slot: SlotIndex::new(slot), block_hash: UInt256::from(hash) })
}
fn finalize(slot: u32, hash: [u8; 32]) -> Vote {
    Vote::Finalize(FinalizeVote { slot: SlotIndex::new(slot), block_hash: UInt256::from(hash) })
}
fn skip(slot: u32) -> Vote {
    Vote::Skip(SkipVote { slot: SlotIndex::new(slot) })
}
/// Sign `votes` in one coordinator lifetime and close the database.
fn sign_all(node: &Node, path: &Path, votes: &[Vote]) -> Vec<simplex::vote::Vote> {
    let (db, coordinator) = open(node, path);
    let coordinator = coordinator.unwrap();
    let signed = votes.iter().map(|vote| coordinator.vote(vote).unwrap()).collect();
    drop(coordinator);
    db.close(None).unwrap();
    drop(db);
    signed
}
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}
fn restore(backup: &Path, live: &Path) {
    std::fs::remove_dir_all(live).unwrap();
    copy_dir(backup, live);
}
/// The decisions of a closed journal, as (kind, slot).
fn decisions(path: &Path) -> Vec<(u8, u32)> {
    let db = crate::database::SimplexDb::open(path, "production").unwrap();
    let rows = db.storage.get_by_prefix(PREFIX.to_vec(), None).wait().unwrap();
    db.close(None).unwrap();
    drop(db);
    let mut out: Vec<(u8, u32)> = rows
        .into_iter()
        .filter(|(key, _)| key != HEADER)
        .map(|(_, value)| decode::<Record>(&value).unwrap())
        .filter(|record| record.signed.is_some())
        .map(|record| (record.decision.kind, record.decision.slot))
        .collect();
    out.sort();
    out
}
/// Restart in a fresh process: open the journal at `path` with the production
/// signer and try to sign `skip(1)`. Returns the child's report line.
fn restart(path: &Path, anchor: Option<&Path>, seed: u8) -> String {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "signing_coordinator::rollback_tests::rollback_restart_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, path)
        .env(CHILD_ANCHOR, anchor.map(Path::as_os_str).unwrap_or_default())
        .env(CHILD_SEED, seed.to_string())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
        .lines()
        .find_map(|line| line.find("ROLLBACK_CHILD ").map(|at| &line[at..]))
        .unwrap_or_else(|| panic!("no child report in {stdout}"))
        .to_string()
}

#[test]
fn rollback_restart_child() {
    let Some(path) = std::env::var_os(CHILD) else {
        return;
    };
    let anchor = std::env::var_os(CHILD_ANCHOR).filter(|value| !value.is_empty());
    let seed: u8 = std::env::var(CHILD_SEED).unwrap().parse().unwrap();
    let node = node(seed, anchor.as_deref().map(Path::new));
    let (db, coordinator) = open(&node, Path::new(&path));
    match coordinator {
        Err(error) => println!("ROLLBACK_CHILD refused: {error}"),
        Ok(coordinator) => {
            match coordinator.vote(&skip(1)) {
                Ok(signed) => {
                    let runtime = runtime(&node.store);
                    let unsigned = utils::serialize_unsigned_vote(&signed.vote);
                    let preimage = utils::create_data_to_sign(runtime.session_id(), &unsigned);
                    ValidatorIdentity::from_descriptor(&runtime.committee()[1])
                        .unwrap()
                        .verify_simplex(&preimage, &signed.signature)
                        .unwrap();
                    println!("ROLLBACK_CHILD signed skip(1)");
                }
                Err(error) => println!("ROLLBACK_CHILD vote refused: {error}"),
            }
            drop(coordinator);
        }
    }
    db.close(None).unwrap();
    drop(db);
}

/// Copy the database at T (after notarize(1)), finalize slot 1, put the copy
/// back and restart: without the anchor the restart signs skip(1), which
/// conflicts with the released finalize(1); with it, the restart refuses.
#[test]
fn restored_database_backup_never_signs_a_conflicting_decision() {
    for anchored in [false, true] {
        let directory = TestDirectory::new();
        let live = directory.path().join("ns");
        let backup = directory.path().join("backup");
        let anchors = directory.path().join("anchors");
        std::fs::create_dir(&anchors).unwrap();
        let anchor = anchored.then_some(anchors.as_path());
        let seed = 0xe1;
        let node = node(seed, anchor);
        sign_all(&node, &live, &[notarize(1, HASH)]);
        copy_dir(&live, &backup);
        let finalized = sign_all(&node, &live, &[finalize(1, HASH)]);
        assert_eq!(decisions(&live), [(0, 1), (1, 1)]);
        drop(node);
        restore(&backup, &live);
        assert_eq!(decisions(&live), [(0, 1)], "the restored copy predates finalize(1)");
        let report = restart(&live, anchor, seed);
        if anchored {
            assert!(
                report.contains("refused") && report.contains("older than its anchor"),
                "{report}"
            );
            assert_eq!(decisions(&live), [(0, 1)], "nothing was signed after the restore");
        } else {
            // The counterexample the anchor exists for: a released finalize(1)
            // and a new skip(1) of the same validator, both valid signatures.
            assert!(report.contains("signed skip(1)"), "{report}");
            assert_eq!(decisions(&live), [(0, 1), (2, 1)]);
            assert!(!compatible(
                &vote_decision(&finalize(1, HASH)).unwrap(),
                &vote_decision(&skip(1)).unwrap()
            ));
            let runtime = runtime(&ConsensusKeyStore::from_seed(&[seed; 32], 0).unwrap());
            let preimage = utils::create_data_to_sign(
                runtime.session_id(),
                &utils::serialize_unsigned_vote(&finalized[0].vote),
            );
            ValidatorIdentity::from_descriptor(&runtime.committee()[1])
                .unwrap()
                .verify_simplex(&preimage, &finalized[0].signature)
                .unwrap();
        }
    }
}

/// The same with a conflicting notarization: the copy predates notarize(2, A);
/// without the anchor notarize(2, B) would be signed after the restore.
#[test]
fn restored_database_backup_never_notarizes_another_block() {
    let directory = TestDirectory::new();
    let live = directory.path().join("ns");
    let backup = directory.path().join("backup");
    let anchors = directory.path().join("anchors");
    std::fs::create_dir(&anchors).unwrap();
    let node = node(0xe2, Some(&anchors));
    sign_all(&node, &live, &[notarize(1, HASH)]);
    copy_dir(&live, &backup);
    sign_all(&node, &live, &[notarize(2, HASH)]);
    restore(&backup, &live);
    let (db, coordinator) = open(&node, &live);
    let error = coordinator.err().expect("a restored journal opens").to_string();
    assert!(error.contains("older than its anchor"), "{error}");
    db.close(None).unwrap();
    drop(db);
    // Unanchored, the same restored journal would notarize another block.
    let unanchored = Node {
        store: node.store.clone(),
        custody: {
            let mut custody = PqConsensusCustody::default();
            custody.install(UInt256::from(VALIDATOR), node.store.clone(), 0, 0).unwrap();
            custody
        },
    };
    let (db, coordinator) = open(&unanchored, &live);
    let coordinator = coordinator.unwrap();
    assert!(coordinator.vote(&notarize(2, OTHER_HASH)).is_ok(), "the counterexample is real");
    drop(coordinator);
    db.close(None).unwrap();
    drop(db);
}

/// A restored anchor, an expired fencing epoch, cannot restore authority: a
/// journal more than one decision ahead of its anchor, or an anchor missing
/// beside a journal with more than one decision, is refused at open.
#[test]
fn restored_or_missing_anchor_never_restores_signing_authority() {
    let directory = TestDirectory::new();
    let live = directory.path().join("ns");
    let anchors = directory.path().join("anchors");
    let old_anchors = directory.path().join("old-anchors");
    std::fs::create_dir(&anchors).unwrap();
    let node = node(0xe3, Some(&anchors));
    sign_all(&node, &live, &[notarize(1, HASH)]);
    copy_dir(&anchors, &old_anchors);
    sign_all(&node, &live, &[finalize(1, HASH), notarize(2, HASH)]);
    restore(&old_anchors, &anchors);
    let (db, coordinator) = open(&node, &live);
    let error = coordinator.err().expect("an old anchor opens").to_string();
    assert!(error.contains("anchor is older than its journal"), "{error}");
    db.close(None).unwrap();
    drop(db);
    for entry in std::fs::read_dir(&anchors).unwrap() {
        std::fs::remove_file(entry.unwrap().path()).unwrap();
    }
    let (db, coordinator) = open(&node, &live);
    let error = coordinator.err().expect("a missing anchor opens").to_string();
    assert!(error.contains("anchor is older than its journal"), "{error}");
    db.close(None).unwrap();
    drop(db);
    assert_eq!(decisions(&live), [(0, 1), (0, 2), (1, 1)]);
}

/// While a coordinator holds its journal, a second opener of the same journal
/// is refused, and an anchor put back under it, rewritten with another epoch,
/// or replaced by a byte-identical copy stops it before it signs again.
#[test]
fn a_fenced_or_replaced_anchor_stops_its_holder() {
    for tamper in ["other_epoch", "identical_copy", "old_copy"] {
        let directory = TestDirectory::new();
        let live = directory.path().join("ns");
        let copy = directory.path().join("copy");
        let anchors = directory.path().join("anchors");
        std::fs::create_dir(&anchors).unwrap();
        let node = node(0xe4, Some(&anchors));
        sign_all(&node, &live, &[notarize(1, HASH)]);
        copy_dir(&live, &copy);
        let snapshot = directory.path().join("snapshot");
        copy_dir(&anchors, &snapshot);
        let (db, coordinator) = open(&node, &live);
        let coordinator = coordinator.unwrap();
        // A copy of the namespace elsewhere is refused by its ownership
        // marker; a second holder of the same anchor is refused by the anchor.
        let (copy_db, second) = open(&node, &copy);
        assert!(second.is_err(), "{tamper}: a copied namespace opens");
        copy_db.close(None).unwrap();
        drop(copy_db);
        let binding = {
            let state = coordinator.state.lock().unwrap();
            *UInt256::calc_file_hash(&encode(&state.header.binding).unwrap()).as_array()
        };
        let second = SigningAnchor::open(&anchors, &binding, 1).err().unwrap().to_string();
        assert!(second.contains("another coordinator holds"), "{tamper}: {second}");
        let file = std::fs::read_dir(&anchors)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "anchor"))
            .unwrap();
        match tamper {
            "other_epoch" => {
                let text = std::fs::read_to_string(&file).unwrap();
                let epoch = coordinator.anchor.as_ref().unwrap().epoch();
                let text = text
                    .replace(&format!("\"epoch\":{epoch}"), &format!("\"epoch\":{}", epoch + 1));
                std::fs::write(&file, text).unwrap();
            }
            "identical_copy" => {
                // A byte-identical file renamed over the anchor is another file.
                let staged = directory.path().join("staged");
                std::fs::copy(&file, &staged).unwrap();
                std::fs::rename(&staged, &file).unwrap();
            }
            _ => {
                std::fs::copy(snapshot.join(file.file_name().unwrap()), &file).unwrap();
            }
        }
        let count = node.store.consensus_signatures_produced();
        let error = coordinator.vote(&finalize(1, HASH)).unwrap_err().to_string();
        assert!(
            error.contains("fenced") || error.contains("replaced under its holder"),
            "{tamper}: {error}"
        );
        assert_eq!(node.store.consensus_signatures_produced(), count, "{tamper}: no signature");
        drop(coordinator);
        db.close(None).unwrap();
        drop(db);
    }
}

/// Every crash point of the anchor write leaves a state that reopens and
/// keeps refusing a restored journal: an intent written without its anchor
/// update is the one record the journal may be ahead by, and it was never
/// signed.
#[test]
fn anchor_crash_cuts_reopen_and_still_refuse_a_restore() {
    let directory = TestDirectory::new();
    let live = directory.path().join("ns");
    let backup = directory.path().join("backup");
    let anchors = directory.path().join("anchors");
    std::fs::create_dir(&anchors).unwrap();
    let node = node(0xe5, Some(&anchors));
    sign_all(&node, &live, &[notarize(1, HASH)]);
    copy_dir(&live, &backup);
    let (db, coordinator) = open(&node, &live);
    let coordinator = coordinator.unwrap();
    *ANCHOR_FAULT.lock().unwrap() = Some((anchors.clone(), "anchor_written"));
    let count = node.store.consensus_signatures_produced();
    assert!(coordinator.vote(&finalize(1, HASH)).is_err());
    *ANCHOR_FAULT.lock().unwrap() = None;
    assert_eq!(node.store.consensus_signatures_produced(), count, "no signature before the anchor");
    drop(coordinator);
    db.close(None).unwrap();
    drop(db);
    // The intent is in the journal, one ahead of the anchor: reopening is
    // allowed, and the replayed intent is signed once.
    let (db, coordinator) = open(&node, &live);
    let coordinator = coordinator.unwrap();
    coordinator.vote(&finalize(1, HASH)).unwrap();
    drop(coordinator);
    db.close(None).unwrap();
    drop(db);
    restore(&backup, &live);
    let (db, coordinator) = open(&node, &live);
    assert!(coordinator.err().unwrap().to_string().contains("older than its anchor"));
    db.close(None).unwrap();
    drop(db);
}

/// No randomness for the fencing token: the journal does not open, and the
/// anchor is unchanged.
#[test]
fn anchor_entropy_failure_opens_nothing() {
    let directory = TestDirectory::new();
    let anchors = directory.path().join("anchors");
    std::fs::create_dir(&anchors).unwrap();
    *ANCHOR_FAULT.lock().unwrap() = Some((anchors.clone(), "entropy"));
    let result = SigningAnchor::open(&anchors, &[9; 32], 0);
    *ANCHOR_FAULT.lock().unwrap() = None;
    assert!(result.err().unwrap().to_string().contains("no randomness"));
    assert!(std::fs::read_dir(&anchors).unwrap().all(|entry| !entry
        .unwrap()
        .path()
        .to_string_lossy()
        .ends_with(".anchor")));
    let anchor = SigningAnchor::open(&anchors, &[9; 32], 0).unwrap();
    assert_eq!(anchor.epoch(), 1);
}

/// The node configures the anchor directory owner-only under its
/// configuration directory and hands it to every production signer.
#[test]
fn node_custody_hands_its_anchor_directory_to_the_signer() {
    let directory = TestDirectory::new();
    let anchors = crate::prepare_signing_anchor_dir(directory.path()).unwrap();
    assert_eq!(anchors, directory.path().join(crate::SIGNING_ANCHOR_DIR));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&anchors).unwrap().permissions().mode() & 0o777, 0o700);
    }
    assert_eq!(crate::prepare_signing_anchor_dir(directory.path()).unwrap(), anchors);
    let node = node(0xe6, Some(&anchors));
    let runtime = runtime(&node.store);
    let signer = SessionSigner::from_custody_match(
        &node.custody,
        &UInt256::from(VALIDATOR),
        &runtime.committee()[1],
        1,
    )
    .unwrap();
    assert_eq!(signer.anchor_dir.as_deref(), Some(anchors.as_path()));
    let live: PathBuf = directory.path().join("ns");
    sign_all(&node, &live, &[notarize(1, HASH)]);
    let anchor_files: Vec<_> = std::fs::read_dir(&anchors)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(anchor_files.iter().any(|name| name.ends_with(".anchor")), "{anchor_files:?}");
}
