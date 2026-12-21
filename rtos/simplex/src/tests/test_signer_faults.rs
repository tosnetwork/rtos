// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Fault matrix of the production signing coordinator.
//!
//! Each fault is injected into a production coordinator (custody signer,
//! schema 4 journal, rollback anchor) while it signs a finalize vote: a cut at
//! every signing boundary, a custody refusal, and a fenced anchor. For every
//! row: the failed call releases no bytes; every byte string the coordinator
//! ever releases for the decision verifies for exactly that decision and is
//! released identically again; a conflicting decision is refused; a refusal
//! drops one decision without poisoning, and any other fault poisons the
//! coordinator so it signs nothing more until the journal is reopened.
use super::*;
use crate::{
    authenticated_fixture::{runtime_with_members_at_key, TestDirectory},
    simplex_state::{FinalizeVote, SkipVote},
};
use consensus_common::session_runtime::AuthenticatedSessionRuntime;
use rtos_pq_consensus::{ConsensusKeyStore, PqConsensusCustody};
use std::sync::Arc;

const VALIDATOR: [u8; 32] = [2; 32];
const BOUNDARIES: [&str; 6] =
    ["before_intent", "after_intent", "before_sign", "after_sign", "before_signed", "after_signed"];

pub(super) struct Held {
    pub(super) store: Arc<ConsensusKeyStore>,
    custody: PqConsensusCustody,
    runtime: Arc<AuthenticatedSessionRuntime>,
}
pub(super) fn held(seed: u8, expire_at: u32, anchors: &Path) -> Held {
    let store = Arc::new(ConsensusKeyStore::from_seed(&[seed; 32], expire_at).unwrap());
    let mut custody = PqConsensusCustody::default();
    custody.install(UInt256::from(VALIDATOR), store.clone(), 0, expire_at).unwrap();
    custody.set_signing_anchor_dir(anchors.to_path_buf());
    let (mut nodes, keys) = crate::pq_fixture::members();
    nodes[1] =
        crate::SimplexSessionNode::from_descriptor(&super::tests::custody_descriptor(&store))
            .unwrap();
    let members = nodes.iter().map(|node| node.descriptor.clone().unwrap()).collect();
    let runtime =
        runtime_with_members_at_key(members, keys[1].clone(), ShardIdent::masterchain(), 0, true).0;
    Held { store, custody, runtime }
}
pub(super) fn open(held: &Held, db: &SimplexDbPtr) -> Result<Arc<SigningCoordinator>> {
    SessionSigner::from_custody_match(
        &held.custody,
        &UInt256::from(VALIDATOR),
        &held.runtime.committee()[1],
        1,
    )?
    .open(&held.runtime, db.clone())
}
pub(super) fn finalize() -> Vote {
    Vote::Finalize(FinalizeVote { slot: SlotIndex::new(3), block_hash: UInt256::from([0x3c; 32]) })
}
pub(super) fn skip() -> Vote {
    Vote::Skip(SkipVote { slot: SlotIndex::new(3) })
}
/// The released vote is a valid signature of exactly `vote` by the local key.
pub(super) fn assert_signs(held: &Held, vote: &Vote, signed: &simplex::vote::Vote) {
    let unsigned = utils::serialize_unsigned_vote(&utils::vote_to_tl_unsigned(vote).unwrap());
    assert_eq!(utils::serialize_unsigned_vote(&signed.vote), unsigned, "the vote signed");
    let preimage = utils::create_data_to_sign(held.runtime.session_id(), &unsigned);
    ValidatorIdentity::from_descriptor(&held.runtime.committee()[1])
        .unwrap()
        .verify_simplex(&preimage, &signed.signature)
        .unwrap();
    // The same signature is not a skip vote of the slot.
    let other = utils::serialize_unsigned_vote(&utils::vote_to_tl_unsigned(&skip()).unwrap());
    let preimage = utils::create_data_to_sign(held.runtime.session_id(), &other);
    assert!(ValidatorIdentity::from_descriptor(&held.runtime.committee()[1])
        .unwrap()
        .verify_simplex(&preimage, &signed.signature)
        .is_err());
}

#[test]
fn a_cut_at_every_signing_boundary_releases_nothing_wrong() {
    for (index, boundary) in BOUNDARIES.into_iter().enumerate() {
        let directory = TestDirectory::new();
        let anchors = directory.path().join("anchors");
        std::fs::create_dir(&anchors).unwrap();
        let held = held(0xc0 + index as u8, 0, &anchors);
        let db =
            crate::database::SimplexDb::open(directory.path().join("ns"), "production").unwrap();
        let coordinator = open(&held, &db).unwrap();
        *coordinator.fail_at.lock().unwrap() = Some(boundary);
        let before = held.store.consensus_signatures_produced();
        assert!(coordinator.vote(&finalize()).is_err(), "{boundary}: bytes released");
        let signed_at_cut = held.store.consensus_signatures_produced() - before;
        let expected =
            u64::from(["after_sign", "before_signed", "after_signed"].contains(&boundary));
        assert_eq!(signed_at_cut, expected, "{boundary}: signatures computed at the cut");
        // Any fault other than a custody refusal poisons the coordinator.
        *coordinator.fail_at.lock().unwrap() = None;
        assert!(coordinator.state.lock().unwrap().poisoned, "{boundary}");
        assert!(coordinator.vote(&finalize()).is_err(), "{boundary}: a poisoned journal signs");
        assert!(coordinator.vote(&skip()).is_err(), "{boundary}: a poisoned journal signs");
        drop(coordinator);
        // Reopened, the journal releases one signature for the decision and
        // refuses the conflicting skip.
        let coordinator = open(&held, &db).unwrap();
        let first = coordinator.vote(&finalize()).unwrap();
        assert_signs(&held, &finalize(), &first);
        let resigned = held.store.consensus_signatures_produced() - before - signed_at_cut;
        let expected = u64::from(boundary != "after_signed");
        assert_eq!(resigned, expected, "{boundary}: a committed signature is not signed again");
        assert_eq!(coordinator.vote(&finalize()).unwrap(), first, "{boundary}: one byte string");
        assert!(coordinator.vote(&skip()).is_err(), "{boundary}: conflicting skip");
        drop(coordinator);
        let coordinator = open(&held, &db).unwrap();
        assert_eq!(coordinator.vote(&finalize()).unwrap(), first, "{boundary}: after restart");
        drop(coordinator);
        db.close(None).unwrap();
        drop(db);
    }
}

#[test]
fn a_custody_refusal_drops_one_decision_without_poisoning_or_a_signature() {
    let directory = TestDirectory::new();
    let anchors = directory.path().join("anchors");
    std::fs::create_dir(&anchors).unwrap();
    let deadline =
        (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
            + 3600) as u32;
    let held = held(0xc8, deadline, &anchors);
    let db = crate::database::SimplexDb::open(directory.path().join("ns"), "production").unwrap();
    let coordinator = open(&held, &db).unwrap();
    let notarize = Vote::Notarize(crate::simplex_state::NotarizeVote {
        slot: SlotIndex::new(3),
        block_hash: UInt256::from([0x3c; 32]),
    });
    let released = coordinator.vote(&notarize).unwrap();
    // The custody destroys its authority (the key is retired).
    assert!(held.store.expired_at(u64::MAX));
    let count = held.store.consensus_signatures_produced();
    let error = coordinator.vote(&finalize()).unwrap_err().to_string();
    assert!(error.contains("expired"), "the custody's own refusal reaches the caller: {error}");
    assert!(!coordinator.state.lock().unwrap().poisoned, "a refusal does not poison");
    assert_eq!(held.store.consensus_signatures_produced(), count, "no signature");
    // Committed bytes are still released as stored; no new signature exists.
    assert_eq!(coordinator.vote(&notarize).unwrap(), released);
    assert!(coordinator.vote(&skip()).is_err());
    assert_eq!(held.store.consensus_signatures_produced(), count);
    drop(coordinator);
    // A retired key yields no signer for a new session.
    assert!(open(&held, &db).is_err());
    db.close(None).unwrap();
}

#[test]
fn a_fenced_anchor_poisons_before_any_signature() {
    let directory = TestDirectory::new();
    let anchors = directory.path().join("anchors");
    std::fs::create_dir(&anchors).unwrap();
    let held = held(0xc9, 0, &anchors);
    let db = crate::database::SimplexDb::open(directory.path().join("ns"), "production").unwrap();
    let coordinator = open(&held, &db).unwrap();
    let anchor = std::fs::read_dir(&anchors)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "anchor"))
        .unwrap();
    let text = std::fs::read_to_string(&anchor).unwrap();
    std::fs::write(&anchor, text.replace("\"epoch\":1", "\"epoch\":2")).unwrap();
    let count = held.store.consensus_signatures_produced();
    assert!(coordinator.vote(&finalize()).is_err());
    assert!(coordinator.state.lock().unwrap().poisoned);
    assert!(coordinator.vote(&skip()).is_err());
    assert_eq!(held.store.consensus_signatures_produced(), count, "no signature");
    drop(coordinator);
    db.close(None).unwrap();
}
