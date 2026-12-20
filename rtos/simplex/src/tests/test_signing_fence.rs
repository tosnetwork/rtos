// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The operator signing fence: when signing authority for an identity moves to
//! another node (another host or another client), the new node signs only in
//! sessions the previous signer cannot have entered, and a stop fence halts a
//! running signer at its next new decision.
//!
//! Two "hosts" here are two configuration directories, each with its own
//! signing anchor directory, session databases and its own copy of the same
//! consensus key (separate key stores, as separate files on separate hosts):
//! nothing local, such as a file lock, is shared between them.
use super::*;
use crate::{
    authenticated_fixture::{runtime_with_members_at_catchain, TestDirectory},
    signing_fence::{read_signing_fence, SigningFence},
    simplex_state::{NotarizeVote, SkipVote},
};
use consensus_common::session_runtime::AuthenticatedSessionRuntime;
use rtos_pq_consensus::{ConsensusKeyStore, PqConsensusCustody};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const VALIDATOR: [u8; 32] = [2; 32];
const HASH: [u8; 32] = [0x5a; 32];
const OTHER_HASH: [u8; 32] = [0xa5; 32];
const SEED: u8 = 0xc1;

struct Host {
    _directory: TestDirectory,
    root: PathBuf,
    anchors: PathBuf,
    store: Arc<ConsensusKeyStore>,
    custody: PqConsensusCustody,
}
fn host() -> Host {
    let directory = TestDirectory::new();
    let root = directory.path().to_path_buf();
    let anchors = crate::prepare_signing_anchor_dir(&root).unwrap();
    let store = Arc::new(ConsensusKeyStore::from_seed(&[SEED; 32], 0).unwrap());
    let mut custody = PqConsensusCustody::default();
    custody.install(UInt256::from(VALIDATOR), store.clone(), 0, 0).unwrap();
    custody.set_signing_anchor_dir(anchors.clone());
    Host { _directory: directory, root, anchors, store, custody }
}
fn runtime(store: &ConsensusKeyStore, catchain_seqno: u32) -> Arc<AuthenticatedSessionRuntime> {
    let (mut nodes, keys) = crate::pq_fixture::members();
    nodes[1] = crate::SimplexSessionNode::from_descriptor(&super::tests::custody_descriptor(store))
        .unwrap();
    let members = nodes.iter().map(|node| node.descriptor.clone().unwrap()).collect();
    runtime_with_members_at_catchain(
        members,
        keys[1].clone(),
        ShardIdent::masterchain(),
        catchain_seqno,
    )
}
/// Open the production journal of the session at `catchain_seqno` on `host`.
fn open(host: &Host, catchain_seqno: u32) -> (SimplexDbPtr, Result<Arc<SigningCoordinator>>) {
    let runtime = runtime(&host.store, catchain_seqno);
    let db = crate::database::SimplexDb::open(
        host.root.join(format!("session-{catchain_seqno}")),
        "production",
    )
    .unwrap();
    let signer = SessionSigner::from_custody_match(
        &host.custody,
        &UInt256::from(VALIDATOR),
        &runtime.committee()[1],
        1,
    )
    .unwrap();
    let coordinator = signer.open(&runtime, db.clone());
    (db, coordinator)
}
/// Close a session database and release its writer reservation.
fn close(db: SimplexDbPtr) {
    db.close(None).unwrap();
    drop(db);
}
fn refusal(result: Result<Arc<SigningCoordinator>>) -> String {
    match result {
        Ok(_) => String::new(),
        Err(error) => error.to_string(),
    }
}
fn notarize(slot: u32, hash: [u8; 32]) -> Vote {
    Vote::Notarize(NotarizeVote { slot: SlotIndex::new(slot), block_hash: UInt256::from(hash) })
}
fn skip(slot: u32) -> Vote {
    Vote::Skip(SkipVote { slot: SlotIndex::new(slot) })
}
fn write_fence(anchors: &Path, value: serde_json::Value) {
    std::fs::write(anchors.join(SIGNING_FENCE_FILE_NAME), value.to_string()).unwrap();
}
const SIGNING_FENCE_FILE_NAME: &str = crate::SIGNING_FENCE_FILE;
fn masterchain_fence(catchain_seqno: u32) -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
        "validator": hex::encode(VALIDATOR),
        "stop": false,
        "shards": [{ "workchain": -1, "shard": "8000000000000000", "catchain_seqno": catchain_seqno }],
    })
}
fn journal_rows(db: &SimplexDbPtr) -> usize {
    db.storage.get_by_prefix(PREFIX.to_vec(), None).wait().unwrap().len()
}

#[test]
fn fence_file_that_is_not_a_valid_fence_is_a_refusal() {
    let directory = TestDirectory::new();
    let anchors = directory.path();
    assert_eq!(read_signing_fence(anchors).unwrap(), None, "no file: no fence");
    let good = masterchain_fence(7);
    write_fence(anchors, good.clone());
    assert!(read_signing_fence(anchors).unwrap().is_some());
    let mut cases: Vec<(&str, serde_json::Value)> = Vec::new();
    let mut with = |name, edit: &dyn Fn(&mut serde_json::Value)| {
        let mut value = good.clone();
        edit(&mut value);
        cases.push((name, value));
    };
    with("unknown field", &|v| v["extra"] = 1.into());
    with("schema", &|v| v["schema"] = 2.into());
    with("validator not hex", &|v| v["validator"] = "zz".into());
    with("validator length", &|v| v["validator"] = "0202".into());
    with("no shards, no stop", &|v| v["shards"] = serde_json::json!([]));
    with("shard length", &|v| v["shards"][0]["shard"] = "8000".into());
    with("shard not hex", &|v| v["shards"][0]["shard"] = "800000000000000g".into());
    with("shard prefix untagged", &|v| v["shards"][0]["shard"] = "0000000000000000".into());
    with("duplicate shard", &|v| {
        let entry = v["shards"][0].clone();
        v["shards"].as_array_mut().unwrap().push(entry);
    });
    with("missing stop", &|v| {
        v.as_object_mut().unwrap().remove("stop");
    });
    for (name, value) in cases {
        write_fence(anchors, value);
        assert!(read_signing_fence(anchors).is_err(), "{name}");
    }
    std::fs::write(anchors.join(SIGNING_FENCE_FILE_NAME), b"{not json").unwrap();
    assert!(read_signing_fence(anchors).is_err(), "garbage");
    std::fs::write(anchors.join(SIGNING_FENCE_FILE_NAME), vec![b' '; 64 * 1024 + 1]).unwrap();
    assert!(read_signing_fence(anchors).is_err(), "oversized");
    std::fs::remove_file(anchors.join(SIGNING_FENCE_FILE_NAME)).unwrap();
    std::fs::create_dir(anchors.join(SIGNING_FENCE_FILE_NAME)).unwrap();
    assert!(read_signing_fence(anchors).is_err(), "a directory at the fence path");
}

#[test]
fn fence_admits_only_sessions_after_every_overlapping_entry() {
    let validator = UInt256::from(VALIDATOR);
    let master = ShardIdent::masterchain();
    let base = ShardIdent::with_tagged_prefix(0, 0x8000_0000_0000_0000).unwrap();
    let left = ShardIdent::with_tagged_prefix(0, 0x4000_0000_0000_0000).unwrap();
    let fence: SigningFence = serde_json::from_value(serde_json::json!({
        "schema": 1,
        "validator": hex::encode(VALIDATOR),
        "stop": false,
        "shards": [
            { "workchain": -1, "shard": "8000000000000000", "catchain_seqno": 7 },
            { "workchain": 0, "shard": "8000000000000000", "catchain_seqno": 20 },
        ],
    }))
    .unwrap();
    assert!(fence.admits(&validator, &master, 6).is_err());
    assert!(fence.admits(&validator, &master, 7).is_err(), "the fenced session itself");
    assert!(fence.admits(&validator, &master, 8).is_ok());
    assert!(fence.admits(&validator, &master, u32::MAX).is_ok());
    assert!(fence.admits(&validator, &base, 20).is_err());
    assert!(fence.admits(&validator, &base, 21).is_ok());
    // A split shard overlaps the fenced parent.
    assert!(fence.admits(&validator, &left, 20).is_err());
    assert!(fence.admits(&validator, &left, 21).is_ok());
    assert!(fence.admits(&UInt256::from([3; 32]), &master, 8).is_err(), "another validator");
    let only_master: SigningFence = serde_json::from_value(masterchain_fence(7)).unwrap();
    assert!(only_master.admits(&validator, &base, 1_000).is_err(), "unknown shard history");
    let mut stop = only_master.clone();
    stop.stop = true;
    assert!(stop.admits(&validator, &master, u32::MAX).is_err());
    stop.shards.clear();
    assert!(stop.admits(&validator, &master, u32::MAX).is_err(), "a stop needs no shard");
}

/// One key, two hosts. Host A signs in session 7. Host B, fenced at 7, cannot
/// open session 7 at all and leaves no journal or anchor behind; it signs in
/// session 8, which host A cannot have entered before the handover. Without
/// the fence, host B signs a conflicting notarize in session 7.
#[test]
fn second_host_with_the_same_key_cannot_sign_a_fenced_session() {
    let a = host();
    let (db, coordinator) = open(&a, 7);
    let coordinator = coordinator.unwrap();
    coordinator.vote(&notarize(1, HASH)).unwrap();
    drop(coordinator);
    close(db);

    let b = host();
    write_fence(&b.anchors, masterchain_fence(7));
    for fenced in [7, 6] {
        let (db, coordinator) = open(&b, fenced);
        let refused = refusal(coordinator);
        assert!(refused.contains("signing fence"), "session {fenced}: {refused}");
        assert_eq!(journal_rows(&db), 0, "a fenced session writes no journal");
        close(db);
    }
    let anchors: Vec<_> = std::fs::read_dir(&b.anchors)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(anchors, vec![SIGNING_FENCE_FILE_NAME.to_string()], "no anchor was taken");
    assert_eq!(b.store.consensus_signatures_produced(), 0);

    let (db, coordinator) = open(&b, 8);
    coordinator.unwrap().vote(&notarize(1, OTHER_HASH)).unwrap();
    close(db);
    assert_eq!(b.store.consensus_signatures_produced(), 1, "after the fence, B signs");

    // Control: the same second host without the fence equivocates in session 7.
    let unfenced = host();
    let (db, coordinator) = open(&unfenced, 7);
    coordinator.unwrap().vote(&notarize(1, OTHER_HASH)).unwrap();
    close(db);
    assert_eq!(unfenced.store.consensus_signatures_produced(), 1);
}

/// A stop fence written while a coordinator runs refuses its next new
/// decision; committed bytes are still released as stored. Removing the fence
/// and restarting signs again.
#[test]
fn a_fence_written_while_running_stops_the_next_new_decision() {
    let a = host();
    let (db, coordinator) = open(&a, 7);
    let coordinator = coordinator.unwrap();
    let first = coordinator.vote(&notarize(1, HASH)).unwrap();
    assert_eq!(a.store.consensus_signatures_produced(), 1);
    let mut stop = masterchain_fence(0);
    stop["stop"] = true.into();
    stop["shards"] = serde_json::json!([]);
    write_fence(&a.anchors, stop);
    let again = coordinator.vote(&notarize(1, HASH)).unwrap();
    assert_eq!(
        rtos_api::serialize_boxed(&first.into_boxed()).unwrap(),
        rtos_api::serialize_boxed(&again.into_boxed()).unwrap()
    );
    let refused = coordinator.vote(&skip(2)).err().map(|e| e.to_string()).unwrap_or_default();
    assert!(refused.contains("stopped by the operator signing fence"), "{refused}");
    assert_eq!(a.store.consensus_signatures_produced(), 1, "no signature after the fence");
    let journal = journal_rows(&db);
    drop(coordinator);
    close(db);

    // While the fence stands, a restart signs nothing either.
    let (db, coordinator) = open(&a, 7);
    assert!(refusal(coordinator).contains("stopped"));
    assert_eq!(journal_rows(&db), journal, "the refusal wrote no intent");
    close(db);

    std::fs::remove_file(a.anchors.join(SIGNING_FENCE_FILE_NAME)).unwrap();
    let (db, coordinator) = open(&a, 7);
    coordinator.unwrap().vote(&skip(2)).unwrap();
    close(db);
    assert_eq!(a.store.consensus_signatures_produced(), 2);
}
