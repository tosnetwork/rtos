// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::finality_delivery::tests::fixture_role;

fn anchor(seqno: u32) -> BlockIdExt {
    BlockIdExt::with_params(
        rtos_block::ShardIdent::masterchain(),
        seqno,
        UInt256::from([(seqno as u8).wrapping_add(0x40); 32]),
        UInt256::from([(seqno as u8).wrapping_add(0x50); 32]),
    )
}

struct Namespace {
    root: crate::authenticated_fixture::TestDirectory,
    path: PathBuf,
    runtime: Arc<AuthenticatedSessionRuntime>,
    record: PendingFinalityRecord,
}

fn namespace(is_final: bool, shard: rtos_block::ShardIdent) -> Namespace {
    let (runtime, draft) = fixture_role(is_final, shard);
    let root = crate::authenticated_fixture::TestDirectory::new();
    let path = PathBuf::from(runtime.runtime_directory(root.path().to_str().unwrap()).unwrap());
    let record = PendingFinalityRecord::from_draft(&runtime, &draft).unwrap();
    Namespace { root, path, runtime, record }
}

fn governing(runtime: &AuthenticatedSessionRuntime) -> BlockIdExt {
    runtime.recovery_binding().unwrap().governing_masterchain.clone()
}

fn with_start(ns: &Namespace, start: BlockIdExt) {
    retain_session_start_for_test(&ns.runtime, &ns.path, vec![anchor(1)], start).unwrap();
}

#[test]
fn history_debt_scan_of_missing_or_empty_root_retains_nothing() {
    let root = crate::authenticated_fixture::TestDirectory::new();
    let scan = scan_history_debt_anchors(root.path()).unwrap();
    assert!(scan.incomplete().is_none() && scan.retained().is_empty());
    std::fs::create_dir_all(root.path().join("consensus/v2")).unwrap();
    let scan = scan_history_debt_anchors(root.path()).unwrap();
    assert!(scan.incomplete().is_none() && scan.retained().is_empty());
    assert!(!scan.retains(&anchor(3)));
}

#[test]
fn history_debt_scan_keeps_pending_record_anchors_and_holds_the_namespace() {
    let ns = namespace(true, rtos_block::ShardIdent::masterchain());
    with_start(&ns, anchor(9));
    retain_pending_finality(&ns.path, &ns.record).unwrap();
    let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
    assert!(scan.incomplete().is_none(), "{:?}", scan.incomplete());
    assert_eq!(scan.retained().iter().cloned().collect::<Vec<_>>(), {
        let mut v = vec![governing(&ns.runtime), anchor(9)];
        v.sort();
        v
    });
    // While the result lives, no recovery can take the namespace over.
    assert!(PendingFinalityStore::lock(ns.path.join(DIRECTORY)).unwrap().is_none());
    drop(scan);
    assert!(PendingFinalityStore::lock(ns.path.join(DIRECTORY)).unwrap().is_some());
}

#[test]
fn history_debt_scan_settles_acknowledged_records_without_anchor_closure() {
    for (is_final, shard) in [
        (false, rtos_block::ShardIdent::with_tagged_prefix(0, 0x8000_0000_0000_0000).unwrap()),
        (true, rtos_block::ShardIdent::with_tagged_prefix(0, 0x8000_0000_0000_0000).unwrap()),
    ] {
        let ns = namespace(is_final, shard);
        with_start(&ns, anchor(9));
        retain_pending_finality(&ns.path, &ns.record).unwrap();
        let mut pending = scan_pending_finality(ns.root.path()).unwrap();
        assert_eq!(pending.len(), 1);
        pending.pop().unwrap().acknowledge(UInt256::from([7; 32])).unwrap();
        let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
        assert!(scan.incomplete().is_none(), "{:?}", scan.incomplete());
        assert!(scan.retained().is_empty(), "acknowledged debt still retained");
    }
}

#[test]
fn history_debt_scan_keeps_open_masterchain_final_closure() {
    let ns = namespace(true, rtos_block::ShardIdent::masterchain());
    with_start(&ns, anchor(9));
    retain_pending_finality(&ns.path, &ns.record).unwrap();
    scan_pending_finality(ns.root.path())
        .unwrap()
        .pop()
        .unwrap()
        .acknowledge(UInt256::from([7; 32]))
        .unwrap();
    // The ACK exists, but its Final release still authenticates through the anchor.
    assert!(ns.path.join(DIRECTORY).read_dir().unwrap().any(|e| e
        .unwrap()
        .path()
        .extension()
        .is_some_and(|x| x == "acked")));
    let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
    assert!(scan.retains(&anchor(9)) && scan.retains(&governing(&ns.runtime)));
}

#[test]
fn history_debt_scan_keeps_anchors_of_interrupted_temporaries() {
    let ns = namespace(true, rtos_block::ShardIdent::masterchain());
    with_start(&ns, anchor(9));
    retain_pending_finality(&ns.path, &ns.record).unwrap();
    let path =
        ns.path.join(DIRECTORY).join(format!("{}.json", ns.record.id().unwrap().to_hex_string()));
    std::fs::rename(&path, path.with_extension("tmp")).unwrap();
    let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
    assert!(scan.incomplete().is_none(), "{:?}", scan.incomplete());
    assert!(scan.retains(&anchor(9)));
}

#[test]
fn history_debt_scan_without_session_start_is_incomplete() {
    let ns = namespace(true, rtos_block::ShardIdent::masterchain());
    retain_pending_finality(&ns.path, &ns.record).unwrap();
    let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
    assert!(scan.incomplete().is_some());
    // Red control for callers: an incomplete scan retains every anchor.
    assert!(scan.retains(&anchor(1234)));
}

#[test]
fn history_debt_scan_of_owned_namespace_keeps_its_start_or_is_incomplete() {
    let ns = namespace(true, rtos_block::ShardIdent::masterchain());
    let owner = PendingFinalityStore::open(&ns.path).unwrap();
    let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
    assert!(scan.incomplete().is_some(), "an owned namespace without start was settled");
    drop(scan);
    with_start(&ns, anchor(9));
    let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
    assert!(scan.incomplete().is_none(), "{:?}", scan.incomplete());
    assert!(scan.retains(&anchor(9)) && scan.retains(&governing(&ns.runtime)));
    drop(owner);
    // Released and empty: settled.
    let scan = scan_history_debt_anchors(ns.root.path()).unwrap();
    assert!(scan.incomplete().is_none() && scan.retained().is_empty());
}
