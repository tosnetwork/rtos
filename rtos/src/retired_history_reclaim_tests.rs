// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Store-level reclamation: ordering, sharing, quota and crash cuts.
use super::*;

fn identity(n: u8) -> BlockIdExt {
    BlockIdExt::with_params(
        rtos_block::ShardIdent::masterchain(),
        u32::from(n),
        UInt256::from([n; 32]),
        UInt256::from([n.wrapping_add(1); 32]),
    )
}
fn domain() -> Domain {
    Domain { zero: identity(0).to_string(), init: identity(0).to_string() }
}
fn names(root: &Path, extension: &str) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(extension))
        .collect()
}
fn blob_name(bytes: &[u8]) -> String {
    format!("{}.blob", digest(bytes))
}
fn never(_: &BlockIdExt, _: &[BlockIdExt]) -> Result<bool> {
    Ok(false)
}
/// Every manifest present must still read with all of its blobs.
fn assert_consistent(store: &Store) {
    for manifest in store.manifests(&domain()).unwrap() {
        let id: BlockIdExt = manifest.id.parse().unwrap();
        assert!(store.read(&domain(), &id).unwrap().is_some(), "manifest {id} lost a blob");
    }
}

#[test]
fn retired_history_reclaim_of_empty_store_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    for floor in [None, Some(identity(9))] {
        let report = store.reclaim(&domain(), floor.as_ref(), &mut never).unwrap();
        assert_eq!(report, ReclaimReport::default());
    }
    assert_eq!(names(dir.path(), ""), ["owner.lock".to_owned()].into());
}

#[test]
fn retired_history_reclaim_without_floor_drops_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    for seq in 1..=3 {
        store.commit(domain(), identity(seq), -239, vec![seq; 8], vec![]).unwrap();
    }
    let before = names(dir.path(), "");
    let mut asked = 0;
    let report = store
        .reclaim(&domain(), None, &mut |_, _| {
            asked += 1;
            Ok(false)
        })
        .unwrap();
    assert_eq!(report, ReclaimReport::default());
    assert_eq!(asked, 0, "no floor must not even consult debt");
    assert_eq!(names(dir.path(), ""), before);
}

#[test]
fn retired_history_reclaim_keeps_floor_above_floor_and_needed_anchors() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    for seq in 1..=6 {
        store.commit(domain(), identity(seq), -239, vec![seq; 8], vec![]).unwrap();
    }
    // Floor at 4: 1..=3 strictly below; 2 still needed by debt.
    let mut asked = Vec::new();
    let report = store
        .reclaim(&domain(), Some(&identity(4)), &mut |id, _| {
            asked.push(id.seq_no());
            Ok(id.seq_no() == 2)
        })
        .unwrap();
    asked.sort();
    assert_eq!(asked, vec![1, 2, 3], "only anchors strictly below the floor are candidates");
    assert_eq!(report, ReclaimReport { manifests: 2, blobs: 2, temporaries: 0 });
    for seq in 1..=6 {
        let present = store.read(&domain(), &identity(seq)).unwrap().is_some();
        assert_eq!(present, !matches!(seq, 1 | 3), "anchor {seq}");
        assert_eq!(dir.path().join(blob_name(&[seq; 8])).exists(), present, "blob {seq}");
    }
    drop(store);
    // Cold reopen observes exactly the same store.
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    assert_consistent(&store);
    assert_eq!(store.usage().unwrap().1, 4);
}

#[test]
fn retired_history_reclaim_keeps_blob_shared_with_a_kept_anchor() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    store.commit(domain(), identity(1), -239, vec![9; 16], vec![]).unwrap();
    store.commit(domain(), identity(5), -239, vec![9; 16], vec![]).unwrap();
    store.commit(domain(), identity(2), -239, vec![2; 16], vec![]).unwrap();
    let report = store.reclaim(&domain(), Some(&identity(3)), &mut never).unwrap();
    assert_eq!(report, ReclaimReport { manifests: 2, blobs: 1, temporaries: 0 });
    assert!(dir.path().join(blob_name(&[9; 16])).exists(), "shared blob deleted");
    assert!(!dir.path().join(blob_name(&[2; 16])).exists());
    assert_eq!(store.read(&domain(), &identity(5)).unwrap().unwrap().state, vec![9; 16]);
    // Once the last referencing anchor goes, so does the blob.
    let report = store.reclaim(&domain(), Some(&identity(6)), &mut never).unwrap();
    assert_eq!(report, ReclaimReport { manifests: 1, blobs: 1, temporaries: 0 });
    assert_eq!(names(dir.path(), ""), ["owner.lock".to_owned()].into());
}

#[test]
fn retired_history_reclaim_frees_a_full_anchor_quota() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    for seq in 1..=128 {
        store.commit(domain(), identity(seq), -239, vec![seq; 4], vec![]).unwrap();
    }
    let full = store.commit(domain(), identity(129), -239, vec![1; 3], vec![]).unwrap_err();
    assert!(full.to_string().contains("anchor quota"));
    // A full store is still reclaimable; anchors with debt stay.
    let report = store
        .reclaim(&domain(), Some(&identity(65)), &mut |id, _| Ok(id.seq_no() % 2 == 0))
        .unwrap();
    assert_eq!(report.manifests, 32);
    assert_eq!(store.usage().unwrap().1, 96);
    store.commit(domain(), identity(129), -239, vec![1; 3], vec![]).unwrap();
    assert_consistent(&store);
}

#[test]
fn retired_history_reclaim_never_drops_other_domains_or_their_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    let other = Domain { init: identity(7).to_string(), ..domain() };
    store.commit(other.clone(), identity(1), -239, vec![4; 8], vec![]).unwrap();
    store.commit(domain(), identity(1), -239, vec![4; 8], vec![]).unwrap();
    let report = store.reclaim(&domain(), Some(&identity(9)), &mut never).unwrap();
    assert_eq!(report, ReclaimReport { manifests: 1, blobs: 0, temporaries: 0 });
    assert_eq!(store.read(&other, &identity(1)).unwrap().unwrap().state, vec![4; 8]);
    assert!(store.read(&domain(), &identity(1)).unwrap().is_none());
}

#[test]
fn retired_history_reclaim_collects_orphans_and_temporaries() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    store.fail_manifest = true;
    assert!(store.commit(domain(), identity(1), -239, vec![3; 8], vec![]).is_err());
    store.fail_manifest = false;
    assert!(dir.path().join(blob_name(&[3; 8])).exists(), "failed commit left no orphan");
    store.commit(domain(), identity(4), -239, vec![4; 8], vec![]).unwrap();
    std::fs::write(dir.path().join("abc.json.tmp"), b"{").unwrap();
    std::fs::write(dir.path().join(format!("{}.tmp", blob_name(&[5; 8]))), [5; 2]).unwrap();
    let report = store.reclaim(&domain(), Some(&identity(2)), &mut never).unwrap();
    assert_eq!(report, ReclaimReport { manifests: 0, blobs: 1, temporaries: 2 });
    assert_eq!(
        names(dir.path(), ""),
        [
            "owner.lock".to_owned(),
            blob_name(&[4; 8]),
            format!("{}.json", anchor_name(&domain(), &identity(4)))
        ]
        .into()
    );
}

#[test]
fn retired_history_reclaim_refuses_unknown_entries_and_keep_errors_without_change() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    store.commit(domain(), identity(1), -239, vec![1; 8], vec![]).unwrap();
    store.commit(domain(), identity(2), -239, vec![2; 8], vec![]).unwrap();
    let before = names(dir.path(), "");
    let error = store
        .reclaim(&domain(), Some(&identity(9)), &mut |id, _| {
            if id.seq_no() == 2 {
                fail!("debt unreadable")
            }
            Ok(false)
        })
        .unwrap_err();
    assert!(error.to_string().contains("debt unreadable"));
    assert_eq!(names(dir.path(), ""), before, "a failed decision changed the store");
    std::fs::write(dir.path().join("stray.bin"), b"x").unwrap();
    assert!(store.reclaim(&domain(), Some(&identity(9)), &mut never).is_err());
    std::fs::remove_file(dir.path().join("stray.bin")).unwrap();
    let manifest = dir.path().join(format!("{}.json", anchor_name(&domain(), &identity(2))));
    let bytes = std::fs::read(&manifest).unwrap();
    std::fs::write(&manifest, b"{").unwrap();
    assert!(store.reclaim(&domain(), Some(&identity(9)), &mut never).is_err());
    std::fs::write(&manifest, bytes).unwrap();
    assert_eq!(names(dir.path(), ""), before);
}

const CRASH_ROOT: &str = "RTOS_HISTORY_RECLAIM_CRASH_ROOT";
const CUTS: [&str; 4] = ["manifest-unlinked", "manifests-synced", "blob-unlinked", "blobs-synced"];

fn crash_fixture(root: &Path) {
    let store = Store::open(root.to_owned(), Limits::default()).unwrap();
    store.commit(domain(), identity(1), -239, vec![1; 32], vec![]).unwrap();
    store.commit(domain(), identity(2), -239, vec![7; 32], vec![]).unwrap();
    store.commit(domain(), identity(3), -239, vec![3; 32], vec![]).unwrap();
    store.commit(domain(), identity(9), -239, vec![7; 32], vec![]).unwrap();
}

/// Child half of the crash matrix: one real pass, killed at the named step.
#[test]
fn retired_history_reclaim_crash_child() {
    let Some(root) = std::env::var_os(CRASH_ROOT) else {
        return;
    };
    let store = Store::open(PathBuf::from(root), Limits::default()).unwrap();
    store.reclaim(&domain(), Some(&identity(5)), &mut never).unwrap();
    // Reaching here means the cut was never hit.
    std::process::exit(0);
}

#[test]
fn retired_history_reclaim_crash_at_every_step_keeps_manifests_whole() {
    for cut in CUTS {
        let dir = tempfile::tempdir().unwrap();
        crash_fixture(dir.path());
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "retired_history::reclaim_tests::retired_history_reclaim_crash_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CRASH_ROOT, dir.path())
            .env("RTOS_HISTORY_RECLAIM_CRASH_CUT", cut)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(23),
            "{cut}: child did not die at the cut: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
        // No manifest may point at a missing blob, at any cut.
        assert_consistent(&store);
        assert!(store.read(&domain(), &identity(9)).unwrap().is_some(), "{cut}: kept anchor lost");
        let remaining = names(dir.path(), ".json").len();
        match cut {
            "manifest-unlinked" => assert_eq!(remaining, 3, "{cut}"),
            _ => assert_eq!(remaining, 1, "{cut}"),
        }
        // The next pass completes the work and collects every orphan.
        store.reclaim(&domain(), Some(&identity(5)), &mut never).unwrap();
        assert_eq!(
            names(dir.path(), ""),
            [
                "owner.lock".to_owned(),
                blob_name(&[7; 32]),
                format!("{}.json", anchor_name(&domain(), &identity(9)))
            ]
            .into(),
            "{cut}"
        );
        assert_consistent(&store);
    }
}

/// Red control: deleting blobs before the manifest unlinks are durable, the
/// order this pass forbids, leaves a manifest that no longer reads.
#[test]
fn retired_history_reclaim_red_control_blob_first_breaks_a_manifest() {
    let dir = tempfile::tempdir().unwrap();
    crash_fixture(dir.path());
    let store = Store::open(dir.path().to_owned(), Limits::default()).unwrap();
    std::fs::remove_file(dir.path().join(blob_name(&[1; 32]))).unwrap();
    // A crash here, before the manifest unlink, would strand anchor 1.
    assert!(store.read(&domain(), &identity(1)).is_err());
}
