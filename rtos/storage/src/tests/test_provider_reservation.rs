// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::db::rocksdb::{destroy_rocks_db, AccessType, RocksDb};
use std::{sync::Arc, time::Duration};

fn writable(path: &Path) -> rtos_block::Result<Arc<RocksDb>> {
    RocksDb::new(
        path.parent().unwrap(),
        path.file_name().unwrap().to_str().unwrap(),
        None,
        AccessType::ReadWrite,
    )
}
fn invalid_path<T>(result: rtos_block::Result<T>) -> bool {
    result.err().is_some_and(|error| {
        matches!(error.downcast_ref::<ReservationError>(), Some(ReservationError::InvalidPath(_)))
    })
}
fn busy<T>(result: rtos_block::Result<T>) -> bool {
    result.err().is_some_and(|error| {
        matches!(error.downcast_ref::<ReservationError>(), Some(ReservationError::Busy(_)))
    })
}

#[cfg(unix)]
#[test]
fn simultaneous_alias_opens_have_one_owner_and_reopen_after_close() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("db");
    let alias = dir.path().join("alias");
    fs::create_dir(&real).unwrap();
    std::os::unix::fs::symlink(&real, &alias).unwrap();
    let start = Arc::new(std::sync::Barrier::new(3));
    let handles: Vec<_> = [real.clone(), alias.clone()]
        .into_iter()
        .map(|path| {
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                writable(&path)
            })
        })
        .collect();
    start.wait();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners = results.iter().filter(|r| r.is_ok()).count();
    let losers_busy = results
        .iter()
        .filter_map(|r| r.as_ref().err())
        .all(|e| matches!(e.downcast_ref::<ReservationError>(), Some(ReservationError::Busy(_))));
    if let Some(owner) = results.iter().find_map(|r| r.as_ref().ok()) {
        owner.db().put(b"kept", b"value").unwrap();
        owner.sync_wal().unwrap();
    }
    drop(results);
    assert_eq!(winners, 1, "simultaneous writable aliases escaped exclusion");
    assert!(losers_busy);
    let reopened = writable(&alias).unwrap();
    assert_eq!(reopened.db().get(b"kept").unwrap(), Some(b"value".to_vec()));
}

#[test]
fn failed_native_open_releases_identity_for_repaired_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let db = writable(&path).unwrap();
    db.db().put(b"kept", b"value").unwrap();
    db.sync_wal().unwrap();
    drop(db);
    let current = path.join("CURRENT");
    let original = fs::read(&current).unwrap();
    fs::write(&current, b"not-a-manifest\n").unwrap();
    let failed = writable(&path);
    fs::write(&current, original).unwrap();
    let error = failed.err().expect("malformed CURRENT must fail in native open");
    assert!(
        error.downcast_ref::<rocksdb::Error>().is_some(),
        "failure was not from native open: {error}"
    );
    let reopened = writable(&path).unwrap();
    assert_eq!(reopened.db().get(b"kept").unwrap(), Some(b"value".to_vec()));
}

#[test]
fn static_destroy_refuses_live_provider_and_instance_destroy_releases_afterward() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let db = writable(&path).unwrap();
    db.db().put(b"kept", b"value").unwrap();
    db.sync_wal().unwrap();
    assert!(
        busy(RocksDb::destroy_db(&path)),
        "static destroy bypassed a live provider reservation"
    );
    assert_eq!(db.db().get(b"kept").unwrap(), Some(b"value".to_vec()));
    let mut db = Arc::try_unwrap(db).ok().unwrap();
    assert!(db.destroy().unwrap());
    let db = Arc::new(db);
    assert!(db.bind_archive_domain(crate::archives::context::ArchiveDomain::new()).is_err());
    drop(db);
    let reopened = writable(&path).unwrap();
    assert_eq!(reopened.db().get(b"kept").unwrap(), None);
}

#[test]
fn instance_destroy_preserves_native_owner_when_nested_provider_is_active() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("db");
    let parent = writable(&parent_path).unwrap();
    parent.db().put(b"kept", b"value").unwrap();
    let child = writable(&parent_path.join("child")).unwrap();
    let mut parent = Arc::try_unwrap(parent).ok().unwrap();
    assert!(busy(parent.destroy()), "parent destruction ignored a live nested provider");
    assert_eq!(parent.db().get(b"kept").unwrap(), Some(b"value".to_vec()));
    drop(child);
    assert!(parent.destroy().unwrap());
}

#[test]
fn open_parent_then_destroy_child_conflicts_before_creation() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let child = parent.join("child");
    let held = PathIntent::reserve(normalize(&parent).unwrap(), Intent::Open).unwrap();
    let error = ProviderReservation::destroy(&child)
        .err()
        .expect("child destroy bypassed parent Open intent");
    assert!(matches!(error, ReservationError::Busy(_)));
    assert!(!parent.exists());
    drop(held);
}

#[test]
fn open_parent_then_destroy_registered_child_root_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let child_path = parent_path.join("child");
    let parent = writable(&parent_path).unwrap();
    parent.db().put(b"kept", b"value").unwrap();
    let child = writable(&child_path).unwrap();
    // An unregistered path below the open parent is still refused.
    let raw = parent_path.join("raw");
    fs::create_dir(&raw).unwrap();
    assert!(busy(RocksDb::destroy_db(&raw)), "path destroy inside an open provider");
    assert!(raw.exists());
    // The child's own registration destroys it while the parent stays open.
    let mut child = Arc::try_unwrap(child).ok().unwrap();
    assert!(child.destroy().unwrap());
    assert!(!child_path.exists(), "the registered child root was not destroyed");
    assert_eq!(parent.db().get(b"kept").unwrap(), Some(b"value".to_vec()));
    parent.db().put(b"after", b"value").unwrap();
    parent.sync_wal().unwrap();
    drop(parent);
    let reopened = writable(&parent_path).unwrap();
    assert_eq!(reopened.db().get(b"after").unwrap(), Some(b"value".to_vec()));
}

#[test]
fn destroy_parent_is_refused_while_registered_child_is_open_or_destroying() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let child_path = parent_path.join("child");
    let parent = writable(&parent_path).unwrap();
    let child = ProviderReservation::open(&child_path).unwrap();
    let mut parent = Arc::try_unwrap(parent).ok().unwrap();
    assert!(busy(parent.destroy()), "parent destroy ignored an open child root");
    child.begin_destroy().unwrap();
    assert!(busy(parent.destroy()), "parent destroy ignored a destroying child root");
    assert!(busy(RocksDb::destroy_db(&parent_path)), "path destroy ignored a child root");
    assert!(parent_path.exists() && child_path.exists());
    drop(child);
    assert!(parent.destroy().unwrap());
}

#[test]
fn destroy_child_then_open_parent_conflicts_before_creation() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let child = parent.join("child");
    let held = PathIntent::reserve(normalize(&child).unwrap(), Intent::Destroy).unwrap();
    let error = ProviderReservation::open(&parent)
        .err()
        .expect("parent Open bypassed child Destroy intent");
    assert!(matches!(error, ReservationError::Busy(_)));
    assert!(!parent.exists());
    drop(held);
}

#[test]
fn destroying_registered_child_root_then_open_parent_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let child = parent.join("child");
    let held = ProviderReservation::open(&child).unwrap();
    held.begin_destroy().unwrap();
    let opened = ProviderReservation::open(&parent).expect("parent open beside a root destroy");
    // The destroying root still excludes itself and anything below it.
    assert!(matches!(ProviderReservation::open(&child), Err(ReservationError::Busy(_))));
    assert!(matches!(
        ProviderReservation::open(&child.join("nested")),
        Err(ReservationError::Busy(_))
    ));
    drop(opened);
    drop(held);
}

#[cfg(unix)]
#[test]
fn replacement_path_and_renamed_original_inode_both_remain_reserved() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("db");
    let renamed = dir.path().join("old");
    let held = ProviderReservation::open(&original).unwrap();
    fs::rename(&original, &renamed).unwrap();
    fs::create_dir(&original).unwrap();
    fs::write(original.join("replacement"), b"preserve me").unwrap();
    assert!(busy(writable(&original)), "same reserved path accepted a replacement inode");
    assert!(busy(writable(&renamed)), "renamed original inode escaped physical exclusion");
    assert!(matches!(held.verify(), Err(ReservationError::IdentityChanged(_))));
    assert!(held.remove_directory_if_present().is_err());
    assert_eq!(fs::read(original.join("replacement")).unwrap(), b"preserve me");
    drop(held);
    let new = writable(&original).unwrap();
    drop(new);
    let old = writable(&renamed).unwrap();
    drop(old);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_cleanup_observer_retains_actual_destructive_owner() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    drop(writable(&path).unwrap());
    let (entered_send, entered_receive) = tokio::sync::oneshot::channel();
    let (release_send, release_receive) = std::sync::mpsc::channel();
    let (finished_send, finished_receive) = tokio::sync::oneshot::channel();
    CLEANUP_GATES.get_or_init(Default::default).lock().unwrap().insert(
        fs::canonicalize(&path).unwrap(),
        CleanupGate { entered: entered_send, release: release_receive, finished: finished_send },
    );
    let root = dir.path().to_str().unwrap().to_owned();
    let observer = tokio::spawn(async move { destroy_rocks_db(&root, "db").await });
    tokio::time::timeout(Duration::from_secs(20), entered_receive).await.unwrap().unwrap();
    observer.abort();
    let cancelled = observer.await.unwrap_err().is_cancelled();
    let assertions = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert!(cancelled);
        assert!(busy(writable(&path)), "cancelled cleanup observer released live exclusion");
        assert!(busy(writable(&path.join("child"))), "destructive owner allowed a nested provider");
        assert!(!path.join("child").exists());
    }));
    release_send.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(20), finished_receive).await.unwrap().unwrap();
    assertions.unwrap_or_else(|p| std::panic::resume_unwind(p));
    assert!(!path.exists());
    assert!(dir.path().exists(), "cleanup removed an ancestor directory");
    drop(writable(&path).unwrap());
}

#[tokio::test]
async fn missing_cleanup_preserves_empty_parent_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!RocksDb::destroy_db(dir.path().join("missing")).unwrap());
    destroy_rocks_db(dir.path().to_str().unwrap(), "missing").await.unwrap();
    assert!(dir.path().exists());
    assert!(!dir.path().join("missing").exists());
}

#[test]
fn existing_reservation_and_native_open_never_create_missing_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing/db");
    assert!(ProviderReservation::open_existing(&missing).is_err());
    assert!(!dir.path().join("missing").exists());
    let empty = dir.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let owner = ProviderReservation::open_existing(&empty).unwrap();
    assert!(RocksDb::open_existing_for_recovery(owner, None).is_err());
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
    // Failure releases the reservation without leaving a fabricated DB.
    ProviderReservation::open_existing(&empty).unwrap().verify_existing().unwrap();
    let ordinary = ProviderReservation::open(&empty).unwrap();
    assert!(RocksDb::open_existing_for_recovery(ordinary, None).is_err());
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn existing_reservation_rejects_symlinks_and_retains_exclusion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    drop(writable(&path).unwrap());
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    assert!(ProviderReservation::open_existing(&alias).is_err());
    let owner = ProviderReservation::open_existing(&path).unwrap();
    assert!(busy(writable(&path)));
    assert!(ProviderReservation::open_existing(&path).is_err());
    let db = RocksDb::open_existing_for_recovery(owner, None).unwrap();
    let retained = db.clone();
    drop(db);
    assert!(busy(writable(&path)));
    drop(retained);
    let owner = ProviderReservation::open_existing(&path).unwrap();
    owner.verify_existing().unwrap();
    fs::rename(&path, dir.path().join("moved")).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(owner.verify_existing().is_err());
}

#[test]
fn existing_recovery_open_preserves_legacy_families_and_pending_controls() {
    use crate::{
        archives::recovery_root::{PARTICIPANT_KEY, ROOT_KEY},
        db::rocksdb::{LAST_UNNEEDED_KEY_BLOCK, NODE_STATE_DB_NAME},
        traits::Serializable,
    };
    use rtos_block::{BlockIdExt, ShardIdent};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    options.create_missing_column_families(true);
    let mut names: Vec<_> = (0..100).map(|n| format!("untouched_{n}")).collect();
    names.extend([NODE_STATE_DB_NAME.to_string(), "status_db_0".to_string()]);
    let native =
        rocksdb::DBWithThreadMode::<rocksdb::MultiThreaded>::open_cf(&options, &path, &names)
            .unwrap();
    let cutoff =
        BlockIdExt::with_params(ShardIdent::masterchain(), 100, [1; 32].into(), [2; 32].into());
    native
        .put_cf(
            &native.cf_handle(NODE_STATE_DB_NAME).unwrap(),
            LAST_UNNEEDED_KEY_BLOCK,
            cutoff.serialize(),
        )
        .unwrap();
    // Clean status row permits normal legacy cleanup, so preservation here
    // proves the existing-only policy independently of pending-root refusal.
    native.put_cf(&native.cf_handle("status_db_0").unwrap(), b"SlicedMode", b"original").unwrap();
    native.flush_wal(true).unwrap();
    let identity = native.get_db_identity().unwrap();
    drop(native);
    let owner = ProviderReservation::open_existing(&path).unwrap();
    let mut cf_options = std::collections::HashMap::new();
    cf_options.insert("must_not_create".to_string(), rocksdb::Options::default());
    let db = RocksDb::open_existing_for_recovery(owner, cf_options).unwrap();
    assert_eq!(db.db().get_db_identity().unwrap(), identity);
    assert!(db.db().cf_handle("must_not_create").is_none());
    assert_eq!(
        db.db()
            .get_cf(&db.db().cf_handle("status_db_0").unwrap(), b"SlicedMode")
            .unwrap()
            .as_deref(),
        Some(b"original".as_slice())
    );
    db.db().put(ROOT_KEY, b"future-root-format").unwrap();
    db.db().put(PARTICIPANT_KEY, b"future-participant-format").unwrap();
    db.sync_wal().unwrap();
    drop(db);
    let owner = ProviderReservation::open_existing(&path).unwrap();
    let db = RocksDb::open_existing_for_recovery(owner, None).unwrap();
    assert_eq!(db.db().get(ROOT_KEY).unwrap().as_deref(), Some(b"future-root-format".as_slice()));
    assert_eq!(
        db.db().get(PARTICIPANT_KEY).unwrap().as_deref(),
        Some(b"future-participant-format".as_slice())
    );
    assert!(db.db().cf_handle("status_db_0").is_some());
    assert!(crate::archives::recovery_guard::ensure_root_controls_clear(db.db()).is_err());
}

#[cfg(unix)]
#[test]
fn bootstrap_alias_owner_detects_retargeting_and_cannot_be_used_as_strict_owner() {
    let dir = tempfile::tempdir().unwrap();
    let first = dir.path().join("first");
    let second = dir.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&first, &alias).unwrap();
    let mut owner = ProviderReservation::inspect_existing(&alias).unwrap().into_owner();
    owner.verify().unwrap();
    assert!(owner.verify_existing().is_err());
    assert!(owner.require_strict_path().is_err());
    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&second, &alias).unwrap();
    assert!(owner.verify().is_err());
    assert!(ProviderReservation::open_existing(&first).is_err());
    drop(owner);
    ProviderReservation::open_existing(&first).unwrap();
    let missing = dir.path().join("missing");
    assert!(ProviderReservation::inspect_existing(&missing).is_err());
    assert!(!missing.exists());
}

fn wal_files(path: &Path) -> Vec<std::ffi::OsString> {
    let mut files: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".log"))
        .collect();
    files.sort();
    files
}

#[cfg(unix)]
#[test]
fn registered_child_destroy_refuses_a_link_to_the_enclosing_provider() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let child_path = parent_path.join("child");
    let parent = writable(&parent_path).unwrap();
    parent.db().put(b"kept", b"value").unwrap();
    parent.sync_wal().unwrap();
    let wal = wal_files(&parent_path);
    assert!(!wal.is_empty(), "the parent has a WAL to protect");
    let child = writable(&child_path).unwrap();
    std::os::unix::fs::symlink(&parent_path, child_path.join("archive")).unwrap();
    let mut child = Arc::try_unwrap(child).ok().unwrap();
    let error = child.destroy().err().expect("a linked WAL archive was followed");
    assert!(
        matches!(error.downcast_ref::<ReservationError>(), Some(ReservationError::InvalidPath(_))),
        "{error}"
    );
    assert_eq!(wal_files(&parent_path), wal, "the parent's WAL files were touched");
    assert!(child_path.exists());
    // A link deeper in the tree is refused the same way.
    fs::remove_file(child_path.join("archive")).unwrap();
    fs::create_dir(child_path.join("nested")).unwrap();
    std::os::unix::fs::symlink(&parent_path, child_path.join("nested").join("link")).unwrap();
    assert!(child.destroy().is_err(), "a nested link was followed");
    fs::remove_file(child_path.join("nested").join("link")).unwrap();
    fs::remove_dir(child_path.join("nested")).unwrap();
    // The refused attempts left the child open and usable.
    child.db().put(b"child", b"value").unwrap();
    assert!(child.destroy().unwrap());
    assert!(!child_path.exists());
    assert_eq!(wal_files(&parent_path), wal);
    assert_eq!(parent.db().get(b"kept").unwrap(), Some(b"value".to_vec()));
}

#[cfg(unix)]
#[test]
fn child_root_resolving_to_the_enclosing_provider_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let parent = writable(&parent_path).unwrap();
    let alias = parent_path.join("alias");
    std::os::unix::fs::symlink(&parent_path, &alias).unwrap();
    assert!(busy(writable(&alias)), "a child root aliasing its parent was opened");
    assert!(busy(RocksDb::destroy_db(&alias)), "a child root aliasing its parent was destroyed");
    let up = parent_path.join("up");
    std::os::unix::fs::symlink(dir.path(), &up).unwrap();
    assert!(busy(RocksDb::destroy_db(&up)), "an ancestor of an open provider was destroyed");
    assert!(parent_path.exists());
    drop(parent);
}

#[test]
fn child_named_like_a_rocksdb_file_is_refused_under_an_open_provider() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let parent = writable(&parent_path).unwrap();
    for name in [
        "000123.log",
        "000124.sst",
        "MANIFEST-000005",
        "CURRENT",
        "LOCK",
        "IDENTITY",
        "OPTIONS-000007",
        "LOG",
        "LOG.old.1",
        "METADB-000042",
        "archive",
    ] {
        // Some names are the parent's own files; none may be created or opened.
        let existed = parent_path.join(name).exists();
        assert!(
            invalid_path(writable(&parent_path.join(name))),
            "{name} was opened under a provider"
        );
        assert_eq!(parent_path.join(name).exists(), existed, "{name} was created");
        if existed {
            assert!(invalid_path(RocksDb::destroy_db(parent_path.join(name))), "{name} destroyed");
            continue;
        }
        let nested = parent_path.join(name).join("inner");
        assert!(invalid_path(writable(&nested)), "{name}/inner was opened under a provider");
        fs::create_dir(parent_path.join(name)).unwrap();
        assert!(invalid_path(RocksDb::destroy_db(parent_path.join(name))), "{name} destroyed");
    }
    // The real per-session names never match and stay usable.
    let session = parent_path.join(format!("candidates{}", "a1".repeat(32)));
    let child = writable(&session).unwrap();
    let mut child = Arc::try_unwrap(child).ok().unwrap();
    assert!(child.destroy().unwrap());
    drop(parent);
    // Without an open enclosing provider the name is not a hazard.
    let alone = dir.path().join("000999.log");
    drop(writable(&alone).unwrap());
}

#[test]
fn enclosing_provider_cannot_open_over_a_misnamed_child() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let child = writable(&parent_path.join("000123.log")).unwrap();
    let error = writable(&parent_path).err().expect("parent opened over a misnamed child");
    assert!(
        matches!(error.downcast_ref::<ReservationError>(), Some(ReservationError::InvalidPath(_))),
        "{error}"
    );
    drop(child);
}

#[test]
fn failed_native_destroy_keeps_the_root_reserved_and_retries() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let child_path = parent_path.join("child");
    let parent = writable(&parent_path).unwrap();
    let child = writable(&child_path).unwrap();
    child.db().put(b"child", b"value").unwrap();
    let mut child = Arc::try_unwrap(child).ok().unwrap();
    RocksDb::test_fail_next_destroy(&child_path).unwrap();
    let error = child.destroy().err().expect("the injected failure was not reported");
    assert!(error.to_string().contains("Injected native destroy failure"), "{error}");
    // The handle is closed, but the root stays reserved for destruction.
    assert!(busy(writable(&child_path)), "a failed destroy let the root reopen");
    assert!(busy(writable(&child_path.join("nested"))), "a failed destroy let a nested open in");
    assert!(child_path.exists());
    // The retry reaches native destruction and releases the root.
    assert!(child.destroy().unwrap());
    assert!(!child_path.exists());
    assert!(child.destroy().is_err(), "a destroyed handle has no reservation left");
    drop(writable(&child_path).unwrap());
    drop(parent);
}

#[test]
fn busy_registered_root_destroy_returns_without_walking_its_tree() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let child_path = parent_path.join("child");
    let parent = writable(&parent_path).unwrap();
    let nested = writable(&child_path.join("nested")).unwrap();
    // The walk recorder keys on the canonical root; the temp dir may sit
    // under a symlink, so both assertions must use the same canonical path.
    let canonical_parent = fs::canonicalize(&parent_path).unwrap();
    let mut parent = Arc::try_unwrap(parent).ok().unwrap();
    assert!(busy(parent.destroy()), "parent destroy ignored an open nested provider");
    assert!(!test_root_was_walked(&canonical_parent), "a Busy destroy walked the tree");
    drop(nested);
    assert!(parent.destroy().unwrap());
    assert!(test_root_was_walked(&canonical_parent));
}

#[test]
fn oversized_registered_root_is_refused_without_an_unbounded_walk() {
    let dir = tempfile::tempdir().unwrap();
    let parent_path = dir.path().join("parent");
    let child_path = parent_path.join("child");
    let parent = writable(&parent_path).unwrap();
    let child = writable(&child_path).unwrap();
    let bulk = child_path.join("bulk");
    fs::create_dir(&bulk).unwrap();
    for index in 0..=ROOT_WALK_LIMIT {
        fs::File::create(bulk.join(index.to_string())).unwrap();
    }
    let mut child = Arc::try_unwrap(child).ok().unwrap();
    let error = child.destroy().err().expect("an oversized root was walked to the end");
    assert!(
        matches!(
            error.downcast_ref::<ReservationError>(),
            Some(ReservationError::TooManyEntries(_))
        ),
        "{error}"
    );
    // Refused before the handle closed: the child is still open and usable.
    child.db().put(b"child", b"value").unwrap();
    fs::remove_dir_all(&bulk).unwrap();
    assert!(child.destroy().unwrap());
    drop(parent);
}

/// The public busy predicate recognises a second writable open of a held
/// directory, and only that: an unrelated failure is not busy, and the
/// directory opens again once released.
#[test]
fn provider_busy_predicate_matches_only_a_held_directory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("db");
    let first = writable(&path).unwrap();
    let error = writable(&path).err().unwrap();
    assert!(crate::db::is_provider_reservation_busy(&error));
    assert!(!crate::db::is_provider_reservation_busy(&anyhow::anyhow!("unrelated failure")));
    drop(first);
    assert!(writable(&path).is_ok());
}
