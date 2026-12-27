// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Removal of unneeded archive slices when a file cannot be deleted.
#[cfg(feature = "telemetry")]
use crate::StorageTelemetry;
use crate::{
    archives::{
        archive_manager::ArchiveManager,
        db_provider::SingleDbProvider,
        package_entry_id::PackageEntryId,
        package_entry_meta_db::{PackageEntryInfo, PackageEntryMeta},
        package_id::PackageId,
        package_index_db::PackageIndexEntry,
        ARCHIVE_SLICE_SIZE,
    },
    block_handle_db::BlockHandle,
    db::rocksdb::{AccessType, RocksDb},
    tests::utils::create_block_handle_storage,
    types::BlockMeta,
    StorageAlloc,
};
use rtos_block::{BlockIdExt, Result, ShardIdent, UInt256};
use std::{
    path::{Path, PathBuf},
    sync::{atomic::AtomicU8, Arc},
};

#[path = "test_damaged_package.rs"]
mod damaged_package;
#[path = "test_import_interrupted.rs"]
mod import_interrupted;
#[path = "test_slice_power_loss.rs"]
mod slice_power_loss;
#[path = "test_startup_cleanup.rs"]
mod startup_cleanup;
#[path = "test_unreadable_slice.rs"]
mod unreadable_slice;

/// The first two slices are unneeded; the third one stays.
const SEQNOS: [u32; 3] = [1, ARCHIVE_SLICE_SIZE + 1, 2 * ARCHIVE_SLICE_SIZE + 1];

async fn open(root: &Path, last_unneeded: u32) -> Result<(ArchiveManager, Arc<RocksDb>)> {
    let db = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
    open_with(root, db, last_unneeded).await
}

async fn open_with(
    root: &Path,
    db: Arc<RocksDb>,
    last_unneeded: u32,
) -> Result<(ArchiveManager, Arc<RocksDb>)> {
    open_at(&root.join("db"), db, last_unneeded).await
}

/// With the package files below `files`.
async fn open_at(
    files: &Path,
    db: Arc<RocksDb>,
    last_unneeded: u32,
) -> Result<(ArchiveManager, Arc<RocksDb>)> {
    let binding = db.bind_archive_domain(crate::archives::context::ArchiveDomain::new())?;
    let startup = binding.view()?.enter()?;
    let path = Arc::new(files.to_path_buf());
    let manager = ArchiveManager::with_data(
        binding.clone(),
        &startup,
        path.clone(),
        Arc::new(SingleDbProvider::new(binding, path)),
        last_unneeded,
        Arc::new(AtomicU8::new(0)),
        #[cfg(feature = "telemetry")]
        Arc::new(StorageTelemetry::default()),
        Arc::new(StorageAlloc::default()),
    )
    .await?;
    Ok((manager, db))
}

fn block(seqno: u32) -> BlockIdExt {
    let mut hash = [7u8; 32];
    hash[..4].copy_from_slice(&seqno.to_be_bytes());
    BlockIdExt::with_params(
        ShardIdent::masterchain(),
        seqno,
        UInt256::from(hash),
        UInt256::from([3; 32]),
    )
}

fn cutoff() -> BlockIdExt {
    block(2 * ARCHIVE_SLICE_SIZE)
}

async fn archive_block(
    manager: &ArchiveManager,
    db: &Arc<RocksDb>,
    seqno: u32,
) -> Result<Arc<BlockHandle>> {
    let handle = unarchived_handle(manager, db, seqno).await?;
    manager.move_to_archive(&handle, || Ok(())).await?;
    handle.set_archived();
    Ok(handle)
}

async fn unarchived_handle(
    manager: &ArchiveManager,
    db: &Arc<RocksDb>,
    seqno: u32,
) -> Result<Arc<BlockHandle>> {
    unarchived_handle_with(manager, db, seqno, BlockMeta::with_data(0, 0, 0, 0, 0)).await
}

async fn unarchived_handle_with(
    manager: &ArchiveManager,
    db: &Arc<RocksDb>,
    seqno: u32,
    meta: BlockMeta,
) -> Result<Arc<BlockHandle>> {
    let (handles, _) = create_block_handle_storage(db.clone());
    let id = block(seqno);
    let handle = handles.create_handle(id.clone(), meta, None)?.unwrap();
    manager.add_file(&PackageEntryId::Proof(&id), &seqno.to_le_bytes()).await?;
    handle.set_proof();
    handle.set_block_applied();
    Ok(handle)
}

fn pack(root: &Path, seqno: u32) -> PathBuf {
    PackageId::for_block(seqno - seqno % 100)
        .full_path(root.join("db"), &ShardIdent::masterchain())
        .unwrap()
}

/// Makes the deletion of `path` fail: a directory is in its place.
fn obstruct(path: &Path) {
    std::fs::rename(path, path.with_extension("aside")).unwrap();
    std::fs::create_dir(path).unwrap();
    std::fs::write(path.join("inner"), b"x").unwrap();
}

/// Puts back the file that `obstruct` moved away.
fn clear(path: &Path) {
    std::fs::remove_file(path.join("inner")).unwrap();
    std::fs::remove_dir(path).unwrap();
    std::fs::rename(path.with_extension("aside"), path).unwrap();
}

/// Archives `seqnos` and makes everything written so far durable.
async fn archive_all(
    manager: &ArchiveManager,
    db: &Arc<RocksDb>,
    seqnos: &[u32],
) -> Result<Vec<Arc<BlockHandle>>> {
    let mut handles = Vec::new();
    for seqno in seqnos {
        handles.push(archive_block(manager, db, *seqno).await?);
    }
    db.sync_wal()?;
    Ok(handles)
}

fn assert_removed(root: &Path, db: &Arc<RocksDb>, seqnos: &[u32]) {
    for seqno in seqnos {
        let key = seqno - seqno % ARCHIVE_SLICE_SIZE;
        assert!(!pack(root, *seqno).exists(), "a file of slice {key} is left");
        assert_eq!(slice_tables(db, key), 0, "tables of slice {key} are left");
        assert!(!index_keys(db).contains(&key), "slice {key} is still in the index");
    }
}

async fn assert_readable(manager: &ArchiveManager, handle: &BlockHandle) {
    let seqno = handle.id().seq_no();
    let bytes = readable(manager, handle).await;
    assert_eq!(bytes.expect("a live block is unreadable"), seqno.to_le_bytes());
}

async fn readable(manager: &ArchiveManager, handle: &BlockHandle) -> Result<Vec<u8>> {
    manager.get_file(handle, &PackageEntryId::Proof(handle.id())).await
}

fn finalize(db: &Arc<RocksDb>, key: u32) -> Result<()> {
    let row = PackageIndexEntry::with_data(false, true, &lockfree::map::Map::new());
    let cf = db.db().cf_handle("files").unwrap();
    db.db().put_cf(&cf, key.to_le_bytes(), serde_cbor::to_vec(&row)?)?;
    Ok(())
}

fn index_keys(db: &Arc<RocksDb>) -> Vec<u32> {
    let cf = db.db().cf_handle("files").unwrap();
    db.db()
        .iterator_cf(&cf, rocksdb::IteratorMode::Start)
        .map(|row| u32::from_le_bytes(row.unwrap().0.as_ref().try_into().unwrap()))
        .collect()
}

fn slice_tables(db: &Arc<RocksDb>, key: u32) -> usize {
    ["entry_meta_db_", "offsets_db_", "status_db_", "block_index_db_"]
        .iter()
        .filter(|name| db.db().cf_handle(&format!("{name}{key}")).is_some())
        .count()
}

/// One file of an unneeded slice cannot be deleted. The rest of the archive
/// stays usable, the other unneeded slice goes, and the next pass finishes.
#[tokio::test]
async fn failed_deletion_keeps_the_archive_open_and_is_retried() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &SEQNOS).await?;
    obstruct(&pack(root, SEQNOS[0]));
    for _ in 0..2 {
        manager.gc(&cutoff()).await;
        assert_readable(&manager, &saved[2]).await;
        assert!(readable(&manager, &saved[0]).await.is_err(), "a slice being removed was read");
        assert_removed(root, &db, &SEQNOS[1..2]);
        // The entry names what is left, and nothing the slice needs is gone.
        assert_eq!(index_keys(&db), [0, 2 * ARCHIVE_SLICE_SIZE]);
        assert_eq!(slice_tables(&db, 0), 4);
    }
    // The archive still accepts blocks.
    let next = archive_block(&manager, &db, SEQNOS[2] + 1).await?;
    assert_readable(&manager, &next).await;

    clear(&pack(root, SEQNOS[0]));
    manager.gc(&cutoff()).await;
    assert_removed(root, &db, &SEQNOS[..2]);
    assert_readable(&manager, &saved[2]).await;
    Ok(())
}

/// The removal goes on after a restart, whether or not the obstacle is gone.
#[tokio::test]
async fn failed_deletion_is_retried_at_start() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &SEQNOS).await?;
    obstruct(&pack(root, SEQNOS[0]));
    manager.gc(&cutoff()).await;
    drop((manager, db));

    let (manager, db) = open(root, cutoff().seq_no()).await?;
    assert_readable(&manager, &saved[2]).await;
    assert!(readable(&manager, &saved[0]).await.is_err(), "a slice being removed was read");
    assert_eq!(index_keys(&db), [0, 2 * ARCHIVE_SLICE_SIZE]);
    drop((manager, db));

    clear(&pack(root, SEQNOS[0]));
    let (manager, db) = open(root, cutoff().seq_no()).await?;
    assert_removed(root, &db, &SEQNOS[..2]);
    assert_readable(&manager, &saved[2]).await;
    Ok(())
}

/// The packages of a finalized slice are opened without a writer. They are
/// deleted like any other.
#[tokio::test]
async fn finalized_slice_is_removed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &SEQNOS).await?;
    drop(manager);
    finalize(&db, 0)?;
    drop(db);

    let (manager, db) = open(root, 0).await?;
    assert_readable(&manager, &saved[0]).await;
    manager.gc(&cutoff()).await;
    assert_removed(root, &db, &SEQNOS[..2]);
    assert_readable(&manager, &saved[2]).await;
    Ok(())
}

/// A slice being removed owns its files: the same slice is not created anew
/// before they are gone, and works normally afterwards.
#[tokio::test]
async fn slice_is_not_recreated_while_it_is_removed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    archive_all(&manager, &db, &SEQNOS).await?;
    obstruct(&pack(root, SEQNOS[0]));
    manager.gc(&cutoff()).await;
    let again = unarchived_handle(&manager, &db, 2).await?;
    let refused = manager.move_to_archive(&again, || Ok(())).await.unwrap_err();
    assert!(refused.to_string().contains("still being removed"), "{refused}");

    clear(&pack(root, SEQNOS[0]));
    // Nothing is unneeded for this pass: it only finishes the old removal.
    manager.gc(&block(0)).await;
    assert_removed(root, &db, &SEQNOS[..1]);
    manager.move_to_archive(&again, || Ok(())).await?;
    again.set_archived();
    manager.gc(&block(0)).await;
    assert_readable(&manager, &again).await;
    Ok(())
}

/// Whatever an entry names, a file that a live slice uses is not deleted.
#[tokio::test]
async fn removal_spares_a_file_of_a_live_slice() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &SEQNOS).await?;
    drop(manager);
    let shard = ShardIdent::masterchain();
    let named = [
        PackageEntryInfo { seqno: 2 * ARCHIVE_SLICE_SIZE, shard: shard.clone() },
        PackageEntryInfo { seqno: 1000, shard },
    ];
    let row = serde_cbor::to_vec(&PackageIndexEntry::for_removal(&named))?;
    let cf = db.db().cf_handle("files").unwrap();
    db.db().put_cf(&cf, 1000u32.to_le_bytes(), row)?;
    drop(cf);
    drop(db);
    std::fs::write(pack(root, 1000), b"left over")?;

    let (manager, db) = open(root, 0).await?;
    assert_eq!(index_keys(&db).len(), SEQNOS.len());
    assert!(!index_keys(&db).contains(&1000));
    assert!(!pack(root, 1000).exists());
    for handle in &saved {
        assert_readable(&manager, handle).await;
    }
    Ok(())
}

/// A removal that was interrupted does not go on while a repair protects a
/// block of the range.
#[tokio::test]
async fn interrupted_removal_respects_repair_custody() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    archive_all(&manager, &db, &SEQNOS).await?;
    obstruct(&pack(root, SEQNOS[0]));
    manager.gc(&cutoff()).await;
    clear(&pack(root, SEQNOS[0]));
    let authentication = db.repair_protection().authentication().await?;
    db.repair_protection().register(
        1,
        crate::repair_protection::LeaseProtection {
            artifacts: vec![block(SEQNOS[0])],
            ..Default::default()
        },
    )?;
    drop(authentication);
    manager.gc(&cutoff()).await;
    assert!(pack(root, SEQNOS[0]).exists());
    assert_eq!(index_keys(&db), [0, 2 * ARCHIVE_SLICE_SIZE]);
    Ok(())
}

/// Entries of live slices keep their stored form.
#[test]
fn live_index_entry_has_no_removal_field() -> Result<()> {
    let row = serde_cbor::to_vec(&PackageIndexEntry::new())?;
    let value: std::collections::BTreeMap<String, serde_cbor::Value> =
        serde_cbor::from_slice(&row)?;
    assert_eq!(value.keys().collect::<Vec<_>>(), ["blocks_ranges", "deleted", "finalized"]);
    assert!(PackageIndexEntry::new().removing()?.is_none());
    Ok(())
}

#[test]
fn table_drop_can_be_repeated_but_not_forced() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = RocksDb::new(dir.path(), "db", None, AccessType::ReadWrite)?;
    db.drop_table_if_present("absent")?;
    db.db().create_cf("unopened", &Default::default())?;
    db.drop_table_if_present("unopened")?;
    db.drop_table_if_present("unopened")?;
    assert!(db.db().cf_handle("unopened").is_none());
    // The state a failed native drop leaves: the lock taken, no handle.
    let _table = db.clone().table::<&str>("failed", true)?;
    db.db().drop_cf("failed")?;
    assert!(db.drop_table_if_present("failed").is_err());
    assert!(db.drop_table_if_present("failed").is_err());
    Ok(())
}

const CHILD_DIR: &str = "RTOS_REMOVAL_CRASH_DIR";
/// Two packages in the first slice, one in the second and in the live one.
const CRASH_SEQNOS: [u32; 4] = [1, 101, ARCHIVE_SLICE_SIZE + 1, 2 * ARCHIVE_SLICE_SIZE + 1];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_crash_child_entry() -> Result<()> {
    let Some(dir) = std::env::var_os(CHILD_DIR) else { return Ok(()) };
    let (manager, db) = open(Path::new(&dir), 0).await?;
    archive_all(&manager, &db, &CRASH_SEQNOS).await?;
    println!("\nARCHIVED");
    manager.gc(&cutoff()).await;
    println!("\nNOT CRASHED");
    Ok(())
}

/// Handles as the node has them after a restart, kept apart from the crash.
fn restarted_handles(root: &Path) -> Result<Vec<Arc<BlockHandle>>> {
    let db = RocksDb::new(root, "handles", None, AccessType::ReadWrite)?;
    let (handles, _) = create_block_handle_storage(db);
    CRASH_SEQNOS
        .iter()
        .map(|seqno| {
            let handle = handles
                .create_handle(block(*seqno), BlockMeta::with_data(0, 0, 0, 0, 0), None)?
                .unwrap();
            handle.set_proof();
            handle.set_block_applied();
            handle.set_archived();
            Ok(handle)
        })
        .collect()
}

/// The process ends before or after any step of a removal, and unsynced index
/// writes are lost. The next start finds each slice whole or finishes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_continues_after_a_crash_at_every_step() -> Result<()> {
    let cuts = [
        ("archive_gc.before_mark:1", false),
        ("archive_gc.after_mark:1", true),
        ("slice_removal.after_file:1", true),
        ("slice_removal.after_file:2", true),
        ("slice_removal.after_files:1", true),
        ("slice_removal.after_table:1", true),
        ("slice_removal.after_table:2", true),
        ("slice_removal.after_table:3", true),
        ("slice_removal.after_table:4", true),
        ("archive_gc.after_index_delete:1", true),
    ];
    for (cut, marked) in cuts {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "archives::file_maps::removal_tests::removal_crash_child_entry"])
            .args(["--nocapture", "--test-threads=1"])
            .env(CHILD_DIR, root)
            .env("RTOS_CRASH_BUFFERED_WAL", "1")
            .env("RTOS_CRASH_CUT", cut)
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stdout.contains("ARCHIVED"), "{cut}: {stdout} {stderr}");
        assert!(!stdout.contains("NOT CRASHED"), "{cut} was not reached");
        assert!(stderr.contains("CRASH_CUT"), "{cut}: ended elsewhere: {stderr}");

        let (manager, db) = open(root, 0).await?;
        let handles = restarted_handles(root)?;
        if marked {
            assert_removed(root, &db, &CRASH_SEQNOS[..2]);
        } else {
            assert_readable(&manager, &handles[0]).await;
            assert_readable(&manager, &handles[1]).await;
        }
        assert_readable(&manager, &handles[2]).await;
        assert_readable(&manager, &handles[3]).await;
        manager.gc(&cutoff()).await;
        assert_removed(root, &db, &CRASH_SEQNOS[..3]);
        assert_readable(&manager, &handles[3]).await;
        eprintln!("REMOVAL_CRASH {cut} ok");
    }
    Ok(())
}

/// A pass is cancelled while its job deletes files. The job goes on, and the
/// next pass waits for it, so the slice number is not free before the job ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_pass_waits_for_the_job_of_a_cancelled_one() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let manager = Arc::new(manager);
    let handles = archive_all(&manager, &db, &SEQNOS).await?;
    let pass = || {
        let manager = manager.clone();
        tokio::spawn(async move { manager.gc(&cutoff()).await })
    };
    let (reached, stopped) = std::sync::mpsc::channel();
    let (go_on, wait) = std::sync::mpsc::channel();
    *crate::archives::slice_removal::STOP.lock().unwrap() = Some((pack(root, 1), reached, wait));

    let first = pass();
    tokio::task::spawn_blocking(move || stopped.recv_timeout(std::time::Duration::from_secs(60)))
        .await??;
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());

    let mut second = pass();
    let waited = tokio::time::timeout(std::time::Duration::from_secs(1), &mut second).await;
    assert!(waited.is_err(), "the next pass did not wait for the job");
    assert!(db.repair_protection().try_deletion().is_none(), "the job has no guard");
    assert!(pack(root, 1).exists(), "the job was not stopped");
    assert!(index_keys(&db).contains(&0), "the slice number is free");

    go_on.send(())?;
    second.await?;
    assert_removed(root, &db, &SEQNOS[..2]);
    assert_readable(&manager, &handles[2]).await;
    Ok(())
}
