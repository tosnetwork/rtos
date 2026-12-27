// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Nothing is written in the place of a slice that is there but not in use.
use super::*;
use crate::archives::truncation_selection::TruncationSelection;
use std::collections::BTreeMap;

const SLICE: u32 = ARCHIVE_SLICE_SIZE;

/// All rows of the tables of a slice.
fn rows(db: &Arc<RocksDb>, key: u32) -> BTreeMap<(&'static str, Vec<u8>), Vec<u8>> {
    let mut rows = BTreeMap::new();
    for name in ["entry_meta_db_", "offsets_db_", "status_db_", "block_index_db_"] {
        let cf = db.db().cf_handle(&format!("{name}{key}")).unwrap();
        for row in db.db().iterator_cf(&cf, rocksdb::IteratorMode::Start) {
            let (key, value) = row.unwrap();
            rows.insert((name, key.to_vec()), value.to_vec());
        }
    }
    rows
}

/// Takes the row without which the slice cannot be read, or puts it back.
fn first_row(db: &Arc<RocksDb>, key: u32, restore: Option<&[u8]>) -> Result<Vec<u8>> {
    let cf = db.db().cf_handle(&format!("entry_meta_db_{key}")).unwrap();
    let index = 0u32.to_le_bytes();
    if let Some(row) = restore {
        db.db().put_cf(&cf, index, row)?;
        return Ok(row.to_vec());
    }
    let row = db.db().get_cf(&cf, index)?.expect("no row to take");
    db.db().delete_cf(&cf, index)?;
    Ok(row)
}

async fn key_block(
    manager: &ArchiveManager,
    db: &Arc<RocksDb>,
    seqno: u32,
) -> Result<Arc<BlockHandle>> {
    let meta = BlockMeta::with_data(crate::block_handle_db::FLAG_KEY_BLOCK, 0, 0, 0, 0);
    let handle = unarchived_handle_with(manager, db, seqno, meta).await?;
    manager.move_to_archive(&handle, || Ok(())).await?;
    handle.set_archived();
    Ok(handle)
}

/// The newest slice cannot be opened, although its files are intact. Without it
/// no block could be archived, so the start is refused, and nothing is created
/// in its place.
#[tokio::test]
async fn newest_unreadable_slice_is_not_created_anew() -> Result<()> {
    for newest in [0, 12_345] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let mut saved = archive_all(&manager, &db, &[1, 101]).await?;
        if newest != 0 {
            saved.push(key_block(&manager, &db, newest).await?);
        }
        assert_eq!(index_keys(&db).last(), Some(&newest));
        drop(manager);
        let row = first_row(&db, newest, None)?;
        let before = [rows(&db, 0), rows(&db, newest)];
        drop(db);
        let file = std::fs::read(pack(root, 1))?;
        for _ in 0..2 {
            let e = open(root, 0).await.err().expect("started without the newest slice");
            let expected = format!("Cannot open archive slice {newest},");
            assert!(format!("{e:#}").contains(&expected), "{e:#}");
            assert!(format!("{e:#}").contains("Restore the whole database"), "{e:#}");
        }
        let db = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
        assert!([rows(&db, 0), rows(&db, newest)] == before, "rows of a slice were changed");
        assert_eq!(std::fs::read(pack(root, 1))?, file);
        first_row(&db, newest, Some(&row))?;
        drop(db);
        let (manager, db) = open(root, 0).await?;
        saved.push(archive_block(&manager, &db, newest + 102).await?);
        for handle in &saved {
            assert_readable(&manager, handle).await;
        }
    }
    Ok(())
}

/// An older slice is unreadable at a start. A block of its range is refused,
/// whether the slice starts at a multiple of the size or at a key block, and
/// after the repair everything is there.
#[tokio::test]
async fn older_unreadable_slice_is_not_created_anew() -> Result<()> {
    let boundary = 12_345;
    for newest in [0, boundary] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let mut saved = archive_all(&manager, &db, &[1, 101]).await?;
        if newest == boundary {
            saved.push(key_block(&manager, &db, boundary).await?);
        }
        assert_eq!(index_keys(&db).last(), Some(&newest));
        saved.push(archive_block(&manager, &db, SLICE + 1).await?);
        drop(manager);
        let row = first_row(&db, newest, None)?;
        drop(db);

        let (manager, db) = open(root, 0).await?;
        let before = [rows(&db, 0), rows(&db, newest)];
        let file = std::fs::read(pack(root, 1))?;
        let next = unarchived_handle(&manager, &db, newest + 102).await?;
        for _ in 0..2 {
            let e = manager.move_to_archive(&next, || Ok(())).await.unwrap_err();
            let expected = format!("Archive slice {newest} is in the index");
            assert!(format!("{e:#}").contains(&expected), "{e:#}");
        }
        let e = manager.prepare_import_group(newest + 102, false).await.unwrap_err();
        assert!(format!("{e:#}").contains("is in the index"), "{e:#}");
        assert!([rows(&db, 0), rows(&db, newest)] == before, "rows of a slice were changed");
        assert_eq!(std::fs::read(pack(root, 1))?, file);
        // What belongs to other slices is still archived.
        saved.push(archive_block(&manager, &db, SLICE + 2).await?);
        if newest == boundary {
            saved.push(archive_block(&manager, &db, boundary - 1).await?);
        }
        drop((manager, db));
        // A start without a repair does not cut anything after the attempts.
        let (manager, db) = open(root, 0).await?;
        assert!(rows(&db, newest) == before[1], "rows of the slice were changed");
        assert_eq!(std::fs::read(pack(root, 1))?, file);
        drop(manager);
        first_row(&db, newest, Some(&row))?;
        drop(db);

        let (manager, _db) = open(root, 0).await?;
        manager.move_to_archive(&next, || Ok(())).await?;
        next.set_archived();
        saved.push(next);
        for handle in &saved {
            assert_readable(&manager, handle).await;
        }
    }
    Ok(())
}

/// A slice whose tables hold data but that left the index is used as it is. If
/// its tables are not complete, nothing is created over them.
#[tokio::test]
async fn slice_with_data_goes_back_into_the_index() -> Result<()> {
    for (complete, import) in [(true, false), (true, true), (false, false), (false, true)] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let mut saved = archive_all(&manager, &db, &[1, 101]).await?;
        drop(manager);
        db.db().delete_cf(&db.db().cf_handle("files").unwrap(), 0u32.to_le_bytes())?;
        if !complete {
            let status = db.db().cf_handle("status_db_0").unwrap();
            db.db().delete_cf(&status, b"SlicedMode")?;
        }
        drop(db);

        let (manager, db) = open(root, 0).await?;
        let before = rows(&db, 0);
        let files = [1, 101].map(|seqno| std::fs::read(pack(root, seqno)).unwrap());
        let next = unarchived_handle(&manager, &db, 2).await?;
        let used = if import {
            manager.prepare_import_group(1, false).await
        } else {
            manager.move_to_archive(&next, || Ok(())).await
        };
        if complete {
            used?;
            assert_eq!(index_keys(&db), [0]);
            if !import {
                next.set_archived();
                saved.push(next);
            }
        } else {
            let e = used.unwrap_err();
            assert!(format!("{e:#}").contains("has data but no index entry"), "{e:#}");
            assert!(rows(&db, 0) == before, "rows of the slice were changed");
            assert!(index_keys(&db).is_empty());
        }
        for (seqno, file) in [1, 101].into_iter().zip(files) {
            assert!(std::fs::read(pack(root, seqno))?.starts_with(&file), "a file was cut");
        }
        if complete {
            for _ in 0..2 {
                for handle in &saved {
                    assert_readable(&manager, handle).await;
                }
            }
            drop((manager, db));
            let (manager, _db) = open(root, 0).await?;
            for handle in &saved {
                assert_readable(&manager, handle).await;
            }
        }
    }
    Ok(())
}

/// Tables without an index entry that hold no data are from a creation that did
/// not finish.
#[tokio::test]
async fn slice_is_created_over_tables_without_data() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    manager.prepare_import_group(1, false).await?;
    let base = PackageEntryInfo { seqno: 0, shard: ShardIdent::masterchain() };
    let row = serde_cbor::to_vec(&PackageEntryMeta::with_data(0, 1, Some(&base)))?;
    first_row(&db, 0, Some(&row))?;
    drop(manager);
    db.db().delete_cf(&db.db().cf_handle("files").unwrap(), 0u32.to_le_bytes())?;
    drop(db);
    let (manager, db) = open(root, 0).await?;
    let handle = archive_block(&manager, &db, 2).await?;
    assert_readable(&manager, &handle).await;
    Ok(())
}

/// Puts an entry into the index of slices as an unfinished removal leaves it.
fn mark_for_removal(db: &Arc<RocksDb>, key: u32) -> Result<()> {
    let package = PackageEntryInfo { seqno: key, shard: ShardIdent::masterchain() };
    let mark = serde_cbor::to_vec(&PackageIndexEntry::for_removal(&[package]))?;
    db.db().put_cf(&db.db().cf_handle("files").unwrap(), key.to_le_bytes(), mark)?;
    Ok(())
}

/// The largest number in the index is a slice that is still being removed. The
/// newest slice is the one before it.
#[tokio::test]
async fn slice_being_removed_is_not_the_newest() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let mut saved = archive_all(&manager, &db, &[1, 101]).await?;
    drop(manager);
    mark_for_removal(&db, SLICE)?;
    drop(db);
    // The file of the removed slice can't be deleted.
    std::fs::create_dir_all(pack(root, SLICE).join("inner"))?;

    let (manager, db) = open(root, 0).await?;
    assert_eq!(index_keys(&db), [0, SLICE]);
    saved.push(archive_block(&manager, &db, 102).await?);
    drop(manager);
    let row = first_row(&db, 0, None)?;
    drop(db);
    for _ in 0..2 {
        let e = open(root, 0).await.err().expect("started without the newest slice");
        assert!(format!("{e:#}").contains("Cannot open archive slice 0,"), "{e:#}");
    }
    let db = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
    first_row(&db, 0, Some(&row))?;
    drop(db);
    let (manager, _db) = open(root, 0).await?;
    for handle in &saved {
        assert_readable(&manager, handle).await;
    }
    Ok(())
}

/// A block with its data, so that it can be looked up. Its time is the seqno
/// and its logical time a million times that.
async fn archive_with_data(
    manager: &ArchiveManager,
    db: &Arc<RocksDb>,
    seqno: u32,
    flags: u32,
) -> Result<Arc<BlockHandle>> {
    let meta = BlockMeta::with_data(flags, seqno, u64::from(seqno) * LT, 0, 0);
    let handle = unarchived_handle_with(manager, db, seqno, meta).await?;
    manager.add_file(&PackageEntryId::Block(handle.id()), &seqno.to_be_bytes()).await?;
    handle.set_data();
    manager.move_to_archive(&handle, || Ok(())).await?;
    handle.set_archived();
    Ok(handle)
}
const LT: u64 = 1_000_000;

/// The seqno of the block that each kind of lookup finds for block `seqno`.
async fn lookups(manager: &ArchiveManager, seqno: u32) -> [Result<Option<u32>>; 4] {
    let prefix = ShardIdent::masterchain().account_id_prefix();
    let found = |block: Option<(BlockIdExt, Vec<u8>)>| block.map(|(id, _)| id.seq_no());
    let mut by_time = None;
    let time = manager
        .lookup_blocks_by_utime(
            &prefix,
            seqno,
            Box::new(|id, _| {
                by_time = Some(id.seq_no());
                Ok(false)
            }),
        )
        .await;
    [
        manager.lookup_block_by_seqno(&prefix, seqno).await.map(found),
        manager.lookup_proof_by_seqno(&prefix, seqno).await.map(found),
        manager.lookup_block_by_lt(&prefix, u64::from(seqno) * LT).await.map(found),
        time.map(|()| by_time),
    ]
}

/// Whoever asks for a block of a closed slice gets an error that says so, and
/// never a block or an archive of another slice.
#[tokio::test]
async fn closed_slice_is_not_answered_from_another_one() -> Result<()> {
    use crate::archives::bounded_read::{
        ArchiveArtifactMissing, ArchiveReadLimits, ArchiveSliceClosed,
    };
    let limits = ArchiveReadLimits { data_bytes: 1000, filename_bytes: 1000 };
    let key_flag = crate::block_handle_db::FLAG_KEY_BLOCK;
    let mc = ShardIdent::masterchain();
    // With and without the ranges of its blocks in the index.
    for (closed, ranges) in [(0, true), (0, false), (SLICE, true), (SLICE, false)] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let key = archive_with_data(&manager, &db, 0, key_flag).await?;
        let mut saved = Vec::new();
        for seqno in [1, SLICE + 1, 2 * SLICE + 1] {
            saved.push(archive_with_data(&manager, &db, seqno, 0).await?);
        }
        let mut ids = Vec::new();
        for handle in &saved {
            let seqno = handle.id().seq_no();
            for found in lookups(&manager, seqno).await {
                assert_eq!(found?, Some(seqno));
            }
            ids.push(manager.get_archive_id(seqno, &mc).await.expect("no archive"));
        }
        drop(manager);
        let row = first_row(&db, closed, None)?;
        if !ranges {
            let entry = serde_cbor::to_vec(&PackageIndexEntry::new())?;
            db.db().put_cf(&db.db().cf_handle("files").unwrap(), closed.to_le_bytes(), entry)?;
        }
        drop(db);

        let (manager, db) = open(root, 0).await?;
        assert_readable(&manager, &key).await;
        for found in lookups(&manager, 3 * SLICE).await {
            assert_eq!(found?, None, "a block that is not there yet");
        }
        for (handle, id) in saved.iter().zip(&ids) {
            let seqno = handle.id().seq_no();
            let entry = PackageEntryId::Proof(handle.id());
            let read = manager.get_file(handle, &entry).await;
            let bounded = manager.get_file_bounded(handle, &entry, limits).await;
            let archive = manager.get_archive_slice(*id, 0, 100).await;
            let found = lookups(&manager, seqno).await;
            if seqno - 1 != closed {
                read?;
                bounded?;
                archive?;
                assert_eq!(manager.get_archive_id(seqno, &mc).await, Some(*id));
                for found in found {
                    assert_eq!(found?, Some(seqno));
                }
                continue;
            }
            let e = read.unwrap_err();
            assert!(e.is::<ArchiveSliceClosed>(), "{e:#}");
            assert!(format!("{e:#}").contains(&format!("Archive slice {closed} is")), "{e:#}");
            // A repair of the block restores it as one that is not here.
            assert!(bounded.unwrap_err().is::<ArchiveArtifactMissing>());
            assert!(archive.unwrap_err().is::<ArchiveSliceClosed>());
            assert_eq!(manager.get_archive_id(seqno, &mc).await, None);
            for found in found {
                assert!(found.unwrap_err().is::<ArchiveSliceClosed>());
            }
        }
        drop(manager);
        first_row(&db, closed, Some(&row))?;
        drop(db);
        let (manager, _db) = open(root, 0).await?;
        for handle in &saved {
            assert_readable(&manager, handle).await;
        }
    }
    Ok(())
}

/// The same for a slice of the key archive. The other archive is not affected.
#[tokio::test]
async fn closed_slice_of_the_key_archive_is_reported() -> Result<()> {
    use crate::archives::{bounded_read::ArchiveSliceClosed, KEY_ARCHIVE_PACKAGE_SIZE};
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let old = key_block(&manager, &db, 1).await?;
    let new = key_block(&manager, &db, KEY_ARCHIVE_PACKAGE_SIZE + 1).await?;
    drop(manager);
    let status = db.db().cf_handle("status_key_db_0").unwrap();
    for row in db.db().iterator_cf(&status, rocksdb::IteratorMode::Start) {
        db.db().delete_cf(&status, row?.0)?;
    }
    drop(status);
    drop(db);
    let (manager, _db) = open(root, 0).await?;
    let e = manager.get_file(&old, &PackageEntryId::Proof(old.id())).await.unwrap_err();
    assert!(e.is::<ArchiveSliceClosed>(), "{e:#}");
    assert!(manager.check_truncation().is_err());
    assert!(manager.get_archive_id(1, &ShardIdent::masterchain()).await.is_some());
    assert_readable(&manager, &new).await;
    Ok(())
}

/// A truncation is refused before it changes anything if a slice is closed, and
/// is possible once the slice is repaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncation_with_a_closed_slice_is_refused() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &[1, SLICE + 1, SLICE + 2]).await?;
    drop(manager);
    let row = first_row(&db, 0, None)?;
    drop(db);
    let selection = || {
        let top = BlockIdExt::with_params(
            ShardIdent::full(0),
            9,
            UInt256::from([5; 32]),
            UInt256::from([6; 32]),
        );
        TruncationSelection::new(block(SLICE + 2), vec![top]).map(Arc::new)
    };

    let (manager, db) = open(root, 0).await?;
    let before = rows(&db, SLICE);
    let newest = std::fs::read(pack(root, SLICE))?;
    for _ in 0..2 {
        let e = manager.trunc(selection()?).await.unwrap_err();
        assert!(format!("{e:#}").contains("Cannot truncate the archive"), "{e:#}");
        assert!(format!("{e:#}").contains("Archive slice 0 is in the index"), "{e:#}");
        assert!(format!("{e:#}").contains("restore the whole database"), "{e:#}");
        assert!(rows(&db, SLICE) == before, "rows were changed");
        assert_eq!(std::fs::read(pack(root, SLICE))?, newest);
        assert_readable(&manager, &saved[2]).await;
    }
    // The archive is still in use.
    archive_block(&manager, &db, SLICE + 3).await?;
    drop(manager);
    first_row(&db, 0, Some(&row))?;
    drop(db);
    let (manager, _db) = open(root, 0).await?;
    manager.trunc(selection()?).await?;
    assert_readable(&manager, &saved[0]).await;
    assert_readable(&manager, &saved[1]).await;
    assert!(readable(&manager, &saved[2]).await.is_err());
    Ok(())
}
