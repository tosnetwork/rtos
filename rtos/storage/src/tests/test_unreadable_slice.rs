// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Nothing is written in the place of a slice that is there but not in use.
use super::*;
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

/// The newest slice is unreadable at a start. The next block of its range is
/// refused, whether the slice starts at a multiple of the size or at a key
/// block, and after the repair everything is there.
#[tokio::test]
async fn newest_unreadable_slice_is_not_created_anew() -> Result<()> {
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
        saved.push(archive_block(&manager, &db, SLICE + 1).await?);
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
