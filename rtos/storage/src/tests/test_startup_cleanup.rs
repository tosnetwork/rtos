// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What a start removes from the archive: whole unneeded slices, and nothing
//! of the slice that contains the last unneeded key block.
use super::*;
use crate::{
    archives::truncation_selection::TruncationSelection,
    block_handle_db::FLAG_KEY_BLOCK,
    db::{
        node::open_node_db_for_bootstrap,
        rocksdb::{LAST_UNNEEDED_KEY_BLOCK, NODE_STATE_DB_NAME},
    },
    traits::Serializable,
};

const SLICE: u32 = ARCHIVE_SLICE_SIZE;

fn save_cutoff(db: &Arc<RocksDb>, seqno: u32) -> Result<()> {
    if db.db().cf_handle(NODE_STATE_DB_NAME).is_none() {
        db.db().create_cf(NODE_STATE_DB_NAME, &Default::default())?;
    }
    let cf = db.db().cf_handle(NODE_STATE_DB_NAME).unwrap();
    db.db().put_cf(&cf, LAST_UNNEEDED_KEY_BLOCK, block(seqno).serialize())?;
    Ok(())
}

/// Enough column families for the cleanup of old ones to run.
fn pad(db: &Arc<RocksDb>) -> Result<()> {
    for i in 0..101 {
        db.db().create_cf(format!("padding_{i}"), &Default::default())?;
    }
    Ok(())
}

fn drop_tables(db: &Arc<RocksDb>, key: u32) -> Result<()> {
    for name in ["entry_meta_db_", "offsets_db_", "status_db_"] {
        db.db().drop_cf(&format!("{name}{key}"))?;
    }
    Ok(())
}

/// 27 slices, so the archive alone makes more than 100 tables. The last
/// unneeded key block is in the middle of the second slice.
#[tokio::test]
async fn cleanup_of_old_tables_keeps_the_slice_of_the_cutoff() -> Result<()> {
    let cutoff = SLICE + SLICE / 2;
    for bootstrap in [false, true] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let mut seqnos: Vec<u32> = (0..27).map(|i| i * SLICE + 1).collect();
        seqnos.insert(2, cutoff + 1);
        let saved = archive_all(&manager, &db, &seqnos).await?;
        save_cutoff(&db, cutoff)?;
        manager.gc(&block(cutoff)).await;
        assert_removed(root, &db, &seqnos[..1]);
        assert_readable(&manager, &saved[2]).await;
        assert!(db.cfs().unwrap().len() > 100, "the archive is too small to run the cleanup");
        drop((manager, db));

        let (manager, db) = if bootstrap {
            let db = open_node_db_for_bootstrap(root, &Default::default(), AccessType::ReadWrite)?
                .finish()?;
            open_with(root, db, cutoff).await?
        } else {
            open(root, cutoff).await?
        };
        assert_eq!(slice_tables(&db, SLICE), 4, "tables of a live slice were dropped");
        assert!(index_keys(&db).contains(&SLICE), "a live slice left the index");
        for handle in &saved[1..] {
            assert_readable(&manager, handle).await;
        }
    }
    Ok(())
}

/// Takes the row that describes the first package of a slice, without which
/// the slice cannot be read. `restore` is the row to put back.
fn damage(db: &Arc<RocksDb>, key: u32, restore: Option<Vec<u8>>) -> Result<Vec<u8>> {
    let cf = db.db().cf_handle(&format!("entry_meta_db_{key}")).unwrap();
    let index = 0u32.to_le_bytes();
    if let Some(row) = restore {
        db.db().put_cf(&cf, index, &row)?;
        return Ok(row);
    }
    let row = db.db().get_cf(&cf, index)?.expect("no row to take");
    db.db().delete_cf(&cf, index)?;
    Ok(row)
}

/// An unreadable slice that contains the cutoff stays as it is: it can be read
/// again when the damage is repaired.
#[tokio::test]
async fn unreadable_slice_of_the_cutoff_is_not_removed() -> Result<()> {
    let needed = 3 * SLICE / 4 + 1;
    // With and without a slice after it.
    for seqnos in [&[1, needed, SLICE + 1][..], &[1, needed][..]] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let saved = archive_all(&manager, &db, seqnos).await?;
        drop(manager);
        let row = damage(&db, 0, None)?;
        drop(db);

        let (manager, db) = open(root, SLICE / 2).await?;
        assert!(readable(&manager, &saved[1]).await.is_err(), "the slice was not damaged");
        assert!(index_keys(&db).contains(&0), "a live slice left the index");
        assert!(pack(root, needed).exists(), "a file of a live slice was deleted");
        drop(manager);
        damage(&db, 0, Some(row))?;
        drop(db);

        let (manager, _db) = open(root, SLICE / 2).await?;
        for handle in &saved {
            assert_readable(&manager, handle).await;
        }
    }
    Ok(())
}

/// One missing file does not cost a finalized slice its other files.
#[tokio::test]
async fn missing_file_does_not_destroy_the_slice_of_the_cutoff() -> Result<()> {
    let needed = 3 * SLICE / 4 + 1;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &[1, needed, SLICE + 1]).await?;
    drop(manager);
    let row = PackageIndexEntry::with_data(false, true, &lockfree::map::Map::new());
    let cf = db.db().cf_handle("files").unwrap();
    db.db().put_cf(&cf, 0u32.to_le_bytes(), serde_cbor::to_vec(&row)?)?;
    drop(cf);
    drop(db);
    let missing = pack(root, 1);
    std::fs::rename(&missing, missing.with_extension("aside"))?;

    let (manager, db) = open(root, SLICE / 2).await?;
    assert!(readable(&manager, &saved[1]).await.is_err(), "the slice was not damaged");
    assert!(pack(root, needed).exists(), "a file of a live slice was deleted");
    assert_eq!(slice_tables(&db, 0), 4, "tables of a live slice were dropped");
    assert!(index_keys(&db).contains(&0), "a live slice left the index");
    drop((manager, db));

    std::fs::rename(missing.with_extension("aside"), &missing)?;
    let (manager, _db) = open(root, SLICE / 2).await?;
    for handle in &saved {
        assert_readable(&manager, handle).await;
    }
    Ok(())
}

/// A slice ends where the next one starts, which can be at any key block.
#[tokio::test]
async fn slice_ends_at_the_start_of_the_next_one() -> Result<()> {
    let boundary = 12_345;
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let first = archive_block(&manager, &db, 1).await?;
    let meta = BlockMeta::with_data(FLAG_KEY_BLOCK, 0, 0, 0, 0);
    let second = unarchived_handle_with(&manager, &db, boundary, meta).await?;
    manager.move_to_archive(&second, || Ok(())).await?;
    second.set_archived();
    db.sync_wal()?;
    assert_eq!(index_keys(&db), [0, boundary]);
    drop(manager);
    damage(&db, 0, None)?;
    drop(db);

    let (manager, db) = open(root, boundary - 1).await?;
    assert_eq!(index_keys(&db), [0, boundary]);
    assert!(pack(root, 1).exists());
    drop((manager, db));

    let (manager, db) = open(root, boundary).await?;
    assert_removed(root, &db, &[1]);
    assert!(readable(&manager, &first).await.is_err());
    assert_readable(&manager, &second).await;
    Ok(())
}

/// An unneeded slice that cannot be read loses its files with its entry, also
/// when the tables that knew the files are gone.
#[tokio::test]
async fn unreadable_unneeded_slice_is_removed_with_its_files() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &[1, 301, SLICE + 1]).await?;
    drop_tables(&db, 0)?;
    drop((manager, db));
    let shard = PackageId::for_block(300)
        .full_path(root.join("db"), &ShardIdent::with_tagged_prefix(0, 0x4000_0000_0000_0000)?)?;
    std::fs::write(&shard, b"a package of a shard")?;
    let foreign = shard.with_file_name("archive.00300.notes.pack");
    std::fs::write(&foreign, b"not named like a package")?;
    obstruct(&pack(root, 301));

    // What cannot be deleted stays named, and the archive opens without it.
    let (manager, db) = open(root, SLICE).await?;
    assert!(!pack(root, 1).exists() && !shard.exists(), "files without an entry are left");
    assert_eq!(index_keys(&db), [0, SLICE]);
    assert_readable(&manager, &saved[2]).await;
    clear(&pack(root, 301));
    manager.gc(&block(SLICE)).await;
    assert_removed(root, &db, &[1, 301]);
    assert!(foreign.exists());
    assert_readable(&manager, &saved[2]).await;
    Ok(())
}

/// Two unreadable slices, of which only the first one is unneeded: the removal
/// takes no file of the second one, which has no reader to claim them.
#[tokio::test]
async fn removal_by_name_takes_only_files_of_the_slice() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &[1, SLICE + 1, 2 * SLICE + 1]).await?;
    drop(manager);
    damage(&db, 0, None)?;
    let row = damage(&db, SLICE, None)?;
    drop(db);

    let (manager, db) = open(root, SLICE).await?;
    assert_removed(root, &db, &[1]);
    assert!(pack(root, SLICE + 1).exists(), "a file of another slice was deleted");
    drop(manager);
    damage(&db, SLICE, Some(row))?;
    drop(db);
    let (manager, _db) = open(root, SLICE).await?;
    assert_readable(&manager, &saved[1]).await;
    assert_readable(&manager, &saved[2]).await;
    Ok(())
}

/// The tables of a slice in the index go with its files, by the collection.
/// The cleanup drops only tables that no entry leads to, of whole slices.
#[tokio::test]
async fn cleanup_drops_only_unneeded_tables_without_an_entry() -> Result<()> {
    for (cutoff, left) in [(3 * SLICE - 1, 4), (3 * SLICE, 0)] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let seqnos = [1, SLICE + 1, 2 * SLICE + 1, 3 * SLICE + 1];
        let saved = archive_all(&manager, &db, &seqnos).await?;
        drop(manager);
        let cf = db.db().cf_handle("files").unwrap();
        db.db().delete_cf(&cf, (2 * SLICE).to_le_bytes())?;
        drop(cf);
        save_cutoff(&db, cutoff)?;
        pad(&db)?;
        drop(db);

        let (manager, db) = open(root, cutoff).await?;
        assert_eq!(slice_tables(&db, 2 * SLICE), left);
        for i in [0, 1, 3] {
            assert_eq!(slice_tables(&db, i as u32 * SLICE), 4);
            assert_readable(&manager, &saved[i]).await;
        }
        manager.gc(&block(cutoff)).await;
        assert_removed(root, &db, &seqnos[..1]);
    }
    Ok(())
}

/// The cleanup takes all tables of a slice. One left over would make every
/// truncation fail and close the archive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archive_can_be_truncated_after_the_cleanup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let db = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
    let (manager, db) = open_at(root, db, 0).await?;
    let saved = archive_all(&manager, &db, &[1, SLICE + 1, SLICE + 2, SLICE + 3]).await?;
    drop(manager);
    let cf = db.db().cf_handle("files").unwrap();
    db.db().delete_cf(&cf, 0u32.to_le_bytes())?;
    drop(cf);
    std::fs::remove_file(PackageId::for_block(0).full_path(root, &ShardIdent::masterchain())?)?;
    save_cutoff(&db, SLICE)?;
    pad(&db)?;
    drop(db);

    let db = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
    let (manager, db) = open_at(root, db, SLICE).await?;
    assert_eq!(slice_tables(&db, 0), 0);
    let top = BlockIdExt::with_params(
        ShardIdent::full(0),
        5,
        UInt256::from([5; 32]),
        UInt256::from([6; 32]),
    );
    let selection = TruncationSelection::new(block(SLICE + 2), vec![top])?;
    manager.trunc(Arc::new(selection)).await?;
    assert_readable(&manager, &saved[1]).await;
    for removed in &saved[2..] {
        assert!(readable(&manager, removed).await.is_err());
    }
    Ok(())
}
