// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A start never deletes or replaces a package file it cannot use.
use super::*;
use std::os::unix::fs::PermissionsExt;

const SLICE: u32 = ARCHIVE_SLICE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Damage {
    Header,
    NoAccess,
}

/// Returns false if the damage has no effect: root can open any file.
fn damage(path: &Path, kind: Damage) -> bool {
    match kind {
        Damage::Header => {
            let mut bytes = std::fs::read(path).unwrap();
            bytes[0] ^= 0xff;
            std::fs::write(path, &bytes).unwrap();
            true
        }
        Damage::NoAccess => {
            set_mode(path, 0);
            std::fs::File::open(path).is_err()
        }
    }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// What the file holds, whether or not it can be opened; None without a file.
fn content(path: &Path) -> Option<Vec<u8>> {
    let mode = std::fs::metadata(path).ok()?.permissions().mode();
    set_mode(path, 0o600);
    let bytes = std::fs::read(path).unwrap();
    set_mode(path, mode);
    Some(bytes)
}

fn restore(path: &Path, bytes: &[u8]) {
    if path.exists() {
        set_mode(path, 0o600);
    }
    std::fs::write(path, bytes).unwrap();
}

async fn refusal(root: &Path, last_unneeded: u32) -> String {
    match open(root, last_unneeded).await {
        Ok(_) => panic!("the archive opened without a needed package"),
        Err(e) => format!("{e}"),
    }
}

/// Neither the first start nor the next one touches the file; both name it.
/// With the file restored everything is readable.
#[tokio::test]
async fn every_start_refuses_a_damaged_package_and_keeps_it() -> Result<()> {
    let cases = [
        // The last slice, a slice before it, and one that contains the cutoff.
        (1, &[1, 301][..], 0),
        (1, &[1, 301, SLICE + 1][..], 0),
        (1, &[1, 301, SLICE + 1][..], SLICE / 2),
    ];
    for kind in [Damage::Header, Damage::NoAccess] {
        for (damaged, seqnos, cutoff) in cases {
            let dir = tempfile::tempdir()?;
            let root = dir.path();
            let (manager, db) = open(root, 0).await?;
            let saved = archive_all(&manager, &db, seqnos).await?;
            drop((manager, db));
            let path = pack(root, damaged);
            let original = std::fs::read(&path)?;
            if !damage(&path, kind) {
                continue;
            }
            let left = content(&path);
            for start in 1..=2 {
                let message = refusal(root, cutoff).await;
                assert_eq!(content(&path), left, "{kind:?}, start {start}: {message}");
                let name = path.display().to_string();
                assert!(message.contains(&name), "{kind:?}, start {start}: {message}");
                assert!(message.contains("committed"), "{kind:?}, start {start}: {message}");
            }
            restore(&path, &original);
            let (manager, _db) = open(root, cutoff).await?;
            for handle in &saved {
                assert_readable(&manager, handle).await;
            }
        }
    }
    Ok(())
}

/// A finalized slice has no writer, but the same rule.
#[tokio::test]
async fn finalized_slice_keeps_a_damaged_package() -> Result<()> {
    for kind in [Damage::Header, Damage::NoAccess] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let saved = archive_all(&manager, &db, &[1, 301, SLICE + 1]).await?;
        drop(manager);
        finalize(&db, 0)?;
        drop(db);
        let path = pack(root, 1);
        let original = std::fs::read(&path)?;
        if !damage(&path, kind) {
            continue;
        }
        let left = content(&path);
        for _ in 0..2 {
            let message = refusal(root, SLICE / 2).await;
            assert!(message.contains(&path.display().to_string()), "{message}");
            assert_eq!(content(&path), left);
            assert!(pack(root, 301).exists(), "a file of a live slice was deleted");
        }
        restore(&path, &original);
        let (manager, _db) = open(root, SLICE / 2).await?;
        for handle in &saved {
            assert_readable(&manager, handle).await;
        }
    }
    Ok(())
}

/// A slice that is entirely unneeded is removed, whatever its files are like,
/// and does not stop the start.
#[tokio::test]
async fn damaged_package_of_an_unneeded_slice_is_removed() -> Result<()> {
    for kind in [Damage::Header, Damage::NoAccess] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let saved = archive_all(&manager, &db, &[1, 301, SLICE + 1]).await?;
        drop((manager, db));
        if !damage(&pack(root, 1), kind) {
            continue;
        }
        let (manager, db) = open(root, SLICE).await?;
        assert_removed(root, &db, &[1, 301]);
        assert_readable(&manager, &saved[2]).await;
    }
    Ok(())
}

/// Takes back everything that the slice committed for its only package, as if
/// the process had ended right after the package was created.
fn uncommit(db: &Arc<RocksDb>, key: u32) -> Result<()> {
    let row = PackageEntryMeta::with_data(
        0,
        1,
        Some(&PackageEntryInfo { seqno: key, shard: ShardIdent::masterchain() }),
    );
    let cf = db.db().cf_handle(&format!("entry_meta_db_{key}")).unwrap();
    db.db().put_cf(&cf, 0u32.to_le_bytes(), serde_cbor::to_vec(&row)?)?;
    Ok(())
}

/// A package that was just created may be missing, or be without its header.
/// It opens and takes blocks. A file with other content is refused even then.
#[tokio::test]
async fn package_without_committed_data_opens_unless_it_is_foreign() -> Result<()> {
    for content in [None, Some(&b""[..]), Some(&b"\x1e\x8f"[..]), Some(&b"other data"[..])] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        archive_all(&manager, &db, &[1]).await?;
        drop(manager);
        uncommit(&db, 0)?;
        drop(db);
        let path = pack(root, 1);
        match content {
            Some(bytes) => std::fs::write(&path, bytes)?,
            None => std::fs::remove_file(&path)?,
        }
        if let Some(foreign) = content.filter(|bytes| bytes.len() >= 4) {
            for _ in 0..2 {
                let message = refusal(root, 0).await;
                assert!(message.contains(&path.display().to_string()), "{message}");
                assert_eq!(std::fs::read(&path)?, foreign);
            }
            continue;
        }
        let (manager, db) = open(root, 0).await?;
        let handle = archive_block(&manager, &db, 2).await?;
        assert_readable(&manager, &handle).await;
        drop((manager, db));
        let (manager, _db) = open(root, 0).await?;
        assert_readable(&manager, &handle).await;
    }
    Ok(())
}

/// A file in the place of a new package fails the append, not the archive.
#[tokio::test]
async fn new_package_does_not_replace_a_foreign_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    let saved = archive_all(&manager, &db, &[1]).await?;
    let path = pack(root, 101);
    std::fs::write(&path, b"other data")?;
    let handle = unarchived_handle(&manager, &db, 101).await?;
    for _ in 0..2 {
        let e = manager.move_to_archive(&handle, || Ok(())).await.unwrap_err();
        assert!(format!("{e:#}").contains(&path.display().to_string()), "{e:#}");
        assert_eq!(std::fs::read(&path)?, b"other data");
    }
    assert_readable(&manager, &saved[0]).await;
    std::fs::rename(&path, path.with_extension("aside"))?;
    manager.move_to_archive(&handle, || Ok(())).await?;
    handle.set_archived();
    assert_readable(&manager, &handle).await;
    Ok(())
}
