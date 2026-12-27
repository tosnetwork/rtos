// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A start never deletes or replaces a package file it cannot use. Without the
//! last slice it is refused; an older slice stays closed.
use super::*;
use std::os::unix::fs::PermissionsExt;

const SLICE: u32 = ARCHIVE_SLICE_SIZE;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Damage {
    Header,
    /// A copy that ends early, at a place where the header is intact.
    Half,
    Cut,
    Empty,
    Missing,
    NoAccess,
    ReadOnly,
}

const DAMAGED: [Damage; 5] =
    [Damage::Header, Damage::Half, Damage::Cut, Damage::Empty, Damage::Missing];
const ALL: [Damage; 7] = [
    Damage::Header,
    Damage::Half,
    Damage::Cut,
    Damage::Empty,
    Damage::Missing,
    Damage::NoAccess,
    Damage::ReadOnly,
];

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
        Damage::ReadOnly => {
            set_mode(path, 0o444);
            std::fs::OpenOptions::new().write(true).open(path).is_err()
        }
        Damage::Missing => {
            std::fs::remove_file(path).unwrap();
            true
        }
        Damage::Half | Damage::Cut | Damage::Empty => {
            let bytes = std::fs::read(path).unwrap();
            let left = match kind {
                Damage::Half => bytes.len() / 2,
                Damage::Cut => 3,
                _ => 0,
            };
            std::fs::write(path, &bytes[..left]).unwrap();
            true
        }
    }
}

/// The message names the file. It calls for a copy only if the content is bad.
fn assert_names(message: &str, path: &Path, kind: Damage) {
    assert!(message.contains(&path.display().to_string()), "{kind:?}: {message}");
    assert!(message.contains("committed bytes"), "{kind:?}: {message}");
    let damaged = DAMAGED.contains(&kind);
    assert_eq!(message.contains("Put back an intact copy"), damaged, "{kind:?}: {message}");
    assert_eq!(message.contains("Fix the cause"), !damaged, "{kind:?}: {message}");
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
/// With the file restored everything is readable. An older slice stops the
/// start only if its file could not be accessed.
#[tokio::test]
async fn start_refuses_a_damaged_package_and_keeps_it() -> Result<()> {
    let older = &[1, 301, SLICE + 1][..];
    let cases = [
        // The last slice, a slice before it, one that contains the cutoff, and
        // a finalized one, which has no writer.
        (&[1, 301][..], 0, false),
        (older, 0, false),
        (older, SLICE / 2, false),
        (older, SLICE / 2, true),
    ];
    for kind in ALL {
        for (seqnos, cutoff, finalized) in cases {
            // A finalized package is only read, so it may be read-only.
            if (seqnos == older && DAMAGED.contains(&kind))
                || (finalized && kind == Damage::ReadOnly)
            {
                continue;
            }
            let dir = tempfile::tempdir()?;
            let root = dir.path();
            let (manager, db) = open(root, 0).await?;
            let saved = archive_all(&manager, &db, seqnos).await?;
            drop(manager);
            if finalized {
                finalize(&db, 0)?;
            }
            drop(db);
            let path = pack(root, 1);
            let original = std::fs::read(&path)?;
            if !damage(&path, kind) {
                continue;
            }
            let left = content(&path);
            for start in 1..=2 {
                let message = refusal(root, cutoff).await;
                assert_eq!(content(&path), left, "{kind:?}, start {start}: {message}");
                assert_names(&message, &path, kind);
                assert!(pack(root, 301).exists(), "a file of a live slice was deleted");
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

/// Nothing is written to a slice before the last one, so damage in it does not
/// stop the start. The slice stays closed, its files stay as they are, and the
/// last slice is read and written as usual. With the file restored, everything
/// is readable.
#[tokio::test]
async fn older_slice_with_a_damaged_package_is_closed() -> Result<()> {
    for kind in DAMAGED {
        for (cutoff, finalized) in [(0, false), (SLICE / 2, false), (0, true)] {
            let dir = tempfile::tempdir()?;
            let root = dir.path();
            let (manager, db) = open(root, 0).await?;
            let mut saved = archive_all(&manager, &db, &[1, 301, SLICE + 1]).await?;
            drop(manager);
            if finalized {
                finalize(&db, 0)?;
            }
            drop(db);
            let path = pack(root, 1);
            let original = std::fs::read(&path)?;
            let intact = std::fs::read(pack(root, 301))?;
            assert!(damage(&path, kind));
            let left = content(&path);
            for start in 1..=2 {
                let (manager, db) = open(root, cutoff).await?;
                for handle in &saved[..2] {
                    let read = readable(&manager, handle).await;
                    assert!(read.is_err(), "{kind:?}: a block of the closed slice was read");
                }
                let late = unarchived_handle(&manager, &db, 401 + start).await?;
                let e = manager.move_to_archive(&late, || Ok(())).await.unwrap_err();
                assert!(format!("{e:#}").contains("Archive slice 0 is in the index"), "{e:#}");
                saved.push(archive_block(&manager, &db, SLICE + 1 + start).await?);
                for handle in &saved[2..] {
                    assert_readable(&manager, handle).await;
                }
                drop((manager, db));
                assert_eq!(content(&path), left, "{kind:?}, start {start}");
                assert_eq!(std::fs::read(pack(root, 301))?, intact);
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

/// A slice that is entirely unneeded is removed, whatever its files are like,
/// and does not stop the start.
#[tokio::test]
async fn damaged_package_of_an_unneeded_slice_is_removed() -> Result<()> {
    for kind in ALL {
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

/// The key archive has the same rule. It is opened last, so that no later step
/// would notice.
#[tokio::test]
async fn key_archive_with_an_unusable_package_is_refused() -> Result<()> {
    for kind in ALL {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let meta = BlockMeta::with_data(crate::block_handle_db::FLAG_KEY_BLOCK, 0, 0, 0, 0);
        let handle = unarchived_handle_with(&manager, &db, 1, meta).await?;
        manager.move_to_archive(&handle, || Ok(())).await?;
        handle.set_archived();
        drop((manager, db));
        let path =
            PackageId::for_key_block(0).full_path(root.join("db"), &ShardIdent::masterchain())?;
        let original = std::fs::read(&path)?;
        assert!(original.len() > 4, "the key archive has no data");
        if !damage(&path, kind) {
            continue;
        }
        let left = content(&path);
        for _ in 0..2 {
            assert_names(&refusal(root, 0).await, &path, kind);
            assert_eq!(content(&path), left);
        }
        restore(&path, &original);
        let (manager, _db) = open(root, 0).await?;
        assert_readable(&manager, &handle).await;
    }
    Ok(())
}

#[test]
fn error_of_the_system_is_not_called_damage() {
    use crate::archives::package::UnusablePackage;
    for (code, damaged) in [(13, false), (24, false), (5, false), (2, true)] {
        let io = std::io::Error::from_raw_os_error(code);
        // With a context, as the open of a protected package gives it.
        for reason in [
            anyhow::Error::from(std::io::Error::from_raw_os_error(code)),
            anyhow::Error::new(io).context("open failed"),
        ] {
            let e = UnusablePackage { path: "some.pack".into(), committed: 9, reason };
            assert_eq!(e.to_string().contains("Put back an intact copy"), damaged, "{e}");
            assert_eq!(e.to_string().contains("Fix the cause"), !damaged, "{e}");
        }
    }
}

/// A finalized slice may hold a package that never got data. If its file is
/// missing or has no header, nothing is lost and the slice opens.
#[tokio::test]
async fn finalized_slice_opens_with_a_package_that_had_no_data() -> Result<()> {
    for content in [None, Some(&b""[..]), Some(&b"\x1e\x8f"[..])] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, db) = open(root, 0).await?;
        let saved = archive_all(&manager, &db, &[1, 101, SLICE + 1]).await?;
        drop(manager);
        uncommit(&db, 0)?;
        finalize(&db, 0)?;
        drop(db);
        match content {
            Some(bytes) => std::fs::write(pack(root, 1), bytes)?,
            None => std::fs::remove_file(pack(root, 1))?,
        }
        for _ in 0..2 {
            let (manager, _db) = open(root, 0).await?;
            assert_readable(&manager, &saved[1]).await;
            assert_readable(&manager, &saved[2]).await;
        }
    }
    Ok(())
}
