// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! An import over an existing package leaves the old file or the new one.
use super::*;
use crate::archives::{
    archive_manager::{ImportBlockMeta, ImportEntry},
    package::PKG_HEADER_MAGIC,
    package_entry::PackageEntry,
    package_entry_id::GetFileName,
};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

const CHILD_DIR: &str = "RTOS_IMPORT_INTERRUPTED_DIR";
const CHILD_KILLED: &str = "RTOS_IMPORT_INTERRUPTED_KILLED";
/// The largest file that the child can write, and a package above it.
const LIMIT: u64 = 1 << 20;
const DATA: usize = 3 << 20;

fn source(root: &Path) -> PathBuf {
    root.join("source.pack")
}

pub(super) fn write_package(
    path: &Path,
    entries: &[(&PackageEntryId<&BlockIdExt>, &[u8])],
) -> Result<()> {
    let mut bytes = PKG_HEADER_MAGIC.to_le_bytes().to_vec();
    for (entry, data) in entries {
        PackageEntry::with_data(entry.filename(), data.to_vec()).write_to_sync(&mut bytes)?;
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Writes the source package with the proof and the data of block 1.
fn write_source(path: &Path) -> Result<()> {
    let id = block(1);
    write_package(
        path,
        &[
            (&PackageEntryId::Proof(&id), &1u32.to_le_bytes()),
            (&PackageEntryId::Block(&id), &vec![9; DATA]),
        ],
    )
}

async fn import(manager: &ArchiveManager, path: &Path, move_file: bool) -> Result<()> {
    let id = block(1);
    let proof = PackageEntry::with_data(PackageEntryId::Proof(&id).filename(), vec![0; 4]);
    let entries = [
        ImportEntry { entry_id: PackageEntryId::Proof(id.clone()), offset: 0, block_meta: None },
        ImportEntry {
            entry_id: PackageEntryId::Block(id.clone()),
            offset: proof.serialized_size()?,
            block_meta: Some(ImportBlockMeta {
                seq_no: 1,
                shard: ShardIdent::masterchain(),
                gen_utime: 1,
                end_lt: 1,
                mc_ref_seq_no: 1,
            }),
        },
    ];
    manager.import_package(path, 0, &ShardIdent::masterchain(), &entries, move_file, false).await
}

fn imported_handle(root: &Path) -> Result<Arc<BlockHandle>> {
    let db = RocksDb::new(root, "handles", None, AccessType::ReadWrite)?;
    let (handles, _) = create_block_handle_storage(db);
    let handle =
        handles.create_handle(block(1), BlockMeta::with_data(0, 0, 0, 0, 0), None)?.unwrap();
    handle.set_proof();
    handle.set_data();
    handle.set_block_applied();
    handle.set_archived();
    Ok(handle)
}

async fn assert_imported(manager: &ArchiveManager, handle: &BlockHandle) {
    assert_readable(manager, handle).await;
    let data = manager.get_file(handle, &PackageEntryId::Block(handle.id())).await.unwrap();
    assert!(data == vec![9; DATA], "the data of the block is wrong");
}

fn files_in(directory: &Path) -> Vec<String> {
    let names = std::fs::read_dir(directory).unwrap();
    names.map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect()
}

#[tokio::test]
async fn interrupted_import_child_entry() -> Result<()> {
    let Some(dir) = std::env::var_os(CHILD_DIR) else { return Ok(()) };
    let root = Path::new(&dir);
    let (manager, _db) = open(root, 0).await?;
    let limit = libc::rlimit { rlim_cur: LIMIT, rlim_max: LIMIT };
    // SAFETY: plain calls that change only this process.
    unsafe {
        if std::env::var_os(CHILD_KILLED).is_none() {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
        }
        assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
    }
    println!("\nIMPORTING");
    let e = import(&manager, &source(root), false).await.unwrap_err();
    println!("\nREFUSED {e:#}");
    Ok(())
}

/// The process is killed during the copy, or the copy fails as on a full disk.
/// The old package stays, the next start works, and so does the next import.
#[tokio::test]
async fn import_interrupted_during_the_copy_keeps_the_old_package() -> Result<()> {
    for killed in [true, false] {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        write_source(&source(root))?;
        let (manager, db) = open(root, 0).await?;
        import(&manager, &source(root), false).await?;
        let handle = imported_handle(root)?;
        assert_imported(&manager, &handle).await;
        drop((manager, db));
        let old = std::fs::read(pack(root, 1))?;

        let name = "import_interrupted::interrupted_import_child_entry";
        let mut child = std::process::Command::new(std::env::current_exe()?);
        child
            .args(["--exact", &format!("archives::file_maps::removal_tests::{name}")])
            .args(["--nocapture", "--test-threads=1"])
            .env(CHILD_DIR, root);
        if killed {
            child.env(CHILD_KILLED, "1");
        }
        let output = child.output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("IMPORTING"), "{stdout}");
        assert_eq!(stdout.contains("REFUSED"), !killed, "{stdout}");
        assert_eq!(output.status.success(), !killed, "{stdout}");

        assert!(std::fs::read(pack(root, 1))? == old, "the old package was changed");
        let temporary = root.join("db/archive/import.tmp");
        assert_eq!(temporary.exists(), killed);
        for _ in 0..2 {
            let (manager, _db) = open(root, 0).await?;
            assert_imported(&manager, &handle).await;
        }
        let (manager, _db) = open(root, 0).await?;
        import(&manager, &source(root), false).await?;
        assert_imported(&manager, &handle).await;
        assert!(!temporary.exists());
        assert_eq!(files_in(pack(root, 1).parent().unwrap()), ["archive.00000.pack"]);
    }
    Ok(())
}

/// A move takes the source away, also from another file system.
#[tokio::test]
async fn moved_package_replaces_the_old_one() -> Result<()> {
    let here = tempfile::tempdir()?;
    let mut directories = vec![here.path().to_path_buf()];
    let other = tempfile::tempdir_in("/dev/shm").ok();
    let device = |path: &Path| std::fs::metadata(path).map(|meta| meta.dev());
    if let Some(other) = &other {
        if device(other.path())? != device(here.path())? {
            directories.push(other.path().to_path_buf());
        }
    }
    eprintln!("MOVED_IMPORT directories: {}", directories.len());
    for from in directories {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let (manager, _db) = open(root, 0).await?;
        let handle = imported_handle(root)?;
        for _ in 0..2 {
            write_source(&source(&from))?;
            std::fs::write(root.join("db/archive/import.tmp"), b"left over")?;
            import(&manager, &source(&from), true).await?;
            assert!(!source(&from).exists(), "the source was not moved");
            assert_imported(&manager, &handle).await;
        }
        assert_eq!(files_in(pack(root, 1).parent().unwrap()), ["archive.00000.pack"]);
    }
    Ok(())
}

/// The archive must be able to use a moved file at the next start: it takes no
/// symlink, and it writes to the file.
#[tokio::test]
async fn moved_package_is_a_regular_writable_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let (manager, db) = open(root, 0).await?;
    write_source(&source(root))?;
    import(&manager, &source(root), false).await?;
    let handle = imported_handle(root)?;
    let mode = |path: &Path| std::fs::metadata(path).map(|meta| meta.permissions().mode());
    let new_mode = mode(&pack(root, 1))?;

    let link = root.join("link.pack");
    std::os::unix::fs::symlink(source(root), &link)?;
    let e = import(&manager, &link, true).await.unwrap_err();
    assert!(format!("{e:#}").contains("not a regular file"), "{e:#}");
    assert!(link.is_symlink() && !pack(root, 1).is_symlink());
    import(&manager, &link, false).await?;
    assert_imported(&manager, &handle).await;

    std::fs::set_permissions(source(root), std::fs::Permissions::from_mode(0o444))?;
    import(&manager, &source(root), true).await?;
    assert_eq!(mode(&pack(root, 1))?, new_mode);
    drop((manager, db));
    let (manager, _db) = open(root, 0).await?;
    assert_imported(&manager, &handle).await;
    Ok(())
}
