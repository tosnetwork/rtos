// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later

use rand::{distributions::Alphanumeric, Rng};
use rtos_block::{
    error,
    owner_lock::{self, OwnedLock},
    Result,
};
use rustix::{
    fs::{self, Access, AtFlags, Dir, FileType, Mode, OFlags},
    io::Errno,
    process::geteuid,
};
use std::{fs::File, path::Path, sync::Arc};

const WORKSPACE: &str = "archive-download";
const TEMP_PREFIX: &str = "tmpXXXX";
const TEMP_SUFFIX_LEN: usize = 6;

pub(crate) struct ArchiveWorkspace {
    lock: OwnedLock,
}

impl ArchiveWorkspace {
    pub(crate) fn start(db_root: &Path, enabled: bool) -> Result<Option<Arc<Self>>> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = fs::open(db_root, flags, Mode::empty())?;
        let private = Mode::RUSR | Mode::WUSR | Mode::XUSR;
        if enabled {
            mkdir_if_absent(&root, "tmp", private)?;
        }
        let flags = flags | OFlags::NOFOLLOW;
        let tmp = match fs::openat(&root, "tmp", flags, Mode::empty()) {
            Ok(tmp) => tmp,
            Err(Errno::NOENT) if !enabled => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if enabled {
            mkdir_if_absent(&tmp, WORKSPACE, private)?;
        }
        let directory = match fs::openat(&tmp, WORKSPACE, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) if !enabled => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let info = fs::fstat(&directory)?;
        if info.st_uid != geteuid().as_raw() || info.st_mode & 0o777 != 0o700 {
            return Err(error!(
                "Archive workspace must have mode 0700 and belong to the node user"
            ));
        }
        fs::accessat(&directory, ".", Access::WRITE_OK | Access::EXEC_OK, AtFlags::EACCESS)?;
        // A workspace released here can still look held while a child forked
        // by any thread keeps a duplicate descriptor; the shared helper waits
        // that out, and a workspace still live in this process is refused.
        let lock = owner_lock::try_own(directory)
            .map_err(|err| error!("Cannot lock private archive workspace: {err}"))?
            .ok_or_else(|| error!("Private archive workspace is in use"))?;
        let workspace = Self { lock };
        if !enabled {
            // Dropping the locked workspace reclaims its abandoned files once.
            return Ok(None);
        }
        workspace.sweep();
        Ok(Some(Arc::new(workspace)))
    }

    fn directory(&self) -> &File {
        self.lock.file()
    }

    fn sweep(&self) {
        let entries = match Dir::read_from(self.directory()) {
            Ok(entries) => entries,
            Err(err) => {
                log::warn!("Cannot read private archive workspace: {err}");
                return;
            }
        };
        let mut removed = 0;
        let mut errors = 0;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    errors += 1;
                    break;
                }
            };
            let name = entry.file_name();
            let bytes = name.to_bytes();
            if bytes.len() != TEMP_PREFIX.len() + TEMP_SUFFIX_LEN
                || !bytes.starts_with(TEMP_PREFIX.as_bytes())
                || !bytes[TEMP_PREFIX.len()..].iter().all(u8::is_ascii_alphanumeric)
            {
                continue;
            }
            match fs::statat(self.directory(), name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(info)
                    if FileType::from_raw_mode(info.st_mode) == FileType::RegularFile
                        && info.st_uid == geteuid().as_raw()
                        && info.st_nlink == 1 =>
                {
                    match fs::unlinkat(self.directory(), name, AtFlags::empty()) {
                        Ok(()) => removed += 1,
                        Err(Errno::NOENT) => {}
                        Err(_) => errors += 1,
                    }
                }
                Ok(_) | Err(Errno::NOENT) => {}
                Err(_) => errors += 1,
            }
        }
        if removed != 0 {
            log::info!("Reclaimed {removed} private archive temporary files");
        }
        if errors != 0 {
            log::warn!("Private archive workspace cleanup errors: {errors}");
        }
    }

    pub(super) fn create_file(self: &Arc<Self>) -> Result<WorkspaceFile> {
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW;
        let mode = Mode::RUSR | Mode::WUSR;
        for _ in 0..16 {
            let random: String = rand::thread_rng()
                .sample_iter(Alphanumeric)
                .take(TEMP_SUFFIX_LEN)
                .map(char::from)
                .collect();
            let name = format!("{TEMP_PREFIX}{random}");
            match fs::openat(self.directory(), &name, flags, mode) {
                Ok(fd) => {
                    return Ok(WorkspaceFile { file: fd.into(), name, workspace: self.clone() })
                }
                Err(Errno::EXIST) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(error!("Cannot allocate a unique archive temporary file"))
    }
}

impl Drop for ArchiveWorkspace {
    fn drop(&mut self) {
        self.sweep();
        // Closing this descriptor releases the exclusive lock after the sweep.
    }
}

fn mkdir_if_absent(parent: impl std::os::fd::AsFd, name: &str, mode: Mode) -> Result<()> {
    match fs::mkdirat(parent, name, mode) {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(super) struct WorkspaceFile {
    pub(super) file: File,
    name: String,
    workspace: Arc<ArchiveWorkspace>,
}

impl Drop for WorkspaceFile {
    fn drop(&mut self) {
        match fs::unlinkat(self.workspace.directory(), &self.name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(err) => log::warn!("Cannot unlink private archive package {}: {err}", self.name),
        }
        // The file descriptor drops before this package releases its session lease.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive_workspace::ArchiveDownload;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn private_archive_workspace_keeps_lock_until_package_drops() -> Result<()> {
        let db = tempfile::tempdir()?;
        let tmp = db.path().join("tmp");
        assert!(ArchiveWorkspace::start(db.path(), false)?.is_none());
        assert!(!tmp.exists());
        let owner = ArchiveWorkspace::start(db.path(), true)?.unwrap();
        let workspace = tmp.join(WORKSPACE);
        assert_eq!(fs::metadata(&workspace)?.permissions().mode() & 0o777, 0o700);

        let shared = tmp.join("tmpXXXXsame01");
        let stale = workspace.join("tmpXXXXstale0");
        let unrelated = workspace.join("other");
        let hard_link = workspace.join("tmpXXXXhard00");
        let sym_link = workspace.join("tmpXXXXlink00");
        let subdir = workspace.join("tmpXXXXsubdir");
        fs::write(&shared, b"shared")?;
        fs::write(&stale, b"abandoned")?;
        fs::write(&unrelated, b"other")?;
        fs::hard_link(&shared, &hard_link)?;
        symlink(&shared, &sym_link)?;
        fs::create_dir(&subdir)?;

        let mut package = ArchiveDownload::memory(Vec::new())
            .append(b"first ".to_vec(), Some(&owner))
            .await?
            .append(b"last".to_vec(), Some(&owner))
            .await?;
        let mut contents = Vec::new();
        package.reader().await?.read_to_end(&mut contents).await?;
        assert_eq!(contents, b"first last");
        assert_eq!(package.len(), 10);
        drop(owner);

        assert!(ArchiveWorkspace::start(db.path(), false).is_err());
        assert!(ArchiveWorkspace::start(db.path(), true).is_err());
        assert!(stale.exists());
        assert_eq!(fs::read_dir(&workspace)?.count(), 6);

        drop(package);
        assert!(!stale.exists());
        assert_eq!(fs::read_dir(&workspace)?.count(), 4);
        assert_eq!(fs::read(&shared)?, b"shared");
        assert_eq!(fs::read(&hard_link)?, b"shared");
        assert!(fs::symlink_metadata(&sym_link)?.is_symlink());
        assert!(subdir.is_dir());
        assert!(unrelated.is_file());

        fs::write(&stale, b"restart")?;
        assert!(ArchiveWorkspace::start(db.path(), false)?.is_none());
        assert!(!stale.exists());
        assert!(workspace.is_dir());
        Ok(())
    }

    /// A child forked by another thread holds the workspace's lock description
    /// until its exec. A workspace released here must start again and sweep
    /// its abandoned files, while a live workspace here is refused at once.
    #[test]
    fn released_archive_workspace_outlasts_a_forked_child_descriptor() -> Result<()> {
        use rtos_block::owner_lock::{fork_holding_descriptors, RELEASE_WAIT, TEST_FORK_HOLD};
        let db = tempfile::tempdir()?;
        let owner = ArchiveWorkspace::start(db.path(), true)?.unwrap();
        let started = std::time::Instant::now();
        assert!(ArchiveWorkspace::start(db.path(), true).is_err());
        assert!(started.elapsed() < RELEASE_WAIT, "a live workspace here was waited for");
        let workspace = db.path().join("tmp").join(WORKSPACE);
        let stale = workspace.join("tmpXXXXstale0");
        fs::write(&stale, b"abandoned")?;
        let child = fork_holding_descriptors(TEST_FORK_HOLD)?;
        // The release sweeps once; leave a file abandoned after it.
        drop(owner);
        fs::write(&stale, b"abandoned again")?;
        // Red control: one unguarded attempt, as before, is refused.
        let probe = File::open(&workspace)?;
        assert!(matches!(probe.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        drop(probe);
        let restarted = ArchiveWorkspace::start(db.path(), false);
        assert!(child.join().map_err(|_| error!("fork thread panicked"))??.success());
        assert!(restarted?.is_none(), "a forked child's descriptor refused a released workspace");
        assert!(!stale.exists(), "the restarted workspace skipped its sweep");
        Ok(())
    }

    #[test]
    fn archive_workspace_refuses_links_and_wrong_mode() -> Result<()> {
        let db = tempfile::tempdir()?;
        let external = tempfile::tempdir()?;
        let tmp = db.path().join("tmp");
        let workspace = tmp.join(WORKSPACE);
        let untouched = external.path().join("tmpXXXXkept01");
        fs::write(&untouched, b"outside")?;
        symlink(external.path(), &tmp)?;
        assert!(ArchiveWorkspace::start(db.path(), true).is_err());
        fs::remove_file(&tmp)?;
        fs::create_dir(&tmp)?;
        symlink(external.path(), &workspace)?;
        assert!(ArchiveWorkspace::start(db.path(), true).is_err());
        fs::remove_file(&workspace)?;
        fs::create_dir(&workspace)?;
        let stale = workspace.join("tmpXXXXstale0");
        fs::write(&stale, b"kept")?;
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o500))?;
        assert!(ArchiveWorkspace::start(db.path(), false).is_err());
        assert!(ArchiveWorkspace::start(db.path(), true).is_err());
        assert!(stale.exists());
        assert_eq!(fs::read(untouched)?, b"outside");
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700))?;
        assert!(ArchiveWorkspace::start(db.path(), true)?.is_some());
        assert!(!stale.exists());
        Ok(())
    }
}
