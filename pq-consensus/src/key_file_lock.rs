// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later

use crate::KeyFileError;
use rtos_block::owner_lock::{lock_unowned_within, RELEASE_WAIT};
use std::{
    collections::HashMap,
    fs::{File, Metadata},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    sync::{Arc, Mutex, OnceLock, Weak},
};

type FileIdentity = (u64, u64);
type FileLocks = Mutex<HashMap<FileIdentity, Weak<File>>>;

static LOCKS: OnceLock<FileLocks> = OnceLock::new();

/// Acquire the reference signer's exclusive lock on the same file being read.
/// Multiple signers for the same inode in one process share one lock.
pub(super) fn acquire(file: &File, metadata: &Metadata) -> Result<Arc<File>, KeyFileError> {
    if !supports_advisory_lock(file)? {
        return Err(KeyFileError::UnsupportedLockFilesystem);
    }
    let mut locks =
        LOCKS.get_or_init(Default::default).lock().map_err(|_| KeyFileError::LockFailed)?;
    locks.retain(|_, lock| lock.strong_count() != 0);
    let identity = (metadata.dev(), metadata.ino());
    if let Some(lock) = locks.get(&identity).and_then(Weak::upgrade) {
        return Ok(lock);
    }

    let holder = file.try_clone().map_err(|_| KeyFileError::LockFailed)?;
    // No signer in this process holds the file, so contention is either a
    // child forked by any thread that still keeps a duplicate of a released
    // lock until its exec, or another process. The first ends within the wait;
    // a holder in another process outlasts it and is refused. The record of
    // signers stays locked meanwhile, so none can appear here for this file.
    match lock_unowned_within(&holder, RELEASE_WAIT) {
        Ok(true) => {}
        Ok(false) => return Err(KeyFileError::AlreadyLocked),
        Err(_) => return Err(KeyFileError::LockFailed),
    }
    let holder = Arc::new(holder);
    locks.insert(identity, Arc::downgrade(&holder));
    Ok(holder)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn supports_advisory_lock(file: &File) -> Result<bool, KeyFileError> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the descriptor stays live and stat points to writable storage for fstatfs.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(KeyFileError::LockFailed);
    }
    // SAFETY: a successful fstatfs initialized stat.
    let stat = unsafe { stat.assume_init() };
    Ok(is_local_filesystem(&stat))
}

#[cfg(target_os = "linux")]
fn is_local_filesystem(stat: &libc::statfs) -> bool {
    matches!(
        stat.f_type as u32,
        0x0000_EF53 // ext2, ext3, ext4
            | 0x5846_5342 // xfs
            | 0x9123_683E // btrfs
            | 0x0102_1994 // tmpfs
            | 0x8584_58F6 // ramfs
            | 0x794C_7630 // overlayfs
            | 0xF2F5_2010 // f2fs
    )
}

#[cfg(target_os = "macos")]
fn is_local_filesystem(stat: &libc::statfs) -> bool {
    let name = stat.f_fstypename.iter().map(|&byte| byte as u8).take_while(|&byte| byte != 0);
    stat.f_flags & libc::MNT_LOCAL as u32 != 0
        && (name.clone().eq(b"apfs".iter().copied()) || name.eq(b"hfs".iter().copied()))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn supports_advisory_lock(_: &File) -> Result<bool, KeyFileError> {
    Ok(false)
}
