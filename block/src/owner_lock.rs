// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Exclusive ownership of a file through an advisory `flock` lock.
//!
//! A child forked by any thread duplicates the lock's open file description
//! and keeps it until its exec closes the close-on-exec descriptor. During
//! that window a lock released here still looks held. Owners in this process
//! are therefore registered by device and inode: a live owner here is refused
//! at once, while contention without one is waited out for a bounded time
//! before it counts as an owner in another process.
//!
//! Record locks taken with `fcntl(F_SETLK)` belong to the process and are not
//! inherited by a forked child, so they do not need this treatment.
use std::{
    collections::BTreeSet,
    fs::File,
    os::unix::fs::MetadataExt,
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// Longest wait for a contended lock that no owner in this process holds.
pub const RELEASE_WAIT: Duration = Duration::from_secs(2);
const POLL_MAX: Duration = Duration::from_millis(50);

static LOCAL_OWNERS: Mutex<BTreeSet<(u64, u64)>> = Mutex::new(BTreeSet::new());

fn local_owners() -> MutexGuard<'static, BTreeSet<(u64, u64)>> {
    // The set is only inserted into and removed from, so a poisoned guard
    // still holds a consistent set.
    LOCAL_OWNERS.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Registration((u64, u64));
impl Drop for Registration {
    fn drop(&mut self) {
        local_owners().remove(&self.0);
    }
}

/// A held lock. Dropping it unregisters the owner before the file closes, so
/// a waiter never sees an unlocked file that is still registered as owned.
pub struct OwnedLock {
    // Field order is drop order: unregister, then release the lock.
    _registration: Registration,
    file: File,
}

impl OwnedLock {
    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }
}

/// Takes the exclusive lock on `file`. `Ok(None)` means another owner holds
/// it: one in this process, or one elsewhere that kept it past the wait.
pub fn try_own(file: File) -> std::io::Result<Option<OwnedLock>> {
    try_own_within(file, RELEASE_WAIT)
}

/// [`try_own`] with an explicit wait for contention that no owner in this
/// process explains. A zero wait reproduces a single unguarded attempt.
pub fn try_own_within(file: File, wait: Duration) -> std::io::Result<Option<OwnedLock>> {
    let metadata = file.metadata()?;
    let key = (metadata.dev(), metadata.ino());
    let started = Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        {
            let mut owners = local_owners();
            if owners.contains(&key) {
                return Ok(None);
            }
            match file.try_lock() {
                Ok(()) => {
                    owners.insert(key);
                    return Ok(Some(OwnedLock { _registration: Registration(key), file }));
                }
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(error)) => return Err(error),
            }
        }
        if started.elapsed() >= wait {
            return Ok(None);
        }
        std::thread::sleep(pause);
        pause = pause.saturating_mul(2).min(POLL_MAX);
    }
}

/// Takes the exclusive lock on `file` for a caller that keeps its own record
/// of owners in this process and has already found none for this file. Any
/// contention is waited out for up to `wait`; `Ok(false)` means it outlasted
/// the wait, so another process holds the lock.
pub fn lock_unowned_within(file: &File, wait: Duration) -> std::io::Result<bool> {
    let started = Instant::now();
    let mut pause = Duration::from_millis(1);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(true),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(error)) => return Err(error),
        }
        if started.elapsed() >= wait {
            return Ok(false);
        }
        std::thread::sleep(pause);
        pause = pause.saturating_mul(2).min(POLL_MAX);
    }
}

/// Test support: forks a child from another thread and returns once the
/// child exists and holds duplicates of every descriptor, before its exec.
/// `spawn()` returns only after the exec, so the window exists only for
/// another thread's fork. The child execs after `hold` has passed.
#[cfg(any(test, feature = "fork-window-test-support"))]
pub fn fork_holding_descriptors(
    hold: Duration,
) -> std::io::Result<std::thread::JoinHandle<std::io::Result<std::process::ExitStatus>>> {
    let (mut forked, signal) = std::io::pipe()?;
    let spawner = std::thread::spawn(move || {
        use std::io::Write;
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        // SAFETY: the closure only writes to a pipe and sleeps; both are
        // async-signal-safe system calls.
        unsafe {
            command.pre_exec(move || {
                (&signal).write_all(&[1])?;
                std::thread::sleep(hold);
                Ok(())
            });
        }
        command.spawn()?.wait()
    });
    let mut byte = [0u8; 1];
    std::io::Read::read_exact(&mut forked, &mut byte)?;
    Ok(spawner)
}

/// The hold used by tests: long enough to outlast an unguarded attempt,
/// well inside [`RELEASE_WAIT`].
#[cfg(any(test, feature = "fork-window-test-support"))]
pub const TEST_FORK_HOLD: Duration = Duration::from_millis(300);

#[cfg(test)]
mod tests {
    use super::*;

    fn open(path: &std::path::Path) -> File {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .unwrap()
    }

    #[test]
    fn owner_lock_refuses_a_live_local_owner_without_waiting() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("owner");
        let held = try_own(open(&path)).unwrap().unwrap();
        let started = Instant::now();
        assert!(try_own(open(&path)).unwrap().is_none(), "a second local owner was admitted");
        assert!(started.elapsed() < RELEASE_WAIT, "a live local owner was waited for");
        drop(held);
        assert!(try_own(open(&path)).unwrap().is_some(), "a released lock stayed owned");
    }

    #[test]
    fn owner_lock_outlasts_a_forked_child_descriptor_of_a_released_owner() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("owner");
        let held = try_own(open(&path)).unwrap().unwrap();
        let child = fork_holding_descriptors(TEST_FORK_HOLD).unwrap();
        drop(held);
        // Red control: without waiting, the child's duplicate still holds it.
        assert!(try_own_within(open(&path), Duration::ZERO).unwrap().is_none());
        assert!(
            try_own(open(&path)).unwrap().is_some(),
            "a forked child's descriptor kept the lock"
        );
        assert!(child.join().unwrap().unwrap().success());
    }

    #[test]
    fn unowned_lock_outlasts_a_forked_child_descriptor_of_a_closed_holder() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("owner");
        let held = open(&path);
        assert!(lock_unowned_within(&held, Duration::ZERO).unwrap());
        let child = fork_holding_descriptors(TEST_FORK_HOLD).unwrap();
        drop(held);
        // Red control: without waiting, the child's duplicate still holds it.
        assert!(!lock_unowned_within(&open(&path), Duration::ZERO).unwrap());
        assert!(
            lock_unowned_within(&open(&path), RELEASE_WAIT).unwrap(),
            "a forked child's descriptor kept the lock"
        );
        assert!(child.join().unwrap().unwrap().success());
    }

    fn foreign_holder(path: &std::path::Path) -> std::process::Child {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exec 9<>\"$0\" && flock -x 9 && echo locked && exec sleep 30"])
            .arg(path)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().unwrap()),
            &mut line,
        )
        .unwrap();
        assert_eq!(line.trim(), "locked");
        child
    }

    #[test]
    fn owner_lock_refuses_an_owner_in_another_process_after_the_wait() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("owner");
        let mut child = foreign_holder(&path);
        let started = Instant::now();
        let refused = try_own(open(&path)).unwrap().is_none();
        let waited = started.elapsed();
        let unowned_refused = !lock_unowned_within(&open(&path), RELEASE_WAIT).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(refused, "an owner in another process was ignored");
        assert!(unowned_refused, "an owner in another process was ignored without a registry");
        assert!(waited >= RELEASE_WAIT, "another process's owner was refused before the wait");
        assert!(try_own(open(&path)).unwrap().is_some(), "the lock outlived its owner process");
    }
}
