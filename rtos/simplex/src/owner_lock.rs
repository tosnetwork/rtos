// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Exclusive ownership of a namespace file through an advisory file lock.
//! The shared helper waits out a forked child's duplicate of a released
//! lock and refuses a live owner in this process at once.
#[cfg(test)]
pub(crate) use rtos_block::owner_lock::RELEASE_WAIT;
pub(crate) use rtos_block::owner_lock::{try_own, OwnedLock};

#[cfg(test)]
/// Forks a child from another thread and returns once the child holds
/// duplicates of every descriptor, before its exec.
pub(crate) fn fork_holding_descriptors(
) -> std::thread::JoinHandle<std::io::Result<std::process::ExitStatus>> {
    rtos_block::owner_lock::fork_holding_descriptors(rtos_block::owner_lock::TEST_FORK_HOLD)
        .unwrap()
}
