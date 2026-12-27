// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! What happens when the process may not lock more memory. The limit holds for the whole process,
//! so this test has one of its own.
#![cfg(target_os = "linux")]

use secrets_vault::memory::protected_memory::{ProtectedMemory, ProtectedMemoryInner};

fn mappings() -> usize {
    std::fs::read_to_string("/proc/self/maps").unwrap().lines().count()
}

#[test]
fn a_failed_attempt_gives_its_memory_back() {
    // SAFETY: both calls only access the given structure.
    unsafe {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit), 0);
        limit.rlim_cur = limit.rlim_max.min(64 << 10);
        assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit), 0);
    }
    let mut held = Vec::new();
    while let Ok(memory) = ProtectedMemoryInner::from_slice(&[held.len() as u8; 32]) {
        held.push(ProtectedMemory::from(memory));
        assert!(held.len() < 1000, "the limit has no effect");
    }
    assert!(!held.is_empty());

    let before = mappings();
    for _ in 0..200 {
        assert!(ProtectedMemoryInner::new(32).is_err());
    }
    let after = mappings();
    assert!(after < before + 20, "{before} mappings before, {after} after");

    for (n, memory) in held.iter().enumerate() {
        assert_eq!(&memory.lock().unwrap()[..], &[n as u8; 32]);
    }
    held.pop();
    assert!(ProtectedMemoryInner::from_slice(&[1; 32]).is_ok(), "there is room again");
}
