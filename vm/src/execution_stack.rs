// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Stack size for threads that execute contract code.
//!
//! Dictionary insertion, deletion and next/previous lookup (the `DICT*`,
//! `PFXDICT*` and `DICT*GETNEXT`/`GETPREV` families) recurse once per key bit,
//! and a dictionary key may be up to 1023 bits long. A contract can build the
//! deepest legal spine (a fork at every bit) within the basechain gas limit, so
//! the recursion depth is attacker-controlled up to 1023 levels.
//!
//! Measured minimum thread stacks for one operation on the deepest 1023-bit
//! spine, through the VM instruction path:
//!
//! | operation    | release  | debug    |
//! |--------------|----------|----------|
//! | DICTSET      | 4.36 MiB | 15.6 MiB |
//! | DICTDEL      | 3.27 MiB | 11.8 MiB |
//! | PFXDICTDEL   | 2.38 MiB | 12.7 MiB |
//! | DICTGETNEXT  | 1.99 MiB |  5.9 MiB |
//! | PFXDICTSET   | 1.33 MiB |  7.8 MiB |
//!
//! That is about 4.4 KiB per key bit for DICTSET in release, so the 2 MiB
//! default of Rust-spawned and tokio threads overflows, and the process aborts.
//! 32 MiB leaves more than 7x headroom in release and 2x in debug. The memory
//! is reserved address space; only the pages actually touched are committed.
pub const CONTRACT_EXECUTION_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Runs `f` on a scoped thread whose stack is [`CONTRACT_EXECUTION_STACK_BYTES`]
/// and returns its result. For callers that execute contract code on a thread
/// they do not control (for example a library entry point).
pub fn run_with_execution_stack<T, F>(name: &str, f: F) -> rtos_block::Result<T>
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name(name.to_string())
            .stack_size(CONTRACT_EXECUTION_STACK_BYTES)
            .spawn_scoped(scope, f)
            .map_err(|err| rtos_block::error!("cannot spawn {name} thread: {err}"))?;
        handle.join().map_err(|_| rtos_block::error!("{name} thread panicked"))
    })
}
