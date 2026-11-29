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
//!
//! The node gives every thread of its three tokio runtimes this stack. At the
//! runtime limits (192 workers and 512 blocking threads each) that reserves
//! about 66 GiB of virtual address space. This is harmless with the kernel's
//! default overcommit heuristics, but under strict accounting
//! (`vm.overcommit_memory = 2`) thread creation would fail, so the node refuses
//! to start in that mode.
pub const CONTRACT_EXECUTION_STACK_BYTES: usize = 32 * 1024 * 1024;

/// Runs `f` on a scoped thread whose stack is [`CONTRACT_EXECUTION_STACK_BYTES`]
/// and returns its result. For callers that execute contract code on a thread
/// they do not control (for example a library entry point).
///
/// Returns an error, without running `f`, when the thread cannot be created
/// (including a `name` that contains a NUL byte), and an error when `f` panics.
pub fn run_with_execution_stack<T, F>(name: &str, f: F) -> rtos_block::Result<T>
where
    T: Send,
    F: FnOnce() -> T + Send,
{
    if name.contains('\0') {
        rtos_block::fail!("thread name {name:?} contains a NUL byte")
    }
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name(name.to_string())
            .stack_size(CONTRACT_EXECUTION_STACK_BYTES)
            .spawn_scoped(scope, f)
            .map_err(|err| rtos_block::error!("cannot spawn {name} thread: {err}"))?;
        handle.join().map_err(|_| rtos_block::error!("{name} thread panicked"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_the_closure_and_returns_its_value() {
        let value = run_with_execution_stack("execution-stack-test", || 7);
        assert_eq!(value.ok(), Some(7));
    }

    #[test]
    fn a_name_with_a_nul_byte_is_an_error_not_a_panic() {
        let mut ran = false;
        let result = run_with_execution_stack("review\0name", || ran = true);
        assert!(result.is_err());
        assert!(!ran);
    }

    #[test]
    fn a_panicking_closure_is_an_error() {
        let result =
            run_with_execution_stack("execution-stack-test", || -> u8 { panic!("closure panic") });
        assert!(result.is_err());
    }
}
