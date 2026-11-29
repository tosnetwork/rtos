// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The deepest legal dictionary operations need little thread stack.
//!
//! A "comb" dictionary has a fork at every key bit, so an operation on its
//! deepest key passes one fork per bit. With 1023-bit keys this is the deepest
//! dictionary a contract can build. The dictionary instructions walk it with an
//! explicit stack, so the thread stack they use does not grow with its depth.
//!
//! Dropping a cell tree still recurses once per level of cell depth (at most
//! 1024 levels). The measured threads therefore return the results and leave
//! the dictionaries referenced by the caller, so that no deep tree is dropped
//! on them; `deep_cell_drops_still_recurse` shows that recursion. It is one of
//! the reasons contract execution keeps [`CONTRACT_EXECUTION_STACK_BYTES`].
use rtos_assembler::compile_code_to_builder;
use rtos_block::{
    hm_label, BuilderData, Cell, HashmapE, HashmapType, IBitstring, PfxHashmapE, SliceData, ADD,
    REPLACE,
};
use rtos_vm::{
    executor::{gas::gas_state::Gas, Engine},
    stack::{savelist::SaveList, Stack, StackItem},
    CONTRACT_EXECUTION_STACK_BYTES,
};

const MAX_KEY_BITS: usize = 1023;
/// The stack the deepest operations must fit, in debug as in release builds
/// (measured: about 155 KiB in debug, 95 KiB in release).
const SMALL_THREAD_STACK_BYTES: usize = 256 * 1024;
/// A third of what the operations need in release: the probe must overflow.
const OVERFLOW_CONTROL_STACK_BYTES: usize = 32 * 1024;
const PROBE_STACK_ENV: &str = "RTOS_EXECUTION_STACK_PROBE_BYTES";
/// Set to drop the dictionaries and results on the probe thread.
const PROBE_DROP_ENV: &str = "RTOS_EXECUTION_STACK_PROBE_DROP_INSIDE";

fn bits(prefix_ones: usize, len: usize) -> SliceData {
    let mut builder = BuilderData::new();
    for i in 0..len {
        builder.append_bit_bool(i < prefix_ones).unwrap();
    }
    SliceData::load_builder(builder).unwrap()
}

fn value() -> BuilderData {
    let mut builder = BuilderData::new();
    builder.append_bits(0xB2, 8).unwrap();
    builder
}

fn cell(builder: BuilderData) -> Cell {
    builder.into_cell().unwrap()
}

/// Key `i` of the comb: `i` ones, then zeros; key `n` is all ones.
fn comb_key(i: usize, n: usize) -> SliceData {
    bits(i, n)
}

/// Fixed-key comb with keys `comb_key(0..=n, n)`, built bottom-up.
fn comb(n: usize) -> Cell {
    let mut leaf = hm_label(&bits(0, 0), 0).unwrap();
    leaf.append_builder(&value()).unwrap();
    let mut node = cell(leaf);
    for depth in (0..n).rev() {
        let remaining = n - depth;
        let mut left = hm_label(&bits(0, remaining - 1), remaining - 1).unwrap();
        left.append_builder(&value()).unwrap();
        let mut fork = hm_label(&bits(0, 0), remaining).unwrap();
        fork.checked_append_reference(cell(left)).unwrap();
        fork.checked_append_reference(node).unwrap();
        node = cell(fork);
    }
    node
}

/// Prefix key `i` of the prefix comb: `i` ones then a zero; key `n` is `n` ones.
fn pfx_key(i: usize, n: usize) -> SliceData {
    if i == n {
        bits(n, n)
    } else {
        bits(i, i + 1)
    }
}

fn pfx_leaf(max: usize) -> Cell {
    let mut leaf = hm_label(&bits(0, 0), max).unwrap();
    leaf.append_bit_zero().unwrap();
    leaf.append_builder(&value()).unwrap();
    cell(leaf)
}

/// Prefix-code comb with keys `pfx_key(0..=n, n)`, built bottom-up.
fn pfx_comb(n: usize) -> Cell {
    let mut node = pfx_leaf(0);
    for depth in (0..n).rev() {
        let remaining = n - depth;
        let mut fork = hm_label(&bits(0, 0), remaining).unwrap();
        fork.append_bit_one().unwrap();
        fork.checked_append_reference(pfx_leaf(remaining - 1)).unwrap();
        fork.checked_append_reference(node).unwrap();
        node = cell(fork);
    }
    node
}

fn run_vm(code: &str, stack: Stack) -> Stack {
    let code = cell(compile_code_to_builder(code).unwrap());
    let mut engine = Engine::with_capabilities(0)
        .setup_checked(code, SaveList::default(), stack, Gas::test(), vec![])
        .unwrap();
    assert_eq!(engine.execute().unwrap(), 0);
    engine.stack().clone()
}

fn flag(stack: &Stack) -> bool {
    stack.get(0).unwrap().as_bool().unwrap()
}

/// Each iterative dictionary family on the deepest key of the comb: insertion,
/// removal (by key and of the maximum), next/previous lookup (found at the
/// bottom, and not found after unwinding every fork), prefix-code insertion
/// and removal. Returns the final stacks, which hold the new dictionaries.
fn deepest_dictionary_operations(n: usize, dict: &Cell, pfx: &Cell) -> Vec<Stack> {
    let nbits = || StackItem::int(n as i64);
    let deepest = comb_key(n, n);
    let mut results = Vec::new();

    let mut stack = Stack::new();
    stack
        .push(StackItem::builder(value()))
        .push(StackItem::slice(deepest.clone()))
        .push(StackItem::cell(dict.clone()))
        .push(nbits());
    let result = run_vm("DICTSETB", stack);
    assert_eq!(result.depth(), 1);
    results.push(result);

    let mut stack = Stack::new();
    stack.push(StackItem::slice(deepest.clone())).push(StackItem::cell(dict.clone())).push(nbits());
    let result = run_vm("DICTDEL", stack);
    assert!(flag(&result));
    results.push(result);

    let mut stack = Stack::new();
    stack.push(StackItem::cell(dict.clone())).push(nbits());
    let result = run_vm("DICTREMMAX", stack);
    assert!(flag(&result));
    results.push(result);

    let mut stack = Stack::new();
    stack
        .push(StackItem::slice(comb_key(n - 1, n)))
        .push(StackItem::cell(dict.clone()))
        .push(nbits());
    let result = run_vm("DICTGETNEXT", stack);
    assert!(flag(&result));
    results.push(result);

    let mut stack = Stack::new();
    stack.push(StackItem::slice(deepest.clone())).push(StackItem::cell(dict.clone())).push(nbits());
    let result = run_vm("DICTGETNEXT", stack);
    assert!(!flag(&result));
    results.push(result);

    let mut stack = Stack::new();
    stack
        .push(StackItem::slice(SliceData::load_builder(value()).unwrap()))
        .push(StackItem::slice(pfx_key(n, n)))
        .push(StackItem::cell(pfx.clone()))
        .push(nbits());
    let result = run_vm("PFXDICTSET", stack);
    assert!(flag(&result));
    results.push(result);

    let mut stack = Stack::new();
    stack.push(StackItem::slice(pfx_key(n, n))).push(StackItem::cell(pfx.clone())).push(nbits());
    let result = run_vm("PFXDICTDEL", stack);
    assert!(flag(&result));
    results.push(result);

    results
}

/// Runs the operations on a thread of `stack_bytes`. Unless `drop_inside`, the
/// dictionaries stay referenced here and the results are dropped here.
fn run_on_stack(stack_bytes: usize, n: usize, drop_inside: bool) {
    let (dict, pfx) = (comb(n), pfx_comb(n));
    let (dict_in, pfx_in) = (dict.clone(), pfx.clone());
    let keep = if drop_inside {
        drop((dict, pfx));
        None
    } else {
        Some((dict, pfx))
    };
    let results = std::thread::Builder::new()
        .stack_size(stack_bytes)
        .spawn(move || {
            let results = deepest_dictionary_operations(n, &dict_in, &pfx_in);
            if drop_inside {
                drop((results, dict_in, pfx_in));
                None
            } else {
                Some(results)
            }
        })
        .unwrap()
        .join()
        .unwrap();
    drop((results, keep));
}

/// Runs `execution_stack_probe` in a child process (a stack overflow aborts
/// the process) and returns whether it succeeded, and its stderr.
fn probe(stack_bytes: usize, drop_inside: bool) -> (bool, String) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["execution_stack_probe", "--exact", "--nocapture", "--test-threads=1"])
        .env(PROBE_STACK_ENV, stack_bytes.to_string());
    if drop_inside {
        command.env(PROBE_DROP_ENV, "1");
    }
    let output = command.output().unwrap();
    (output.status.success(), String::from_utf8_lossy(&output.stderr).into_owned())
}

/// The bottom-up combs are the dictionaries that insertion builds.
#[test]
fn comb_matches_inserted_dictionary() {
    for n in [1, 2, 8, 64] {
        let mut dict = HashmapE::with_bit_len(n);
        let mut pfx = PfxHashmapE::with_bit_len(n);
        for i in 0..=n {
            dict.set_builder(comb_key(i, n), &value()).unwrap();
            assert!(pfx
                .set_with_mode_and_gas(&pfx_key(i, n), &value(), ADD | REPLACE, &mut 0)
                .unwrap());
        }
        assert_eq!(dict.data(), Some(&comb(n)), "fixed-key comb, n = {n}");
        assert_eq!(pfx.data(), Some(&pfx_comb(n)), "prefix comb, n = {n}");
    }
}

#[test]
fn deepest_dictionary_operations_fit_the_execution_stack() {
    run_on_stack(CONTRACT_EXECUTION_STACK_BYTES, MAX_KEY_BITS, true);
}

/// Release builds need at most a quarter of the execution stack, dropping the
/// deepest trees included.
#[test]
fn deepest_dictionary_operations_leave_fourfold_headroom_in_release() {
    if cfg!(debug_assertions) {
        return;
    }
    run_on_stack(CONTRACT_EXECUTION_STACK_BYTES / 4, MAX_KEY_BITS, true);
}

/// Runs the operations on the stack named by the environment; does nothing
/// unless started by `probe`.
#[test]
fn execution_stack_probe() {
    if let Ok(bytes) = std::env::var(PROBE_STACK_ENV) {
        let drop_inside = std::env::var_os(PROBE_DROP_ENV).is_some();
        run_on_stack(bytes.parse().unwrap(), MAX_KEY_BITS, drop_inside);
    }
}

/// The dictionary instructions do not recurse per key bit: the deepest
/// operations run on a 256 KiB thread, a debug build included (the recursive
/// implementation needed about 16 MiB in debug and 4.4 MiB in release).
#[test]
fn deepest_dictionary_operations_fit_a_small_thread() {
    let (ok, stderr) = probe(SMALL_THREAD_STACK_BYTES, false);
    assert!(ok, "the deepest operations do not fit a 256 KiB thread: {stderr}");
}

/// Negative control: the probe reports an overflow, so the stack-size test
/// above can fail.
#[test]
fn probe_detects_an_overflow() {
    let (ok, stderr) = probe(OVERFLOW_CONTROL_STACK_BYTES, false);
    assert!(!ok, "the deepest operations unexpectedly fit a 32 KiB thread");
    assert!(stderr.contains("has overflowed its stack"), "probe failed otherwise: {stderr}");
}

/// Dropping the deepest trees on the thread still recurses once per cell level:
/// in a debug build it needs about 0.5 MiB and overflows the 256 KiB thread on
/// which the operations themselves fit (in release about 150 KiB).
#[test]
fn deep_cell_drops_still_recurse() {
    if !cfg!(debug_assertions) {
        return;
    }
    let (ok, stderr) = probe(SMALL_THREAD_STACK_BYTES, true);
    assert!(!ok, "dropping the deepest trees unexpectedly fit a 256 KiB debug thread");
    assert!(stderr.contains("has overflowed its stack"), "probe failed otherwise: {stderr}");
}
