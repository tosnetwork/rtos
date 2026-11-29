// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The deepest legal dictionary operations fit in the contract execution stack.
//!
//! A "comb" dictionary has a fork at every key bit, so an operation on its
//! deepest key recurses once per bit. With 1023-bit keys this is the deepest
//! recursion a contract can cause in the dictionary instructions.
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
/// Below the measured release requirement of the deepest DICTSET (4.36 MiB).
const DEFAULT_THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;
const PROBE_STACK_ENV: &str = "RTOS_EXECUTION_STACK_PROBE_BYTES";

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

fn assert_flag(stack: &Stack) {
    assert!(stack.get(0).unwrap().as_bool().unwrap());
}

/// Every recursive dictionary instruction on the deepest key of the comb.
fn deepest_dictionary_operations(n: usize, dict: Cell, pfx: Cell) {
    let nbits = || StackItem::int(n as i64);
    let deepest = comb_key(n, n);

    let mut stack = Stack::new();
    stack
        .push(StackItem::builder(value()))
        .push(StackItem::slice(deepest.clone()))
        .push(StackItem::cell(dict.clone()))
        .push(nbits());
    let stack = run_vm("DICTSETB", stack);
    assert_eq!(stack.depth(), 1);

    let mut stack = Stack::new();
    stack.push(StackItem::slice(deepest.clone())).push(StackItem::cell(dict.clone())).push(nbits());
    assert_flag(&run_vm("DICTDEL", stack));

    let mut stack = Stack::new();
    stack.push(StackItem::slice(comb_key(n - 1, n))).push(StackItem::cell(dict)).push(nbits());
    assert_flag(&run_vm("DICTGETNEXT", stack));

    let mut stack = Stack::new();
    stack
        .push(StackItem::slice(SliceData::load_builder(value()).unwrap()))
        .push(StackItem::slice(pfx_key(n, n)))
        .push(StackItem::cell(pfx.clone()))
        .push(nbits());
    assert_flag(&run_vm("PFXDICTSET", stack));

    let mut stack = Stack::new();
    stack.push(StackItem::slice(pfx_key(n, n))).push(StackItem::cell(pfx)).push(nbits());
    assert_flag(&run_vm("PFXDICTDEL", stack));
}

fn run_on_stack(stack_bytes: usize, n: usize) {
    let (dict, pfx) = (comb(n), pfx_comb(n));
    std::thread::Builder::new()
        .stack_size(stack_bytes)
        .spawn(move || deepest_dictionary_operations(n, dict, pfx))
        .unwrap()
        .join()
        .unwrap();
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
    run_on_stack(CONTRACT_EXECUTION_STACK_BYTES, MAX_KEY_BITS);
}

/// Release builds need at most a quarter of the execution stack.
#[test]
fn deepest_dictionary_operations_leave_fourfold_headroom_in_release() {
    if cfg!(debug_assertions) {
        return;
    }
    run_on_stack(CONTRACT_EXECUTION_STACK_BYTES / 4, MAX_KEY_BITS);
}

/// Runs the operations on the stack named by the environment; does nothing
/// unless started by `deepest_dictionary_operations_overflow_a_default_thread`.
#[test]
fn execution_stack_probe() {
    if let Ok(bytes) = std::env::var(PROBE_STACK_ENV) {
        run_on_stack(bytes.parse().unwrap(), MAX_KEY_BITS);
    }
}

/// Negative control: the same operations overflow a default 2 MiB thread, so
/// the explicit execution stack is what makes them safe.
#[test]
fn deepest_dictionary_operations_overflow_a_default_thread() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["execution_stack_probe", "--exact", "--nocapture", "--test-threads=1"])
        .env(PROBE_STACK_ENV, DEFAULT_THREAD_STACK_BYTES.to_string())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "probe unexpectedly passed on a 2 MiB thread");
    assert!(stderr.contains("has overflowed its stack"), "probe failed otherwise: {stderr}");
}
