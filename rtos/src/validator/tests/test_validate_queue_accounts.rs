// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Values the reference validator checks one by one with their own budgets:
//! a changed account of the new state (`tlb ShardAccount.validate_csr(10000)`),
//! each AccountBlock (`gen AccountBlock.validate_upto(1000000)`), each
//! changed EnqueuedMsg of the outbound queue (generated and handwritten
//! `validate_csr` with the default 1024 visits) and the MsgEnvelope of each
//! changed dispatch queue entry (`gen MsgEnvelope.validate_ref`, 1024).
//!
//! Visits are set exactly with an extra-currency dictionary whose node
//! visits are chosen: equal sibling subtrees are shared, so a few cells
//! reach any count. The ignored `write_queue_account_cells` writes every case
//! as an `account_*`, `accblock_*`, `enqueued_*` or `envelope_*` cell for
//! `ci/conformance/validate_ref_gaps_reference.py`; `NATIVE_*` hold its
//! verdicts.
use super::*;
use rtos_block::{
    config_param_schema::{tlb_type_pass, SchemaPass},
    BuilderData, HashUpdate, IBitstring, InternalMessageHeader, MsgAddressInt, StateInit,
};
use std::{collections::HashMap, path::PathBuf};

fn bits(b: &mut BuilderData, value: u64, width: usize) {
    for bit in (0..width).rev() {
        b.append_bit_bool((value >> bit) & 1 == 1).unwrap();
    }
}

/// Bits of `#<= m`.
fn width(m: usize) -> usize {
    (usize::BITS - m.leading_zeros()) as usize
}

/// A `VarUInteger 32` value of these raw bytes.
fn var32(bytes: &[u8]) -> BuilderData {
    let mut b = BuilderData::new();
    bits(&mut b, bytes.len() as u64, 5);
    for byte in bytes {
        bits(&mut b, u64::from(*byte), 8);
    }
    b
}

/// A `Hashmap n (VarUInteger 32)` node whose subtree costs exactly `visits`
/// node visits. Equal children are one shared cell.
fn hashmap_node(
    n: usize,
    visits: u64,
    value: &BuilderData,
    memo: &mut HashMap<(usize, u64), Cell>,
) -> Cell {
    if let Some(cell) = memo.get(&(n, visits)) {
        return cell.clone();
    }
    let mut b = BuilderData::new();
    let cell = if visits == 1 {
        // hml_same$11 v:0 n:(#<= n): the whole remaining key.
        bits(&mut b, 0b110, 3);
        bits(&mut b, n as u64, width(n));
        b.append_builder(value).unwrap();
        b.into_cell().unwrap()
    } else {
        assert!(n > 0 && visits < (2u64 << n), "{visits} visits do not fit {n} bits");
        // hml_short$0 with an empty label, then the fork.
        bits(&mut b, 0, 2);
        // Both children cost an odd count, as every subtree does.
        assert!(visits % 2 == 1, "a subtree costs an odd count, not {visits}");
        let half = (visits - 1) / 2;
        let (left, right) = if half % 2 == 1 { (half, half) } else { (half - 1, half + 1) };
        let l = hashmap_node(n - 1, left, value, memo);
        let r = hashmap_node(n - 1, right, value, memo);
        b.checked_append_reference(l).unwrap();
        b.checked_append_reference(r).unwrap();
        b.into_cell().unwrap()
    };
    memo.insert((n, visits), cell.clone());
    cell
}

/// A CurrencyCollection of one coin whose extra-currency dictionary costs
/// `visits` visits (none if zero), each entry holding `value`.
fn currency(visits: u64, value: &BuilderData) -> CurrencyCollection {
    let mut b = BuilderData::new();
    bits(&mut b, 1, 4);
    bits(&mut b, 1, 8);
    if visits == 0 {
        b.append_bit_zero().unwrap();
    } else {
        b.append_bit_one().unwrap();
        b.checked_append_reference(hashmap_node(32, visits, value, &mut HashMap::new())).unwrap();
    }
    CurrencyCollection::construct_from_cell(b.into_cell().unwrap()).unwrap()
}

fn address(byte: u8) -> MsgAddressInt {
    MsgAddressInt::standard(0, AccountId::from([byte; 32]))
}

/// An internal message whose value dictionary costs `visits` visits, with
/// an empty body inline or, if `body_ref`, in a cell of its own (one more
/// visit).
fn message(visits: u64, body_ref: bool) -> Cell {
    let value = currency(visits, &var32(&[1]));
    let header = InternalMessageHeader::with_addresses(address(1), address(2), value);
    let cell = Message::with_int_header(header).serialize().unwrap();
    if !body_ref {
        return cell;
    }
    // The serialization ends with body$0 and an empty body: make it body$1.
    let mut slice = SliceData::load_cell_ref(&cell).unwrap();
    let mut b = BuilderData::new();
    for _ in 1..cell.bit_length() {
        b.append_bit_bool(slice.get_next_bit().unwrap()).unwrap();
    }
    assert!(!slice.get_next_bit().unwrap());
    b.append_bit_one().unwrap();
    for index in 0..cell.references_count() {
        b.checked_append_reference(cell.reference(index).unwrap()).unwrap();
    }
    b.checked_append_reference(Cell::default()).unwrap();
    b.into_cell().unwrap()
}

/// `interm_addr_regular$0 use_dest_bits:96`.
fn full_dest() -> BuilderData {
    let mut b = BuilderData::new();
    bits(&mut b, 96, 8);
    b
}

/// `msg_envelope#4` with these addresses, a forwarding fee of these raw
/// bytes and the message.
fn envelope(cur: BuilderData, fee: &[u8], msg: Cell) -> Cell {
    let mut b = BuilderData::new();
    bits(&mut b, 4, 4);
    b.append_builder(&cur).unwrap();
    b.append_builder(&full_dest()).unwrap();
    bits(&mut b, fee.len() as u64, 4);
    for byte in fee {
        bits(&mut b, u64::from(*byte), 8);
    }
    b.checked_append_reference(msg).unwrap();
    b.into_cell().unwrap()
}

/// `EnqueuedMsg`: enqueued_lt and the envelope, with a trailing bit if
/// `trailing`.
fn enqueued(envelope: Cell, trailing: bool) -> Cell {
    let mut b = BuilderData::new();
    bits(&mut b, 1000, 64);
    b.checked_append_reference(envelope).unwrap();
    if trailing {
        b.append_bit_zero().unwrap();
    }
    b.into_cell().unwrap()
}

fn plain_envelope(visits: u64, body_ref: bool) -> Cell {
    envelope(full_dest(), &[0x03, 0xe8], message(visits, body_ref))
}

/// A ShardAccount whose balance dictionary costs `visits` visits: an
/// uninitialized account, or an active one whose code is one more visit.
fn shard_account(visits: u64, value: &BuilderData, code: bool) -> Cell {
    let balance = currency(visits, value);
    let account = if code {
        let mut init = StateInit::default();
        init.set_code(Cell::default());
        Account::active(address(3), balance, 0, 0, init, u32::MAX).unwrap()
    } else {
        Account::with_address_and_ballance(&address(3), &balance)
    };
    ShardAccount::with_params(&account, UInt256::default(), 7).unwrap().serialize().unwrap()
}

fn account_block(visits: u64, body_ref: bool) -> Cell {
    let id = AccountId::from([4; 32]);
    let mut transaction =
        Transaction::with_address_and_status(id.clone(), AccountStatus::AccStateActive);
    transaction.set_logical_time(10);
    transaction.set_in_msg_cell(message(visits, body_ref));
    transaction.write_state_update(&HashUpdate::default()).unwrap();
    transaction.write_description(&TransactionDescr::default()).unwrap();
    let mut block = AccountBlock::with_address(id);
    block.add_transaction(&transaction).unwrap();
    block.write_state_update(&HashUpdate::default()).unwrap();
    block.serialize().unwrap()
}

/// The dictionary visits and the one-visit toggle that make a structure
/// cost the fewest visits from `total` on: a dictionary always costs an odd
/// count, and a structure without a toggle has one parity only.
fn fit(total: u32, visits_of: impl Fn(u64, bool) -> u32) -> (u64, bool) {
    for wanted in [total, total + 1] {
        for toggle in [false, true] {
            let rest = u64::from(wanted) + 1 - u64::from(visits_of(1, toggle));
            if rest % 2 == 1 {
                assert_eq!(visits_of(rest, toggle), wanted);
                return (rest, toggle);
            }
        }
    }
    panic!("no shape costs {total} or {} visits", total + 1);
}

fn account_visits(cell: Cell, budget: u32) -> SchemaPass {
    tlb_slice_pass(
        TlbType::ShardAccount,
        TlbProfile::Handwritten,
        SliceData::load_cell(cell).unwrap(),
        budget,
        true,
    )
}

fn account_block_visits(cell: Cell, budget: u32) -> SchemaPass {
    let block = AccountBlock::construct_from_cell(cell).unwrap();
    let slice = SliceData::load_cell(block.serialize().unwrap()).unwrap();
    tlb_slice_pass(TlbType::AccountBlock, TlbProfile::Generated, slice, budget, false)
}

fn enqueued_visits(cell: Cell, handwritten: bool, budget: u32) -> SchemaPass {
    let profile = if handwritten { TlbProfile::Handwritten } else { TlbProfile::Generated };
    tlb_slice_pass(TlbType::EnqueuedMsg, profile, SliceData::load_cell(cell).unwrap(), budget, true)
}

const UNLIMITED: u32 = 1 << 30;

fn account_cases() -> Vec<(&'static str, Cell)> {
    let one = var32(&[1]);
    let visits = |v, code| account_visits(shard_account(v, &one, code), UNLIMITED).visits;
    let (at, code) = fit(SHARD_ACCOUNT_VISIT_BUDGET, visits);
    let (over, over_code) = fit(SHARD_ACCOUNT_VISIT_BUDGET + 1, visits);
    vec![
        ("valid", shard_account(3, &one, false)),
        ("active", shard_account(3, &one, true)),
        ("extra_zero_amount", shard_account(1, &var32(&[]), false)),
        ("extra_leading_zero_byte", shard_account(1, &var32(&[0, 1]), false)),
        ("budget_at_limit", shard_account(at, &one, code)),
        // An account cell and its balance dictionary always cost an even
        // count: the first count over the budget is 10,002.
        ("budget_over", shard_account(over, &one, over_code)),
    ]
}

fn account_block_cases() -> Vec<(&'static str, Cell)> {
    let visits = |v, body| account_block_visits(account_block(v, body), UNLIMITED).visits;
    let (at, body) = fit(ACCOUNT_BLOCK_VISIT_BUDGET, visits);
    let (over, over_body) = fit(ACCOUNT_BLOCK_VISIT_BUDGET + 1, visits);
    vec![
        ("valid", account_block(5, false)),
        ("budget_at_limit", account_block(at, body)),
        ("budget_over", account_block(over, over_body)),
    ]
}

fn enqueued_cases() -> Vec<(&'static str, Cell)> {
    let visits = |v, body| {
        enqueued_visits(enqueued(plain_envelope(v, body), false), false, UNLIMITED).visits
    };
    let (at, body) = fit(DEFAULT_VISIT_BUDGET, visits);
    let (over, over_body) = fit(DEFAULT_VISIT_BUDGET + 1, visits);
    // interm_addr_ext$11 workchain_id:int32 addr_pfx:uint64
    let ext = |workchain: u64| {
        let mut b = BuilderData::new();
        bits(&mut b, 0b11, 2);
        bits(&mut b, workchain, 32);
        bits(&mut b, 0, 64);
        b
    };
    let small = message(3, false);
    vec![
        ("valid", enqueued(plain_envelope(3, false), false)),
        ("budget_at_limit", enqueued(plain_envelope(at, body), false)),
        ("budget_over", enqueued(plain_envelope(over, over_body), false)),
        ("trailing_bit", enqueued(plain_envelope(3, false), true)),
        (
            "fee_leading_zero_byte",
            enqueued(envelope(full_dest(), &[0, 3, 0xe8], small.clone()), false),
        ),
        ("interm_addr_ext_short_workchain", enqueued(envelope(ext(0), &[1], small.clone()), false)),
        ("interm_addr_ext_wide_workchain", enqueued(envelope(ext(1000), &[1], small), false)),
    ]
}

fn envelope_cases() -> Vec<(&'static str, Cell)> {
    let visits = |v, body| {
        tlb_type_pass(
            TlbType::MsgEnvelope,
            TlbProfile::Generated,
            plain_envelope(v, body),
            UNLIMITED,
        )
        .visits
    };
    let (at, body) = fit(DEFAULT_VISIT_BUDGET, visits);
    let (over, over_body) = fit(DEFAULT_VISIT_BUDGET + 1, visits);
    vec![
        ("valid", plain_envelope(3, false)),
        ("budget_at_limit", plain_envelope(at, body)),
        ("budget_over", plain_envelope(over, over_body)),
    ]
}

/// The probe's verdicts (/datax/rtos-conformance/2026-12-21-lane-bq/
/// probe-queue-accounts-r1): `tlb ShardAccount.validate_csr(10000)`.
const NATIVE_ACCOUNT: &[(&str, bool)] = &[
    ("valid", true),
    ("active", true),
    ("extra_zero_amount", false),
    ("extra_leading_zero_byte", false),
    ("budget_at_limit", true),
    ("budget_over", false),
];

/// gen and tlb `AccountBlock.validate_upto(1000000)`: generated verdict,
/// generated unlimited visits, handwritten verdict, handwritten unlimited
/// visits.
const NATIVE_ACCOUNT_BLOCK: &[(&str, bool, u32, bool, u32)] = &[
    ("valid", true, 11, true, 11),
    ("budget_at_limit", true, 1_000_000, true, 999_999),
    ("budget_over", false, 1_000_001, false, 1_000_001),
];

/// gen and tlb `EnqueuedMsg.validate_csr(1024)`.
const NATIVE_ENQUEUED: &[(&str, bool, bool)] = &[
    ("valid", true, true),
    ("budget_at_limit", true, true),
    ("budget_over", false, false),
    ("trailing_bit", false, false),
    ("fee_leading_zero_byte", true, false),
    ("interm_addr_ext_short_workchain", true, false),
    ("interm_addr_ext_wide_workchain", true, true),
];

/// `gen MsgEnvelope.validate_ref(1024)`.
const NATIVE_ENVELOPE: &[(&str, bool)] =
    &[("valid", true), ("budget_at_limit", true), ("budget_over", false)];

#[test]
fn new_account_states_match_the_reference() {
    let cases = account_cases();
    assert_eq!(cases.len(), NATIVE_ACCOUNT.len());
    for ((name, cell), (native_name, valid)) in cases.into_iter().zip(NATIVE_ACCOUNT) {
        assert_eq!(name, *native_name);
        let state = ShardAccount::construct_from_cell(cell).unwrap();
        assert_eq!(new_account_is_valid(&state).unwrap(), *valid, "{name}");
    }
}

#[test]
fn account_blocks_match_the_reference() {
    let cases = account_block_cases();
    assert_eq!(cases.len(), NATIVE_ACCOUNT_BLOCK.len());
    for ((name, cell), (native_name, generated, visits, handwritten, hand_visits)) in
        cases.into_iter().zip(NATIVE_ACCOUNT_BLOCK)
    {
        assert_eq!(name, *native_name);
        let block = AccountBlock::construct_from_cell(cell.clone()).unwrap();
        assert_eq!(account_block_is_valid(&block).unwrap(), *generated, "{name}");
        let free = account_block_visits(cell, UNLIMITED);
        assert_eq!(free.visits, *visits, "{name}");
        // The handwritten check charges the same cells except a message
        // body held by reference, so it never costs more and refuses the
        // same budget cases; its other rules are the whole-block
        // ShardAccountBlocks pass's.
        assert!(hand_visits <= visits, "{name}");
        assert_eq!(handwritten, generated, "{name}");
    }
}

#[test]
fn enqueued_messages_match_the_reference() {
    let cases = enqueued_cases();
    assert_eq!(cases.len(), NATIVE_ENQUEUED.len());
    for ((name, cell), (native_name, generated, handwritten)) in
        cases.into_iter().zip(NATIVE_ENQUEUED)
    {
        assert_eq!(name, *native_name);
        let rust = |hand| match EnqueuedMsg::construct_from_cell(cell.clone()) {
            Ok(enq) if !name.starts_with("trailing") => enqueued_msg_is_valid(&enq, hand).unwrap(),
            // The dictionary value itself is checked, trailing data included.
            _ => enqueued_visits(cell.clone(), hand, DEFAULT_VISIT_BUDGET).accepted,
        };
        assert_eq!(rust(false), *generated, "{name} generated");
        assert_eq!(rust(true), *handwritten, "{name} handwritten");
    }
}

#[test]
fn dispatch_queue_envelopes_match_the_reference() {
    let cases = envelope_cases();
    assert_eq!(cases.len(), NATIVE_ENVELOPE.len());
    for ((name, cell), (native_name, valid)) in cases.into_iter().zip(NATIVE_ENVELOPE) {
        assert_eq!(name, *native_name);
        let enq = EnqueuedMsg::construct_from_cell(enqueued(cell, false)).unwrap();
        assert_eq!(dispatch_envelope_is_valid(&enq), *valid, "{name}");
    }
}

/// Prints the cost of each new check at its budget: a new account state
/// (10,000 visits), an AccountBlock (1,000,000), an EnqueuedMsg with both
/// validators and a dispatch-queue MsgEnvelope (1024 each).
#[test]
#[ignore]
fn print_queue_account_check_costs() {
    fn time(name: &str, rounds: u32, check: impl Fn() -> bool) {
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            assert!(check(), "{name}");
        }
        let us = start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds);
        println!("COST {name}_us {us:.1}");
    }
    let find = |cases: Vec<(&'static str, Cell)>, name: &str| {
        cases.into_iter().find(|(n, _)| *n == name).unwrap().1
    };
    let account = find(account_cases(), "budget_at_limit");
    time("shard_account_10000_visits", 100, || {
        account_visits(account.clone(), SHARD_ACCOUNT_VISIT_BUDGET).accepted
    });
    let block = find(account_block_cases(), "budget_at_limit");
    time("account_block_1000000_visits", 5, || {
        account_block_visits(block.clone(), ACCOUNT_BLOCK_VISIT_BUDGET).accepted
    });
    let enq = EnqueuedMsg::construct_from_cell(find(enqueued_cases(), "budget_at_limit")).unwrap();
    time("enqueued_msg_1024_visits_both", 1000, || {
        enqueued_msg_is_valid(&enq, false).unwrap() && enqueued_msg_is_valid(&enq, true).unwrap()
    });
    let envelope = find(envelope_cases(), "budget_at_limit");
    time("msg_envelope_1024_visits", 1000, || {
        tlb_type_is_valid(
            TlbType::MsgEnvelope,
            TlbProfile::Generated,
            envelope.clone(),
            DEFAULT_VISIT_BUDGET,
        )
    });
    let small = find(enqueued_cases(), "valid");
    let small = EnqueuedMsg::construct_from_cell(small).unwrap();
    time("enqueued_msg_typical_both", 10000, || {
        enqueued_msg_is_valid(&small, false).unwrap()
            && enqueued_msg_is_valid(&small, true).unwrap()
    });
}

/// Writes every case for the native probe into `QUEUE_ACCOUNT_FIXTURES`.
#[test]
#[ignore]
fn write_queue_account_cells() {
    let dir = PathBuf::from(std::env::var("QUEUE_ACCOUNT_FIXTURES").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    for (kind, cases) in [
        ("account", account_cases()),
        ("accblock", account_block_cases()),
        ("enqueued", enqueued_cases()),
        ("envelope", envelope_cases()),
    ] {
        for (name, cell) in cases {
            std::fs::write(dir.join(format!("{kind}_{name}.boc")), write_boc(&cell).unwrap())
                .unwrap();
        }
    }
    for (name, cell) in account_cases() {
        println!("account {name} {:?}", account_visits(cell, UNLIMITED));
    }
    for (name, cell) in account_block_cases() {
        println!("accblock {name} {:?}", account_block_visits(cell, UNLIMITED));
    }
    for (name, cell) in enqueued_cases() {
        println!(
            "enqueued {name} {:?} {:?}",
            enqueued_visits(cell.clone(), false, UNLIMITED),
            enqueued_visits(cell, true, UNLIMITED)
        );
    }
}
