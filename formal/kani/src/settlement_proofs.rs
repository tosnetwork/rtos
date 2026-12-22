// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The settlement of a plain send, for every amount and price in its range.
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::settlement::*;

fn prices() -> Prices {
    Prices { lump: kani::any(), bit: kani::any(), cell: kani::any(), first_frac: kani::any() }
}

fn in_range_inputs() -> (Prices, Request) {
    let p = prices();
    let r = Request {
        balance: kani::any(),
        value: kani::any(),
        pay_fees: kani::any(),
        limit: kani::any(),
    };
    kani::assume(in_range(&p, &r));
    (p, r)
}

static DIVIDED: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Stands for the one division: any quotient, with what it was asked for.
fn any_quotient(funds: u128, each: u128) -> Option<u64> {
    assert!(each != 0 && funds >> 64 == 0 && each >> 64 == 0);
    let quotient = kani::any();
    for (slot, x) in DIVIDED.iter().zip([funds as u64, each as u64, quotient]) {
        slot.store(x, Relaxed);
    }
    Some(quotient)
}

/// The limit when the funds reach for it or cells are free; otherwise the
/// quotient of the funds by the price of a cell, unchanged.
#[kani::proof]
#[kani::stub(crate::settlement::affordable, any_quotient)]
#[kani::unwind(4)]
fn allowance_is_the_rule() {
    let (p, r) = in_range_inputs();
    let funds = if r.pay_fees { r.balance } else { r.balance.min(r.value) };
    let (each, limit) = (u128::from(p.cell / 65536 / 4), u128::from(r.limit));
    let got = allowance(&p, &r);
    let [divided, by, quotient] = [0, 1, 2].map(|i| DIVIDED[i].load(Relaxed));
    if each == 0 || limit * each <= funds {
        assert!(got == r.limit && by == 0);
    } else {
        assert!(u128::from(divided) == funds && u128::from(by) == each && got == quotient);
    }
}

#[kani::proof]
fn forward_fee_is_the_rule() {
    let (p, r) = in_range_inputs();
    let (cells, bits): (u64, u64) = (kani::any(), kani::any());
    kani::assume(cells <= r.limit && bits <= MAX_BITS);
    let price = u128::from(p.bit) * u128::from(bits) + u128::from(p.cell) * u128::from(cells);
    let rule = u128::from(p.lump) + (price + 65535) / 65536;
    assert!(forward_fee(&p, cells, bits).map(u128::from) == Some(rule));
}

#[kani::proof]
fn first_part_is_the_rule() {
    let (p, _) = in_range_inputs();
    let fee: u64 = kani::any();
    let mine = u128::from(fee) * u128::from(p.first_frac) / 65536;
    assert!(first_part(&p, fee) == Some(mine) && mine <= u128::from(fee));
}

/// For every fee and first part the proofs above allow, and any fine.
#[kani::proof]
fn ending_is_the_rule() {
    let (_, r) = in_range_inputs();
    let (fee, mine, fine) = (u128::from(kani::any::<u64>()), kani::any(), kani::any());
    kani::assume(mine <= fee);
    let debit = if r.pay_fees { r.value + fee } else { r.value };
    let rule = if (!r.pay_fees && r.value < fee) || r.balance < debit {
        Trial::Refused { why: Refusal::Unpaid, fine }
    } else {
        Trial::Sent { debit, net: debit - fee, mine, rest: fee - mine, reserve: fine }
    };
    assert!(settle_fee(&r, fee, mine, fine) == Some(rule));
}

static FEE: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Stands for `forward_fee`: any fee, with the message it was asked for.
fn any_fee(_: &Prices, cells: u64, bits: u64) -> Option<u64> {
    let fee = kani::any();
    for (slot, x) in FEE.iter().zip([cells, bits, fee]) {
        slot.store(x, Relaxed);
    }
    Some(fee)
}

/// Stands for `first_part`: some part of the fee that depends on it alone.
fn some_part(_: &Prices, fee: u64) -> Option<u128> {
    Some(u128::from(fee >> 1))
}

/// A trial is made of the pieces above: a stopped reader pays for its
/// allowance, a message that was read goes on to its own fee.
/// The count may be anything: a reader can pass the limit more than once.
#[kani::proof]
#[kani::stub(crate::settlement::forward_fee, any_fee)]
#[kani::stub(crate::settlement::first_part, some_part)]
#[kani::solver(kissat)]
#[kani::unwind(4)]
fn settle_joins_the_pieces() {
    let (p, r) = in_range_inputs();
    let (allowed, cells, bits): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    kani::assume(allowed <= r.limit && bits <= MAX_BITS);
    let got = settle(&p, &r, allowed, cells, bits);
    let read = if cells < allowed { cells } else { allowed };
    let fine = u128::from(p.cell / 65536 / 4 * read);
    let [asked_cells, asked_bits, fee] = [0, 1, 2].map(|i| FEE[i].load(Relaxed));
    if allowed < cells {
        assert!(got == Some(Trial::Refused { why: Refusal::Unread, fine }));
    } else {
        assert!(asked_cells == cells && asked_bits == bits);
        assert!(got == settle_fee(&r, u128::from(fee), u128::from(fee >> 1), fine));
    }
}
