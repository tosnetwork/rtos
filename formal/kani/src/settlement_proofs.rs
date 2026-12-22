// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The settlement of a plain send, for every amount and price in its range:
//! each function has a result and it is the rule that Lean printed into
//! `../../rules/settlement.rs`. That those rules are the settlement of the
//! transfer rules is the theorem `settle_is_printed` of the reference repository.
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::{rules, settlement::*};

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

fn price_words(p: &Prices) -> [u64; 4] {
    [p.lump, p.bit, p.cell, p.first_frac.into()]
}

/// Notes what a stand-in was asked with, to be compared with what was meant.
fn note<const N: usize>(slots: &[AtomicU64; N], words: [u64; N]) {
    for (slot, word) in slots.iter().zip(words) {
        slot.store(word, Relaxed);
    }
}

fn noted<const N: usize>(slots: &[AtomicU64; N], words: [u64; N]) -> bool {
    slots.iter().zip(words).all(|(slot, word)| slot.load(Relaxed) == word)
}

static FEE_PRICES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static PART_PRICES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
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

/// The rule for every share, with the share asked for the right funds and price
/// wherever the rule depends on it.
#[kani::proof]
#[kani::stub(crate::settlement::affordable, any_quotient)]
#[kani::unwind(4)]
fn allowance_is_the_rule() {
    let (p, r) = in_range_inputs();
    let look = rules::look(p.cell.into());
    let funds = rules::funds(r.pay_fees.into(), r.balance, r.value);
    let got = u128::from(allowance(&p, &r));
    let [divided, by, share] = [0, 1, 2].map(|i| u128::from(DIVIDED[i].load(Relaxed)));
    let limit = r.limit.into();
    assert!(u128::from(look_price(&p)) == look);
    assert!(got == rules::allowed(look, limit, funds, share));
    let other = kani::any();
    if rules::allowed(look, limit, funds, other) != rules::allowed(look, limit, funds, share) {
        assert!(divided == funds && by == look);
    }
}

#[kani::proof]
fn forward_fee_is_the_rule() {
    let (p, r) = in_range_inputs();
    let (cells, bits): (u64, u64) = (kani::any(), kani::any());
    kani::assume(cells <= r.limit && bits <= MAX_BITS);
    let rule =
        rules::forward(p.lump.into(), p.bit.into(), p.cell.into(), cells.into(), bits.into());
    assert!(forward_fee(&p, cells, bits).map(u128::from) == Some(rule));
}

#[kani::proof]
fn first_part_is_the_rule() {
    let (p, _) = in_range_inputs();
    let fee: u64 = kani::any();
    assert!(first_part(&p, fee) == Some(rules::first(p.first_frac.into(), fee.into())));
}

/// For any fine, fee and first part within the fee, as the theorem
/// `first_within_fee` says it is.
#[kani::proof]
fn ending_is_the_rule() {
    let (_, r) = in_range_inputs();
    let (fee, mine, fine) = (u128::from(kani::any::<u64>()), kani::any(), kani::any());
    let (allowed, cells): (u64, u64) = (kani::any(), kani::any());
    kani::assume(mine <= fee && cells <= allowed);
    let debit = rules::debit(r.pay_fees.into(), r.value, fee);
    let rule = match rules::verdict(allowed.into(), cells.into(), r.balance, debit, fee) {
        0 => {
            let (net, rest) = (rules::left(debit, fee), rules::left(fee, mine));
            Trial::Sent { debit, net, mine, rest, reserve: fine }
        }
        verdict => {
            assert!(verdict == 2);
            Trial::Refused { why: Refusal::Unpaid, fine }
        }
    };
    assert!(settle_fee(&r, fee, mine, fine) == Some(rule));
}

static FEE: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Stands for `forward_fee`: any fee, with the message and prices it was asked for.
fn any_fee(p: &Prices, cells: u64, bits: u64) -> Option<u64> {
    note(&FEE_PRICES, price_words(p));
    let fee = kani::any();
    for (slot, x) in FEE.iter().zip([cells, bits, fee]) {
        slot.store(x, Relaxed);
    }
    Some(fee)
}

static PART: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

/// Stands for `first_part`: every amount within the fee, including both endpoints.
fn some_part(p: &Prices, fee: u64) -> Option<u128> {
    note(&PART_PRICES, price_words(p));
    let mine: u64 = kani::any();
    kani::assume(mine <= fee);
    note(&PART, [fee, mine]);
    Some(u128::from(mine))
}

/// A trial is made of the pieces above: a stopped reader pays for its
/// allowance, a message that was read goes on to its own fee.
/// The count may be anything: a reader can pass the limit more than once.
#[kani::proof]
#[kani::stub(crate::settlement::forward_fee, any_fee)]
#[kani::stub(crate::settlement::first_part, some_part)]
#[kani::solver(kissat)]
#[kani::unwind(7)]
fn settle_joins_the_pieces() {
    let (p, r) = in_range_inputs();
    let (allowed, cells, bits): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    kani::assume(allowed <= r.limit && bits <= MAX_BITS);
    let got = settle(&p, &r, allowed, cells, bits);
    let fine = rules::fine(look_price(&p).into(), allowed.into(), cells.into());
    let stopped = allowed < cells;
    // Having stopped comes before every question of money.
    let (debit, due) = (kani::any(), kani::any());
    let verdict = rules::verdict(allowed.into(), cells.into(), r.balance, debit, due);
    assert!(stopped == (verdict == 1));
    let [asked_cells, asked_bits, fee] = [0, 1, 2].map(|i| FEE[i].load(Relaxed));
    if stopped {
        assert!(got == Some(Trial::Refused { why: Refusal::Unread, fine }));
    } else {
        assert!(asked_cells == cells && asked_bits == bits);
        assert!(noted(&FEE_PRICES, price_words(&p)) && noted(&PART_PRICES, price_words(&p)));
        let [asked_fee, mine] = [0, 1].map(|i| PART[i].load(Relaxed));
        assert!(asked_fee == fee);
        assert!(got == settle_fee(&r, u128::from(fee), u128::from(mine), fine));
    }
}
