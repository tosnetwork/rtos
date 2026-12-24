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

fn request_words(r: &Request) -> [u64; 6] {
    let halves = |x: u128| [(x >> 64) as u64, x as u64];
    let ([a, b], [c, d]) = (halves(r.balance), halves(r.value));
    [a, b, c, d, r.pay_fees.into(), r.limit]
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
static TRIAL_PRICES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static TRIAL_REQUEST: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

static DIVIDED: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Stands for the one division: any quotient, with what it was asked for.
fn any_quotient(funds: u128, each: u128) -> Option<u64> {
    // Inside what `affordable_is_the_whole_share` covers.
    assert!(each != 0 && each < 1 << 30 && funds < each << 13);
    let quotient = kani::any();
    for (slot, x) in DIVIDED.iter().zip([funds as u64, each as u64, quotient]) {
        slot.store(x, Relaxed);
    }
    Some(quotient)
}

/// The division itself, stated without one: `funds` is `share` times `each` and a
/// rest below `each`. A cell price is below 2^30 before it is asked for, and a
/// share that would reach the limit is never asked for.
#[kani::proof]
#[kani::solver(kissat)]
fn affordable_is_the_whole_share() {
    let (share, each, rest): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
    kani::assume(each < 1 << 30 && rest < each && share < 1 << 13);
    let funds = share * each + rest;
    let got = affordable(funds.into(), each.into()).unwrap_or(u64::MAX);
    assert!(got < 1 << 13);
    assert!(got * each <= funds && funds - got * each < each);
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

fn limits() -> Limits {
    let l = Limits {
        bits: kani::any(),
        depth: kani::any(),
        all_cells: kani::any(),
        all_bits: kani::any(),
    };
    kani::assume(l.bits <= MAX_BITS);
    l
}

/// What the last trial was asked for, and what it answered.
static TRIAL: [AtomicU64; 14] = [const { AtomicU64::new(0) }; 14];

/// Amounts that do not depend on one another, in both halves of their width.
fn trial_made() -> Trial {
    let x = |i: usize| u128::from(TRIAL[i].load(Relaxed));
    let [debit, net, mine, rest, fine] = [3, 5, 7, 9, 11].map(|i| x(i) << 64 | x(i + 1));
    if x(13) & 1 == 0 {
        Trial::Sent { debit, net, mine, rest, reserve: fine }
    } else {
        Trial::Refused { why: Refusal::Unpaid, fine }
    }
}

/// Stands for `settle`: any trial of a message that was read whole, for bits in
/// range. `settle_joins_the_pieces` is about the real one.
fn any_trial(p: &Prices, r: &Request, allowed: u64, cells: u64, bits: u64) -> Option<Trial> {
    assert!(cells <= allowed && bits <= MAX_BITS);
    note(&TRIAL_PRICES, price_words(p));
    note(&TRIAL_REQUEST, request_words(r));
    for (i, slot) in TRIAL.iter().enumerate() {
        slot.store([allowed, cells, bits].get(i).copied().unwrap_or_else(kani::any), Relaxed);
    }
    Some(trial_made())
}

/// The size of a message is judged first; one that passes is settled, whatever
/// was counted.
#[kani::proof]
#[kani::stub(crate::settlement::settle, any_trial)]
#[kani::unwind(15)]
fn reading_ends_by_the_rule() {
    let (p, r) = in_range_inputs();
    let l = limits();
    let seen = Seen { cells: kani::any(), bits: kani::any(), depth: kani::any() };
    let allowed: u64 = kani::any();
    kani::assume(allowed <= r.limit);
    let (cells, bits) = (seen.cells.into(), seen.bits.into());
    let big = rules::too_big(
        allowed.into(),
        cells,
        l.bits.into(),
        bits,
        l.depth.into(),
        seen.depth.into(),
    );
    let got = end_reading(&p, &r, &l, allowed, &seen);
    let rule = if big == 1 {
        let fine = rules::fine(look_price(&p).into(), allowed.into(), cells);
        Reading::Refused { why: Reason::TooBig, fine }
    } else {
        let [upto, asked_cells, asked_bits] = [0, 1, 2].map(|i| TRIAL[i].load(Relaxed));
        assert!(upto == allowed && asked_cells == seen.cells && asked_bits == seen.bits);
        assert!(noted(&TRIAL_PRICES, price_words(&p)) && noted(&TRIAL_REQUEST, request_words(&r)));
        match trial_made() {
            Trial::Sent { debit, net, mine, rest, reserve } => {
                Reading::ToPack(Amounts { debit, net, mine, rest, reserve, cells, bits })
            }
            Trial::Refused { fine, .. } => Reading::Refused { why: Reason::Unpaid, fine },
        }
    };
    assert!(got == Some(rule));
}

/// An amount of a running total. No total comes near this.
fn total() -> u128 {
    let amount = kani::any();
    kani::assume(amount < 1 << 126);
    amount
}

fn book() -> Book {
    Book {
        balance: total(),
        fines: total(),
        collected: total(),
        forwarding: total(),
        reserve: total(),
        cells: total(),
        bits: total(),
        skipped: total(),
    }
}

fn amounts() -> Amounts {
    Amounts {
        debit: total(),
        net: total(),
        mine: total(),
        rest: total(),
        reserve: total(),
        cells: total(),
        bits: total(),
    }
}

#[kani::proof]
fn packing_ends_by_the_rule() {
    let (l, book, a) = (limits(), book(), amounts());
    let root: u64 = kani::any();
    let (cells, bits) = (rules::sum(a.cells, 1), rules::sum(a.bits, root.into()));
    let (cell_limit, bit_limit) = (l.all_cells.into(), l.all_bits.into());
    let rule = if rules::too_much(cell_limit, book.cells, cells, bit_limit, book.bits, bits) == 1 {
        End::Refused { why: Reason::TooMuch, fine: a.reserve }
    } else {
        End::Sent(Amounts { cells, bits, ..a })
    };
    assert!(end_packing(&l, &book, &a, root) == Some(rule));
}

fn number(answer: Answer) -> u128 {
    match answer {
        Answer::Sent => 0,
        Answer::Skipped => 1,
        Answer::Failed(why) => why as u128,
    }
}

/// Every field of the book, for an end that takes no more than the balance, as
/// the theorem `attempt_sound` says of every attempt.
#[kani::proof]
fn finishing_is_the_rule() {
    let (book, a) = (book(), amounts());
    let ignore: bool = kani::any();
    let (end, code, rule) = if kani::any() {
        kani::assume(a.debit <= book.balance);
        let rule = Book {
            balance: rules::left(book.balance, a.debit),
            fines: book.fines,
            collected: rules::sum(book.collected, a.mine),
            forwarding: rules::sum(book.forwarding, rules::sum(a.mine, a.rest)),
            reserve: rules::sum(book.reserve, a.reserve),
            cells: rules::sum(book.cells, a.cells),
            bits: rules::sum(book.bits, a.bits),
            skipped: book.skipped,
        };
        (End::Sent(a), 0, rule)
    } else {
        let fine = total();
        kani::assume(fine <= book.balance);
        let which: u8 = kani::any();
        let (why, code) = match which {
            0 => (Reason::Unpaid, 37),
            1 => (Reason::TooBig, 40),
            _ => (Reason::TooMuch, 47),
        };
        let rule = Book {
            balance: rules::left(book.balance, fine),
            fines: rules::sum(book.fines, fine),
            skipped: rules::sum(book.skipped, ignore.into()),
            ..book
        };
        (End::Refused { why, fine }, code, rule)
    };
    assert!(finish(&book, ignore, &end) == Some(rule));
    assert!(number(answer(&end, ignore)) == rules::answer(code, ignore.into()));
}
