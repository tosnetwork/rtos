// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Symbolic environment of the production send caller. See ../README.md.
#![cfg(kani)]
#![allow(dead_code)]
#[path = "../../../executor/src/plain_fields.rs"]
mod plain_fields;
#[path = "../../../executor/src/plain_send.rs"]
mod plain_send;
#[path = "../../../executor/src/send_adapter.rs"]
mod send_adapter;
#[path = "../../../executor/src/settlement.rs"]
mod settlement;
mod layouts {
    use super::{Message, Part as Cell};
    include!(concat!(env!("OUT_DIR"), "/layouts.rs"));
    pub(super) fn of(msg: &Message, init: Option<&Cell>) -> Vec<(bool, bool)> {
        message_layouts(msg, init)
    }
}
use kani::any;
use layouts::of as message_layouts;
use settlement::{Amounts, Limits, Prices, Reading, Reason, Request, Seen};
use std::cell::Cell;

const MASTERCHAIN_ID: i32 = -1;
const RESULT_CODE_SKIPPED: i32 = 1;
const MAX_MSG_MERKLE_DEPTH: u32 = 2;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Coins(u128);
impl Coins {
    fn as_u128(&self) -> u128 {
        self.0
    }
}
// Mirror the fixed-width addition in block/src/types.rs. The executor
// starts at zero when storing a transient amount, so addition cannot wrap.
impl std::ops::Add<u128> for Coins {
    type Output = Self;
    fn add(self, rhs: u128) -> Self {
        Self(self.0 + rhs)
    }
}
impl TryFrom<u128> for Coins {
    type Error = ();
    fn try_from(x: u128) -> Result<Self, ()> {
        if x < 1 << 120 {
            Ok(Self(x))
        } else {
            Err(())
        }
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Extras(bool);
impl Extras {
    fn is_empty(&self) -> bool {
        !self.0
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct CurrencyCollection {
    coins: Coins,
    other: Extras,
}
impl CurrencyCollection {
    fn from_coins(coins: Coins) -> Self {
        Self { coins, other: Extras(false) }
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Size {
    bits: u64,
    cells: u64,
}
impl Size {
    fn bits(&self) -> u64 {
        self.bits
    }
    fn cells(&self) -> u64 {
        self.cells
    }
    fn add_bits_and_cells(&mut self, bits: u64, cells: u64) {
        self.bits += bits;
        self.cells += cells;
        assert!(self.bits < 1 << 48 && self.cells < 1 << 48);
    }
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct TrActionPhase {
    tot_actions: i16,
    skipped_actions: i16,
    action_fine: Coins,
    action: Coins,
    fwd: Coins,
    tot_msg_size: Size,
}
impl TrActionPhase {
    fn total_action_fees(&self) -> Coins {
        self.action
    }
    fn total_fwd_fees(&self) -> Coins {
        self.fwd
    }
    fn add_action_fees(&mut self, x: &Coins) {
        self.action.0 += x.0;
    }
    fn add_fwd_fees(&mut self, x: &Coins) {
        self.fwd.0 += x.0;
    }
}
#[derive(Clone, Copy)]
struct Schedule {
    lump_price: u64,
    bit_price: u64,
    cell_price: u64,
    first_frac: u16,
}
impl Schedule {
    fn symbolic() -> Self {
        Self { lump_price: any(), bit_price: any(), cell_price: any(), first_frac: any() }
    }
}
struct BlockchainConfig {
    base: Schedule,
    master: Schedule,
    max_msg_bits: u32,
    max_msg_cells: u32,
    max_total_msg_cells: u32,
    max_total_msg_bits: u32,
}
impl BlockchainConfig {
    fn get_fwd_prices(&self, mc: bool) -> &Schedule {
        if mc {
            &self.master
        } else {
            &self.base
        }
    }
    fn size_limits_config(&self) -> &Self {
        self
    }
    fn block_version(&self) -> i32 {
        17
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Header {
    value: CurrencyCollection,
    fwd_fee: Coins,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Message {
    header: Header,
    src: i32,
    dst: i32,
    body: Option<Part>,
    init: Option<Part>,
    params: (Option<bool>, Option<bool>),
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Part(u8, bool);
impl Part {
    fn references_count(&self) -> u8 {
        self.0
    }
    fn serialize(&self) -> Result<Self, ()> {
        Ok(*self)
    }
    fn into_cell(self) -> Result<Self, ()> {
        Ok(self)
    }
}
struct Root(Message, u16);
impl Root {
    fn length_in_bits(&self) -> usize {
        self.1 as usize
    }
    fn into_cell(self) -> Result<Message, ()> {
        Ok(self.0)
    }
}
impl Message {
    fn int_header(&self) -> Option<&Header> {
        Some(&self.header)
    }
    fn int_header_mut(&mut self) -> Option<&mut Header> {
        Some(&mut self.header)
    }
    fn src_workchain_id(&self) -> Option<i32> {
        Some(self.src)
    }
    fn dst_workchain_id(&self) -> Option<i32> {
        Some(self.dst)
    }
    fn body(&self) -> Option<Part> {
        self.body
    }
    fn state_init(&self) -> Option<&Part> {
        self.init.as_ref()
    }
    fn serialization_params(&self) -> (Option<bool>, Option<bool>) {
        self.params
    }
    fn construct_from_cell(cell: Message) -> Result<Message, ()> {
        Ok(cell)
    }
    fn serialize_with_params(
        &self,
        b: Option<bool>,
        i: Option<bool>,
    ) -> Result<(Root, (), ()), ()> {
        let k = TRIES.get();
        let (body, init) = reference_layout(k - 1).unwrap();
        assert!(b == Some(body) && i == Some(init));
        let Some(Reading::ToPack(amounts)) = LAST.get() else { panic!("unexpected pack") };
        assert!(self.header.value.coins.0 == amounts.net && self.header.fwd_fee.0 == amounts.rest);
        assert!(ENCODED.get() < k);
        ENCODED.set(k);
        if !any::<bool>() {
            return Err(());
        }
        let bits = any::<u16>() & 1023;
        ROOT.set(Some((bits, b, i)));
        Ok((Root(Self { params: (b, i), ..*self }, bits), (), ()))
    }
}

// One observation per fresh traversal. Keep the input tokens distinct
// even when the two parts have the same reference count.
#[derive(Clone, Copy)]
struct Observation {
    raw: Seen,
    init: Option<(Part, bool)>,
    body: Option<(Part, bool)>,
}

struct ActionMessageStorage(Seen);
impl ActionMessageStorage {
    fn new(allowed: u64) -> Self {
        assert!(BUDGET.get() == Some(allowed));
        assert!(OBSERVED.get().is_none());
        let raw = Seen { cells: any(), bits: any(), depth: any::<u32>().into() };
        OBSERVED.set(Some(Observation { raw, init: None, body: None }));
        Self(raw)
    }
    fn append_cell(&mut self, cell: &Part, count_root: bool) -> Result<(), ()> {
        let mut observed = OBSERVED.get().unwrap();
        assert!(observed.body.is_none());
        if cell.1 {
            assert!(observed.init.is_none());
            observed.init = Some((*cell, count_root));
        } else {
            observed.body = Some((*cell, count_root));
        }
        OBSERVED.set(Some(observed));
        Ok(())
    }
    fn cells(&self) -> u64 {
        self.0.cells
    }
    fn bits(&self) -> u64 {
        self.0.bits
    }
    fn max_merkle_depth(&self) -> u32 {
        self.0.depth as u32
    }
}

// Per-harness observations. No concurrent access or nondeterminism in getters.
type Layout = (Option<bool>, Option<bool>);
thread_local! {
    static PARTS: Cell<(Option<Part>, Option<Part>)> = const { Cell::new((None, None)) };
    static OBSERVED: Cell<Option<Observation>> = const { Cell::new(None) };
    static PARAMS: Cell<Option<Layout>> = const { Cell::new(None) };
    static ENCODED: Cell<u8> = const { Cell::new(0) };
    static BUDGET: Cell<Option<u64>> = const { Cell::new(None) };
    static QUOTE: Cell<Option<(Prices, Request)>> = const { Cell::new(None) };
    static LAST: Cell<Option<Reading>> = const { Cell::new(None) };
    static ROOT: Cell<Option<(u16, Option<bool>, Option<bool>)>> = const { Cell::new(None) };
    static TRIES: Cell<u8> = const { Cell::new(0) };
    static INPUT: Cell<Option<(Prices, Request, Limits)>> = const { Cell::new(None) };
}

fn budget(p: &Prices, r: &Request) -> u64 {
    QUOTE.set(Some((*p, *r)));
    let count = any();
    BUDGET.set(Some(count));
    count
}
/// Whether the state is in the cell of the message and has two references or more.
fn large_init() -> bool {
    let inline = !PARAMS.get().unwrap().1.unwrap_or(false);
    inline && PARTS.get().0.is_some_and(|cell| cell.0 >= 2)
}
/// Whether body and state have cells of their own in each attempt of the reference node:
/// as given; then with a large state moved, if there is one; then with any body moved too.
fn reference_layout(attempt: u8) -> Option<(bool, bool)> {
    let (_, body) = PARTS.get();
    let params = PARAMS.get().unwrap();
    let (b, i) = (params.0.unwrap_or(false), params.1.unwrap_or(false));
    match (attempt, large_init()) {
        (0, _) => Some((b, i)),
        (1, true) => Some((b, true)),
        (1, false) => Some((b || body.is_some(), i)),
        (2, true) => Some((b || body.is_some(), true)),
        _ => None,
    }
}
// Rank every read, including attempts that stop before encoding.
fn check_traversal(seen: &Seen) {
    let obs = OBSERVED.take().unwrap();
    let (init, body) = PARTS.get();
    let rank = TRIES.get();
    // Only a failed encode can advance to the next admissible layout.
    // Check the previous read before replacing LAST.
    if rank != 0 {
        assert!(matches!(LAST.get(), Some(Reading::ToPack(_))));
        assert!(ENCODED.get() == rank);
        assert!(ROOT.get().is_none());
    }
    let (b, i) = reference_layout(rank).unwrap();
    assert!(obs.init == init.map(|part| (part, i)));
    assert!(obs.body == body.map(|part| (part, b)));
    assert!(seen.cells == obs.raw.cells);
    assert!(seen.bits == obs.raw.bits);
    assert!(seen.depth == obs.raw.depth);
}

fn read(p: &Prices, r: &Request, l: &Limits, allowed: u64, seen: &Seen) -> Option<Reading> {
    assert!(BUDGET.get() == Some(allowed));
    check_traversal(seen);
    let (q, order) = QUOTE.get().unwrap();
    assert!(p.lump == q.lump && p.bit == q.bit && p.cell == q.cell && p.first_frac == q.first_frac);
    assert!(
        r.balance == order.balance
            && r.value == order.value
            && r.pay_fees == order.pay_fees
            && r.limit == order.limit
    );
    INPUT.set(Some((*p, *r, *l)));
    TRIES.set(TRIES.get() + 1);
    if any() {
        LAST.set(None);
        return None;
    }
    let result = if any() {
        Reading::Refused { why: if any() { Reason::Unpaid } else { Reason::TooBig }, fine: any() }
    } else {
        Reading::ToPack(Amounts {
            debit: any(),
            net: any(),
            mine: any(),
            rest: any(),
            reserve: any(),
            bits: seen.bits.into(),
            cells: seen.cells.into(),
        })
    };
    LAST.set(Some(result));
    Some(result)
}

fn coin() -> Coins {
    Coins(any::<u128>() >> 8)
}
fn part(is_init: bool) -> Option<Part> {
    if any() {
        Some(Part(any(), is_init))
    } else {
        None
    }
}
fn param() -> Option<bool> {
    if any() {
        Some(any())
    } else {
        None
    }
}
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(settlement::allowance, budget)]
#[kani::stub(settlement::end_reading, read)]
fn publish() {
    let mode = any::<u8>() & 3;
    let cfg = BlockchainConfig {
        base: Schedule::symbolic(),
        master: Schedule::symbolic(),
        max_msg_bits: any(),
        max_msg_cells: any(),
        max_total_msg_cells: any(),
        max_total_msg_bits: any(),
    };
    let original = Message {
        header: Header { value: CurrencyCollection::from_coins(coin()), fwd_fee: coin() },
        src: any(),
        dst: any(),
        body: part(false),
        init: part(true),
        params: (param(), param()),
    };
    let p = if original.src == -1 || original.dst == -1 { cfg.master } else { cfg.base };
    kani::assume(
        p.lump_price < 1 << 62
            && p.bit_price < 1 << 48
            && p.cell_price < 1 << 48
            && cfg.max_msg_cells <= 8192
            && cfg.max_msg_bits <= 1 << 21,
    );
    PARTS.set((original.init, original.body));
    PARAMS.set(Some(original.params));
    let count = 2 + u8::from(large_init());
    let funds = CurrencyCollection::from_coins(Coins(any::<u128>() >> 7));
    let start = TrActionPhase { tot_actions: 1, ..Default::default() };
    let (mut phase, mut msg, mut balance, mut held) = (start, original, funds, Coins(0));
    let result =
        plain_send::apply(&mut phase, mode, &mut msg, &mut balance, &cfg, false, &mut held, false);
    let (prices, r, l) = INPUT.get().unwrap();
    assert!(
        prices.lump == p.lump_price
            && prices.bit == p.bit_price
            && prices.cell == p.cell_price
            && prices.first_frac == p.first_frac as u32
    );
    assert!(
        r.balance == funds.coins.0
            && r.value == original.header.value.coins.0
            && r.pay_fees == (mode & 1 != 0)
            && r.limit == cfg.max_msg_cells as u64
    );
    assert!(
        l.bits == cfg.max_msg_bits as u64
            && l.depth == 2
            && l.all_bits == cfg.max_total_msg_bits as u64
            && l.all_cells == cfg.max_total_msg_cells as u64
    );
    assert!(OBSERVED.get().is_none());
    let tries = TRIES.get();
    assert!((1..=count).contains(&tries));
    let mut expected = start;
    let mut sent = original;
    let mut reserve = Coins(0);
    let mut remaining = funds;
    let limit = 1u128 << 120;
    // Compute the expected public fields independently from the final
    // reader observation. Nothing changes until all conversions succeed.
    let mut projected = None;
    let outcome = (|| {
        let (why, fine) = match LAST.get()? {
            Reading::Refused { why, fine } => (why, fine),
            Reading::ToPack(a) => {
                if a.net >= limit || a.rest >= limit {
                    return None;
                }
                assert!(ENCODED.get() == tries);
                if ROOT.get().is_none() {
                    assert!(tries == count);
                }
                let (bits, b, i) = ROOT.get()?;
                let cells = a.cells + 1;
                let total = a.bits + bits as u128;
                if cells <= cfg.max_total_msg_cells as u128
                    && total <= cfg.max_total_msg_bits as u128
                {
                    if a.mine >= limit - a.rest || a.reserve >= limit || a.debit > funds.coins.0 {
                        return None;
                    }
                    expected.action = Coins(a.mine);
                    expected.fwd = Coins(a.mine + a.rest);
                    expected.tot_msg_size = Size { cells: cells as u64, bits: total as u64 };
                    sent.header.value.coins = Coins(a.net);
                    sent.header.fwd_fee = Coins(a.rest);
                    if tries > 1 {
                        sent.params = (b, i);
                    }
                    reserve = Coins(a.reserve);
                    remaining.coins.0 -= a.debit;
                    // action_tail quantifies the debit, collected fee and rollback
                    // reserve. Erase fields unused by this single-action caller.
                    projected = Some(settlement::End::Sent(Amounts {
                        debit: a.debit,
                        mine: a.mine,
                        reserve: a.reserve,
                        net: 0,
                        rest: 0,
                        bits: 0,
                        cells: 0,
                    }));
                    return Some(Ok(CurrencyCollection::from_coins(Coins(a.debit))));
                }
                (Reason::TooMuch, a.reserve)
            }
        };
        if fine >= limit || fine > funds.coins.0 {
            return None;
        }
        projected = Some(settlement::End::Refused { why, fine });
        expected.action_fine = Coins(fine);
        remaining.coins.0 -= fine;
        Some(Err(if mode >= 2 { 1 } else { why as i32 }))
    })();
    assert!(result == outcome);
    assert!(projected.is_some() == result.is_some());
    if let Some(end) = projected {
        outer::check_projection(mode, funds.coins.0, end, result.unwrap(), phase, balance, held);
    }
    assert!(phase == expected);
    assert!(msg == sent);
    assert!(held == reserve);
    assert!(balance == remaining);
    kani::cover!(result.is_some() && balance.coins.0 >= limit, "wide balance retained");
    kani::cover!(matches!(result, Some(Ok(debit)) if debit.coins.0 >= limit), "wide debit");
    kani::cover!(
        tries == 2
            && large_init()
            && original.body.is_some()
            && matches!(LAST.get(), Some(Reading::Refused { .. })),
        "a retry with the state moved refuses before packing"
    );
    kani::cover!(
        tries == 3
            && original.init.is_some()
            && original.body.is_some()
            && matches!(result, Some(Ok(_))),
        "both parts on final retry"
    );
    kani::cover!(
        count == 2 && tries == 2 && original.init.is_some() && matches!(result, Some(Ok(_))),
        "a small state stays"
    );
    kani::cover!(matches!(result, Some(Err(1))), "skip");
    kani::cover!(matches!(result, Some(Err(47))), "total exceeded");
    kani::cover!(ENCODED.get() == 3 && ROOT.get().is_none() && result.is_none(), "fallback");
}

fn unexpected_budget(_: &Prices, _: &Request) -> u64 {
    panic!("excluded send entered settlement")
}
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(settlement::allowance, unexpected_budget)]
#[kani::stub(settlement::end_reading, read)]
fn abstain() {
    let mode = any::<u8>();
    let cfg = BlockchainConfig {
        base: Schedule::symbolic(),
        master: Schedule::symbolic(),
        max_msg_bits: any(),
        max_msg_cells: any(),
        max_total_msg_cells: any(),
        max_total_msg_bits: any(),
    };
    let original = Message {
        header: Header {
            value: CurrencyCollection { coins: coin(), other: Extras(any()) },
            fwd_fee: coin(),
        },
        src: any(),
        dst: any(),
        body: part(false),
        init: part(true),
        params: (param(), param()),
    };
    let p = if original.src == -1 || original.dst == -1 { cfg.master } else { cfg.base };
    let funds = CurrencyCollection { coins: coin(), other: Extras(any()) };
    let start = TrActionPhase {
        tot_actions: any(),
        skipped_actions: any(),
        action_fine: coin(),
        action: coin(),
        fwd: coin(),
        tot_msg_size: Size { cells: any(), bits: any() },
    };
    let reserve = coin();
    let special = any::<bool>();
    let extra = any::<bool>();
    kani::assume(
        mode > 3
            || special
            || extra
            || original.header.value.other.0
            || funds.other.0
            || reserve.0 != 0
            || start != TrActionPhase { tot_actions: 1, ..Default::default() }
            || p.lump_price >= 1 << 62
            || p.bit_price >= 1 << 48
            || p.cell_price >= 1 << 48
            || cfg.max_msg_cells > 8192
            || cfg.max_msg_bits > 1 << 21,
    );
    let (mut phase, mut msg, mut balance, mut held) = (start, original, funds, reserve);
    let result = plain_send::apply(
        &mut phase,
        mode,
        &mut msg,
        &mut balance,
        &cfg,
        special,
        &mut held,
        extra,
    );
    assert!(BUDGET.get().is_none());
    assert!(result.is_none());
    assert!(phase == start && msg == original && balance == funds && held == reserve);
    kani::cover!(mode == 0 && !special && !extra && start.skipped_actions < 0, "negative counter");
}
type Error = ();
mod append;
mod copy;
mod decoder;
mod destination;
mod extras;
use extras as config_params;
mod entry;
mod image;
mod layout;
mod libraries;
mod outer;
mod rebuild;
mod storage;
mod windows;
mod wire;
