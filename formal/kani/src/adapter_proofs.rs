// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use crate::{send_adapter::*, settlement::*};
use kani::any;

fn prices() -> Prices {
    Prices { lump: any(), bit: any(), cell: any(), first_frac: any() }
}

#[kani::proof]
fn dispatch_exactly_on_plain_sends() {
    let c = Context {
        version: any(),
        mode: any(),
        actions: any(),
        original_send: any(),
        internal: any(),
        special: any(),
        fines_enabled: any(),
        custom_fees_disabled: any(),
        account_extra: any(),
        message_extra: any(),
        from_mc: any(),
        to_mc: any(),
        master: prices(),
        base: prices(),
        max_cells: any(),
        limits: Limits { bits: any(), depth: any(), all_cells: any(), all_bits: any() },
    };
    let book = Book {
        balance: any(),
        fines: any(),
        collected: any(),
        forwarding: any(),
        reserve: any(),
        cells: any(),
        bits: any(),
        skipped: any(),
    };
    let value = any::<u128>();
    let p = match (c.from_mc, c.to_mc) {
        (false, false) => c.base,
        _ => c.master,
    };
    let eligible = c.version == 17
        && c.mode <= 3
        && c.actions == 1
        && c.original_send
        && c.internal
        && !c.special
        && c.fines_enabled
        && c.custom_fees_disabled
        && !c.account_extra
        && !c.message_extra
        && book.fines == 0
        && book.collected == 0
        && book.forwarding == 0
        && book.reserve == 0
        && book.cells == 0
        && book.bits == 0
        && book.skipped == 0
        && book.balance >> 121 == 0
        && value >> 120 == 0
        && p.lump >> 62 == 0
        && p.bit >> 48 == 0
        && p.cell >> 48 == 0
        && p.first_frac <= 65536
        && c.max_cells <= 8192
        && c.limits.bits <= 2097152;
    let result = dispatch(&c, &book, value);
    assert_eq!(eligible, result.is_some());
    if let Some(d) = result {
        assert!(
            d.prices.lump == p.lump
                && d.prices.bit == p.bit
                && d.prices.cell == p.cell
                && d.prices.first_frac == p.first_frac
        );
        assert!(
            d.request.balance == book.balance
                && d.request.value == value
                && d.request.limit == c.max_cells
                && d.request.pay_fees == (c.mode == 1 || c.mode == 3)
                && d.ignore_errors == (c.mode >= 2)
        );
        assert!(
            d.limits.bits == c.limits.bits
                && d.limits.depth == c.limits.depth
                && d.limits.all_cells == c.limits.all_cells
                && d.limits.all_bits == c.limits.all_bits
        );
        kani::cover!(c.from_mc != c.to_mc && c.mode == 3 && value != book.balance);
    }
}

// Model only the accessor results. Traversal and coin storage are separate assumptions.
struct Coins(u128);
impl Coins {
    fn as_u128(&self) -> u128 {
        self.0
    }
}
struct CurrencyCollection {
    coins: Coins,
}
struct ActionMessageStorage(u64, u64, u32);
impl ActionMessageStorage {
    fn cells(&self) -> u64 {
        self.0
    }
    fn bits(&self) -> u64 {
        self.1
    }
    fn max_merkle_depth(&self) -> u32 {
        self.2
    }
}
#[path = "../../../executor/src/plain_fields.rs"]
mod plain_fields;

#[kani::proof]
fn native_field_identity() {
    let (balance, value, cells, bits, depth) = (any(), any(), any(), any(), any());
    let (funds, attached) = plain_fields::amounts(
        &CurrencyCollection { coins: Coins(balance) },
        &CurrencyCollection { coins: Coins(value) },
    );
    let seen = plain_fields::counts(&ActionMessageStorage(cells, bits, depth));
    assert!(funds == balance);
    assert!(attached == value);
    assert!(seen.cells == cells);
    assert!(seen.bits == bits);
    assert!(seen.depth == u64::from(depth));
}
