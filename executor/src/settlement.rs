// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The amounts of one plain send: what the account may spend on reading the
//! message, and what sending it or refusing it costs.
//!
//! A result is a trial. The caller may still pack the message differently and
//! try again, or undo the action phase; nothing here changes any state. The
//! module has no dependencies, so `formal/kani` can check it as compiled.

/// Prices of messages, as the configuration gives them.
#[derive(Clone, Copy, Debug)]
pub struct Prices {
    pub lump: u64,
    pub bit: u64,
    pub cell: u64,
    pub first_frac: u32,
}

/// The sender's funds and the plain send it asks for.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub balance: u128,
    pub value: u128,
    pub pay_fees: bool,
    /// The most cells a message may have.
    pub limit: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It has more cells than the funds or the limit allow to be read.
    Unread,
    /// The funds do not reach for sending it.
    Unpaid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trial {
    /// `debit` leaves the account, `net` arrives, `mine` and `rest` are the
    /// parts of the fee. `reserve` is owed if the action phase fails later.
    Sent {
        debit: u128,
        net: u128,
        mine: u128,
        rest: u128,
        reserve: u128,
    },
    Refused {
        why: Refusal,
        fine: u128,
    },
}

/// Whether the amounts are in the range this module is proved for. A caller
/// must not use the other functions outside it.
pub fn in_range(p: &Prices, r: &Request) -> bool {
    p.lump < 1 << 62
        && p.bit < 1 << 48
        && p.cell < 1 << 48
        && p.first_frac <= 1 << 16
        && r.balance < 1 << 121
        && r.value < 1 << 120
        && r.limit <= 1 << 13
}

/// The most bits a message in range may have.
pub const MAX_BITS: u64 = 1 << 21;

/// What each cell of a message that is not sent costs.
pub fn look_price(p: &Prices) -> u64 {
    (p.cell >> 16) / 4
}

/// The cells of the message that the funds allow to be read.
pub fn allowance(p: &Prices, r: &Request) -> u64 {
    let funds = if r.pay_fees { r.balance } else { r.balance.min(r.value) };
    let each = look_price(p);
    let whole = r.limit.saturating_mul(each);
    match u64::try_from(funds) {
        // Below the price of the whole message, so that price is not zero.
        Ok(funds) if funds < whole => affordable(funds, each),
        _ => r.limit,
    }
}

/// The cells that `funds` pay for at `each`, which is not zero. On its own
/// because the checker takes the division as the language defines it.
pub(crate) fn affordable(funds: u64, each: u64) -> u64 {
    funds.checked_div(each).unwrap_or(0)
}

/// The forwarding fee of a message.
pub fn forward_fee(p: &Prices, cells: u64, bits: u64) -> u64 {
    let variable = u128::from(p.bit)
        .saturating_mul(u128::from(bits))
        .saturating_add(u128::from(p.cell).saturating_mul(u128::from(cells)))
        .saturating_add(0xffff)
        >> 16;
    u64::try_from(variable).unwrap_or(u64::MAX).saturating_add(p.lump)
}

/// The part of a forwarding fee that the sending transaction collects.
pub fn first_part(p: &Prices, fee: u64) -> u128 {
    u128::from(fee).saturating_mul(u128::from(p.first_frac)) >> 16
}

/// One trial, for a message in which `cells` and `bits` were counted. A reader
/// that passed `allowed`, the allowance, has stopped there.
pub fn settle(p: &Prices, r: &Request, allowed: u64, cells: u64, bits: u64) -> Trial {
    let fine = u128::from(look_price(p).saturating_mul(allowed.min(cells)));
    if allowed < cells {
        return Trial::Refused { why: Refusal::Unread, fine };
    }
    let fee = forward_fee(p, cells, bits);
    let mine = first_part(p, fee);
    settle_fee(r, u128::from(fee), mine, fine)
}

/// The end of a trial, for a message that was read.
pub fn settle_fee(r: &Request, fee: u128, mine: u128, fine: u128) -> Trial {
    let refused = Trial::Refused { why: Refusal::Unpaid, fine };
    let debit = if r.pay_fees { r.value.saturating_add(fee) } else { r.value };
    let Some(net) = debit.checked_sub(fee) else {
        return refused;
    };
    if r.balance < debit {
        return refused;
    }
    Trial::Sent { debit, net, mine, rest: fee.saturating_sub(mine), reserve: fine }
}

#[cfg(test)]
#[path = "tests/test_settlement.rs"]
mod tests;
