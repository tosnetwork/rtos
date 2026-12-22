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

/// Whether the amounts are in the range this module is proved for: every
/// function below then has a result, and it is that of the transfer rules.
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
    let each = u128::from(look_price(p));
    match u128::from(r.limit).checked_mul(each) {
        // Below the price of `limit` cells, so that price is not zero.
        Some(whole) if funds < whole => affordable(funds, each).unwrap_or(r.limit),
        _ => r.limit,
    }
}

/// The cells that `funds` pay for at `each`, which is not zero. On its own
/// because the checker does not follow a division of this width.
pub(crate) fn affordable(funds: u128, each: u128) -> Option<u64> {
    u64::try_from(funds.checked_div(each)?).ok()
}

/// What reading `cells` of a message costs when it is not sent. A reader that
/// passed `allowed` has read no more than that for which the funds were there.
fn read_fine(p: &Prices, allowed: u64, cells: u64) -> Option<u128> {
    u128::from(look_price(p)).checked_mul(u128::from(allowed.min(cells)))
}

/// The forwarding fee of a message.
pub fn forward_fee(p: &Prices, cells: u64, bits: u64) -> Option<u64> {
    let for_bits = u128::from(p.bit).checked_mul(u128::from(bits))?;
    let for_cells = u128::from(p.cell).checked_mul(u128::from(cells))?;
    let price = for_bits.checked_add(for_cells)?.checked_add(0xffff)?;
    u64::try_from(price >> 16).ok()?.checked_add(p.lump)
}

/// The part of a forwarding fee that the sending transaction collects.
pub fn first_part(p: &Prices, fee: u64) -> Option<u128> {
    Some(u128::from(fee).checked_mul(u128::from(p.first_frac))? >> 16)
}

/// One trial, for a message in which `cells` and `bits` were counted. A reader
/// that passed `allowed`, the allowance, has stopped there. There is no result
/// when an amount does not fit.
pub fn settle(p: &Prices, r: &Request, allowed: u64, cells: u64, bits: u64) -> Option<Trial> {
    let fine = read_fine(p, allowed, cells)?;
    if allowed < cells {
        return Some(Trial::Refused { why: Refusal::Unread, fine });
    }
    let fee = forward_fee(p, cells, bits)?;
    settle_fee(r, u128::from(fee), first_part(p, fee)?, fine)
}

/// The end of a trial, for a message that was read.
pub fn settle_fee(r: &Request, fee: u128, mine: u128, fine: u128) -> Option<Trial> {
    let debit = if r.pay_fees { r.value.checked_add(fee)? } else { r.value };
    let rest = fee.checked_sub(mine)?;
    Some(match debit.checked_sub(fee) {
        Some(net) if debit <= r.balance => Trial::Sent { debit, net, mine, rest, reserve: fine },
        _ => Trial::Refused { why: Refusal::Unpaid, fine },
    })
}

/// The limits beside `Request::limit`: on one message, and on all messages of
/// an action phase.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub bits: u64,
    pub depth: u64,
    pub all_cells: u64,
    pub all_bits: u64,
}

/// What a reader counted below the root of the message.
#[derive(Clone, Copy, Debug)]
pub struct Seen {
    pub cells: u64,
    pub bits: u64,
    pub depth: u64,
}

/// The running amounts of an action phase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Book {
    pub balance: u128,
    pub fines: u128,
    /// Fees of this transaction.
    pub collected: u128,
    /// All forwarding fees, the collected part included.
    pub forwarding: u128,
    /// Due for sent messages if the phase fails later.
    pub reserve: u128,
    pub cells: u128,
    pub bits: u128,
    pub skipped: u128,
}

/// Why a send is refused, with the result code of the action phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Unpaid = 37,
    TooBig = 40,
    TooMuch = 47,
}

/// The amounts of a message that is sent, and what it adds to the totals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Amounts {
    pub debit: u128,
    pub net: u128,
    pub mine: u128,
    pub rest: u128,
    pub reserve: u128,
    pub cells: u128,
    pub bits: u128,
}

/// The attempt up to the point where the message is packed. `ToPack` counts
/// neither the cell nor the bits of the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    ToPack(Amounts),
    Refused { why: Reason, fine: u128 },
}

/// What an attempt comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Sent(Amounts),
    Refused { why: Reason, fine: u128 },
}

/// What the action phase reports. An ignored refusal is skipped; its fine is
/// due all the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Sent,
    Skipped,
    Failed(Reason),
}

/// Whether one message is above what the funds or a limit allow. This comes
/// before any question of money, and bounds the bits that `settle` is given.
pub fn too_big(l: &Limits, allowed: u64, seen: &Seen) -> bool {
    allowed < seen.cells || l.bits < seen.bits || l.depth < seen.depth
}

/// Judges what was read and settles it. There is no result when an amount
/// does not fit.
pub fn end_reading(
    p: &Prices,
    r: &Request,
    l: &Limits,
    allowed: u64,
    seen: &Seen,
) -> Option<Reading> {
    if too_big(l, allowed, seen) {
        let fine = read_fine(p, allowed, seen.cells)?;
        return Some(Reading::Refused { why: Reason::TooBig, fine });
    }
    Some(match settle(p, r, allowed, seen.cells, seen.bits)? {
        Trial::Refused { why: Refusal::Unread, fine } => {
            Reading::Refused { why: Reason::TooBig, fine }
        }
        Trial::Refused { why: Refusal::Unpaid, fine } => {
            Reading::Refused { why: Reason::Unpaid, fine }
        }
        Trial::Sent { debit, net, mine, rest, reserve } => Reading::ToPack(Amounts {
            debit,
            net,
            mine,
            rest,
            reserve,
            cells: seen.cells.into(),
            bits: seen.bits.into(),
        }),
    })
}

/// Ends the attempt once the message is packed under a root of `root_bits`. A
/// message that does not fit under one is laid out again instead, from the
/// start. There is no result when a total does not fit.
pub fn end_packing(l: &Limits, book: &Book, unpacked: &Amounts, root_bits: u64) -> Option<End> {
    let cells = unpacked.cells.checked_add(1)?;
    let bits = unpacked.bits.checked_add(root_bits.into())?;
    let all_cells = book.cells.checked_add(cells)?;
    let all_bits = book.bits.checked_add(bits)?;
    Some(if u128::from(l.all_cells) < all_cells || u128::from(l.all_bits) < all_bits {
        End::Refused { why: Reason::TooMuch, fine: unpacked.reserve }
    } else {
        End::Sent(Amounts { cells, bits, ..*unpacked })
    })
}

/// The answer of the action phase to an end.
pub fn answer(end: &End, ignore_errors: bool) -> Answer {
    match end {
        End::Sent(_) => Answer::Sent,
        End::Refused { .. } if ignore_errors => Answer::Skipped,
        End::Refused { why, .. } => Answer::Failed(*why),
    }
}

/// The one change of the running amounts. There is no result when it cannot
/// be made, and then nothing has happened.
pub fn finish(book: &Book, ignore_errors: bool, end: &End) -> Option<Book> {
    Some(match end {
        End::Sent(a) => Book {
            balance: book.balance.checked_sub(a.debit)?,
            fines: book.fines,
            collected: book.collected.checked_add(a.mine)?,
            forwarding: book.forwarding.checked_add(a.mine.checked_add(a.rest)?)?,
            reserve: book.reserve.checked_add(a.reserve)?,
            cells: book.cells.checked_add(a.cells)?,
            bits: book.bits.checked_add(a.bits)?,
            skipped: book.skipped,
        },
        End::Refused { fine, .. } => Book {
            balance: book.balance.checked_sub(*fine)?,
            fines: book.fines.checked_add(*fine)?,
            skipped: book.skipped.checked_add(ignore_errors.into())?,
            ..*book
        },
    })
}

#[cfg(test)]
#[path = "tests/test_settlement.rs"]
mod tests;
