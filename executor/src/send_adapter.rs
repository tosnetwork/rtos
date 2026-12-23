// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Admission after message validation. The action handler must retain the
//! original mode and list shape before rewriting the message or charging it.
use crate::settlement::{in_range, Book, Limits, Prices, Request, MAX_BITS};

#[derive(Clone, Copy)]
pub struct Context {
    pub version: i32,
    pub mode: u32,
    pub actions: u64,
    pub original_send: bool,
    pub internal: bool,
    pub special: bool,
    pub fines_enabled: bool,
    pub custom_fees_disabled: bool,
    pub account_extra: bool,
    pub message_extra: bool,
    pub from_mc: bool,
    pub to_mc: bool,
    pub master: Prices,
    pub base: Prices,
    pub max_cells: u64,
    pub limits: Limits,
}

pub struct Dispatch {
    pub prices: Prices,
    pub request: Request,
    pub limits: Limits,
    pub ignore_errors: bool,
}

/// Coins is backed by u128. Retain all bits for both range checks.
/// None leaves the original action handler responsible for the entire send.
pub fn dispatch(c: &Context, book: &Book, value: u128) -> Option<Dispatch> {
    if c.version != 17
        || c.mode & !3 != 0
        || c.actions != 1
        || !c.original_send
        || !c.internal
        || c.special
        || !c.fines_enabled
        || !c.custom_fees_disabled
        || c.account_extra
        || c.message_extra
        || c.limits.bits > MAX_BITS
        || *book != (Book { balance: book.balance, ..Book::default() })
    {
        return None;
    }
    let prices = if c.from_mc || c.to_mc { c.master } else { c.base };
    let request =
        Request { balance: book.balance, value, pay_fees: c.mode & 1 != 0, limit: c.max_cells };
    in_range(&prices, &request).then_some(Dispatch {
        prices,
        request,
        limits: c.limits,
        ignore_errors: c.mode & 2 != 0,
    })
}
