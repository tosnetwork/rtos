// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Preserve field identity and width at the native/settlement boundary.
//! Kani supplies arbitrary results for the native accessor methods.
use super::{ActionMessageStorage, CurrencyCollection};
use crate::settlement::Seen;

pub(super) fn amounts(balance: &CurrencyCollection, message: &CurrencyCollection) -> (u128, u128) {
    (balance.coins.as_u128(), message.coins.as_u128())
}

pub(super) fn counts(stat: &ActionMessageStorage) -> Seen {
    Seen { cells: stat.cells(), bits: stat.bits(), depth: stat.max_merkle_depth().into() }
}
