// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The money of a whole block: what each kind of message counts, the declared flow against the sums over the
//! block, the fees with what is burned of them, and what the validators are owed.
#![allow(dead_code)]
mod counted;
mod flow;
#[allow(unused_parens)]
#[path = "../../rules/block.rs"]
mod rules;

/// Why something is refused is not told.
#[derive(Debug)]
pub(crate) struct Error;
pub(crate) type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Clone, Copy, Debug, Default, PartialEq, PartialOrd)]
pub(crate) struct Coins(pub(crate) u128);
impl Coins {
    pub(crate) fn as_u128(&self) -> u128 {
        self.0
    }
    pub(crate) fn is_zero(&self) -> bool {
        self.0 == 0
    }
    /// The amounts of the node have 120 bits. One that does not fit is refused and changes nothing.
    pub(crate) fn add_checked(&mut self, other: &Self) -> bool {
        let sum = self.0 + other.0;
        let fits = sum < 1 << 120;
        if fits {
            self.0 = sum
        }
        fits
    }
    pub(crate) fn add(&mut self, other: &Self) -> Result<bool> {
        Ok(self.add_checked(other))
    }
    pub(crate) fn sub(&mut self, other: &Self) -> Result<bool> {
        let enough = self.0 >= other.0;
        if enough {
            self.0 -= other.0
        }
        Ok(enough)
    }
}
impl TryFrom<u128> for Coins {
    type Error = Error;
    fn try_from(amount: u128) -> Result<Self> {
        if amount < 1 << 120 {
            Ok(Self(amount))
        } else {
            Err(Error)
        }
    }
}

/// Any amount of 116 bits, so that the sums of one flow fit an amount.
#[cfg(kani)]
pub(crate) fn amount() -> Coins {
    let amount: u128 = kani::any();
    kani::assume(amount < 1 << 116);
    Coins(amount)
}
