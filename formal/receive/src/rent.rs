// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The rent of an account under a history of prices against the printed rules.
//!
//! A solver does not take the products and the times at once. `periods` leaves
//! the products alone: it proves of what they are made, for any numbers, and
//! that whatever they come to is added up and rounded once. `amounts` computes
//! them, for numbers of a form that the solver takes. That a price then comes to
//! what the rule says for all numbers follows by reading: both sides are cells
//! times their price plus bits times theirs, times the seconds.
use crate::rent_rules as rules;
use kani::any;

const PRICES: usize = 5;

/// The part of a price record that the node reads here.
#[derive(Clone, Copy, Default)]
struct StoragePrices {
    utime_since: u32,
    bit_price_ps: u64,
    cell_price_ps: u64,
    mc_bit_price_ps: u64,
    mc_cell_price_ps: u64,
}

type Result<T> = std::result::Result<T, ()>;

macro_rules! fail {
    ($($t:tt)*) => {
        return Err(())
    };
}
macro_rules! error {
    ($($t:tt)*) => {
        ()
    };
}

/// Prices that start one after the other, and how many of them there are.
fn history() -> ([StoragePrices; PRICES], usize) {
    let count: usize = any();
    kani::assume(count <= PRICES);
    let mut prices = [StoragePrices::default(); PRICES];
    for price in prices.iter_mut() {
        price.utime_since = any();
    }
    (prices, count)
}

mod periods {
    use super::*;
    use std::ops::{Add, AddAssign, Mul, Shr};

    /// A number that remembers how it was made, up to what one price comes to.
    /// Whatever asks for the value of a product fails.
    #[derive(Clone, Copy)]
    enum BigInt {
        Number(i128),
        Product(i64, i64),
        /// cells, price of a cell, bits, price of a bit
        Rate(i64, i64, i64, i64),
    }
    /// The products in the order in which the node asks for them: of what each
    /// is made, and what it comes to.
    static mut MADE: [(BigInt, i128); PRICES] = [(BigInt::Rate(0, 0, 0, 0), 0); PRICES];
    static mut AMOUNT: [i128; PRICES] = [0; PRICES];
    static mut COUNT: usize = 0;

    impl BigInt {
        fn number(self) -> i128 {
            match self {
                Self::Number(n) => n,
                _ => panic!("a product is used as a number"),
            }
        }
    }
    impl PartialEq for BigInt {
        fn eq(&self, to: &Self) -> bool {
            self.number() == to.number()
        }
    }
    impl Default for BigInt {
        fn default() -> Self {
            Self::Number(0)
        }
    }
    impl From<i64> for BigInt {
        fn from(n: i64) -> Self {
            Self::Number(n.into())
        }
    }
    impl From<u32> for BigInt {
        fn from(n: u32) -> Self {
            Self::Number(n.into())
        }
    }
    impl Mul for BigInt {
        type Output = Self;
        fn mul(self, by: Self) -> Self {
            match self {
                Self::Number(n) => Self::Product(n as i64, by.number() as i64),
                Self::Rate(..) => unsafe {
                    assert!(COUNT < PRICES, "more products than prices");
                    MADE[COUNT] = (self, by.number());
                    COUNT += 1;
                    Self::Number(AMOUNT[COUNT - 1])
                },
                Self::Product(..) => panic!("a product of three"),
            }
        }
    }
    impl Add for BigInt {
        type Output = Self;
        fn add(self, to: Self) -> Self {
            match (self, to) {
                (Self::Product(a, b), Self::Product(c, d)) => Self::Rate(a, b, c, d),
                _ => Self::Number(self.number() + to.number()),
            }
        }
    }
    impl AddAssign for BigInt {
        fn add_assign(&mut self, by: Self) {
            *self = Self::Number(self.number() + by.number());
        }
    }
    impl PartialOrd for BigInt {
        fn partial_cmp(&self, than: &Self) -> Option<std::cmp::Ordering> {
            assert!(than.number() == 0);
            match *self {
                // Sums of products of numbers that are not negative.
                Self::Rate(a, b, c, d) => {
                    assert!(a >= 0 && b >= 0 && c >= 0 && d >= 0);
                    Some(if (a == 0 || b == 0) && (c == 0 || d == 0) {
                        std::cmp::Ordering::Equal
                    } else {
                        std::cmp::Ordering::Greater
                    })
                }
                _ => self.number().partial_cmp(&0),
            }
        }
    }
    impl Shr<u8> for BigInt {
        type Output = Self;
        fn shr(self, by: u8) -> Self {
            Self::Number(self.number() >> by)
        }
    }
    include!(concat!(env!("OUT_DIR"), "/rent.rs"));

    /// Below 2^63: the node reads them as signed.
    fn signed() -> u64 {
        let n: u64 = any();
        kani::assume(n < 1 << 63);
        n
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn every_second_is_charged_at_the_price_in_force() {
        let (mut prices, count) = history();
        let (cells, bits, masterchain, special): (_, _, bool, bool) =
            (signed(), signed(), any(), any());
        let (paid, now): (u32, u32) = (any(), any());
        for price in prices.iter_mut() {
            price.bit_price_ps = signed();
            price.cell_price_ps = signed();
            price.mc_bit_price_ps = signed();
            price.mc_cell_price_ps = signed();
        }
        for i in 0..PRICES {
            let amount = any();
            kani::assume(amount >= 0 && amount < 1 << 121);
            unsafe { AMOUNT[i] = amount };
        }
        let prices = &prices[..count];
        let ordered = prices.windows(2).all(|two| two[0].utime_since < two[1].utime_since);
        let fee = accrued_storage_fee(prices, cells, bits, paid, now, special, masterchain);
        // A history out of order is refused, whatever else is asked.
        assert!(fee.is_ok() == ordered);
        let Ok(fee) = fee else { return };

        // An account that has never paid, as a new one, starts to owe with this
        // transaction.
        let owes = paid != 0 && !special;
        let mut total = 0;
        let mut asked = 0;
        for (i, price) in prices.iter().enumerate() {
            let till = prices.get(i + 1).map_or(now, |next| next.utime_since);
            let seconds = rules::between(
                rules::later(paid.into(), price.utime_since.into()),
                rules::earlier(now.into(), till.into()),
            );
            // No seconds cost nothing: `rent_for` multiplies by them.
            if !owes || seconds == 0 {
                continue;
            }
            let (bit, cell) = if masterchain {
                (price.mc_bit_price_ps, price.mc_cell_price_ps)
            } else {
                (price.bit_price_ps, price.cell_price_ps)
            };
            let made = unsafe { MADE[asked] };
            let (BigInt::Rate(a, b, c, d), held) = made else { panic!("not a rate") };
            assert!((a, b, c, d) == (cells as i64, cell as i64, bits as i64, bit as i64));
            assert!(asked < unsafe { COUNT } && held == seconds as i128);
            total += unsafe { AMOUNT[asked] } as u128;
            asked += 1;
        }
        assert!(asked == unsafe { COUNT });
        kani::cover!(
            count == PRICES
                && paid > prices[0].utime_since
                && now > prices[count - 1].utime_since
                && total > 1 << 64
                && total % 65536 != 0
        );
        assert!(fee.number() == rules::round_up(total) as i128);
    }
}

mod amounts {
    use super::*;
    type BigInt = i128;
    include!(concat!(env!("OUT_DIR"), "/rent.rs"));

    /// None or one bit of `width`.
    fn bit(width: u32) -> u64 {
        let n: u32 = any();
        kani::assume(n <= width);
        if n == width {
            0
        } else {
            1 << n
        }
    }

    fn price() -> u64 {
        let n: u64 = any();
        kani::assume(n < 1 << 40);
        n
    }

    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::solver(cadical)]
    fn a_price_comes_to_what_the_rule_says() {
        let prices = [StoragePrices {
            utime_since: 0,
            bit_price_ps: price(),
            cell_price_ps: price(),
            mc_bit_price_ps: price(),
            mc_cell_price_ps: price(),
        }];
        let (cells, bits, seconds) = (bit(48), bit(48), bit(31) as u32);
        let (paid, masterchain): (u32, bool) = (any(), any());
        kani::assume(paid != 0 && paid <= u32::MAX - seconds);
        let Ok(fee) =
            accrued_storage_fee(&prices, cells, bits, paid, paid + seconds, false, masterchain)
        else {
            panic!()
        };
        let (bit, cell) = if masterchain {
            (prices[0].mc_bit_price_ps, prices[0].mc_cell_price_ps)
        } else {
            (prices[0].bit_price_ps, prices[0].cell_price_ps)
        };
        let total =
            rules::rent_for(bit.into(), cell.into(), cells.into(), bits.into(), seconds.into());
        kani::cover!(masterchain && total > 1 << 80);
        assert!(fee == rules::round_up(total) as i128);
    }
}
