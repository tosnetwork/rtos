// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The price of gas and of a message against the printed rules.
use crate::rules;
use kani::any;

type Result<T> = std::result::Result<T, ()>;

macro_rules! error {
    ($($t:tt)*) => {
        ()
    };
}

struct GasLimitsPrices {
    gas_price: u64,
    flat_gas_limit: u64,
    flat_gas_price: u64,
}
#[derive(Clone, Copy)]
struct MsgPrices {
    lump_price: u64,
    bit_price: u64,
    cell_price: u64,
}
struct MsgForwardPrices {
    prices: MsgPrices,
    first_frac: u16,
}
struct Coins(u128);
impl Coins {
    fn as_u128(&self) -> u128 {
        self.0
    }
    fn try_from(value: u128) -> Result<Self> {
        if value < 1 << 120 {
            Ok(Self(value))
        } else {
            Err(())
        }
    }
}
/// The share of an amount above 112 bits, which no price of a message reaches.
struct Wide;
impl Wide {
    fn to_u128(&self) -> Option<u128> {
        unreachable!()
    }
}
struct BigInt;
impl BigInt {
    fn from(_: u128) -> Self {
        unreachable!()
    }
}
impl From<&MsgForwardPrices> for MsgPrices {
    fn from(all: &MsgForwardPrices) -> Self {
        all.prices
    }
}
impl MsgPrices {
    fn get_first_part256(&self, _: &BigInt) -> Wide {
        unreachable!()
    }
}
include!(concat!(env!("OUT_DIR"), "/fees.rs"));

/// The node reads the flat price and the gas above the flat limit as signed.
/// Below 2^63 they are what they say. A product of two free 64-bit numbers is
/// beyond the solver: prices and amounts of gas have 32 bits here, the prices
/// in use have 30.
#[kani::proof]
#[kani::solver(kissat)]
fn gas_costs_what_the_rule_says() {
    let (price, limit, used): (u32, u32, u32) = (any(), any(), any());
    let prices = GasLimitsPrices {
        gas_price: price.into(),
        flat_gas_limit: limit.into(),
        flat_gas_price: any(),
    };
    let used = u64::from(used);
    kani::assume(prices.flat_gas_price < 1 << 63);
    let rule = rules::gas_fee(
        prices.flat_gas_limit.into(),
        prices.flat_gas_price.into(),
        prices.gas_price.into(),
        used.into(),
    );
    assert!(prices.compute_gas_price(used) as u128 == rule);
}

/// The node drops what does not fit 64 bits, so for a price that does.
#[kani::proof]
#[kani::solver(kissat)]
fn a_message_costs_what_the_rule_says() {
    let prices = MsgPrices { lump_price: any(), bit_price: any(), cell_price: any() };
    let (cells, bits): (u32, u32) = (any(), any());
    let rule = rules::forward(
        prices.lump_price.into(),
        prices.bit_price.into(),
        prices.cell_price.into(),
        cells.into(),
        bits.into(),
    );
    kani::assume(rule < 1 << 64);
    let all = MsgForwardPrices { prices, first_frac: 0 };
    assert!(all.calc_fwd_fee(bits.into(), cells.into()) == rule);
}

#[kani::proof]
#[kani::solver(kissat)]
fn the_first_part_is_what_the_rule_says() {
    let prices = MsgForwardPrices {
        prices: MsgPrices { lump_price: 0, bit_price: 0, cell_price: 0 },
        first_frac: any(),
    };
    let fee: u64 = any();
    let Ok(part) = prices.mine_fee_checked(&Coins(fee.into())) else { panic!() };
    assert!(part.0 == rules::first(prices.first_frac.into(), fee.into()));
}
