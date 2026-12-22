// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Holds the functions this node charges by to every row of
//! `formal/vectors/fees.txt`, printed by the proved transfer rules of the
//! reference repository. The row formats are described in its
//! `formal/lean/Vectors.lean`.
use super::*;

fn forward(input: &[u64]) -> String {
    let &[lump_price, bit_price, cell_price, first, cells, bits] = input else {
        panic!("forward takes six numbers")
    };
    let prices = MsgForwardPrices {
        lump_price,
        bit_price,
        cell_price,
        first_frac: u16::try_from(first).unwrap(),
        ..Default::default()
    };
    let fee = Coins::try_from(prices.calc_fwd_fee(bits, cells)).unwrap();
    format!("{} {}", fee.as_u128(), prices.mine_fee_checked(&fee).unwrap().as_u128())
}

fn gas(input: &[u64]) -> String {
    let &[flat_gas_limit, flat_gas_price, gas_price, used] = input else {
        panic!("gas takes four numbers")
    };
    let prices =
        GasLimitsPrices { flat_gas_limit, flat_gas_price, gas_price, ..Default::default() };
    prices.calc_gas_fee(used).unwrap().to_string()
}

fn rent(input: &[u64]) -> String {
    let &[bit, cell, cells, bits, seconds] = input else { panic!("rent takes five numbers") };
    let now = u32::try_from(seconds).unwrap().checked_add(1).unwrap();
    // Both chains, each with prices the other one must not take.
    let base = StoragePrices {
        utime_since: 0,
        bit_price_ps: bit,
        cell_price_ps: cell,
        mc_bit_price_ps: bit + 1,
        mc_cell_price_ps: cell + 1,
    };
    let master = StoragePrices {
        utime_since: 0,
        bit_price_ps: bit + 1,
        cell_price_ps: cell + 1,
        mc_bit_price_ps: bit,
        mc_cell_price_ps: cell,
    };
    let due = accrued_storage_fee(&[base], cells, bits, 1, now, false, false).unwrap();
    assert_eq!(due, accrued_storage_fee(&[master], cells, bits, 1, now, false, true).unwrap());
    due.to_string()
}

#[test]
fn fees_match_the_proved_rules() {
    let mut rows = [0; 3];
    for line in include_str!("../../../formal/vectors/fees.txt").lines() {
        let (input, expected) = line.split_once(" : ").unwrap();
        let (kind, input) = input.split_once(' ').unwrap();
        let input: Vec<u64> = input.split(' ').map(|word| word.parse().unwrap()).collect();
        let (index, got) = match kind {
            "forward" => (0, forward(&input)),
            "gas" => (1, gas(&input)),
            "rent" => (2, rent(&input)),
            _ => panic!("unknown row: {line}"),
        };
        rows[index] += 1;
        assert_eq!(got, expected, "{line}");
    }
    assert_eq!(rows, [702, 105, 175]);
}
