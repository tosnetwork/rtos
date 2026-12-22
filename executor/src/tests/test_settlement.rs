// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Holds the settlement of a plain send to every row of
//! `formal/vectors/settlement.txt`, printed by its proved definition in the
//! reference repository, and checks where its range ends.
use super::*;

fn show(trial: Trial) -> String {
    match trial {
        Trial::Sent { debit, net, mine, rest, reserve } => {
            format!("sent {debit} {net} {mine} {rest} {reserve}")
        }
        Trial::Refused { why: Refusal::Unread, fine } => format!("unread {fine}"),
        Trial::Refused { why: Refusal::Unpaid, fine } => format!("unpaid {fine}"),
    }
}

#[test]
fn settlement_matches_every_row_of_the_table() {
    let table = include_str!("../../../formal/vectors/settlement.txt");
    let mut rows = 0;
    for line in table.lines() {
        let (input, expected) = line.split_once(" : ").unwrap();
        let input: Vec<u128> = input.split(' ').map(|word| word.parse().unwrap()).collect();
        let &[lump, bit, cell, first_frac, limit, balance, value, pay_fees, cells, bits] =
            input.as_slice()
        else {
            panic!("a row has ten numbers: {line}")
        };
        let small = |x: u128| u64::try_from(x).unwrap();
        let prices = Prices {
            lump: small(lump),
            bit: small(bit),
            cell: small(cell),
            first_frac: u32::try_from(first_frac).unwrap(),
        };
        let request = Request { balance, value, pay_fees: pay_fees != 0, limit: small(limit) };
        assert!(in_range(&prices, &request) && small(bits) <= MAX_BITS, "{line}");
        let allowed = allowance(&prices, &request);
        let trial = settle(&prices, &request, allowed, small(cells), small(bits));
        assert_eq!(format!("{allowed} {}", show(trial)), expected, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 3748);
}

/// Each bound is outside the range and the amount below it is inside.
#[test]
fn the_range_ends_at_its_bounds() {
    let top = Prices {
        lump: (1 << 62) - 1,
        bit: (1 << 48) - 1,
        cell: (1 << 48) - 1,
        first_frac: 1 << 16,
    };
    let most =
        Request { balance: (1 << 121) - 1, value: (1 << 120) - 1, pay_fees: true, limit: 1 << 13 };
    assert!(in_range(&top, &most));
    for prices in [
        Prices { lump: top.lump + 1, ..top },
        Prices { bit: top.bit + 1, ..top },
        Prices { cell: top.cell + 1, ..top },
        Prices { first_frac: top.first_frac + 1, ..top },
    ] {
        assert!(!in_range(&prices, &most), "{prices:?}");
    }
    for request in [
        Request { balance: most.balance + 1, ..most },
        Request { value: most.value + 1, ..most },
        Request { limit: most.limit + 1, ..most },
    ] {
        assert!(!in_range(&top, &request), "{request:?}");
    }
}
