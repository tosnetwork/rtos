// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Holds the settlement of a plain send to every row of
//! `formal/vectors/settlement.txt`, and an attempt and its bookkeeping to every
//! row of `formal/vectors/attempts.txt`. Both are printed by the proved
//! definitions in the reference repository. Also checks where the range ends.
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
        let trial = settle(&prices, &request, allowed, small(cells), small(bits)).unwrap();
        assert_eq!(format!("{allowed} {}", show(trial)), expected, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 8274);
}

/// One attempt from the plan to the book, as the send action is to call it.
#[test]
fn attempts_match_every_row_of_the_table() {
    let table = include_str!("../../../formal/vectors/attempts.txt");
    let mut rows = 0;
    for line in table.lines() {
        let (input, expected) = line.split_once(" : ").unwrap();
        let mut input = input.split(' ').map(|word| word.parse::<u128>().unwrap());
        let mut next = || input.next().unwrap();
        let small = |x: u128| u64::try_from(x).unwrap();
        // Fields are read in the order in which they are written here.
        let prices = Prices {
            lump: small(next()),
            bit: small(next()),
            cell: small(next()),
            first_frac: u32::try_from(next()).unwrap(),
        };
        let limit = small(next());
        let limits = Limits {
            bits: small(next()),
            depth: small(next()),
            all_cells: small(next()),
            all_bits: small(next()),
        };
        let book = Book {
            balance: next(),
            fines: next(),
            collected: next(),
            forwarding: next(),
            reserve: next(),
            cells: next(),
            bits: next(),
            skipped: next(),
        };
        let (value, pay_fees, ignore_errors) = (next(), next() != 0, next() != 0);
        let request = Request { balance: book.balance, value, pay_fees, limit };
        let seen = Seen { cells: small(next()), bits: small(next()), depth: small(next()) };
        let root_bits = small(next());
        assert!(input.next().is_none(), "{line}");
        assert!(in_range(&prices, &request) && limits.bits <= MAX_BITS, "{line}");

        let allowed = allowance(&prices, &request);
        let end = match end_reading(&prices, &request, &limits, allowed, &seen).unwrap() {
            Reading::ToPack(amounts) => end_packing(&limits, &book, &amounts, root_bits).unwrap(),
            Reading::Refused { why, fine } => End::Refused { why, fine },
        };
        assert_eq!(rtos_block::SUPPORTED_VERSION, 17);
        let other = Prices { lump: u64::MAX, ..prices };
        for (from_mc, to_mc, master, base) in [
            (false, false, other, prices),
            (true, false, prices, other),
            (false, true, prices, other),
            (true, true, prices, other),
        ] {
            let c = crate::send_adapter::Context {
                version: 17,
                mode: u32::from(pay_fees) + 2 * u32::from(ignore_errors),
                actions: 1,
                original_send: true,
                internal: true,
                special: false,
                fines_enabled: true,
                custom_fees_disabled: true,
                account_extra: false,
                message_extra: false,
                from_mc,
                to_mc,
                master,
                base,
                max_cells: limit,
                limits,
            };
            let adapted = crate::send_adapter::dispatch(&c, &book, value);
            assert_eq!(
                adapted.is_some(),
                book == Book { balance: book.balance, ..Book::default() },
                "{line}"
            );
            if let Some(d) = adapted {
                let allowed = allowance(&d.prices, &d.request);
                let adapted_end =
                    match end_reading(&d.prices, &d.request, &d.limits, allowed, &seen).unwrap() {
                        Reading::ToPack(amounts) => {
                            end_packing(&d.limits, &book, &amounts, root_bits).unwrap()
                        }
                        Reading::Refused { why, fine } => End::Refused { why, fine },
                    };
                assert_eq!(d.ignore_errors, ignore_errors);
                assert_eq!(adapted_end, end, "{line}");
            }
        }
        let after = finish(&book, ignore_errors, &end).unwrap();
        let answer = match answer(&end, ignore_errors) {
            Answer::Sent => 0,
            Answer::Skipped => 1,
            Answer::Failed(why) => why as u8,
        };
        let (net, rest) = match end {
            End::Sent(amounts) => (amounts.net, amounts.rest),
            End::Refused { .. } => (0, 0),
        };
        let Book { balance, fines, collected, forwarding, reserve, cells, bits, skipped } = after;
        let got = format!(
            "{answer} {balance} {fines} {collected} {forwarding} {reserve} {cells} {bits} \
             {skipped} {net} {rest}"
        );
        assert_eq!(got, expected, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 2688);
}

/// A total that does not fit, or an amount that is not there, is not booked.
#[test]
fn a_book_is_not_changed_in_part() {
    let most = u128::MAX;
    let limits =
        Limits { bits: u64::MAX, depth: u64::MAX, all_cells: u64::MAX, all_bits: u64::MAX };
    let one = Amounts { debit: 1, net: 0, mine: 1, rest: 0, reserve: 1, cells: 1, bits: 1 };
    let book = Book { balance: 1, ..Book::default() };
    assert!(end_packing(&limits, &book, &Amounts { cells: most, ..one }, 0).is_none());
    assert!(end_packing(&limits, &book, &Amounts { bits: most, ..one }, 1).is_none());
    assert!(end_packing(&limits, &Book { cells: most, ..book }, &one, 0).is_none());
    assert!(end_packing(&limits, &Book { bits: most, ..book }, &one, 0).is_none());

    assert!(finish(&book, false, &End::Sent(one)).is_some());
    for full in [
        Book { balance: 0, ..book },
        Book { collected: most, ..book },
        Book { forwarding: most, ..book },
        Book { reserve: most, ..book },
        Book { cells: most, ..book },
        Book { bits: most, ..book },
    ] {
        assert!(finish(&full, false, &End::Sent(one)).is_none(), "{full:?}");
    }
    let refused = End::Refused { why: Reason::Unpaid, fine: 1 };
    assert!(finish(&book, true, &refused).is_some());
    for full in
        [Book { balance: 0, ..book }, Book { fines: most, ..book }, Book { skipped: most, ..book }]
    {
        assert!(finish(&full, true, &refused).is_none(), "{full:?}");
    }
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

/// An amount that does not fit gives no result.
#[test]
fn an_overflow_gives_no_result() {
    let high = Prices { lump: u64::MAX, bit: u64::MAX, cell: u64::MAX, first_frac: 1 << 16 };
    let request = Request { balance: u128::MAX, value: u128::MAX, pay_fees: true, limit: u64::MAX };
    assert_eq!(forward_fee(&high, u64::MAX, u64::MAX), None);
    // The price is 2^128 and then one less: the sum wraps to nothing, or its
    // rounding does.
    let wraps = Prices { lump: 5, cell: 145295143558111, ..high };
    assert_eq!(forward_fee(&wraps, 253921, u64::MAX), None);
    assert_eq!(forward_fee(&Prices { lump: 5, ..high }, 2, u64::MAX), None);
    let flat = Prices { bit: 0, cell: 0, ..high };
    assert_eq!(forward_fee(&flat, 0, 0), Some(u64::MAX));
    assert_eq!(forward_fee(&Prices { bit: 1, ..flat }, 0, 1), None);
    assert_eq!(settle(&high, &request, u64::MAX, u64::MAX, u64::MAX), None);
    assert_eq!(settle_fee(&request, 1, 0, 0), None);
    assert_eq!(settle_fee(&request, 1, 2, 0), None);
    assert!(settle_fee(&request, 0, 0, 0).is_some());
}
