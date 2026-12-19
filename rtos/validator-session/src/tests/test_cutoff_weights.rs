// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The catchain session cutoffs are the strict two-thirds and one-third
//! forms, computed without overflow for every total a committee can carry.
use super::catchain_cutoff_weights;

/// The cutoffs written out with wide arithmetic, independently of the code
/// under test.
fn wide(total: u64) -> (u64, u64) {
    let total = u128::from(total);
    let cutoff = total * 2 / 3 + 1;
    let reverse = total / 3 + 1;
    (u64::try_from(cutoff).unwrap(), u64::try_from(reverse).unwrap())
}

#[test]
fn cutoffs_match_the_wide_formula_for_small_and_extreme_totals() {
    for total in 0..=10_000u64 {
        assert_eq!(catchain_cutoff_weights(total), wide(total), "total {total}");
    }
    for total in [
        u64::MAX,
        u64::MAX - 1,
        u64::MAX - 2,
        u64::MAX / 2,
        u64::MAX / 3,
        u64::MAX / 3 * 2,
        1 << 60,
        (1 << 60) * 3 + 1,
        (1 << 62) + 5,
    ] {
        assert_eq!(catchain_cutoff_weights(total), wide(total), "total {total}");
    }
}

#[test]
fn cutoff_is_strictly_more_than_two_thirds() {
    for total in 1..=3_000u64 {
        let (cutoff, reverse) = catchain_cutoff_weights(total);
        // The cutoff is reached exactly when 3 * weight > 2 * total.
        assert!(3 * u128::from(cutoff) > 2 * u128::from(total), "total {total}");
        assert!(3 * u128::from(cutoff - 1) <= 2 * u128::from(total), "total {total}");
        assert!(3 * u128::from(reverse) > u128::from(total), "total {total}");
        assert!(3 * u128::from(reverse - 1) <= u128::from(total), "total {total}");
    }
    // Where 2t is a multiple of three the strict catchain cutoff needs one
    // more unit than the Simplex quorum `3s >= 2t`: three equal members
    // need all three here, two under Simplex.
    assert_eq!(catchain_cutoff_weights(3), (3, 2));
    assert_eq!(catchain_cutoff_weights(4), (3, 2));
    assert_eq!(catchain_cutoff_weights(0), (1, 1));
}
