// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The quorum arithmetic, for every 64-bit weight.

use crate::quorum::*;

/// The threshold is the least weight that is at least two thirds of the total.
#[kani::proof]
#[kani::solver(kissat)]
fn threshold_is_least_two_thirds() {
    let total: u64 = kani::any();
    let threshold = quorum_threshold(total);
    assert!(3 * threshold as u128 >= 2 * total as u128);
    assert!(threshold == 0 || 3 * (threshold as u128 - 1) < 2 * total as u128);
    assert!(threshold <= total);
}

/// `has_quorum` is the two-thirds test on every weight that can be signed.
#[kani::proof]
#[kani::solver(kissat)]
fn has_quorum_is_two_thirds() {
    let (signed, total): (u64, u64) = (kani::any(), kani::any());
    let expected = total != 0 && signed <= total && 3 * signed as u128 >= 2 * total as u128;
    assert_eq!(has_quorum(signed, total), expected);
}

/// Two quorums overlap in more weight than a Byzantine third.
#[kani::proof]
#[kani::solver(kissat)]
fn quorums_overlap_beyond_a_third() {
    let (total, byzantine): (u64, u64) = (kani::any(), kani::any());
    kani::assume(3 * (byzantine as u128) < total as u128);
    assert!(byzantine as u128 + (total as u128) < 2 * quorum_threshold(total) as u128);
}

/// A sum of admitted weights is exact, positive and within the cap.
#[kani::proof]
#[kani::unwind(6)]
fn admitted_weights_sum_exactly() {
    let weights: [u64; 4] = kani::any();
    let exact: u128 = weights.iter().map(|w| *w as u128).sum();
    let admissible =
        weights.iter().all(|w| *w != 0) && exact <= MAX_TOTAL_VALIDATOR_WEIGHT as u128;
    match checked_validator_weight_sum(weights) {
        Ok(sum) => assert!(admissible && sum as u128 == exact),
        Err(_) => assert!(!admissible),
    }
}
