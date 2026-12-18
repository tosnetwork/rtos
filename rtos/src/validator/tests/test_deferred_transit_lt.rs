// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The logical time range a deferred transit's emitted_lt must lie in. No
//! captured candidate reaches this check: the queue difference check rejects
//! a changed envelope first.
use super::deferred_transit_emitted_in_block;

#[test]
fn deferred_transit_emitted_lt_is_from_start_lt_and_below_end_lt() {
    let (start, end) = (1_000, 1_005);
    assert!(!deferred_transit_emitted_in_block(start - 1, start, end));
    assert!(deferred_transit_emitted_in_block(start, start, end));
    assert!(deferred_transit_emitted_in_block(end - 1, start, end));
    // The reference refuses end_lt itself.
    assert!(!deferred_transit_emitted_in_block(end, start, end));
    assert!(!deferred_transit_emitted_in_block(u64::MAX, start, end));
}
