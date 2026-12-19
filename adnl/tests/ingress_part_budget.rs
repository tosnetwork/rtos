// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Admission of ADNL message parts: every part a peer sends is checked by
//! `admit_message_part` before the node stores it or opens a transfer.

use adnl::node::{admit_message_part, MAX_PART_TRANSFERS, MAX_PART_TRANSFER_SIZE};

const HASH: [u8; 32] = [7; 32];

#[test]
fn parts_follow_the_reference_size_rules() {
    let max = MAX_PART_TRANSFER_SIZE as i32;
    assert_eq!(admit_message_part(&HASH, max, 0, 1024, None, 0).unwrap(), (max as usize, 0));
    assert_eq!(
        admit_message_part(&HASH, max, max - 4, 4, Some(max as usize), 0).unwrap().1,
        MAX_PART_TRANSFER_SIZE - 4
    );
    // A declared total above the reference maximum, or a negative one, which
    // the reference reads as a huge unsigned size.
    assert!(admit_message_part(&HASH, max + 1, 0, 1, None, 0).is_err());
    assert!(admit_message_part(&HASH, -1, 0, 1, None, 0).is_err());
    assert!(admit_message_part(&HASH, i32::MAX, 0, 1, None, 0).is_err());
    // A part outside its total, including a negative offset.
    assert!(admit_message_part(&HASH, 2048, 1500, 1024, None, 0).is_err());
    assert!(admit_message_part(&HASH, 2048, -1, 1, None, 0).is_err());
    // A part of a known transfer that declares another total.
    assert!(admit_message_part(&HASH, 2048, 0, 1024, Some(4096), 0).is_err());
    // A zero hash.
    assert!(admit_message_part(&[0; 32], 2048, 0, 1024, None, 0).is_err());
}

/// The node-wide transfer budget: when many sources fill it, new transfers
/// are refused, parts of transfers already open still complete, and new
/// transfers are admitted again as soon as expired or completed ones free
/// the budget. The store can never hold more than the budget times the
/// largest transfer.
#[test]
fn transfer_budget_is_exhausted_then_recovers() {
    let mut live = 0u64;
    let mut admitted = 0u64;
    for source in 0..(MAX_PART_TRANSFERS + 1000) {
        let mut hash = HASH;
        hash[..8].copy_from_slice(&source.to_le_bytes());
        if admit_message_part(&hash, 2048, 0, 1024, None, live).is_ok() {
            live += 1;
            admitted += 1;
        }
    }
    assert_eq!(admitted, MAX_PART_TRANSFERS);
    let bound = MAX_PART_TRANSFERS as usize * MAX_PART_TRANSFER_SIZE;
    println!("EVIDENCE part_transfer_store_bound_bytes={bound}");
    assert!(bound <= 80 << 20);
    // Full budget: a new transfer is refused, an open one continues.
    assert!(admit_message_part(&HASH, 2048, 0, 1024, None, live).is_err());
    assert!(admit_message_part(&HASH, 2048, 1024, 1024, Some(2048), live).is_ok());
    // Expiry frees one slot: an honest peer's transfer is admitted again.
    live -= 1;
    assert!(admit_message_part(&HASH, 2048, 0, 1024, None, live).is_ok());
}
