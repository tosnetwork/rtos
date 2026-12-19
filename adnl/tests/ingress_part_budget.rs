// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Admission of ADNL message parts: every part a peer sends is checked by
//! `admit_message_part` before the node stores it or opens a transfer.

use adnl::node::{
    admit_message_part, MAX_PART_TRANSFERS, MAX_PART_TRANSFER_BYTES, MAX_PART_TRANSFER_SIZE,
};

const HASH: [u8; 32] = [7; 32];

#[test]
fn parts_lie_inside_a_bounded_declared_total() {
    let max = MAX_PART_TRANSFER_SIZE as i32;
    assert_eq!(admit_message_part(&HASH, max, 0, 1024, None, 0, 0).unwrap(), (max as usize, 0));
    assert_eq!(
        admit_message_part(&HASH, max, max - 4, 4, Some(max as usize), 0, 0).unwrap().1,
        MAX_PART_TRANSFER_SIZE - 4
    );
    // Before this bound the declared total came straight from the wire: a
    // negative total became a usize near 2^64.
    assert!(admit_message_part(&HASH, max + 1, 0, 1, None, 0, 0).is_err());
    assert!(admit_message_part(&HASH, -1, 0, 1, None, 0, 0).is_err());
    assert!(admit_message_part(&HASH, i32::MAX, 0, 1, None, 0, 0).is_err());
    // A part outside its total, including a negative offset, which used to
    // be stored at any offset.
    assert!(admit_message_part(&HASH, 2048, 1500, 1024, None, 0, 0).is_err());
    assert!(admit_message_part(&HASH, 2048, -1, 1, None, 0, 0).is_err());
    // A part of a known transfer that declares another total.
    assert!(admit_message_part(&HASH, 2048, 0, 1024, Some(4096), 0, 0).is_err());
    // A zero hash, refused as by the reference node.
    assert!(admit_message_part(&[0; 32], 2048, 0, 1024, None, 0, 0).is_err());
}

/// Many sources open transfers until a budget is full. New transfers are then
/// refused, parts of open transfers still complete, and new transfers are
/// admitted again as soon as completed or expired ones release their share.
#[test]
fn transfer_budgets_are_exhausted_then_recover() {
    // The count budget, with small transfers.
    let (mut live, mut bytes) = (0u64, 0usize);
    for source in 0..(MAX_PART_TRANSFERS + 1000) {
        let mut hash = HASH;
        hash[..8].copy_from_slice(&source.to_le_bytes());
        if admit_message_part(&hash, 2048, 0, 1024, None, live, bytes).is_ok() {
            live += 1;
            bytes += 2048;
        }
    }
    assert_eq!(live, MAX_PART_TRANSFERS);
    assert!(admit_message_part(&HASH, 2048, 0, 1024, None, live, bytes).is_err());
    assert!(admit_message_part(&HASH, 2048, 1024, 1024, Some(2048), live, bytes).is_ok());
    assert!(admit_message_part(&HASH, 2048, 0, 1024, None, live - 1, bytes - 2048).is_ok());

    // The byte budget, with transfers that each declare the largest total:
    // only a few fit, whatever the number of sources.
    let (mut live, mut bytes) = (0u64, 0usize);
    for source in 0..1000u64 {
        let mut hash = HASH;
        hash[..8].copy_from_slice(&source.to_le_bytes());
        let total = MAX_PART_TRANSFER_SIZE as i32;
        if admit_message_part(&hash, total, 0, 1024, None, live, bytes).is_ok() {
            live += 1;
            bytes += MAX_PART_TRANSFER_SIZE;
        }
    }
    assert_eq!(bytes, MAX_PART_TRANSFER_BYTES);
    println!("EVIDENCE part_transfer_store_bound_bytes={MAX_PART_TRANSFER_BYTES}");
    println!("EVIDENCE largest_transfers_admitted={live}");
    assert!(admit_message_part(&HASH, 1, 0, 1, None, live, bytes).is_err());
    // One expiry frees its share: an honest transfer is admitted again.
    let freed = bytes - MAX_PART_TRANSFER_SIZE;
    assert!(admit_message_part(&HASH, 128 << 10, 0, 1024, None, live - 1, freed).is_ok());
}
