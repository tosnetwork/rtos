// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//! The FEC receive budget of an overlay: decoders in flight and the bytes
//! they declare, bounded in total and per source.
use super::*;

fn key(n: u8) -> FecReceiveSource {
    FecReceiveSource::Key([n; 32])
}

#[test]
fn one_source_holds_an_eighth_of_the_decoders() {
    let ledger = Arc::new(FecReceiveLedger::default());
    let share = MAX_FEC_RECEIVES / FEC_RECEIVE_SOURCE_SHARE;
    let held: Vec<_> = (0..share + 10).filter_map(|_| ledger.try_charge(key(1), 1024)).collect();
    assert_eq!(held.len(), share);
    // Every unauthorized source shares one bucket.
    let unauthorized: Vec<_> = (0..share + 10)
        .filter_map(|_| ledger.try_charge(FecReceiveSource::Unauthorized, 1024))
        .collect();
    assert_eq!(unauthorized.len(), share);
    // Another key is still served.
    assert!(ledger.try_charge(key(2), 1024).is_some());
    drop(held);
    assert_eq!(ledger.usage(), (share, share * 1024, 1));
    assert!(ledger.try_charge(key(1), 1024).is_some(), "released decoders are reused");
}

#[test]
fn the_overlay_budget_is_exhausted_then_recovers() {
    let ledger = Arc::new(FecReceiveLedger::default());
    let share = MAX_FEC_RECEIVE_BYTES / FEC_RECEIVE_SOURCE_SHARE;
    // One source declares its whole byte share in one decoder, then nothing more.
    let big = ledger.try_charge(key(1), share).expect("a share");
    assert!(ledger.try_charge(key(1), 1).is_none());
    // Eight sources fill the overlay's budget; a ninth is refused.
    let mut held = vec![big];
    for n in 2..=8 {
        held.push(ledger.try_charge(key(n), share).expect("within the overlay budget"));
    }
    assert_eq!(ledger.usage(), (8, MAX_FEC_RECEIVE_BYTES, 8));
    assert!(ledger.try_charge(key(9), 1).is_none(), "the overlay budget is spent");
    assert!(ledger.try_charge(key(9), usize::MAX).is_none(), "overflow is refused");
    held.pop();
    assert!(ledger.try_charge(key(9), 1024).is_some(), "a completed decoder makes room");
    drop(held);
    assert_eq!(ledger.usage(), (0, 0, 0));
}
