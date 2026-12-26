// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::network::node_build_record::{BuildRecord, CLIENT_RUST};
use rtos_block::{
    derive_consensus_key_id, KeyId, PqConsensusKey, UInt256, ValidatorDescr, ValidatorKey,
};
use std::sync::atomic::{AtomicBool, AtomicI64};

const NETWORK: Id = [9; 32];
const NOW: i64 = 1_000_000;

#[derive(Default)]
struct FakeClock {
    monotonic: AtomicU64,
    system: AtomicI64,
}

impl RecordClock for FakeClock {
    fn monotonic(&self) -> Duration {
        Duration::from_secs(self.monotonic.load(Ordering::Relaxed))
    }
    fn system(&self) -> i64 {
        self.system.load(Ordering::Relaxed)
    }
}

struct FakeOverlay {
    receives: AtomicBool,
}

fn overlay() -> Arc<FakeOverlay> {
    Arc::new(FakeOverlay { receives: AtomicBool::new(true) })
}

impl RecordOverlay for FakeOverlay {
    fn receives(&self) -> bool {
        self.receives.load(Ordering::Relaxed)
    }
}

fn pq_descriptor(id: u8, adnl: u8) -> ValidatorDescr {
    let public_key = vec![id; 1312];
    let key = PqConsensusKey {
        algorithm_id: 1,
        key_id: derive_consensus_key_id(1, &public_key),
        public_key,
    };
    ValidatorDescr::with_key(
        UInt256::from([id; 32]),
        ValidatorKey::Pq(key),
        10,
        Some([adnl; 32].into()),
    )
}

fn set(list: Vec<ValidatorDescr>) -> ValidatorSet {
    let main = list.len() as u16;
    ValidatorSet::new(0, 100, main, list).unwrap()
}

fn payload(id: u8) -> Vec<u8> {
    BuildRecord {
        network: NETWORK,
        validator_id: [id; 32],
        issued_at: NOW as i32,
        client: CLIENT_RUST,
        commit: [0; 20],
        supported_version: 1,
    }
    .encode()
    .unwrap()
    .to_vec()
}

fn offer(records: &NodeBuildRecords, adnl: u8, data: &[u8]) -> bool {
    let source = KeyId::from_data([adnl; 32]);
    let facts = SimpleBroadcastFacts {
        source: &source,
        source_key_ed25519: true,
        signature_length: 64,
        flags: 0,
    };
    records.take(&facts, data)
}

fn service() -> (Arc<NodeBuildRecords>, PendingDeliveries, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::default());
    clock.system.store(NOW, Ordering::Relaxed);
    let (records, pending) = NodeBuildRecords::new(NETWORK, clock.clone());
    (records, pending, clock)
}

fn drain(records: &NodeBuildRecords, pending: &mut PendingDeliveries) -> usize {
    let mut judged = 0;
    while let Ok(delivery) = pending.0.try_recv() {
        records.judge(&delivery);
        judged += 1;
    }
    judged
}

fn held(records: &NodeBuildRecords) -> usize {
    records.state.lock().receiver.cache().record_count()
}

#[test]
fn only_the_shape_of_a_record_is_taken_from_the_overlay() {
    let (records, mut pending, _) = service();
    let good = payload(1);
    let mut other_constructor = good.clone();
    other_constructor[0] ^= 1;
    for data in [&[][..], &good[..111], &[good.as_slice(), &[0]].concat(), &other_constructor] {
        assert!(!offer(&records, 101, data));
    }
    assert!(offer(&records, 101, &good));
    assert_eq!(drain(&records, &mut pending), 1);
}

/// A flood while the worker is busy is dropped and counted: what waits is
/// bounded, and the receive path never waits.
#[test]
fn a_full_queue_drops_and_counts() {
    let (records, mut pending, _) = service();
    let empty = ValidatorSet::default();
    records.set_validator_sets(1, &empty, &set(vec![pq_descriptor(1, 101)]), &empty);
    let flood = 10_000;
    for _ in 0..flood {
        assert!(offer(&records, 101, &payload(1)));
    }
    let dropped = records.counters.dropped_queue_full.load(Ordering::Relaxed);
    assert_eq!(dropped, flood - MAX_PENDING_DELIVERIES as u64);
    assert_eq!(drain(&records, &mut pending), MAX_PENDING_DELIVERIES);
    assert_eq!(held(&records), 1);
    // Room is made by judging.
    assert!(offer(&records, 101, &payload(1)));
    assert_eq!(drain(&records, &mut pending), 1);
    assert_eq!(records.counters.dropped_queue_full.load(Ordering::Relaxed), dropped);
}

#[test]
fn records_before_the_first_sets_are_counted_and_forgotten() {
    let (records, mut pending, _) = service();
    offer(&records, 101, &payload(1));
    drain(&records, &mut pending);
    assert_eq!(records.counters.dropped_cold.load(Ordering::Relaxed), 1);
    let empty = ValidatorSet::default();
    records.set_validator_sets(1, &empty, &set(vec![pq_descriptor(1, 101)]), &empty);
    assert_eq!(held(&records), 0);
}

#[test]
fn a_record_is_kept_for_a_seat_of_any_of_the_three_sets() {
    let (records, mut pending, _) = service();
    records.set_validator_sets(
        7,
        &set(vec![pq_descriptor(1, 101)]),
        &set(vec![pq_descriptor(2, 102)]),
        &set(vec![pq_descriptor(3, 103)]),
    );
    for (id, kept) in [(1, 1), (2, 2), (3, 3), (4, 3)] {
        offer(&records, 100 + id, &payload(id));
        drain(&records, &mut pending);
        assert_eq!(held(&records), kept);
    }
    // The next key block keeps only the records of the seats it still has.
    let empty = ValidatorSet::default();
    records.set_validator_sets(8, &empty, &set(vec![pq_descriptor(2, 102)]), &empty);
    assert!(records.state.lock().receiver.cache().next().is_none());
    assert_eq!(held(&records), 1);
    // The sets of the earlier one arriving late bring nothing back.
    records.set_validator_sets(7, &empty, &set(vec![pq_descriptor(1, 101)]), &empty);
    offer(&records, 101, &payload(1));
    drain(&records, &mut pending);
    assert_eq!(held(&records), 1);
}

#[test]
fn a_replaced_or_silent_overlay_restarts_the_warm_time() {
    let (records, _pending, clock) = service();
    let warm = |at: u64| records.state.lock().receiver.is_warm(Duration::from_secs(at));
    let empty = ValidatorSet::default();
    let current = set(vec![pq_descriptor(1, 101)]);
    records.set_validator_sets(1, &empty, &current, &empty);
    assert!(!warm(10_000));
    let first = overlay();
    clock.monotonic.store(10, Ordering::Relaxed);
    records.set_overlay(first.clone());
    assert!(!warm(669));
    assert!(warm(670));
    first.receives.store(false, Ordering::Relaxed);
    records.observe(&mut records.state.lock());
    assert!(!warm(10_000));
    first.receives.store(true, Ordering::Relaxed);
    clock.monotonic.store(700, Ordering::Relaxed);
    records.set_validator_sets(1, &empty, &current, &empty);
    assert!(warm(1360));
    clock.monotonic.store(1300, Ordering::Relaxed);
    records.set_overlay(overlay());
    assert!(!warm(1959));
    assert!(warm(1960));
}
