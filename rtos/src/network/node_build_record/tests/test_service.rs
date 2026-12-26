// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::network::node_build_record::{members::LocalTransport, BuildRecord, CLIENT_RUST};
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
    neighbours: Option<u32>,
    sent: tokio::sync::mpsc::UnboundedSender<(Id, Vec<u8>)>,
}

type Sent = tokio::sync::mpsc::UnboundedReceiver<(Id, Vec<u8>)>;

fn overlay(neighbours: Option<u32>) -> (Arc<FakeOverlay>, Sent) {
    let (sent, receiver) = tokio::sync::mpsc::unbounded_channel();
    (Arc::new(FakeOverlay { receives: AtomicBool::new(true), neighbours, sent }), receiver)
}

#[async_trait::async_trait]
impl RecordOverlay for FakeOverlay {
    fn receives(&self) -> bool {
        self.receives.load(Ordering::Relaxed)
    }
    fn neighbours(&self) -> Option<u32> {
        self.neighbours
    }
    async fn send(&self, source: &Id, payload: &[u8]) -> Result<()> {
        self.sent.send((*source, payload.to_vec()))?;
        Ok(())
    }
}

/// The validator `id` with its key of `pq_descriptor(id, _)`.
fn local(id: u8, transports: &[(u8, bool)]) -> LocalValidator {
    LocalValidator {
        validator_id: [id; 32],
        key_ids: vec![*derive_consensus_key_id(1, &vec![id; 1312]).as_array()],
        transports: transports
            .iter()
            .map(|(adnl, registered)| LocalTransport {
                adnl_id: [*adnl; 32],
                registered: *registered,
            })
            .collect(),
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
    let (records, pending) =
        NodeBuildRecords::new(NETWORK, LocalBuild::new(None, 17), clock.clone());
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
    let (first, _) = overlay(None);
    clock.monotonic.store(10, Ordering::Relaxed);
    records.set_overlay(first.clone());
    assert!(!warm(669));
    assert!(warm(670));
    first.receives.store(false, Ordering::Relaxed);
    records.reading();
    assert!(!warm(10_000));
    first.receives.store(true, Ordering::Relaxed);
    clock.monotonic.store(700, Ordering::Relaxed);
    records.set_validator_sets(1, &empty, &current, &empty);
    assert!(warm(1360));
    clock.monotonic.store(1300, Ordering::Relaxed);
    records.set_overlay(overlay(None).0);
    assert!(!warm(1959));
    assert!(warm(1960));
}

fn seconds(clock: &FakeClock, at: u64) {
    clock.monotonic.store(at, Ordering::Relaxed);
    clock.system.store(NOW + at as i64, Ordering::Relaxed);
}

/// Only the node's own seats, only of the current and the next set, and only
/// with the transport key loaded.
#[test]
fn the_records_due_are_those_of_the_own_seats() {
    let (records, _pending, clock) = service();
    let (overlay, _sent) = overlay(Some(1));
    records.set_overlay(overlay);
    let set = |list| set(list);
    records.set_validator_sets(
        1,
        &set(vec![pq_descriptor(1, 90)]),
        &set(vec![pq_descriptor(1, 101), pq_descriptor(2, 102)]),
        &set(vec![pq_descriptor(1, 111), pq_descriptor(3, 103)]),
    );
    let due = |at: u64, validator: Option<LocalValidator>| -> Vec<Id> {
        seconds(&clock, at);
        records.due(validator).records.iter().map(|record| record.pair.adnl_id).collect()
    };
    let all = [(90, true), (101, true), (102, true), (103, true), (111, true)];
    assert!(due(0, Some(local(1, &all))).is_empty());
    assert_eq!(due(10, Some(local(1, &all))), [[101; 32], [111; 32]]);
    // A key that is not loaded, or is no longer held, sends nothing.
    assert_eq!(due(70, Some(local(1, &[(101, true), (111, false)]))), [[101; 32]]);
    let sender = |result| records.state.lock().sender.total(result);
    assert_eq!(sender(SendResult::KeyNotRegistered), 1);
    let without_key = LocalValidator { key_ids: Vec::new(), ..local(1, &all) };
    assert!(due(130, Some(without_key)).is_empty());
    assert!(due(730, None).is_empty());
    assert_eq!(sender(SendResult::HandedOver), 3);
    assert_eq!(sender(SendResult::NoEligiblePair), 2);
}

#[test]
fn a_node_without_an_overlay_or_a_neighbour_waits() {
    let (records, _pending, clock) = service();
    let empty = ValidatorSet::default();
    records.set_validator_sets(1, &empty, &set(vec![pq_descriptor(1, 101)]), &empty);
    let poll = |at: u64| {
        seconds(&clock, at);
        let due = records.due(Some(local(1, &[(101, true)])));
        (due.records.len(), due.wait)
    };
    assert_eq!(poll(0), (0, RECHECK));
    assert_eq!(poll(10), (0, RECHECK));
    records.set_overlay(overlay(Some(0)).0);
    assert_eq!(poll(20), (0, RECHECK));
    records.set_overlay(overlay(Some(2)).0);
    assert_eq!(poll(30), (1, RECHECK));
    let total = |result| records.state.lock().sender.total(result);
    assert_eq!(total(SendResult::OverlayNotReady), 1);
    assert_eq!(total(SendResult::NoNeighbour), 1);
}

/// The running task, with the timer's time standing in for both clocks.
#[tokio::test(start_paused = true)]
async fn the_sending_task_hands_the_record_to_the_overlay() {
    struct TimerClock(tokio::time::Instant);
    impl RecordClock for TimerClock {
        fn monotonic(&self) -> Duration {
            self.0.elapsed()
        }
        fn system(&self) -> i64 {
            NOW + self.0.elapsed().as_secs() as i64
        }
    }
    struct Own;
    impl LocalNode for Own {
        fn validator(&self) -> Option<LocalValidator> {
            Some(local(1, &[(101, true)]))
        }
    }
    let clock = Arc::new(TimerClock(tokio::time::Instant::now()));
    let build = LocalBuild::new(None, 17);
    let (records, _pending) = NodeBuildRecords::new(NETWORK, build, clock.clone());
    let empty = ValidatorSet::default();
    records.set_validator_sets(1, &empty, &set(vec![pq_descriptor(1, 101)]), &empty);
    let (overlay, mut sent) = overlay(Some(1));
    records.set_overlay(overlay);
    let task = tokio::spawn(records.clone().send(Own));
    for expected in [10, 70, 130, 730] {
        let (source, payload) = sent.recv().await.unwrap();
        assert_eq!(source, [101; 32]);
        assert_eq!(clock.monotonic().as_secs(), expected);
        let record = BuildRecord::decode(&payload).unwrap();
        assert_eq!(i64::from(record.issued_at), NOW + expected as i64);
    }
    task.abort();
}
