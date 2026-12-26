// SPDX-License-Identifier: GPL-3.0-only

//! The node's one holder of build records.
//!
//! The overlay's receive path hands records to a bounded queue and never waits.
//! One worker judges them. No other part of the node waits for either, and no
//! refused record causes a log line: it is counted.

use super::{
    has_record_shape,
    members::{keyed_seats, member_sets, KeyedSeat, LocalValidator},
    reading::Reading,
    receiver::{BuildRecordReceiver, Delivery},
    sender::{BuildRecordSender, Eligibility, LocalBuild, Outgoing, SendResult, RECHECK},
    Id, Verdict,
};
use adnl::{SimpleBroadcastConsumer, SimpleBroadcastFacts};
use rtos_block::{Result, UnixTime, ValidatorSet};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

#[cfg(test)]
#[path = "tests/test_service.rs"]
mod tests;

/// Records that may wait between the overlay's receive path and the cache. One
/// more is dropped and counted before anything about it is copied, so records
/// take a fixed amount of memory however fast they arrive.
pub const MAX_PENDING_DELIVERIES: usize = 256;

/// The longest the node waits for its overlay to take one record.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);

/// The shortest pause between two looks at the schedule.
const MIN_WAIT: Duration = Duration::from_millis(100);

const SENT_TOTAL: &str = "rtos_node_build_record_sent_total";
const RECEIVED_TOTAL: &str = "rtos_node_build_record_received_total";
const DROPPED_COLD: &str = "dropped_cold";
const DROPPED_QUEUE_FULL: &str = "dropped_queue_full";
const VERDICTS: [Verdict; 15] = [
    Verdict::Accept,
    Verdict::NotSimpleBroadcast,
    Verdict::SourceKeyNotEd25519,
    Verdict::BadSignatureLength,
    Verdict::NonzeroFlags,
    Verdict::BadLength,
    Verdict::BadConstructor,
    Verdict::UnknownMemberPair,
    Verdict::WrongNetwork,
    Verdict::NonzeroCommitPadding,
    Verdict::IssuedAtOutOfRange,
    Verdict::SupportedVersionOutOfRange,
    Verdict::IssuedAtTooOld,
    Verdict::IssuedAtTooNew,
    Verdict::NotNewer,
];

/// The two clocks: one that never goes back, for durations, and Unix time.
pub trait RecordClock: Send + Sync {
    fn monotonic(&self) -> Duration;
    fn system(&self) -> i64;
}

pub struct NodeClock {
    start: Instant,
}

impl Default for NodeClock {
    fn default() -> Self {
        Self { start: Instant::now() }
    }
}

impl RecordClock for NodeClock {
    fn monotonic(&self) -> Duration {
        self.start.elapsed()
    }

    fn system(&self) -> i64 {
        i64::try_from(UnixTime::now()).unwrap_or(i64::MAX)
    }
}

/// The masterchain's public overlay, as far as build records need it.
#[async_trait::async_trait]
pub trait RecordOverlay: Send + Sync {
    /// Whether broadcasts of the validators arrive on it: it is registered, and
    /// the receive rules of an applied validator set are in force.
    fn receives(&self) -> bool;
    /// How many peers a broadcast could go to; `None` if it cannot be sent.
    fn neighbours(&self) -> Option<u32>;
    /// Send a simple broadcast signed with the transport key `source`.
    async fn send(&self, source: &Id, payload: &[u8]) -> Result<()>;
}

/// What this node holds as a validator, read afresh whenever it is asked.
pub trait LocalNode: Send + Sync {
    /// `None` if the node is no validator.
    fn validator(&self) -> Option<LocalValidator>;
}

/// One overlay of the masterchain; a recreated overlay is another one.
struct CurrentOverlay {
    number: u64,
    overlay: Arc<dyn RecordOverlay>,
}

#[derive(Default)]
struct Counters {
    dropped_cold: AtomicU64,
    dropped_queue_full: AtomicU64,
}

struct State {
    receiver: BuildRecordReceiver,
    /// The seats of the current and the next set that could be this node's.
    keyed_seats: Vec<KeyedSeat>,
    sender: BuildRecordSender,
    overlay: Option<CurrentOverlay>,
    overlays_seen: u64,
}

pub struct NodeBuildRecords {
    clock: Arc<dyn RecordClock>,
    state: parking_lot::Mutex<State>,
    deliveries: mpsc::Sender<Delivery>,
    counters: Counters,
}

/// The receiving end of the queue, for the one worker.
pub struct PendingDeliveries(mpsc::Receiver<Delivery>);

impl NodeBuildRecords {
    pub fn new(
        zero_state_file_hash: Id,
        build: LocalBuild,
        clock: Arc<dyn RecordClock>,
    ) -> (Arc<Self>, PendingDeliveries) {
        // Every result exists from the start, so that a rate over the first
        // event of its kind is not lost.
        for name in
            VERDICTS.map(Verdict::name).into_iter().chain([DROPPED_COLD, DROPPED_QUEUE_FULL])
        {
            metrics::counter!(RECEIVED_TOTAL, "result" => name).increment(0);
        }
        let sender = BuildRecordSender::new(zero_state_file_hash, build, clock.monotonic());
        publish_sender(&sender);
        let (deliveries, pending) = mpsc::channel(MAX_PENDING_DELIVERIES);
        let records = Arc::new(Self {
            clock,
            state: parking_lot::Mutex::new(State {
                receiver: BuildRecordReceiver::new(zero_state_file_hash),
                keyed_seats: Vec::new(),
                sender,
                overlay: None,
                overlays_seen: 0,
            }),
            deliveries,
            counters: Counters::default(),
        });
        records.publish_cache(&records.state.lock().receiver);
        (records, PendingDeliveries(pending))
    }

    /// Judge the waiting records, one after another, until the node stops.
    pub async fn work(self: Arc<Self>, mut pending: PendingDeliveries) {
        while let Some(delivery) = pending.0.recv().await {
            self.judge(&delivery);
        }
    }

    fn judge(&self, delivery: &Delivery) {
        let now = self.clock.system();
        let mut state = self.state.lock();
        match state.receiver.receive(delivery, now) {
            Some(verdict) => {
                metrics::counter!(RECEIVED_TOTAL, "result" => verdict.name()).increment(1);
                if verdict == Verdict::Accept {
                    self.publish_cache(&state.receiver);
                }
            }
            None => {
                self.counters.dropped_cold.fetch_add(1, Ordering::Relaxed);
                metrics::counter!(RECEIVED_TOTAL, "result" => DROPPED_COLD).increment(1);
            }
        }
    }

    /// Take the validator sets of a key block. Those of an older key block than
    /// the last applied are ignored.
    pub fn set_validator_sets(
        &self,
        key_block_seqno: u32,
        previous: &ValidatorSet,
        current: &ValidatorSet,
        next: &ValidatorSet,
    ) {
        let sets = member_sets(previous.list(), current.list(), next.list());
        let mut keyed = keyed_seats(current.list());
        keyed.extend(keyed_seats(next.list()));
        let mut state = self.state.lock();
        let known = state.receiver.sets_seqno();
        if !state.receiver.set_members(key_block_seqno, sets) {
            log::warn!(
                "Node build records: ignoring the validator sets of key block {key_block_seqno}: \
                 those of key block {known:?} are already applied"
            );
            return;
        }
        state.keyed_seats = keyed;
        self.observe(&mut state);
        self.publish_cache(&state.receiver);
        let cache = state.receiver.cache();
        if known != Some(key_block_seqno) && cache.incomplete() {
            log::warn!(
                "Node build records: the seats of key block {key_block_seqno} are not all the \
                 members of the validator sets: left_out={} unlisted={}",
                cache.left_out(),
                cache.unlisted()
            );
        }
    }

    /// Send this node's records when they are due, until the node stops.
    ///
    /// This is a task of its own: nothing waits for it, and it waits for the
    /// overlay for a bounded time only.
    pub async fn send(self: Arc<Self>, node: impl LocalNode) {
        loop {
            let due = self.due(node.validator());
            if let Some(overlay) = due.overlay {
                for record in &due.records {
                    let sending = overlay.send(&record.pair.adnl_id, &record.payload);
                    // The next round follows in any case, so a failure is not
                    // worth more than a line for whoever looks for it.
                    match tokio::time::timeout(SEND_TIMEOUT, sending).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => log::debug!("Node build record not sent: {error}"),
                        Err(_) => log::debug!("Node build record not sent in time"),
                    }
                }
            }
            tokio::time::sleep(due.wait).await;
        }
    }

    /// The records due now, with the overlay whose neighbours were counted for
    /// them: they go through that one or not at all.
    fn due(&self, validator: Option<LocalValidator>) -> Due {
        let now = self.clock.monotonic();
        let mut state = self.state.lock();
        // Nobody reports an overlay that stops receiving, so it is looked at
        // here, whether or not this node has anything to send.
        self.observe(&mut state);
        let eligibility = match &validator {
            Some(validator) => eligibility(validator, &state),
            None => Eligibility::default(),
        };
        let overlay = state.overlay.as_ref().map(|current| current.overlay.clone());
        let sender = &mut state.sender;
        sender.set_eligibility(eligibility, now);
        let records = sender.poll(now, self.clock.system(), || {
            overlay.as_ref().and_then(|overlay| overlay.neighbours())
        });
        publish_sender(sender);
        // The seats, the keys held and the keys loaded change without a word to
        // this task, so it looks at them again even if nothing is due.
        let wait = sender.next_wakeup().saturating_sub(now).min(RECHECK);
        Due { overlay, records, wait: wait.max(MIN_WAIT) }
    }

    /// Name the overlay records arrive on from now on.
    pub fn set_overlay(&self, overlay: Arc<dyn RecordOverlay>) {
        let mut state = self.state.lock();
        state.overlays_seen = state.overlays_seen.saturating_add(1);
        state.overlay = Some(CurrentOverlay { number: state.overlays_seen, overlay });
        self.observe(&mut state);
    }

    /// What is held now. The whole reading is of one moment.
    pub fn reading(&self) -> Reading {
        let mut state = self.state.lock();
        self.observe(&mut state);
        Reading::of(&state.receiver, self.clock.system(), self.clock.monotonic())
    }

    fn observe(&self, state: &mut State) {
        let receiving = state
            .overlay
            .as_ref()
            .filter(|current| current.overlay.receives())
            .map(|current| current.number);
        state.receiver.observe_reception(receiving, self.clock.monotonic());
    }

    fn publish_cache(&self, receiver: &BuildRecordReceiver) {
        let cache = receiver.cache();
        let gauge = |value: usize| u32::try_from(value).map_or(f64::MAX, f64::from);
        metrics::gauge!("rtos_node_build_record_cache_warm")
            .set(gauge(usize::from(receiver.sets_seqno().is_some())));
        metrics::gauge!("rtos_node_build_record_cache_records").set(gauge(cache.record_count()));
        metrics::gauge!("rtos_node_build_record_cache_seats").set(gauge(cache.seat_count()));
        metrics::gauge!("rtos_node_build_record_cache_left_out").set(gauge(cache.left_out()));
        metrics::gauge!("rtos_node_build_record_cache_unlisted").set(gauge(cache.unlisted()));
        metrics::gauge!("rtos_node_build_record_cache_incomplete")
            .set(gauge(usize::from(cache.incomplete())));
    }
}

struct Due {
    overlay: Option<Arc<dyn RecordOverlay>>,
    records: Vec<Outgoing>,
    wait: Duration,
}

/// The node's own seats among those it would report of others: only a seat of
/// the current or the next set, and only with its transport key loaded.
fn eligibility(validator: &LocalValidator, state: &State) -> Eligibility {
    let mut eligible = Eligibility::default();
    let mut missing = std::collections::BTreeSet::new();
    let cache = state.receiver.cache();
    for seat in &state.keyed_seats {
        match validator.transport_of(seat) {
            Some(transport) if cache.is_reported_seat(&seat.pair) => {
                if transport.registered {
                    eligible.pairs.insert(seat.pair);
                } else {
                    missing.insert(seat.pair);
                }
            }
            Some(_) | None => {}
        }
    }
    eligible.key_not_registered = missing.len().try_into().unwrap_or(u64::MAX);
    eligible
}

fn publish_sender(sender: &BuildRecordSender) {
    for result in SendResult::ALL {
        metrics::counter!(SENT_TOTAL, "result" => result.name()).absolute(sender.total(result));
    }
    let pairs = u32::try_from(sender.eligible_pairs()).map_or(f64::MAX, f64::from);
    metrics::gauge!("rtos_node_build_record_send_eligible_pairs").set(pairs);
}

impl SimpleBroadcastConsumer for NodeBuildRecords {
    fn take(&self, facts: &SimpleBroadcastFacts<'_>, data: &[u8]) -> bool {
        if !has_record_shape(data) {
            return false;
        }
        match self.deliveries.try_reserve() {
            Ok(place) => {
                if let Some(delivery) = Delivery::new(facts, data) {
                    place.send(delivery);
                }
            }
            // Full, or the node is stopping: either way the record is dropped.
            Err(_) => {
                self.counters.dropped_queue_full.fetch_add(1, Ordering::Relaxed);
                metrics::counter!(RECEIVED_TOTAL, "result" => DROPPED_QUEUE_FULL).increment(1);
            }
        }
        true
    }
}
