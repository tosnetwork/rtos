// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Stakes that were sent and that the elector does not show yet.
//!
//! Between the send and its processing neither the elector nor a validator set
//! knows of the stake, so the chain alone would call the binding idle. The
//! records outlive a restart of the elections task, because disabling a binding
//! restarts it.

use common::app_config::{BindingStatus, NodeBinding};
use contracts::ElectionsInfo;
use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard, PoisonError},
};

/// Added to the end of a record, so that a chain read just before that end is
/// not taken for one after it.
const READ_LAG: u64 = 60;

/// The election a stake was sent to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SentStake {
    election_id: u64,
    elect_close: u64,
    /// The time after which a stake that never showed up counts as lost.
    lost_after: u64,
}

impl SentStake {
    /// The elector accepts a stake as long as the election is not finished,
    /// also after `elect_close` when the election is postponed. A message that
    /// was lost must not hold the binding for as long as that, so it is given up
    /// at the planned start of the term, and in a postponed election after the
    /// time the network plans between the close of an election and that start.
    fn new(elections: &ElectionsInfo, now: u64) -> Self {
        let settling = elections.election_id.saturating_sub(elections.elect_close);
        Self {
            election_id: elections.election_id,
            elect_close: elections.elect_close,
            lost_after: elections
                .election_id
                .max(now.saturating_add(settling))
                .saturating_add(READ_LAG),
        }
    }

    /// Whether the elector state `elections` shows that a stake which is not in
    /// it can no longer be accepted.
    fn is_over(&self, elections: &ElectionsInfo, now: u64) -> bool {
        match elections.election_id {
            // No election. Before the close this is an answer from before the
            // election was opened.
            0 => now >= self.elect_close,
            id if id == self.election_id => elections.finished,
            id => id > self.election_id,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Record {
    Sent(SentStake),
    /// The service started with a binding that was not idle, so it may have sent
    /// a stake before it stopped. The first look at the elector settles this.
    Unknown,
}

/// The stakes in flight, by node name.
#[derive(Debug, Default)]
pub struct StakesInFlight {
    records: Mutex<HashMap<String, Record>>,
}

impl StakesInFlight {
    /// The records at the start of the service, from the saved statuses.
    pub fn from_saved(bindings: &HashMap<String, NodeBinding>) -> Self {
        let records = bindings
            .iter()
            .filter(|(_, binding)| binding.status != BindingStatus::Idle)
            .map(|(node, _)| (node.clone(), Record::Unknown))
            .collect();
        Self { records: Mutex::new(records) }
    }

    /// Every update is a single map operation, so the map is whole even after
    /// a panic of another holder.
    fn records(&self) -> MutexGuard<'_, HashMap<String, Record>> {
        self.records.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a stake that is about to be sent to the election `elections`.
    pub(crate) fn sent(&self, node: &str, elections: &ElectionsInfo, now: u64) {
        let record = Record::Sent(SentStake::new(elections, now));
        self.records().insert(node.to_string(), record);
    }

    /// Updates the record of `node` from the elector state `elections`, which
    /// holds a stake of the node when `submitted`.
    pub(crate) fn observe(&self, node: &str, elections: &ElectionsInfo, submitted: bool, now: u64) {
        let mut records = self.records();
        let Some(record) = records.get(node).copied() else { return };
        let is_open = elections.election_id != 0 && !elections.finished;
        let next = match record {
            _ if submitted => None,
            Record::Unknown => is_open.then(|| SentStake::new(elections, now)),
            Record::Sent(sent) => {
                (now <= sent.lost_after && !sent.is_over(elections, now)).then_some(sent)
            }
        };
        match next {
            Some(sent) => {
                records.insert(node.to_string(), Record::Sent(sent));
            }
            None => {
                records.remove(node);
            }
        }
    }

    /// Whether a stake of `node` may still reach the elector.
    pub(crate) fn is_pending(&self, node: &str, now: u64) -> bool {
        match self.records().get(node) {
            None => false,
            Some(Record::Unknown) => true,
            Some(Record::Sent(sent)) => now <= sent.lost_after,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLOSE: u64 = 1_000;
    const START: u64 = 1_300;

    fn election(election_id: u64, finished: bool) -> ElectionsInfo {
        let elect_close = election_id.saturating_sub(START - CLOSE);
        ElectionsInfo { election_id, elect_close, finished, ..Default::default() }
    }

    fn sent_at(now: u64) -> StakesInFlight {
        let stakes = StakesInFlight::default();
        stakes.sent("n", &election(START, false), now);
        stakes
    }

    #[test]
    fn a_stake_is_pending_until_the_elector_settles_it() {
        // (elector state, submitted, time of the look, still pending)
        for (elections, submitted, now, pending) in [
            (election(START, false), false, 501, true),
            (election(START, false), true, 501, false),
            // Postponed: past the close the elector still accepts it.
            (election(START, false), false, CLOSE + 1, true),
            (election(START, true), false, CLOSE + 1, false),
            // An old answer from before the opening, and one after the end.
            (election(0, false), false, CLOSE - 1, true),
            (election(0, false), false, CLOSE, false),
            (election(START - 500, true), false, 501, true),
            (election(START + 500, false), false, START + 1, false),
        ] {
            let stakes = sent_at(500);
            stakes.observe("n", &elections, submitted, now);
            assert_eq!(stakes.is_pending("n", now), pending, "{} {now}", elections.election_id);
            assert!(!stakes.is_pending("other", now));
        }
    }

    #[test]
    fn a_lost_stake_is_given_up_after_the_planned_start() {
        for (sent, last) in [(500, START + READ_LAG), (5_000, 5_000 + 300 + READ_LAG)] {
            let stakes = sent_at(sent);
            stakes.observe("n", &election(START, false), false, last);
            assert!(stakes.is_pending("n", last), "sent at {sent}");
            // Without a running elections task the time alone ends it.
            assert!(!stakes.is_pending("n", last + 1), "sent at {sent}");
            stakes.observe("n", &election(START, false), false, last + 1);
            assert!(stakes.records().is_empty());
        }
        let stakes = StakesInFlight::default();
        stakes.sent("n", &election(u64::MAX, false), u64::MAX);
        assert!(stakes.is_pending("n", u64::MAX));
    }

    #[test]
    fn a_service_start_with_a_busy_binding_waits_for_the_elector() {
        let binding =
            |status| NodeBinding { wallet: "w".to_string(), pool: None, enable: false, status };
        let bindings = HashMap::from([
            ("idle".to_string(), binding(BindingStatus::Idle)),
            ("n".to_string(), binding(BindingStatus::Participating)),
        ]);
        for (elections, submitted, pending) in [
            (election(START, false), false, true),
            (election(START, false), true, false),
            (election(START, true), false, false),
            (election(0, false), false, false),
        ] {
            let stakes = StakesInFlight::from_saved(&bindings);
            assert!(stakes.is_pending("n", 500) && !stakes.is_pending("idle", 500));
            stakes.observe("n", &elections, submitted, 500);
            assert_eq!(stakes.is_pending("n", 500), pending);
            assert!(!stakes.is_pending("n", START + READ_LAG + 1));
        }
    }
}
