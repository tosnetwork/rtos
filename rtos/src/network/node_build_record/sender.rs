// SPDX-License-Identifier: GPL-3.0-only

//! When this node sends its own records, and what they say.
//!
//! The schedule is a plain value: it reads no clock, starts nothing and sends
//! nothing, so every rule of it can be tested with invented times.

use super::{BuildRecord, Commit, Id, MemberPair, CLIENT_RUST, COMMIT_SIZE, RECORD_SIZE};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

#[cfg(test)]
#[path = "tests/test_sender.rs"]
mod tests;

/// The spacing of the first rounds that send something.
pub const BURST_SPACING: Duration = Duration::from_secs(60);
/// How many rounds are sent at that spacing before the period applies.
pub const BURST_ROUNDS: u32 = 3;
/// The spacing of every later round, and of the rounds of a node that has
/// nothing to send.
pub const PERIOD: Duration = Duration::from_secs(600);
/// How soon an attempt that could not send is looked at again.
pub const RECHECK: Duration = Duration::from_secs(10);
/// How long after a pair became eligible its first record is sent. A pair
/// becomes eligible at a key block, and a peer that has not applied that key
/// block yet keeps no record of a seat it does not know.
pub const NEW_PAIR_DELAY: Duration = Duration::from_secs(10);
/// How far `issued_at` may run ahead of the clock, in seconds, to stay above
/// the last one issued. Every such second moves the record towards the edge of
/// the receivers' window.
pub const MAX_ISSUED_AHEAD: i64 = 5;

/// What a record states about this build.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalBuild {
    pub client: i32,
    /// All zero when the build does not know its commit.
    pub commit: Commit,
    pub supported_version: i32,
}

impl LocalBuild {
    /// `commit` is what the build recorded about itself. Anything but a full
    /// lowercase commit id is an unknown commit.
    pub fn new(commit: Option<&str>, supported_version: u32) -> Self {
        Self {
            client: CLIENT_RUST,
            commit: commit.and_then(parse_commit).unwrap_or_default(),
            // A version no record can carry is refused by the encoder.
            supported_version: i32::try_from(supported_version).unwrap_or(-1),
        }
    }
}

fn parse_commit(hex: &str) -> Option<Commit> {
    let lowercase = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if hex.len() != 2 * COMMIT_SIZE || !hex.bytes().all(lowercase) {
        return None;
    }
    hex::decode(hex).ok()?.try_into().ok()
}

/// What became of an attempt to send. The names label a counter.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SendResult {
    /// A record was handed to the overlay. Not a delivery: nobody confirms one.
    HandedOver,
    /// A round was due and the node had no seat to report.
    NoEligiblePair,
    /// A round was due and a seat was left out because the node has not
    /// registered its transport key. Counted per seat.
    KeyNotRegistered,
    /// The masterchain's public overlay is absent or inactive.
    OverlayNotReady,
    /// The overlay has no neighbour: a broadcast would reach nobody.
    NoNeighbour,
    /// The clock is too far behind the last `issued_at`.
    ClockBehind,
    /// `issued_at` or the supported version is outside what a record carries.
    OutOfRange,
}

impl SendResult {
    pub const ALL: [Self; 7] = [
        Self::HandedOver,
        Self::NoEligiblePair,
        Self::KeyNotRegistered,
        Self::OverlayNotReady,
        Self::NoNeighbour,
        Self::ClockBehind,
        Self::OutOfRange,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::HandedOver => "handed_over",
            Self::NoEligiblePair => "no_eligible_pair",
            Self::KeyNotRegistered => "key_not_registered",
            Self::OverlayNotReady => "overlay_not_ready",
            Self::NoNeighbour => "no_neighbour",
            Self::ClockBehind => "clock_behind",
            Self::OutOfRange => "out_of_range",
        }
    }
}

/// The seats a record is sent for now.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Eligibility {
    pub pairs: BTreeSet<MemberPair>,
    /// Seats of this node whose transport key it has not registered.
    pub key_not_registered: u64,
}

/// One record for a simple broadcast signed with the pair's transport key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Outgoing {
    pub pair: MemberPair,
    pub payload: [u8; RECORD_SIZE],
}

/// The schedule of one node's records.
///
/// A round sends one record for every eligible pair. The first round is due
/// when every pair that waits has waited `NEW_PAIR_DELAY`; the first
/// `BURST_ROUNDS` rounds that send follow each other at `BURST_SPACING` and the
/// later ones at `PERIOD`. A pair that becomes eligible later gets one record
/// of its own `NEW_PAIR_DELAY` after it did, or earlier with a round. An attempt
/// that cannot send stays due and is looked at again after `RECHECK`.
///
/// All records of one attempt carry the same `issued_at`: the clock's second,
/// or one more than the attempt before, whichever is greater, so every record
/// of a pair is newer than its last for the life of the process.
///
/// `now` is a clock that does not go back, `system_now` is Unix time.
pub struct BuildRecordSender {
    network: Id,
    build: LocalBuild,
    eligible: BTreeSet<MemberPair>,
    key_not_registered: u64,
    /// Pairs that became eligible and were not sent since, with the time their
    /// first record is due.
    pending: BTreeMap<MemberPair, Duration>,
    round_due_at: Duration,
    hold_until: Duration,
    rounds_sent: u32,
    last_issued_at: Option<i64>,
    results: BTreeMap<SendResult, u64>,
}

impl BuildRecordSender {
    pub fn new(network: Id, build: LocalBuild, now: Duration) -> Self {
        Self {
            network,
            build,
            eligible: BTreeSet::new(),
            key_not_registered: 0,
            pending: BTreeMap::new(),
            round_due_at: now.saturating_add(PERIOD),
            hold_until: Duration::ZERO,
            rounds_sent: 0,
            last_issued_at: None,
            results: BTreeMap::new(),
        }
    }

    /// The pairs eligible now, to be given again whenever they may have changed.
    pub fn set_eligibility(&mut self, eligibility: Eligibility, now: Duration) {
        let Eligibility { pairs, key_not_registered } = eligibility;
        // Only a pair that was not eligible a moment ago is new. One that moves
        // from the next set to the current one is not sent again for that.
        for pair in pairs.difference(&self.eligible) {
            self.pending.insert(*pair, now.saturating_add(NEW_PAIR_DELAY));
        }
        self.pending.retain(|pair, _| pairs.contains(pair));
        self.eligible = pairs;
        self.key_not_registered = key_not_registered;
        // Until a round has sent something, the first one does not wait for the
        // period, nor does it send a pair before that pair's own time.
        if self.rounds_sent == 0 {
            if let Some(latest) = self.pending.values().max() {
                self.round_due_at = *latest;
            }
        }
    }

    /// Send what is due. `neighbours` is asked only when there is something to
    /// send; `None` means that the overlay cannot be used now. The caller hands
    /// every returned record to that same overlay.
    pub fn poll(
        &mut self,
        now: Duration,
        system_now: i64,
        neighbours: impl FnOnce() -> Option<u32>,
    ) -> Vec<Outgoing> {
        let round = now >= self.round_due_at;
        let pairs: Vec<MemberPair> = if now < self.hold_until {
            return Vec::new();
        } else if round {
            self.eligible.iter().copied().collect()
        } else {
            self.pending.iter().filter(|(_, due)| now >= **due).map(|(pair, _)| *pair).collect()
        };
        if pairs.is_empty() {
            if round {
                self.count(SendResult::NoEligiblePair, 1);
                self.count(SendResult::KeyNotRegistered, self.key_not_registered);
                self.round_due_at = now.saturating_add(PERIOD);
            }
            return Vec::new();
        }
        let prepared = match neighbours() {
            None => Err(SendResult::OverlayNotReady),
            Some(0) => Err(SendResult::NoNeighbour),
            Some(_) => self.next_issued_at(system_now).and_then(|issued_at| {
                let outgoing = self.records(&pairs, issued_at).map_err(|_| SendResult::OutOfRange);
                outgoing.map(|outgoing| (issued_at, outgoing))
            }),
        };
        let (issued_at, outgoing) = match prepared {
            Ok(prepared) => prepared,
            Err(refused) => {
                self.count(refused, 1);
                self.hold_until = now.saturating_add(RECHECK);
                return Vec::new();
            }
        };
        self.last_issued_at = Some(i64::from(issued_at));
        self.count(SendResult::HandedOver, outgoing.len().try_into().unwrap_or(u64::MAX));
        for pair in &pairs {
            self.pending.remove(pair);
        }
        if round {
            self.count(SendResult::KeyNotRegistered, self.key_not_registered);
            self.rounds_sent = self.rounds_sent.saturating_add(1).min(BURST_ROUNDS);
            let spacing = if self.rounds_sent < BURST_ROUNDS { BURST_SPACING } else { PERIOD };
            self.round_due_at = now.saturating_add(spacing);
        }
        outgoing
    }

    /// Strictly above every value issued before, whatever the clock did.
    fn next_issued_at(&self, system_now: i64) -> std::result::Result<i32, SendResult> {
        let issued_at = match self.last_issued_at {
            Some(last) if last >= system_now => {
                let next = last.saturating_add(1);
                if next.saturating_sub(MAX_ISSUED_AHEAD) > system_now {
                    return Err(SendResult::ClockBehind);
                }
                next
            }
            Some(_) | None => system_now,
        };
        i32::try_from(issued_at).ok().filter(|value| *value >= 1).ok_or(SendResult::OutOfRange)
    }

    fn records(&self, pairs: &[MemberPair], issued_at: i32) -> rtos_block::Result<Vec<Outgoing>> {
        pairs
            .iter()
            .map(|pair| {
                let record = BuildRecord {
                    network: self.network,
                    validator_id: pair.validator_id,
                    issued_at,
                    client: self.build.client,
                    commit: self.build.commit,
                    supported_version: self.build.supported_version,
                };
                Ok(Outgoing { pair: *pair, payload: record.encode()? })
            })
            .collect()
    }

    fn count(&mut self, result: SendResult, by: u64) {
        let counter = self.results.entry(result).or_default();
        *counter = counter.saturating_add(by);
    }

    /// The next moment anything is due; it may have passed already.
    pub fn next_wakeup(&self) -> Duration {
        self.pending.values().copied().fold(self.round_due_at, Duration::min).max(self.hold_until)
    }

    pub fn total(&self, result: SendResult) -> u64 {
        self.results.get(&result).copied().unwrap_or(0)
    }

    pub fn eligible_pairs(&self) -> usize {
        self.eligible.len()
    }
}
