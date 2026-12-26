// SPDX-License-Identifier: GPL-3.0-only

//! The node build record: what a validator says about its own build.
//!
//! A record is broadcast by a validator and shown to people. It is a claim, not
//! a proof, and nothing in consensus, validation, collation or synchronisation
//! may read it, wait for it or change because of it.
//!
//! This module holds the 112-byte encoding, the acceptance rules as a function
//! of their arguments, and the bounded cache of the latest record per seat.

use rtos_block::{fail, Result, PQ_LAUNCH_MAX_TOTAL_VALIDATORS};
use std::collections::{BTreeMap, BTreeSet};

pub mod members;
pub mod reading;
pub mod receiver;
pub mod sender;
pub mod service;

#[cfg(test)]
#[path = "tests/test_record.rs"]
mod tests;

/// Identity bytes as they stand on the wire: a file hash, a validator id or a
/// transport key's short id.
pub type Id = [u8; 32];
/// The commit id of a build; all zero when the build does not know it.
pub type Commit = [u8; COMMIT_SIZE];

/// `nodeinfo.buildRecord` in the TL schema; a test holds the two together.
pub const CONSTRUCTOR: u32 = 0xe108_6f93;
pub const RECORD_SIZE: usize = 112;
pub const COMMIT_SIZE: usize = 20;
/// The `client` number of this implementation. The reference node is 1.
pub const CLIENT_RUST: i32 = 2;

const NETWORK_OFFSET: usize = 4;
const VALIDATOR_ID_OFFSET: usize = 36;
const ISSUED_AT_OFFSET: usize = 68;
const CLIENT_OFFSET: usize = 72;
const COMMIT_OFFSET: usize = 76;
const COMMIT_PADDING_OFFSET: usize = 96;
const SUPPORTED_VERSION_OFFSET: usize = 108;

/// The length of the only signature an accepted broadcast can carry.
const SIGNATURE_SIZE: usize = 64;
/// How far the clocks of a sender and a receiver may differ, in seconds.
pub const MAX_CLOCK_DIFFERENCE: i64 = 60;
/// A record counts as fresh for this long after it was issued, in seconds.
pub const FRESH_SECONDS: i64 = 1800;
/// One seat for every member the previous, current and next sets can have.
pub const CACHE_CAPACITY: usize = 3 * PQ_LAUNCH_MAX_TOTAL_VALIDATORS as usize;

/// The outcome for one payload: accepted, or the first rule it breaks. The
/// variants stand in the order the rules are applied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Accept,
    NotSimpleBroadcast,
    SourceKeyNotEd25519,
    BadSignatureLength,
    NonzeroFlags,
    BadLength,
    BadConstructor,
    UnknownMemberPair,
    WrongNetwork,
    NonzeroCommitPadding,
    IssuedAtOutOfRange,
    SupportedVersionOutOfRange,
    IssuedAtTooOld,
    IssuedAtTooNew,
    NotNewer,
}

impl Verdict {
    /// The name used in metrics and in the shared vectors.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::NotSimpleBroadcast => "not_simple_broadcast",
            Self::SourceKeyNotEd25519 => "source_key_not_ed25519",
            Self::BadSignatureLength => "bad_signature_length",
            Self::NonzeroFlags => "nonzero_flags",
            Self::BadLength => "bad_length",
            Self::BadConstructor => "bad_constructor",
            Self::UnknownMemberPair => "unknown_member_pair",
            Self::WrongNetwork => "wrong_network",
            Self::NonzeroCommitPadding => "nonzero_commit_padding",
            Self::IssuedAtOutOfRange => "issued_at_out_of_range",
            Self::SupportedVersionOutOfRange => "supported_version_out_of_range",
            Self::IssuedAtTooOld => "issued_at_too_old",
            Self::IssuedAtTooNew => "issued_at_too_new",
            Self::NotNewer => "not_newer",
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BuildRecord {
    pub network: Id,
    pub validator_id: Id,
    pub issued_at: i32,
    pub client: i32,
    pub commit: Commit,
    pub supported_version: i32,
}

impl BuildRecord {
    /// The single encoding of the record. Values that every receiver would
    /// refuse are not encoded.
    pub fn encode(&self) -> Result<[u8; RECORD_SIZE]> {
        if self.issued_at < 1 {
            fail!("build record: issued_at is outside 1..2^31-1");
        }
        if self.supported_version < 0 {
            fail!("build record: supported_version is outside 0..2^31-1");
        }
        // The 12 bytes after the commit id stay zero.
        let mut out = [0u8; RECORD_SIZE];
        put(&mut out, 0, &CONSTRUCTOR.to_le_bytes());
        put(&mut out, NETWORK_OFFSET, &self.network);
        put(&mut out, VALIDATOR_ID_OFFSET, &self.validator_id);
        put(&mut out, ISSUED_AT_OFFSET, &self.issued_at.to_le_bytes());
        put(&mut out, CLIENT_OFFSET, &self.client.to_le_bytes());
        put(&mut out, COMMIT_OFFSET, &self.commit);
        put(&mut out, SUPPORTED_VERSION_OFFSET, &self.supported_version.to_le_bytes());
        Ok(out)
    }

    /// The checks that need nothing but the bytes: rules 2 and 5.
    pub fn decode(payload: &[u8]) -> std::result::Result<Self, Verdict> {
        let payload = shaped(payload)?;
        check_ranges(payload)?;
        Ok(Self::read(payload))
    }

    fn read(payload: &[u8; RECORD_SIZE]) -> Self {
        Self {
            network: take(payload, NETWORK_OFFSET),
            validator_id: take(payload, VALIDATOR_ID_OFFSET),
            issued_at: read_int(payload, ISSUED_AT_OFFSET),
            client: read_int(payload, CLIENT_OFFSET),
            commit: take(payload, COMMIT_OFFSET),
            supported_version: read_int(payload, SUPPORTED_VERSION_OFFSET),
        }
    }
}

fn put<const N: usize>(out: &mut [u8; RECORD_SIZE], offset: usize, value: &[u8; N]) {
    for (to, from) in out.iter_mut().skip(offset).zip(value) {
        *to = *from;
    }
}

/// `N` bytes at a fixed offset of a payload whose length is part of its type.
fn take<const N: usize>(payload: &[u8; RECORD_SIZE], offset: usize) -> [u8; N] {
    let mut value = [0u8; N];
    for (to, from) in value.iter_mut().zip(payload.iter().skip(offset)) {
        *to = *from;
    }
    value
}

fn read_int(payload: &[u8; RECORD_SIZE], offset: usize) -> i32 {
    i32::from_le_bytes(take(payload, offset))
}

/// Rule 2: the exact length and constructor.
fn shaped(payload: &[u8]) -> std::result::Result<&[u8; RECORD_SIZE], Verdict> {
    let payload: &[u8; RECORD_SIZE] = payload.try_into().map_err(|_| Verdict::BadLength)?;
    if take(payload, 0) != CONSTRUCTOR.to_le_bytes() {
        return Err(Verdict::BadConstructor);
    }
    Ok(payload)
}

/// Rule 5, for a payload that passed rule 2.
fn check_ranges(payload: &[u8; RECORD_SIZE]) -> std::result::Result<(), Verdict> {
    let padding = &payload[COMMIT_PADDING_OFFSET..SUPPORTED_VERSION_OFFSET];
    if padding.iter().any(|byte| *byte != 0) {
        return Err(Verdict::NonzeroCommitPadding);
    }
    if read_int(payload, ISSUED_AT_OFFSET) < 1 {
        return Err(Verdict::IssuedAtOutOfRange);
    }
    if read_int(payload, SUPPORTED_VERSION_OFFSET) < 0 {
        return Err(Verdict::SupportedVersionOutOfRange);
    }
    Ok(())
}

/// Whether the bytes are meant as a build record. Everything else about them
/// is still to be checked.
pub fn has_record_shape(payload: &[u8]) -> bool {
    shaped(payload).is_ok()
}

/// How a payload reached this node, as rule 1 reads it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntryFacts {
    pub simple_broadcast: bool,
    pub source_key_ed25519: bool,
    pub signature_length: usize,
    pub flags: i32,
}

/// A seat: a stable validator id together with the transport key it sends with.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct MemberPair {
    pub validator_id: Id,
    pub adnl_id: Id,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Member {
    pub pair: MemberPair,
    pub weight: u64,
}

/// What a receiver knows when it decides about a payload.
#[derive(Clone, Copy, Debug)]
pub struct LocalView<'a> {
    pub zero_state_file_hash: &'a Id,
    pub now: i64,
    pub previous: &'a [Member],
    pub current: &'a [Member],
    pub next: &'a [Member],
}

/// The acceptance rules, in order; the first one broken is the answer.
///
/// `sender_adnl_id` is the short id of the key whose signature the overlay has
/// verified. `stored_issued_at` belongs to the record already held for the pair
/// of the payload's validator id and that sender.
pub fn check_build_record(
    entry: &EntryFacts,
    sender_adnl_id: &Id,
    payload: &[u8],
    view: &LocalView<'_>,
    stored_issued_at: Option<i32>,
) -> std::result::Result<BuildRecord, Verdict> {
    // Rule 1: one delivery path with one kind of signature.
    if !entry.simple_broadcast {
        return Err(Verdict::NotSimpleBroadcast);
    }
    if !entry.source_key_ed25519 {
        return Err(Verdict::SourceKeyNotEd25519);
    }
    if entry.signature_length != SIGNATURE_SIZE {
        return Err(Verdict::BadSignatureLength);
    }
    if entry.flags != 0 {
        return Err(Verdict::NonzeroFlags);
    }

    // Rule 2.
    let payload = shaped(payload)?;

    // Rule 3: both halves have to belong to the same member of the same set. A
    // validator id of one member and a transport key of another is no seat.
    let pair =
        MemberPair { validator_id: take(payload, VALIDATOR_ID_OFFSET), adnl_id: *sender_adnl_id };
    let listed = |members: &[Member]| members.iter().any(|member| member.pair == pair);
    if !listed(view.previous) && !listed(view.current) && !listed(view.next) {
        return Err(Verdict::UnknownMemberPair);
    }

    // Rule 4.
    let network: Id = take(payload, NETWORK_OFFSET);
    if &network != view.zero_state_file_hash {
        return Err(Verdict::WrongNetwork);
    }

    // Rule 5.
    check_ranges(payload)?;

    // Rule 6: issued_at is a 32-bit value, so neither bound can leave i64.
    let issued_at = i64::from(read_int(payload, ISSUED_AT_OFFSET));
    if view.now > issued_at.saturating_add(MAX_CLOCK_DIFFERENCE) {
        return Err(Verdict::IssuedAtTooOld);
    }
    if view.now < issued_at.saturating_sub(MAX_CLOCK_DIFFERENCE) {
        return Err(Verdict::IssuedAtTooNew);
    }

    // Rule 7: this also refuses a replay of the record already held.
    if stored_issued_at.is_some_and(|stored| issued_at <= i64::from(stored)) {
        return Err(Verdict::NotNewer);
    }

    Ok(BuildRecord::read(payload))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredRecord {
    pub record: BuildRecord,
    /// This node's clock when the record was accepted.
    pub received_at: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SeatState {
    Fresh,
    Stale,
    /// No record is held for the seat.
    Missing,
}

impl SeatState {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Missing => "none",
        }
    }
}

/// Freshness counts from the time of issue, not of receipt.
pub fn record_state(issued_at: i32, now: i64) -> SeatState {
    if now <= i64::from(issued_at).saturating_add(FRESH_SECONDS) {
        SeatState::Fresh
    } else {
        SeatState::Stale
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Seat {
    pub member: Member,
    pub record: Option<StoredRecord>,
}

impl Seat {
    pub fn state(&self, now: i64) -> SeatState {
        self.record
            .as_ref()
            .map_or(SeatState::Missing, |stored| record_state(stored.record.issued_at, now))
    }
}

/// The members of the validator sets of one key block.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MemberSets {
    pub previous: Vec<Member>,
    pub current: Vec<Member>,
    /// `None` while the next set is not decided, which is not an empty set.
    pub next: Option<Vec<Member>>,
    /// Descriptors that name no seat and are therefore in none of the lists.
    pub unlisted: usize,
}

/// The latest accepted record of every seat, for at most `CACHE_CAPACITY` seats.
pub struct BuildRecordCache {
    zero_state_file_hash: Id,
    previous: Vec<Member>,
    current: Vec<Member>,
    next: Option<Vec<Member>>,
    seat_count: usize,
    left_out: usize,
    unlisted: usize,
    records: BTreeMap<MemberPair, StoredRecord>,
}

impl BuildRecordCache {
    pub fn new(zero_state_file_hash: Id) -> Self {
        Self {
            zero_state_file_hash,
            previous: Vec::new(),
            current: Vec::new(),
            next: None,
            seat_count: 0,
            left_out: 0,
            unlisted: 0,
            records: BTreeMap::new(),
        }
    }

    /// Replace the seats. A record is kept while its pair stays listed in any
    /// set, and dropped with the last set that lists it.
    pub fn set_members(&mut self, sets: MemberSets) {
        let mut admitted = BTreeSet::new();
        let mut refused = BTreeSet::new();
        // The sets a reader is shown are served first when there is not enough
        // room for all three. A pair already admitted takes no further room.
        let mut admit = |members: Vec<Member>| {
            let mut in_this_set = BTreeSet::new();
            let mut kept = Vec::new();
            for member in members {
                if !in_this_set.insert(member.pair) {
                    continue;
                }
                if !admitted.contains(&member.pair) {
                    if admitted.len() >= CACHE_CAPACITY {
                        refused.insert(member.pair);
                        continue;
                    }
                    admitted.insert(member.pair);
                }
                kept.push(member);
            }
            kept
        };
        self.current = admit(sets.current);
        self.next = sets.next.map(&mut admit);
        self.previous = admit(sets.previous);
        self.seat_count = admitted.len();
        self.left_out = refused.len();
        self.unlisted = sets.unlisted;
        self.records.retain(|pair, _| admitted.contains(pair));
    }

    /// Apply the acceptance rules and keep the record if it passes. The clock
    /// also becomes the time of receipt.
    pub fn offer(
        &mut self,
        entry: &EntryFacts,
        sender_adnl_id: &Id,
        payload: &[u8],
        now: i64,
    ) -> Verdict {
        // The record held is looked up under the pair the payload claims. A
        // payload of another length names no pair and fails rule 1 or 2.
        let stored = <&[u8; RECORD_SIZE]>::try_from(payload).ok().and_then(|payload| {
            let validator_id = take(payload, VALIDATOR_ID_OFFSET);
            self.records.get(&MemberPair { validator_id, adnl_id: *sender_adnl_id })
        });
        let view = LocalView {
            zero_state_file_hash: &self.zero_state_file_hash,
            now,
            previous: &self.previous,
            current: &self.current,
            next: self.next.as_deref().unwrap_or(&[]),
        };
        let stored = stored.map(|stored| stored.record.issued_at);
        match check_build_record(entry, sender_adnl_id, payload, &view, stored) {
            Ok(record) => {
                // Rule 3 held against the admitted seats, so this cannot add a
                // key outside at most `CACHE_CAPACITY` of them.
                let pair =
                    MemberPair { validator_id: record.validator_id, adnl_id: *sender_adnl_id };
                self.records.insert(pair, StoredRecord { record, received_at: now });
                Verdict::Accept
            }
            Err(verdict) => verdict,
        }
    }

    pub fn zero_state_file_hash(&self) -> &Id {
        &self.zero_state_file_hash
    }

    pub fn current(&self) -> Vec<Seat> {
        self.seats(&self.current)
    }

    /// `None` while the next set is not decided.
    pub fn next(&self) -> Option<Vec<Seat>> {
        self.next.as_deref().map(|members| self.seats(members))
    }

    fn seats(&self, members: &[Member]) -> Vec<Seat> {
        members
            .iter()
            .map(|member| Seat { member: *member, record: self.records.get(&member.pair).cloned() })
            .collect()
    }

    /// Whether the pair has a seat in the current or the next set.
    pub fn is_reported_seat(&self, pair: &MemberPair) -> bool {
        self.current.iter().chain(self.next.iter().flatten()).any(|member| &member.pair == pair)
    }

    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    pub fn seat_count(&self) -> usize {
        self.seat_count
    }

    pub fn left_out(&self) -> usize {
        self.left_out
    }

    pub fn unlisted(&self) -> usize {
        self.unlisted
    }

    /// Whether the seats are fewer than the sets have members.
    pub fn incomplete(&self) -> bool {
        self.left_out != 0 || self.unlisted != 0
    }
}

/// A number of seats and the sum of their weights.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Tally {
    pub seats: u32,
    pub weight: u64,
}

impl Tally {
    fn add(&mut self, weight: u64) -> Result<()> {
        let (Some(seats), Some(weight)) =
            (self.seats.checked_add(1), self.weight.checked_add(weight))
        else {
            fail!("build record summary: a seat count or a weight sum does not fit");
        };
        *self = Self { seats, weight };
        Ok(())
    }
}

/// The seats of one set by what they report. Only a fresh record is counted
/// under a version and a build.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Summary {
    pub total: Tally,
    pub missing: Tally,
    pub stale: Tally,
    pub by_supported_version: BTreeMap<i32, Tally>,
    pub by_build: BTreeMap<(i32, Commit), Tally>,
}

/// Summarise the seats of one set; an error if a sum does not fit its type.
pub fn summarize(seats: &[Seat], now: i64) -> Result<Summary> {
    let mut summary = Summary::default();
    for seat in seats {
        let weight = seat.member.weight;
        summary.total.add(weight)?;
        match seat.record.as_ref().map(|stored| &stored.record) {
            None => summary.missing.add(weight)?,
            Some(record) if record_state(record.issued_at, now) == SeatState::Stale => {
                summary.stale.add(weight)?
            }
            Some(record) => {
                summary
                    .by_supported_version
                    .entry(record.supported_version)
                    .or_default()
                    .add(weight)?;
                summary.by_build.entry((record.client, record.commit)).or_default().add(weight)?;
            }
        }
    }
    Ok(summary)
}
