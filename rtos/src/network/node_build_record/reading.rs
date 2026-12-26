// SPDX-License-Identifier: GPL-3.0-only

//! What the cache holds at one moment, and its form as a lite-server answer.
//!
//! It is one node's own view: no block proves anything in it, and the records
//! in it are claims of their senders.

use super::{
    receiver::BuildRecordReceiver, BuildRecord, Id, Member, MemberPair, Seat, StoredRecord,
    CACHE_CAPACITY, COMMIT_SIZE, MAX_CLOCK_DIFFERENCE,
};
use rtos_api::ton::lite_server::{
    nodebuildrecord::NodeBuildRecord, nodebuildrecords::NodeBuildRecords,
    nodebuildseat::NodeBuildSeat,
};
use rtos_block::{fail, Result};
use std::time::Duration;

#[cfg(test)]
#[path = "tests/test_reading.rs"]
mod tests;

/// Mode bits of `liteServer.nodeBuildRecords` and of `liteServer.nodeBuildSeat`.
const MODE_SETS_LOADED: i32 = 1;
const MODE_NEXT: i32 = 2;
const SEAT_MODE_RECORD: i32 = 1;

/// Why a reading cannot be given now although this node serves the query.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct NotReady(pub &'static str);

/// The seats of the validator sets of one key block.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadedSets {
    pub key_block_seqno: u32,
    pub left_out: u32,
    pub unlisted: u32,
    pub current: Vec<Seat>,
    /// `None` while the next set is not decided.
    pub next: Option<Vec<Seat>>,
}

impl LoadedSets {
    /// Whether the seats are fewer than the members of the sets.
    pub fn incomplete(&self) -> bool {
        self.left_out != 0 || self.unlisted != 0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reading {
    pub zero_state_file_hash: Id,
    /// The clock every seat is fresh or stale by.
    pub now: i64,
    /// Whether this node received long enough for a missing record to mean
    /// that its seat has not reported.
    pub warm: bool,
    /// `None` until the node has applied a first configuration.
    pub sets: Option<LoadedSets>,
}

/// A count as the wire's signed integer; one that did not fit would be written
/// as the limit rather than as a negative number.
fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX).min(i32::MAX as u32)
}

impl Reading {
    pub fn of(receiver: &BuildRecordReceiver, now: i64, monotonic_now: Duration) -> Self {
        let cache = receiver.cache();
        Self {
            zero_state_file_hash: *cache.zero_state_file_hash(),
            now,
            warm: receiver.is_warm(monotonic_now),
            sets: receiver.sets_seqno().map(|key_block_seqno| LoadedSets {
                key_block_seqno,
                left_out: count(cache.left_out()),
                unlisted: count(cache.unlisted()),
                current: cache.current(),
                next: cache.next(),
            }),
        }
    }

    pub fn to_answer(&self) -> Result<NodeBuildRecords> {
        let mut answer = NodeBuildRecords {
            zero_state_file_hash: self.zero_state_file_hash.into(),
            now: self.now,
            cache_warm: self.warm.into(),
            ..Default::default()
        };
        if let Some(sets) = &self.sets {
            answer.mode = MODE_SETS_LOADED;
            answer.sets_seqno = Some(sets.key_block_seqno.try_into()?);
            answer.left_out = sets.left_out.try_into()?;
            answer.unlisted = sets.unlisted.try_into()?;
            answer.current = sets.current.iter().map(seat_to_answer).collect();
            if let Some(next) = &sets.next {
                answer.mode |= MODE_NEXT;
                answer.next = Some(next.iter().map(seat_to_answer).collect());
            }
        }
        Ok(answer)
    }

    /// Read an answer. One that no node can give is refused whole: nothing of
    /// it is shown.
    pub fn from_answer(answer: &NodeBuildRecords) -> Result<Self> {
        if answer.mode & !(MODE_SETS_LOADED | MODE_NEXT) != 0 {
            fail!("an unknown mode bit");
        }
        if answer.left_out < 0 || answer.unlisted < 0 {
            fail!("a negative count");
        }
        let warm = bool::from(answer.cache_warm.clone());
        let mut reading = Self {
            zero_state_file_hash: *answer.zero_state_file_hash.as_array(),
            now: answer.now,
            warm,
            sets: None,
        };
        let Some(seqno) = answer.sets_seqno.filter(|_| answer.mode & MODE_SETS_LOADED != 0) else {
            // Without a set there is no seat, nothing left out and no next set,
            // and the node cannot have received for any time.
            if answer.mode != 0
                || warm
                || !answer.current.is_empty()
                || answer.left_out != 0
                || answer.unlisted != 0
            {
                fail!("sets are stated without being loaded");
            }
            return Ok(reading);
        };
        let Ok(key_block_seqno) = u32::try_from(seqno) else {
            fail!("a negative key block seqno");
        };
        let seats = |list: &[NodeBuildSeat]| seats_from_answer(list, &reading.zero_state_file_hash);
        let next = match (&answer.next, answer.mode & MODE_NEXT != 0) {
            (Some(next), true) => Some(seats(next)?),
            (None, false) => None,
            (Some(_), false) | (None, true) => fail!("the next set does not match the mode"),
        };
        reading.sets = Some(LoadedSets {
            key_block_seqno,
            left_out: answer.left_out.try_into()?,
            unlisted: answer.unlisted.try_into()?,
            current: seats(&answer.current)?,
            next,
        });
        Ok(reading)
    }
}

fn seat_to_answer(seat: &Seat) -> NodeBuildSeat {
    let record = seat.record.as_ref().map(|stored| {
        let mut commit = [0u8; 32];
        for (to, from) in commit.iter_mut().zip(stored.record.commit) {
            *to = from;
        }
        NodeBuildRecord {
            client: stored.record.client,
            commit: commit.into(),
            supported_version: stored.record.supported_version,
            issued_at: stored.record.issued_at,
            received_at: stored.received_at,
        }
    });
    NodeBuildSeat {
        mode: if record.is_some() { SEAT_MODE_RECORD } else { 0 },
        validator_id: seat.member.pair.validator_id.into(),
        // The weight is unsigned; the wire has one 64-bit integer type.
        weight: i64::from_le_bytes(seat.member.weight.to_le_bytes()),
        record,
    }
}

fn seats_from_answer(list: &[NodeBuildSeat], network: &Id) -> Result<Vec<Seat>> {
    if list.len() > CACHE_CAPACITY {
        fail!("a set lists more seats than the cache holds");
    }
    list.iter().map(|entry| seat_from_answer(entry, network)).collect()
}

fn seat_from_answer(entry: &NodeBuildSeat, network: &Id) -> Result<Seat> {
    if entry.mode & !SEAT_MODE_RECORD != 0 {
        fail!("a seat has an unknown mode bit");
    }
    if entry.record.is_some() != (entry.mode & SEAT_MODE_RECORD != 0) {
        fail!("a seat's record does not match its mode");
    }
    let validator_id = *entry.validator_id.as_array();
    let record = match &entry.record {
        None => None,
        Some(from) => {
            let (commit, padding) = from.commit.as_slice().split_at(COMMIT_SIZE);
            if padding.iter().any(|byte| *byte != 0) {
                fail!("a commit has nonzero padding");
            }
            if from.issued_at < 1 {
                fail!("a record's issued_at is out of range");
            }
            if from.supported_version < 0 {
                fail!("a record's supported_version is out of range");
            }
            // A record is stored only when its time of issue is within the
            // allowed difference of the receiver's clock.
            let issued_at = i64::from(from.issued_at);
            let allowed = issued_at.saturating_sub(MAX_CLOCK_DIFFERENCE)
                ..=issued_at.saturating_add(MAX_CLOCK_DIFFERENCE);
            if !allowed.contains(&from.received_at) {
                fail!("a record's received_at is not within the allowed difference of issued_at");
            }
            Some(StoredRecord {
                record: BuildRecord {
                    network: *network,
                    validator_id,
                    issued_at: from.issued_at,
                    client: from.client,
                    commit: commit.try_into()?,
                    supported_version: from.supported_version,
                },
                received_at: from.received_at,
            })
        }
    };
    Ok(Seat {
        member: Member {
            // The transport key of a seat is not part of an answer.
            pair: MemberPair { validator_id, adnl_id: Id::default() },
            weight: u64::from_le_bytes(entry.weight.to_le_bytes()),
        },
        record,
    })
}
