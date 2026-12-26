// SPDX-License-Identifier: GPL-3.0-only

//! What this node keeps of the build records it receives.

use super::{shaped, BuildRecordCache, EntryFacts, Id, MemberSets, Verdict, RECORD_SIZE};
use adnl::SimpleBroadcastFacts;
use std::time::Duration;

#[cfg(test)]
#[path = "tests/test_receiver.rs"]
mod tests;

/// How long the node must have received without a break before the absence of a
/// record says something about its sender: one sending period and one minute.
pub const WARM_AFTER: Duration = Duration::from_secs(660);

/// One simple broadcast with the shape of a record, as it waits to be judged.
///
/// Its size does not depend on anything a peer chose; in particular it holds no
/// public key, whose length the key's type decides.
#[derive(Clone, Debug)]
pub struct Delivery {
    entry: EntryFacts,
    sender: Id,
    payload: [u8; RECORD_SIZE],
}

impl Delivery {
    /// `None` unless the payload has a record's length and constructor.
    pub fn new(facts: &SimpleBroadcastFacts<'_>, payload: &[u8]) -> Option<Self> {
        Some(Self {
            entry: EntryFacts {
                simple_broadcast: true,
                source_key_ed25519: facts.source_key_ed25519,
                signature_length: facts.signature_length,
                flags: facts.flags,
            },
            sender: *facts.source.data(),
            payload: *shaped(payload).ok()?,
        })
    }
}

/// The cache together with the facts that decide what it may take and what its
/// contents mean.
pub struct BuildRecordReceiver {
    cache: BuildRecordCache,
    /// The key block the seats are of; `None` until the first sets are known.
    sets_seqno: Option<u32>,
    /// When the present stretch of receiving began, with the number of the
    /// overlay it is on.
    receiving: Option<(u64, Duration)>,
}

impl BuildRecordReceiver {
    pub fn new(zero_state_file_hash: Id) -> Self {
        Self {
            cache: BuildRecordCache::new(zero_state_file_hash),
            sets_seqno: None,
            receiving: None,
        }
    }

    /// Take the seats of the key block `key_block_seqno`; false if they were
    /// refused.
    ///
    /// Two configurations may be read independently and arrive in the other
    /// order. One of a key block older than the last applied changes nothing;
    /// one of the same key block is the same configuration and is applied again.
    pub fn set_members(&mut self, key_block_seqno: u32, sets: MemberSets) -> bool {
        if self.sets_seqno.is_some_and(|applied| key_block_seqno < applied) {
            return false;
        }
        self.sets_seqno = Some(key_block_seqno);
        self.cache.set_members(sets);
        true
    }

    /// Judge one delivery. `None` while no sets are known: nothing is a seat
    /// then, and nothing is kept.
    pub fn receive(&mut self, delivery: &Delivery, now: i64) -> Option<Verdict> {
        self.sets_seqno?;
        Some(self.cache.offer(&delivery.entry, &delivery.sender, &delivery.payload, now))
    }

    /// Note on which overlay records can arrive at this moment, if on any. The
    /// stretch of receiving begins when both the sets are known and the overlay
    /// receives, and begins anew after a break or on a replaced overlay.
    pub fn observe_reception(&mut self, overlay: Option<u64>, monotonic_now: Duration) {
        self.receiving = match (overlay.filter(|_| self.sets_seqno.is_some()), self.receiving) {
            (None, _) => None,
            (Some(overlay), Some((known, since))) if known == overlay => Some((known, since)),
            (Some(overlay), _) => Some((overlay, monotonic_now)),
        };
    }

    /// Whether records were received long enough for a missing one to mean
    /// that its seat has not reported.
    pub fn is_warm(&self, monotonic_now: Duration) -> bool {
        self.receiving.is_some_and(|(_, since)| monotonic_now.saturating_sub(since) >= WARM_AFTER)
    }

    pub fn sets_seqno(&self) -> Option<u32> {
        self.sets_seqno
    }

    pub fn cache(&self) -> &BuildRecordCache {
        &self.cache
    }
}
