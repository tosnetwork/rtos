// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Relay deduplication of the reference full node (`CustomOverlayRelay` in
//! validator/full-node-relay-dedup.h). One relay remembers candidates by their
//! block identity and session metadata and finality by its exact evidence, so
//! an invalid certificate cannot suppress different evidence for the block.
//! The full node keeps two: one for custom overlays, shared by its own sends
//! and by what it forwards from other overlays, and one for the public
//! overlay, used only when public rebroadcast is enabled.

use rtos_api::WireProfile;
use rtos_block::{BlockIdExt, Result, UInt256};
use std::collections::{HashSet, VecDeque};

/// The overlay a relayed broadcast arrived on (reference `BroadcastSource`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BroadcastSource {
    PublicOverlay,
    FastSyncOverlay,
    CustomOverlay,
}

impl BroadcastSource {
    /// The reference forwards to the public overlay only what arrived on a
    /// fast-sync or custom overlay.
    pub fn feeds_public_relay(self) -> bool {
        matches!(self, Self::FastSyncOverlay | Self::CustomOverlay)
    }
}

/// Bounded set that admits a key once. As in the reference `td::LRUCache`
/// use, a lookup does not refresh an entry, so entries leave in the order
/// they were first claimed.
struct ClaimCache {
    order: VecDeque<[u8; 32]>,
    keys: HashSet<[u8; 32]>,
    capacity: usize,
}

impl ClaimCache {
    fn new(capacity: usize) -> Self {
        Self { order: VecDeque::new(), keys: HashSet::new(), capacity }
    }

    fn claim(&mut self, key: [u8; 32]) -> bool {
        if self.capacity == 0 || self.keys.contains(&key) {
            return false;
        }
        if self.order.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.keys.remove(&oldest);
            }
        }
        self.order.push_back(key);
        self.keys.insert(key);
        true
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.contains(key)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.order.len()
    }
}

pub struct OverlayRelay {
    candidates: ClaimCache,
    finality: ClaimCache,
}

impl OverlayRelay {
    /// The reference full node holds 10000 entries in each relay.
    pub const CAPACITY: usize = 10000;

    pub fn new(capacity: usize) -> Self {
        Self { candidates: ClaimCache::new(capacity), finality: ClaimCache::new(capacity) }
    }

    /// True the first time a candidate with these bytes, block and metadata
    /// is offered. Bytes that are not the identified block are never
    /// remembered and never relayed.
    pub fn claim_candidate(
        &mut self,
        id: &BlockIdExt,
        catchain_seqno: u32,
        validator_set_hash: u32,
        data: &[u8],
    ) -> bool {
        if data.is_empty() || UInt256::calc_file_hash(data) != *id.file_hash() {
            return false;
        }
        match candidate_key(id, catchain_seqno, validator_set_hash) {
            Ok(key) => self.candidates.claim(key),
            Err(error) => {
                log::debug!("Candidate {id} relay key: {error}");
                false
            }
        }
    }

    /// True the first time this exact finality evidence is offered.
    pub fn claim_finality(&mut self, key: [u8; 32]) -> bool {
        self.finality.claim(key)
    }

    pub fn finality_seen(&self, key: &[u8; 32]) -> bool {
        self.finality.contains(key)
    }

    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize) {
        (self.candidates.len(), self.finality.len())
    }
}

impl Default for OverlayRelay {
    fn default() -> Self {
        Self::new(Self::CAPACITY)
    }
}

/// The reference candidate key: the boxed block identity followed by the
/// catchain seqno and validator set hash, big-endian.
pub fn candidate_key(
    id: &BlockIdExt,
    catchain_seqno: u32,
    validator_set_hash: u32,
) -> Result<[u8; 32]> {
    let mut bytes = WireProfile::T0.serialize(id)?;
    bytes.extend_from_slice(&catchain_seqno.to_be_bytes());
    bytes.extend_from_slice(&validator_set_hash.to_be_bytes());
    Ok(*UInt256::calc_file_hash(&bytes).as_array())
}

/// The reference finality key: the boxed block identity followed by the
/// boxed signature set it is relayed with.
pub fn finality_key(id: &BlockIdExt, signature_set_bytes: &[u8]) -> Result<[u8; 32]> {
    let mut bytes = WireProfile::T0.serialize(id)?;
    bytes.extend_from_slice(signature_set_bytes);
    Ok(*UInt256::calc_file_hash(&bytes).as_array())
}

/// The relays a full node keeps, and the finality from fast-sync or custom
/// overlays that is relayed to the public overlay once it is verified.
#[derive(Default)]
pub struct ReceiveRelays {
    pub custom: OverlayRelay,
    pub public: OverlayRelay,
    pub awaiting_public_finality: OverlayRelay,
}

/// Where one received broadcast is relayed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelayTargets {
    pub public: bool,
    pub custom: bool,
}

impl ReceiveRelays {
    /// The reference `process_block_candidate_broadcast`: the public relay
    /// takes a fast-sync or custom candidate when public rebroadcast is on,
    /// and the custom relay takes it when the source allows (`to_custom`) and
    /// a custom overlay exists. Each relay claims the candidate only when it
    /// has a target.
    #[allow(clippy::too_many_arguments)]
    pub fn offer_candidate(
        &mut self,
        public_rebroadcast: bool,
        has_custom_overlays: bool,
        source: BroadcastSource,
        to_custom: bool,
        id: &BlockIdExt,
        catchain_seqno: u32,
        validator_set_hash: u32,
        data: &[u8],
    ) -> RelayTargets {
        let public = public_rebroadcast
            && source.feeds_public_relay()
            && self.public.claim_candidate(id, catchain_seqno, validator_set_hash, data);
        let custom = to_custom
            && has_custom_overlays
            && self.custom.claim_candidate(id, catchain_seqno, validator_set_hash, data);
        RelayTargets { public, custom }
    }

    /// The reference `process_block_finality_broadcast`: custom overlays get
    /// the evidence at once, the public overlay only once it is verified, so
    /// here it is only marked as eligible for that.
    pub fn offer_finality(
        &mut self,
        public_rebroadcast: bool,
        has_custom_overlays: bool,
        source: BroadcastSource,
        to_custom: bool,
        key: [u8; 32],
    ) -> RelayTargets {
        if public_rebroadcast && source.feeds_public_relay() {
            self.awaiting_public_finality.claim_finality(key);
        }
        let custom = to_custom && has_custom_overlays && self.custom.claim_finality(key);
        RelayTargets { public: false, custom }
    }

    /// The reference `relay_verified_finality`: verified evidence that arrived
    /// on a fast-sync or custom overlay goes to the public overlay once.
    pub fn offer_verified_finality(&mut self, public_rebroadcast: bool, key: [u8; 32]) -> bool {
        public_rebroadcast
            && self.awaiting_public_finality.finality_seen(&key)
            && self.public.claim_finality(key)
    }
}

#[cfg(test)]
#[path = "tests/test_overlay_relay.rs"]
mod tests;
