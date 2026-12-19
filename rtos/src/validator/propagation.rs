// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Routing after authentication. A plan grants no candidate or final-proof authority.
use crate::block::BlockStuff;
use consensus_common::simplex_protocol::SimplexProtocol;
use rtos_block::{BlockIdExt, UInt256};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TargetSet {
    pub public: bool,
    pub fast_sync: bool,
    pub custom: bool,
}
impl TargetSet {
    pub const NONE: Self = Self { public: false, fast_sync: false, custom: false };
    pub const ALL: Self = Self { public: true, fast_sync: true, custom: true };
    pub const CUSTOM: Self = Self { public: false, fast_sync: false, custom: true };
}

/// The consensus events that start a propagation. The reference relays a
/// candidate on CandidateReceived, which its block producer also publishes
/// for its own candidates, so there is no separate generated-candidate event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PropagationEvent {
    CandidateReceived,
    Finalized,
}

/// What one event sends. No full block broadcast is ever planned: the
/// reference accepter sends finality instead, for every session version.
#[derive(Clone, Debug)]
pub struct PropagationPlan {
    pub candidate_targets: TargetSet,
    pub finality_targets: TargetSet,
    pub send_shard_description: bool,
    pub protocol: SimplexProtocol,
    pub locally_generated: bool,
    exact_destination: Option<PropagationDestination>,
}
impl PropagationPlan {
    pub fn destination(&self) -> Option<&PropagationDestination> {
        self.exact_destination.as_ref()
    }

    pub fn targets_for(&self, kind: PropagationKind) -> TargetSet {
        match kind {
            PropagationKind::Candidate => self.candidate_targets,
            PropagationKind::Block => TargetSet::NONE,
            PropagationKind::Finality => self.finality_targets,
            PropagationKind::ShardDescription => TargetSet::NONE,
        }
    }

    /// Restrict an authenticated plan to one previously resolved destination.
    /// Durable retry tracks that destination separately; it never re-expands a
    /// saved custom name into all overlays present after a configuration change.
    pub fn for_destination(
        &self,
        destination: &PropagationDestination,
    ) -> rtos_block::Result<Self> {
        if self.exact_destination.as_ref().is_some_and(|saved| saved != destination) {
            rtos_block::fail!("Cannot change a previously resolved propagation destination");
        }
        let targets = self.targets_for(destination.kind);
        let allowed = match &destination.target {
            PropagationTarget::Public => targets.public,
            PropagationTarget::FastSync => targets.fast_sync,
            PropagationTarget::Custom(_) => targets.custom,
            PropagationTarget::ShardDescription => {
                destination.kind == PropagationKind::ShardDescription && self.send_shard_description
            }
        };
        if !allowed {
            rtos_block::fail!("Destination is outside the authenticated propagation plan");
        }
        let mut plan = self.clone();
        plan.candidate_targets = TargetSet::NONE;
        plan.finality_targets = TargetSet::NONE;
        plan.send_shard_description = false;
        let selected = match &destination.target {
            PropagationTarget::Public => TargetSet { public: true, ..TargetSet::NONE },
            PropagationTarget::FastSync => TargetSet { fast_sync: true, ..TargetSet::NONE },
            PropagationTarget::Custom(_) => TargetSet::CUSTOM,
            PropagationTarget::ShardDescription => TargetSet::NONE,
        };
        match destination.kind {
            PropagationKind::Candidate => plan.candidate_targets = selected,
            // Unreachable: no plan admits a block destination above.
            PropagationKind::Block => rtos_block::fail!("Block broadcasts are never planned"),
            PropagationKind::Finality => plan.finality_targets = selected,
            PropagationKind::ShardDescription => plan.send_shard_description = true,
        }
        plan.exact_destination = Some(destination.clone());
        Ok(plan)
    }

    /// Inputs must describe the authenticated session and candidate. `is_creator`
    /// means a local validator owns the candidate's verified leader index; an
    /// observer must always supply false. Empty consensus candidates have no block.
    ///
    /// Mirrors the reference consensus for every session version:
    /// - the candidate relay sends a candidate to custom, fast-sync and public
    ///   on CandidateReceived, and again on FinalizeBlock while its seqno is
    ///   above `last_mc - 4` (a recovery for a missed CandidateReceived);
    /// - the block accepter sends finality to custom, fast-sync and public on
    ///   every FinalizeBlock not older than `last_mc - 2`, whether the block
    ///   carries a final set or, as a finalized ancestor, its notarization
    ///   (approve) set;
    /// - no full block is broadcast, and only a session without Plumtree
    ///   keeps its local shard description.
    ///
    /// `candidate_already_sent` only suppresses the candidate: the shared
    /// relay deduplicator decides that, never the finality.
    pub fn for_event(
        protocol: SimplexProtocol,
        event: PropagationEvent,
        id: &BlockIdExt,
        nonempty: bool,
        is_creator: bool,
        last_mc_finalized_seqno: u32,
        candidate_already_sent: bool,
    ) -> Self {
        let mut plan = Self {
            candidate_targets: TargetSet::NONE,
            finality_targets: TargetSet::NONE,
            send_shard_description: !protocol.enable_plumtree_broadcast(),
            protocol,
            locally_generated: is_creator,
            exact_destination: None,
        };
        if !nonempty {
            return plan;
        }
        let seqno = id.seq_no();
        // Reference relay: skip when last_mc >= 2 and seqno + 4 <= last_mc.
        let candidate_recent = last_mc_finalized_seqno < 2
            || seqno.checked_add(4).is_none_or(|limit| limit > last_mc_finalized_seqno);
        let candidate = match event {
            PropagationEvent::CandidateReceived => true,
            PropagationEvent::Finalized => candidate_recent,
        };
        if candidate && !candidate_already_sent {
            plan.candidate_targets = TargetSet::ALL;
        }
        if event != PropagationEvent::Finalized {
            return plan;
        }
        // Reference accepter: no finality when last_mc >= 2 and seqno < last_mc - 2.
        let finality_recent =
            last_mc_finalized_seqno.checked_sub(2).is_none_or(|floor| seqno >= floor);
        if finality_recent {
            plan.finality_targets = TargetSet::ALL;
        }
        plan
    }

    /// The plan of a block the state resolver finalized and this node
    /// accepted. A shard block accepted with the notarization (approve) set
    /// of a finalized ancestor still sends that set as its finality, as the
    /// reference accepter does; only a shard description needs a final set,
    /// and a masterchain block is finalized only with its final certificate.
    pub fn for_acceptance(
        protocol: SimplexProtocol,
        id: &BlockIdExt,
        is_creator: bool,
        last_mc_finalized_seqno: u32,
        candidate_already_sent: bool,
        is_final: bool,
    ) -> Self {
        let mut plan = Self::for_event(
            protocol,
            PropagationEvent::Finalized,
            id,
            true,
            is_creator,
            last_mc_finalized_seqno,
            candidate_already_sent,
        );
        if !is_final {
            plan.send_shard_description = false;
            if id.shard().is_masterchain() {
                plan.finality_targets = TargetSet::NONE;
            }
        }
        plan
    }
}

/// Shared CandidateReceived/Finalize relay LRU (T0 candidate-relay-policy.h).
/// Successful delivery attempts are remembered; failed/deferred sends may retry.
/// Block/finality outcome retry state must never reuse this cache.
///
/// As in the reference `td::LRUCache` use, a lookup does not refresh an entry
/// and an entry is only ever inserted while absent, so entries leave in the
/// order they were first remembered.
#[derive(Default)]
pub struct CandidateRelayDeduplicator {
    entries: VecDeque<BlockIdExt>,
}
impl CandidateRelayDeduplicator {
    pub const CAPACITY: usize = 256;
    pub fn contains(&self, id: &BlockIdExt) -> bool {
        self.entries.contains(id)
    }
    pub fn record_sent(&mut self, id: BlockIdExt) {
        if self.contains(&id) {
            return;
        }
        if self.entries.len() >= Self::CAPACITY {
            self.entries.pop_front();
        }
        self.entries.push_back(id);
    }
}

/// Constructed by the validated group callback after leader/source/PQ checks,
/// or by acceptance after verifying a quorum bound to the exact candidate and
/// block bytes. This wrapper itself performs no consensus verification and does
/// not confer final-proof authority (an accepted approval may also relay).
#[derive(Clone)]
pub struct ValidatedCandidateRelay {
    block: BlockStuff,
    catchain_seqno: u32,
    validator_set_hash: u32,
    session_id: UInt256,
}
impl ValidatedCandidateRelay {
    pub(super) fn from_validated_group_candidate(
        block: BlockStuff,
        catchain_seqno: u32,
        validator_set_hash: u32,
        session_id: UInt256,
    ) -> Self {
        Self { block, catchain_seqno, validator_set_hash, session_id }
    }
    pub fn block(&self) -> &BlockStuff {
        &self.block
    }
    pub fn catchain_seqno(&self) -> u32 {
        self.catchain_seqno
    }
    pub fn validator_set_hash(&self) -> u32 {
        self.validator_set_hash
    }
    pub fn session_id(&self) -> &UInt256 {
        &self.session_id
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PropagationKind {
    Candidate,
    Block,
    Finality,
    ShardDescription,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PropagationTarget {
    Public,
    FastSync,
    Custom(String),
    ShardDescription,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PropagationDestination {
    pub kind: PropagationKind,
    pub target: PropagationTarget,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PropagationStatus {
    /// The transport accepted the send attempt, not an application acknowledgement.
    Sent,
    /// The transport accepted the publication but no member is eligible to
    /// receive it (every peer opted out of Plumtree broadcasts). The reference
    /// overlay drops such a broadcast silently, so the attempt is complete.
    NoReceiver,
    Skipped(String),
    Deferred(String),
    Failed(String),
}
#[derive(Clone, Debug)]
pub struct PropagationReceipt {
    pub kind: PropagationKind,
    pub target: PropagationTarget,
    pub status: PropagationStatus,
}
#[derive(Clone, Debug, Default)]
pub struct PropagationOutcome {
    pub receipts: Vec<PropagationReceipt>,
}
impl PropagationOutcome {
    pub fn failed_for_plan(
        kind: PropagationKind,
        plan: &PropagationPlan,
        error: impl std::fmt::Display,
    ) -> Self {
        if let Some(destination) = plan.destination().filter(|d| d.kind == kind) {
            let mut outcome = Self::default();
            outcome.record(
                kind,
                destination.target.clone(),
                PropagationStatus::Failed(error.to_string()),
            );
            outcome
        } else {
            Self::failed(kind, plan.targets_for(kind), error)
        }
    }

    pub fn failed(
        kind: PropagationKind,
        targets: TargetSet,
        error: impl std::fmt::Display,
    ) -> Self {
        let mut outcome = Self::default();
        let mut selected = vec![];
        if targets.public {
            selected.push(PropagationTarget::Public);
        }
        if targets.fast_sync {
            selected.push(PropagationTarget::FastSync);
        }
        if targets.custom {
            selected.push(PropagationTarget::Custom(String::new()));
        }
        for target in selected {
            outcome.record(kind, target, PropagationStatus::Failed(error.to_string()));
        }
        outcome
    }
    pub fn record(
        &mut self,
        kind: PropagationKind,
        target: PropagationTarget,
        status: PropagationStatus,
    ) {
        self.receipts.push(PropagationReceipt { kind, target, status });
    }
    pub fn needs_retry(&self) -> bool {
        self.receipts.iter().any(|r| {
            matches!(r.status, PropagationStatus::Failed(_) | PropagationStatus::Deferred(_))
        })
    }
    pub fn attempted(&self) -> bool {
        self.receipts.iter().any(|r| r.status.completed())
    }
    /// Whether a candidate relay with this outcome is remembered as relayed:
    /// some target completed and none asks for a retry.
    pub fn settles_candidate(&self) -> bool {
        self.attempted() && !self.needs_retry()
    }
}

impl PropagationStatus {
    /// The send attempt is finished: the transport took it, or it had no
    /// eligible receiver. Neither is retried.
    pub fn completed(&self) -> bool {
        matches!(self, Self::Sent | Self::NoReceiver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtos_block::ShardIdent;
    fn id(seq: u32, mc: bool) -> BlockIdExt {
        BlockIdExt::with_params(
            if mc { ShardIdent::MASTERCHAIN } else { ShardIdent::BASE_WORKCHAIN },
            seq,
            UInt256::from([1; 32]),
            UInt256::from([2; 32]),
        )
    }
    #[test]
    fn propagation_exact_destination_does_not_expand_custom_retry() {
        let plan = PropagationPlan::for_event(
            SimplexProtocol::PrivateObserversPlumtree,
            PropagationEvent::Finalized,
            &id(10, false),
            true,
            true,
            10,
            false,
        );
        let destination = PropagationDestination {
            kind: PropagationKind::Finality,
            target: PropagationTarget::Custom("old-name".into()),
        };
        let retry = plan.for_destination(&destination).unwrap();
        assert_eq!(retry.targets_for(PropagationKind::Block), TargetSet::NONE);
        assert_eq!(retry.candidate_targets, TargetSet::NONE);
        assert_eq!(retry.finality_targets, TargetSet::CUSTOM);
        assert_eq!(retry.destination(), Some(&destination));
        assert!(retry
            .for_destination(&PropagationDestination {
                kind: PropagationKind::Finality,
                target: PropagationTarget::Custom("new-name".into()),
            })
            .is_err());
        assert!(retry.for_destination(&destination).is_ok());
        let failed =
            PropagationOutcome::failed_for_plan(PropagationKind::Finality, &retry, "closed");
        assert_eq!(failed.receipts.len(), 1);
        assert_eq!(failed.receipts[0].target, destination.target);
        assert!(failed.needs_retry());
        assert!(!failed.attempted());
        assert!(plan
            .for_destination(&PropagationDestination {
                kind: PropagationKind::ShardDescription,
                target: PropagationTarget::ShardDescription,
            })
            .is_err());
    }

    /// A target with no eligible receiver is a finished attempt, like a
    /// send; only failed and deferred targets ask for a retry.
    #[test]
    fn propagation_no_receiver_completes_without_retry() {
        let mut outcome = PropagationOutcome::default();
        outcome.record(
            PropagationKind::Candidate,
            PropagationTarget::Public,
            PropagationStatus::NoReceiver,
        );
        outcome.record(
            PropagationKind::Candidate,
            PropagationTarget::FastSync,
            PropagationStatus::NoReceiver,
        );
        assert!(outcome.attempted());
        assert!(!outcome.needs_retry());
        assert!(PropagationStatus::NoReceiver.completed());
        assert!(PropagationStatus::Sent.completed());
        assert!(!PropagationStatus::Skipped("none".into()).completed());
        assert!(!PropagationStatus::Deferred("later".into()).completed());
        assert!(!PropagationStatus::Failed("refused".into()).completed());
        outcome.record(
            PropagationKind::Candidate,
            PropagationTarget::Custom(String::new()),
            PropagationStatus::Failed("refused".into()),
        );
        assert!(outcome.needs_retry());
    }

    /// The reference rules, written from the native sources of 298be03e:
    /// - `CandidateBroadcastRelayImpl` (validator/consensus/bridge.cpp) relays
    ///   a non-empty candidate with custom|fast_sync|public on
    ///   CandidateReceived and on FinalizeBlock unless
    ///   `last_mc >= 2 && seqno + 4 <= last_mc`, for every session version;
    /// - `BlockAccepterImpl` (validator/consensus/block-accepter.cpp) sends
    ///   finality with custom|fast_sync|public unless
    ///   `last_mc >= 2 && seqno < last_mc - 2`, keeps a shard description only
    ///   without Plumtree, and sends no block broadcast.
    fn native(
        protocol: SimplexProtocol,
        event: PropagationEvent,
        seqno: u32,
        nonempty: bool,
        last_mc: u32,
    ) -> (TargetSet, TargetSet, bool) {
        let shard_description = !protocol.enable_plumtree_broadcast();
        if !nonempty {
            return (TargetSet::NONE, TargetSet::NONE, shard_description);
        }
        let candidate = match event {
            PropagationEvent::CandidateReceived => TargetSet::ALL,
            PropagationEvent::Finalized => {
                if last_mc >= 2 && u64::from(seqno) + 4 <= u64::from(last_mc) {
                    TargetSet::NONE
                } else {
                    TargetSet::ALL
                }
            }
        };
        let finality = match event {
            PropagationEvent::CandidateReceived => TargetSet::NONE,
            PropagationEvent::Finalized => {
                if last_mc >= 2 && seqno < last_mc - 2 {
                    TargetSet::NONE
                } else {
                    TargetSet::ALL
                }
            }
        };
        (candidate, finality, shard_description)
    }

    /// Every protocol version, event, chain, creator role and recency
    /// position, against the native rules: candidates and finality reach
    /// all three modes, no block broadcast is ever planned, and the creator
    /// role changes nothing on the wire.
    #[test]
    fn propagation_plan_matrix_matches_native_rules() {
        let mut cases = 0u32;
        for protocol in [
            SimplexProtocol::Private,
            SimplexProtocol::BlockSync,
            SimplexProtocol::PrivateObserversPlumtree,
        ] {
            for event in [PropagationEvent::CandidateReceived, PropagationEvent::Finalized] {
                for mc in [true, false] {
                    for creator in [true, false] {
                        for nonempty in [true, false] {
                            for last_mc in [0, 1, 2, 3, 4, 5, 10, 100, u32::MAX] {
                                for delta in [-6i64, -5, -4, -3, -2, -1, 0, 1, 2] {
                                    let Ok(seqno) = u32::try_from(i64::from(last_mc) + delta)
                                    else {
                                        continue;
                                    };
                                    let plan = PropagationPlan::for_event(
                                        protocol,
                                        event,
                                        &id(seqno, mc),
                                        nonempty,
                                        creator,
                                        last_mc,
                                        false,
                                    );
                                    let (candidate, finality, description) =
                                        native(protocol, event, seqno, nonempty, last_mc);
                                    let case = format!(
                                        "{protocol:?} {event:?} mc={mc} creator={creator} \
                                         nonempty={nonempty} seqno={seqno} last_mc={last_mc}"
                                    );
                                    assert_eq!(plan.candidate_targets, candidate, "{case}");
                                    assert_eq!(plan.finality_targets, finality, "{case}");
                                    assert_eq!(
                                        plan.targets_for(PropagationKind::Block),
                                        TargetSet::NONE,
                                        "{case}"
                                    );
                                    assert_eq!(plan.send_shard_description, description, "{case}");
                                    assert_eq!(plan.locally_generated, creator, "{case}");
                                    // A candidate the relay already sent is not
                                    // sent again; the finality is unaffected.
                                    let sent = PropagationPlan::for_event(
                                        protocol,
                                        event,
                                        &id(seqno, mc),
                                        nonempty,
                                        creator,
                                        last_mc,
                                        true,
                                    );
                                    assert_eq!(sent.candidate_targets, TargetSet::NONE, "{case}");
                                    assert_eq!(sent.finality_targets, finality, "{case}");
                                    cases += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(cases > 1500, "{cases}");
    }

    /// Final and approval carriers of an accepted block, for every protocol,
    /// chain and recency position: an approval of a shard block sends its
    /// finality like a final set and only drops the shard description; a
    /// masterchain approval sends no finality; the candidate rule is the
    /// same for both carriers.
    #[test]
    fn propagation_acceptance_carriers_match_native_accepter() {
        let mut cases = 0u32;
        for protocol in [
            SimplexProtocol::Private,
            SimplexProtocol::BlockSync,
            SimplexProtocol::PrivateObserversPlumtree,
        ] {
            for mc in [true, false] {
                for is_final in [true, false] {
                    for already_sent in [true, false] {
                        for last_mc in [0, 1, 2, 5, 10, u32::MAX] {
                            for delta in [-5i64, -3, -2, -1, 0, 1] {
                                let Ok(seqno) = u32::try_from(i64::from(last_mc) + delta) else {
                                    continue;
                                };
                                let plan = PropagationPlan::for_acceptance(
                                    protocol,
                                    &id(seqno, mc),
                                    false,
                                    last_mc,
                                    already_sent,
                                    is_final,
                                );
                                let (candidate, finality, description) = native(
                                    protocol,
                                    PropagationEvent::Finalized,
                                    seqno,
                                    true,
                                    last_mc,
                                );
                                let case = format!(
                                    "{protocol:?} mc={mc} final={is_final} sent={already_sent} \
                                     seqno={seqno} last_mc={last_mc}"
                                );
                                let candidate =
                                    if already_sent { TargetSet::NONE } else { candidate };
                                assert_eq!(plan.candidate_targets, candidate, "{case}");
                                let finality =
                                    if mc && !is_final { TargetSet::NONE } else { finality };
                                assert_eq!(plan.finality_targets, finality, "{case}");
                                assert_eq!(
                                    plan.send_shard_description,
                                    description && is_final,
                                    "{case}"
                                );
                                assert_eq!(
                                    plan.targets_for(PropagationKind::Block),
                                    TargetSet::NONE,
                                    "{case}"
                                );
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(cases > 300, "{cases}");
        // The fixed point the oracle shares: a recent shard approval sends
        // finality to every mode.
        let approval = PropagationPlan::for_acceptance(
            SimplexProtocol::PrivateObserversPlumtree,
            &id(9, false),
            true,
            10,
            false,
            false,
        );
        assert_eq!(approval.finality_targets, TargetSet::ALL);
        assert!(!approval.send_shard_description);
    }

    /// Fixed points of the recency windows, independent of the oracle: the
    /// candidate recovery covers seqno > last_mc - 4, the finality
    /// seqno >= last_mc - 2, and a block destination is never admitted.
    #[test]
    fn propagation_recency_boundaries_and_no_block_destination() {
        for protocol in [SimplexProtocol::Private, SimplexProtocol::PrivateObserversPlumtree] {
            let plan = |seq| {
                PropagationPlan::for_event(
                    protocol,
                    PropagationEvent::Finalized,
                    &id(seq, false),
                    true,
                    true,
                    10,
                    false,
                )
            };
            assert_eq!(plan(6).candidate_targets, TargetSet::NONE);
            assert_eq!(plan(7).candidate_targets, TargetSet::ALL);
            assert_eq!(plan(7).finality_targets, TargetSet::NONE);
            assert_eq!(plan(8).finality_targets, TargetSet::ALL);
            assert_eq!(plan(u32::MAX).candidate_targets, TargetSet::ALL);
            let receive = PropagationPlan::for_event(
                protocol,
                PropagationEvent::CandidateReceived,
                &id(1, true),
                true,
                false,
                10,
                false,
            );
            assert_eq!(receive.candidate_targets, TargetSet::ALL);
            assert_eq!(receive.finality_targets, TargetSet::NONE);
            for target in [PropagationTarget::Public, PropagationTarget::FastSync] {
                assert!(plan(10)
                    .for_destination(&PropagationDestination {
                        kind: PropagationKind::Block,
                        target,
                    })
                    .is_err());
            }
        }
    }

    /// The native deduplicator that CandidateReceived and FinalizeBlock share
    /// (`CandidateRelayDeduplicator::should_relay`) relays an id it does not
    /// hold and remembers it; a lookup does not refresh an entry. The fixture
    /// holds its answers to the native eviction test, to a sequence a
    /// refreshing lookup answers differently, and to a long random walk
    /// (ci/conformance/candidate_relay_dedup_reference.py).
    #[test]
    fn propagation_shared_candidate_lru_matches_the_native_deduplicator() {
        let mut cache = CandidateRelayDeduplicator::default();
        let mut steps = 0;
        for line in include_str!("tests/data/candidate-relay-dedup.tsv").lines() {
            if line.starts_with('#') {
                continue;
            }
            let (seqno, native) = line.split_once('\t').unwrap();
            let id = BlockIdExt::with_params(
                ShardIdent::MASTERCHAIN,
                seqno.parse().unwrap(),
                UInt256::default(),
                UInt256::default(),
            );
            let relay = !cache.contains(&id);
            if relay {
                cache.record_sent(id);
            }
            assert_eq!(if relay { "relay" } else { "skip" }, native, "step {steps}: {seqno}");
            assert!(cache.entries.len() <= CandidateRelayDeduplicator::CAPACITY);
            steps += 1;
        }
        assert_eq!(steps, 3521);
        assert_eq!(cache.entries.len(), CandidateRelayDeduplicator::CAPACITY);
        // Remembering an id already held neither duplicates nor refreshes it.
        let oldest = cache.entries.front().unwrap().clone();
        cache.record_sent(oldest.clone());
        assert_eq!(cache.entries.len(), CandidateRelayDeduplicator::CAPACITY);
        cache.record_sent(id(1, true));
        assert!(!cache.contains(&oldest));
    }
}
