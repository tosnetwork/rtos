// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The validator group's candidate sends start at the `SessionListener`
//! callbacks a Simplex session makes. Evidence that fails re-authentication
//! (body, PQ signature, leader, source) produces no relay and no legacy
//! broadcast, and an unparsable body is never approved, so no vote follows.
use super::*;
use crate::validator::propagation::{
    PropagationEvent, PropagationKind, PropagationOutcome, PropagationPlan, PropagationStatus,
    PropagationTarget, TargetSet, ValidatedCandidateRelay,
};
use consensus_common::{
    BlockCandidatePriority, BlockSourceInfo, CandidateAuthenticationEvidence, ValidatorIdentity,
};
use std::{collections::VecDeque, sync::atomic::AtomicUsize};

/// Records every candidate send the group can make through its engine.
struct CandidateSendRecorder {
    zero: BlockIdExt,
    relays: Mutex<Vec<(BlockIdExt, PropagationPlan)>>,
    outcomes: Mutex<VecDeque<PropagationOutcome>>,
    legacy_broadcasts: AtomicUsize,
}
impl CandidateSendRecorder {
    fn relayed(&self) -> Vec<BlockIdExt> {
        self.relays.lock().unwrap().iter().map(|(id, _)| id.clone()).collect()
    }
}
#[async_trait::async_trait]
impl EngineOperations for CandidateSendRecorder {
    fn zerostate_id(&self) -> Result<&BlockIdExt> {
        Ok(&self.zero)
    }
    fn destroy_block_candidates(&self, _: &SessionId) -> Result<bool> {
        Ok(true)
    }
    async fn relay_validated_candidate(
        &self,
        candidate: &ValidatedCandidateRelay,
        plan: &PropagationPlan,
    ) -> PropagationOutcome {
        self.relays.lock().unwrap().push((candidate.block().id().clone(), plan.clone()));
        self.outcomes
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| outcome(PropagationStatus::Sent))
    }
    async fn send_block_candidate_broadcast(
        &self,
        _: &BlockIdExt,
        _: u32,
        _: u32,
        _: &rtos_block::Cell,
    ) -> Result<()> {
        self.legacy_broadcasts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn outcome(status: PropagationStatus) -> PropagationOutcome {
    let mut outcome = PropagationOutcome::default();
    outcome.record(PropagationKind::Candidate, PropagationTarget::Public, status);
    outcome
}

struct Harness {
    runtime: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
    evidence: CandidateAuthenticationEvidence,
    group: Arc<ValidatorGroup>,
    engine: Arc<CandidateSendRecorder>,
}
impl Harness {
    /// A v2 PQ group with its real action queue running; the session side is
    /// the group's own `SessionListener`.
    fn start(outcomes: Vec<PropagationOutcome>) -> Self {
        let (runtime, evidence) = crate::validator::candidate_authentication::tests::fixture();
        let runtime = Arc::new(runtime);
        let engine = Arc::new(CandidateSendRecorder {
            zero: runtime.pin().zerostate.clone(),
            relays: Mutex::new(Vec::new()),
            outcomes: Mutex::new(outcomes.into()),
            legacy_broadcasts: AtomicUsize::new(0),
        });
        let transport = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x61; 32]).unwrap();
        assert_eq!(transport.id().data(), runtime.local_adnl().data());
        let info = Arc::new(GeneralSessionInfo {
            shard: runtime.shard().clone(),
            opts_hash: UInt256::default(),
            catchain_seqno: runtime.catchain_seqno(),
            key_seqno: 0,
            max_vertical_seqno: 0,
        });
        let set = ValidatorSet::with_cc_seqno(
            0,
            100000,
            runtime.committee().len() as u16,
            runtime.catchain_seqno(),
            runtime.committee().to_vec(),
        )
        .unwrap();
        let options = simplex::SessionOptions {
            protocol: runtime.protocol(),
            proto_version: runtime.carrier_version(),
            slots_per_leader_window: runtime.slots_per_leader_window(),
            wire_profile: runtime.wire_profile(),
            max_block_size: evidence.data.data().len(),
            ..Default::default()
        };
        let group = Arc::new(
            ValidatorGroup::new(
                info,
                transport,
                runtime.session_id().clone(),
                UInt256::default(),
                set,
                0,
                ConsensusOptions::Simplex(options),
                engine.clone(),
                false,
                None,
            )
            .with_authenticated_runtime(runtime.clone())
            .unwrap(),
        );
        let receiver = group.receiver.lock().unwrap().take().unwrap();
        let queue_group = group.clone();
        let rt = tokio::runtime::Handle::current();
        group.spawn_task(&rt.clone(), async move {
            process_validation_queue(receiver, queue_group, rt).await
        });
        Self { runtime, evidence, group, engine }
    }

    fn deliver(&self, evidence: CandidateAuthenticationEvidence) {
        self.group.callback.on_authenticated_candidate(evidence);
    }

    /// Queue barrier: a candidate whose body is not a block. The queue runs
    /// actions in order, so its decision follows every earlier action; the
    /// decision must be a rejection, which is never followed by a vote.
    async fn barrier(&self) {
        let leader = &self.runtime.committee()[self.evidence.creator_index as usize];
        let (decided, decision) = tokio::sync::oneshot::channel();
        self.group.callback.on_candidate(
            BlockSourceInfo {
                source: ValidatorIdentity::from_descriptor(leader).unwrap(),
                priority: BlockCandidatePriority {
                    round: SIMPLEX_ROUNDLESS,
                    first_block_round: 0,
                    priority: 0,
                },
            },
            UInt256::from([0x5a; 32]),
            ConsensusCommonFactory::create_block_payload(b"not a block".to_vec()),
            ConsensusCommonFactory::create_block_payload(Vec::new()),
            Box::new(move |result| {
                let _ = decided.send(result.is_err());
            }),
        );
        let rejected =
            tokio::time::timeout(Duration::from_secs(10), decision).await.unwrap().unwrap();
        assert!(rejected, "an unparsable candidate body was approved");
    }

    fn remembered(&self) -> bool {
        self.group.candidate_relays.lock().unwrap().contains(&self.evidence.block_id)
    }

    async fn stop(self) {
        self.group.clone().stop(tokio::runtime::Handle::current(), false).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_candidate_evidence_triggers_no_group_send() {
    let harness = Harness::start(Vec::new());
    let good = harness.evidence.clone();
    let committee = harness.runtime.committee();
    let other = (good.creator_index as usize + 1) % committee.len();
    let mut variants = Vec::new();
    // Bad body: block bytes or collated bytes differ from the signed commitment.
    let mut changed = good.clone();
    let mut body = changed.data.data().to_vec();
    let middle = body.len() / 2;
    body[middle] ^= 1;
    changed.data = ConsensusCommonFactory::create_block_payload(body);
    variants.push(("bad block body", changed));
    let mut changed = good.clone();
    changed.collated_data = ConsensusCommonFactory::create_block_payload(vec![1]);
    variants.push(("bad collated body", changed));
    // Bad PQ signature over the authentic candidate.
    let mut changed = good.clone();
    changed.signature[3] ^= 0x10;
    variants.push(("bad PQ signature", changed));
    // Wrong leader: a consistent identity of a member that does not lead the slot.
    let mut changed = good.clone();
    changed.creator_index = other as u32;
    changed.creator_adnl = committee[other].adnl_addr().unwrap();
    variants.push(("wrong leader", changed));
    // Wrong leader index: the leader's own transport under another member's index.
    let mut changed = good.clone();
    changed.creator_index = other as u32;
    variants.push(("wrong leader index", changed));
    // Wrong source: the leader's index with a transport that is not its own.
    let mut changed = good.clone();
    changed.creator_adnl = KeyId::from_data([0xee; 32]);
    variants.push(("wrong source", changed));
    let mut changed = good.clone();
    changed.creator_adnl = committee[other].adnl_addr().unwrap();
    variants.push(("member source of another validator", changed));
    // Wrong session: authentic bytes of another session domain.
    let mut changed = good.clone();
    changed.session_id = UInt256::from([0x77; 32]);
    variants.push(("wrong session", changed));

    for (_, evidence) in variants {
        harness.deliver(evidence);
    }
    harness.barrier().await;
    assert!(harness.engine.relayed().is_empty(), "rejected evidence was relayed");
    assert_eq!(harness.engine.legacy_broadcasts.load(Ordering::SeqCst), 0);
    assert!(!harness.remembered(), "rejected evidence entered the relay cache");

    // Positive control on the same group: the authentic evidence relays once,
    // as CandidateReceived to every target class.
    harness.deliver(good.clone());
    harness.barrier().await;
    assert_eq!(harness.engine.relayed(), vec![good.block_id.clone()]);
    let plan = harness.engine.relays.lock().unwrap()[0].1.clone();
    assert_eq!(plan.candidate_targets, TargetSet::ALL);
    assert_eq!(plan.targets_for(PropagationKind::Block), TargetSet::NONE);
    assert_eq!(plan.finality_targets, TargetSet::NONE);
    assert!(plan.destination().is_none());
    assert!(harness.remembered());
    assert_eq!(harness.engine.legacy_broadcasts.load(Ordering::SeqCst), 0);
    // The authentic candidate does not change what a forged copy can do.
    let mut forged = good.clone();
    forged.signature[0] ^= 1;
    harness.deliver(forged);
    harness.barrier().await;
    assert_eq!(harness.engine.relayed().len(), 1);
    harness.stop().await;
}

/// Group side of the shared relay domain: a failed or deferred relay leaves
/// the candidate eligible, a delivered one is not sent again for a duplicate
/// CandidateReceived, and a relay the node-wide cache skipped (because the
/// Finalize path already sent it) is not recorded as a send of this group.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_candidate_relay_retries_failures_and_suppresses_duplicates() {
    let harness = Harness::start(vec![
        outcome(PropagationStatus::Failed("transport refused".into())),
        outcome(PropagationStatus::Deferred("overlay not ready".into())),
    ]);
    let good = harness.evidence.clone();
    for attempt in 1..=3 {
        harness.deliver(good.clone());
        harness.barrier().await;
        assert_eq!(harness.engine.relayed().len(), attempt);
        assert_eq!(harness.remembered(), attempt == 3, "attempt {attempt}");
    }
    for _ in 0..3 {
        harness.deliver(good.clone());
    }
    harness.barrier().await;
    assert_eq!(harness.engine.relayed().len(), 3, "a delivered candidate was relayed again");
    let plans: Vec<_> = harness.engine.relays.lock().unwrap().iter().map(|r| r.1.clone()).collect();
    assert!(plans.iter().all(|plan| plan.candidate_targets == TargetSet::ALL
        && plan.destination().is_none()
        && PropagationPlan::for_event(
            plan.protocol,
            PropagationEvent::CandidateReceived,
            &good.block_id,
            true,
            plan.locally_generated,
            0,
            false,
        )
        .candidate_targets
            == plan.candidate_targets));
    harness.stop().await;

    let harness = Harness::start(vec![outcome(PropagationStatus::Skipped(
        "Candidate already relayed".into(),
    ))]);
    let good = harness.evidence.clone();
    harness.deliver(good.clone());
    harness.barrier().await;
    assert_eq!(harness.engine.relayed().len(), 1);
    assert!(!harness.remembered(), "a skipped relay is not this group's delivery");
    harness.deliver(good);
    harness.barrier().await;
    assert_eq!(
        harness.engine.relayed().len(),
        2,
        "a skip left the decision to the node-wide cache"
    );
    assert!(harness.remembered());
    harness.stop().await;
}

/// A relay whose every Plumtree target had no eligible receiver (all peers are
/// validators signing DoNotReceivePlumtreeBroadcasts) is complete, as in the
/// reference relay: it is remembered and never retried, while a real transport
/// failure on another target still leaves the candidate eligible.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_candidate_relay_without_receivers_completes() {
    let mut no_receiver = outcome(PropagationStatus::NoReceiver);
    no_receiver.record(
        PropagationKind::Candidate,
        PropagationTarget::FastSync,
        PropagationStatus::NoReceiver,
    );
    no_receiver.record(
        PropagationKind::Candidate,
        PropagationTarget::Custom(String::new()),
        PropagationStatus::Skipped("No eligible custom overlay".into()),
    );
    let harness = Harness::start(vec![no_receiver]);
    let good = harness.evidence.clone();
    harness.deliver(good.clone());
    harness.barrier().await;
    assert_eq!(harness.engine.relayed().len(), 1);
    assert!(harness.remembered(), "a relay with no eligible receiver is complete");
    for _ in 0..3 {
        harness.deliver(good.clone());
    }
    harness.barrier().await;
    assert_eq!(harness.engine.relayed().len(), 1, "a completed no-op relay was retried");
    harness.stop().await;

    let mut partial = outcome(PropagationStatus::NoReceiver);
    partial.record(
        PropagationKind::Candidate,
        PropagationTarget::FastSync,
        PropagationStatus::Failed("transport refused".into()),
    );
    let harness = Harness::start(vec![partial]);
    let good = harness.evidence.clone();
    harness.deliver(good.clone());
    harness.barrier().await;
    assert_eq!(harness.engine.relayed().len(), 1);
    assert!(!harness.remembered(), "a real send failure stays retryable");
    harness.deliver(good);
    harness.barrier().await;
    assert_eq!(harness.engine.relayed().len(), 2);
    assert!(harness.remembered());
    harness.stop().await;
}
