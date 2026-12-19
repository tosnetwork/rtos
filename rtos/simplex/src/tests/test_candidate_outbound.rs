// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! An unauthenticated candidate delivered through the overlay ingress of a
//! running production validator session causes no outbound effect: no vote,
//! no rebroadcast, no query, no candidate served to a peer, and no listener
//! callback that could start validation or authorize a full-node relay.
//!
//! The overlay manager is the session's only transport: every send the
//! session makes reaches the recorder below. The listener stands in for the
//! validator group at the `SessionListener` boundary the group implements.
use super::RejectFinalitySink;
use crate::{authenticated_fixture::TestDirectory, block::SlotIndex};
use adnl::PrivateOverlayShortId;
use consensus_common::*;
use rtos_api::IntoBoxed;
use rtos_block::{BlockIdExt, Ed25519KeyOption, Result, UInt256, ValidatorDescr, ZeroizingBytes};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outbound {
    Message(PublicKeyHash),
    Query(PublicKeyHash),
    Broadcast,
}

/// Records every send of the session's consensus overlay.
#[derive(Default)]
struct OutboundRecorder(Mutex<Vec<Outbound>>);
impl OutboundRecorder {
    fn sends(&self) -> Vec<Outbound> {
        self.0.lock().unwrap().clone()
    }
}
impl ConsensusOverlay for OutboundRecorder {
    fn send_message(&self, to: &PublicKeyHash, _: &PublicKeyHash, _: &BlockPayloadPtr, _: bool) {
        self.0.lock().unwrap().push(Outbound::Message(to.clone()));
    }
    fn send_message_multicast(
        &self,
        to: &[PublicKeyHash],
        _: &PublicKeyHash,
        _: &BlockPayloadPtr,
        _: bool,
    ) {
        self.0.lock().unwrap().extend(to.iter().cloned().map(Outbound::Message));
    }
    fn send_query(
        &self,
        to: &PublicKeyHash,
        _: &PublicKeyHash,
        _: &str,
        _: Duration,
        _: &BlockPayloadPtr,
        _: QueryResponseCallback,
    ) {
        self.0.lock().unwrap().push(Outbound::Query(to.clone()));
    }
    fn send_query_via_rldp(
        &self,
        to: PublicKeyHash,
        _: String,
        _: QueryResponseCallback,
        _: std::time::SystemTime,
        _: BlockPayloadPtr,
        _: u64,
        _: bool,
    ) {
        self.0.lock().unwrap().push(Outbound::Query(to));
    }
    fn send_broadcast_fec_ex(
        &self,
        _: &PublicKeyHash,
        _: &PublicKeyHash,
        _: BlockPayloadPtr,
        _: Option<Vec<u8>>,
    ) {
        self.0.lock().unwrap().push(Outbound::Broadcast);
    }
    fn get_impl(&self) -> &dyn std::any::Any {
        self
    }
}

/// Hands the session the recorder and keeps the session's ingress callback.
struct IngressCapture {
    overlay: Arc<OutboundRecorder>,
    ingress: Mutex<Option<Arc<dyn ConsensusOverlayListener + Send + Sync>>>,
}
impl ConsensusOverlayManager for IngressCapture {
    fn wire_profile(&self) -> rtos_api::WireProfile {
        rtos_api::WireProfile::T0
    }
    fn start_overlay(
        &self,
        _: &PrivateKey,
        _: &Arc<PrivateOverlayShortId>,
        _: &[ConsensusNode],
        _: ConsensusOverlayListenerPtr,
        _: ConsensusOverlayLogReplayListenerPtr,
        _: OverlayTransportType,
        _: Option<BlockSyncOverlayParams>,
    ) -> Result<ConsensusOverlayPtr> {
        anyhow::bail!("an authenticated session must not use legacy overlay creation")
    }
    fn start_authenticated_overlay(
        &self,
        _: &PrivateKey,
        _: &Arc<PrivateOverlayShortId>,
        _: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
        listener: ConsensusOverlayListenerPtr,
        _: ConsensusOverlayLogReplayListenerPtr,
        _: OverlayTransportType,
    ) -> Result<ConsensusOverlayPtr> {
        *self.ingress.lock().unwrap() = listener.upgrade();
        Ok(self.overlay.clone())
    }
    fn stop_overlay(&self, _: &Arc<PrivateOverlayShortId>, _: &ConsensusOverlayPtr) {}
    fn stop_overlay_checked(
        &self,
        _: &Arc<PrivateOverlayShortId>,
        _: &ConsensusOverlayPtr,
    ) -> Result<()> {
        self.ingress.lock().unwrap().take();
        Ok(())
    }
    fn overlay_drained(&self, _: &ConsensusOverlayPtr) -> bool {
        self.ingress.lock().unwrap().is_none()
    }
}

/// Records every callback through which the validator group could validate,
/// store or relay a candidate. Validation decisions are held until the test
/// releases them.
#[derive(Default)]
struct CandidateEffects {
    validations: Mutex<Vec<(UInt256, Option<ValidatorBlockCandidateDecisionCallback>)>>,
    authenticated: Mutex<Vec<BlockIdExt>>,
    observed: Mutex<Vec<BlockIdExt>>,
}
impl CandidateEffects {
    fn validated_roots(&self) -> Vec<UInt256> {
        self.validations.lock().unwrap().iter().map(|(root, _)| root.clone()).collect()
    }
}
impl SessionListener for CandidateEffects {
    fn on_candidate(
        &self,
        _: BlockSourceInfo,
        root_hash: BlockHash,
        _: BlockPayloadPtr,
        _: BlockPayloadPtr,
        callback: ValidatorBlockCandidateDecisionCallback,
    ) {
        self.validations.lock().unwrap().push((root_hash, Some(callback)));
    }
    fn on_generate_slot(
        &self,
        _: BlockSourceInfo,
        _: AsyncCollationRequestPtr,
        _: CollationParentHint,
        _: ValidatorBlockCandidateCallback,
    ) {
    }
    fn on_block_committed(
        &self,
        _: BlockSourceInfo,
        _: BlockHash,
        _: BlockHash,
        _: BlockPayloadPtr,
        _: rtos_block::BlockSignaturesVariant,
        _: Vec<(PublicKeyHash, BlockPayloadPtr)>,
        _: SessionStats,
    ) {
    }
    fn on_block_skipped(&self, _: u32) {}
    fn get_approved_candidate(
        &self,
        _: PublicKey,
        _: BlockHash,
        _: BlockHash,
        _: BlockHash,
        _: ValidatorBlockCandidateCallback,
    ) {
    }
    fn on_candidate_observed(
        &self,
        block_id: BlockIdExt,
        _: BlockPayloadPtr,
        _: BlockPayloadPtr,
        _: CandidateObservedFlags,
    ) {
        self.observed.lock().unwrap().push(block_id);
    }
    fn on_authenticated_candidate(&self, evidence: CandidateAuthenticationEvidence) {
        self.authenticated.lock().unwrap().push(evidence.block_id);
    }
}

fn wait_for(what: &str, timeout: Duration, mut done: impl FnMut() -> bool) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while !done() {
        anyhow::ensure!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

/// A leader-signed ordinary candidate whose body is `body`.
struct SignedCandidate {
    hash: UInt256,
    block: BlockIdExt,
    tl: rtos_api::ton::consensus::CandidateData,
}
fn ordinary_candidate(
    runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    signer: &rtos_pq_consensus::ConsensusKeyStore,
    slot: u32,
    body: &[u8],
) -> Result<SignedCandidate> {
    let inner = rtos_api::ton::validator_session::candidate::Candidate {
        src: UInt256::default(),
        round: 1,
        root_hash: UInt256::calc_file_hash(body),
        data: body.to_vec().into(),
        collated_data: Vec::new().into(),
    }
    .into_boxed();
    let inner = rtos_api::serialize_boxed(&inner)?;
    let info = crate::utils::extract_block_info_from_candidate(
        &inner,
        runtime.shard(),
        1 << 20,
        runtime.carrier_version(),
    )?
    .ok_or_else(|| anyhow::anyhow!("ordinary candidate has no block"))?;
    let hash = crate::utils::compute_candidate_id_hash(
        SlotIndex::new(slot),
        Some(&info.block_id),
        Some(&info.collated_file_hash),
        None,
    );
    let preimage = crate::utils::create_data_to_sign(
        runtime.session_id(),
        &crate::utils::create_candidate_id_to_sign(SlotIndex::new(slot), &hash),
    );
    let tl = rtos_api::ton::consensus::candidatedata::Block {
        slot: slot as i32,
        candidate: inner,
        parent: rtos_api::ton::consensus::CandidateParent::Consensus_CandidateWithoutParents,
        signature: signer.sign_consensus(&preimage)?.bytes.to_vec(),
    }
    .into_boxed();
    Ok(SignedCandidate { hash, block: info.block_id, tl })
}

/// Three validators; the local one is never the leader of the tested slot.
/// Bad-body, bad-PQ-signature, wrong-leader and wrong-source candidates (from
/// the leader, another validator and a non-member) enter through the real
/// overlay ingress and reach neither the overlay nor the listener, and a peer
/// cannot obtain them by query. The same session then takes the authenticated
/// candidate: that one reaches validation and relay authorization, and only
/// its approval produces the outbound vote.
#[test]
fn unauthenticated_candidate_triggers_no_outbound_send_through_production_session() {
    let directory = TestDirectory::new();
    let stores: Vec<_> = (0..3u8)
        .map(|i| {
            Arc::new(rtos_pq_consensus::ConsensusKeyStore::from_seed(&[0xa0 + i; 32], 0).unwrap())
        })
        .collect();
    let transports: Vec<PrivateKey> = (0..3u8)
        .map(|i| Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0xb0 + i; 32]).unwrap())
        .collect();
    let descriptors: Vec<_> = (0..3usize)
        .map(|i| {
            ValidatorDescr::with_pq_params(
                UInt256::from([i as u8 + 1; 32]),
                stores[i].consensus_key().clone(),
                1,
                UInt256::from(*transports[i].id().data()),
            )
        })
        .collect();
    let (runtime, key, mut options) =
        crate::authenticated_fixture::runtime_with_members(descriptors, transports[2].clone());
    options.first_block_timeout = Duration::from_secs(3600);
    options.standstill_timeout = Duration::from_secs(3600);
    options.bad_signature_ban_duration = Duration::from_millis(100);
    let position = |adnl: &PublicKeyHash| {
        runtime.committee().iter().position(|d| d.adnl_addr().unwrap() == *adnl).unwrap()
    };
    let local = position(transports[2].id());
    let slot = 0u32;
    let leader = (slot / runtime.slots_per_leader_window()) as usize % runtime.committee().len();
    assert_ne!(leader, local, "the fixture needs a remote leader for the tested slot");
    let by_index = |index: usize| (0..3).find(|i| position(transports[*i].id()) == index).unwrap();
    let leader_member = by_index(leader);
    let other_member = (0..3).find(|i| *i != leader_member && *i != 2).unwrap();
    let leader_adnl = transports[leader_member].id().clone();
    let other_adnl = transports[other_member].id().clone();
    let stranger = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0xc5; 32]).unwrap();

    let mut custody = rtos_pq_consensus::PqConsensusCustody::default();
    custody.install(UInt256::from([3; 32]), stores[2].clone(), 0, 0).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
        as u32;
    let signer = crate::SessionSigner::from_custody_match(
        &custody,
        &UInt256::from([3; 32]),
        &runtime.committee()[local],
        now,
    )
    .unwrap();
    let path = std::path::PathBuf::from(
        runtime.runtime_directory(directory.path().to_str().unwrap()).unwrap(),
    );
    crate::runtime_manifest::RuntimeManifest::provision_test_validator(&runtime, &path).unwrap();
    let recorder = Arc::new(OutboundRecorder::default());
    let manager = Arc::new(IngressCapture { overlay: recorder.clone(), ingress: Mutex::new(None) });
    let effects = Arc::new(CandidateEffects::default());
    let listener: Arc<dyn SessionListener + Send + Sync> = effects.clone();
    let session = crate::SessionFactory::create_authenticated_validator_session_checked(
        &options,
        runtime.clone(),
        signer,
        &key,
        path.to_str().unwrap().to_owned(),
        manager.clone(),
        Arc::downgrade(&listener),
        None,
        Some(Arc::new(RejectFinalitySink)),
        None,
    )
    .map_err(crate::SessionCreationFailure::into_error)
    .unwrap();
    session.start(vec![runtime.pin().zerostate.clone()], runtime.pin().zerostate.clone());

    let result = (|| -> Result<()> {
        let ingress =
            manager.ingress.lock().unwrap().clone().ok_or_else(|| anyhow::anyhow!("no ingress"))?;
        let wire = options.wire_profile;
        let deliver = |from: &PublicKeyHash,
                       candidate: &rtos_api::ton::consensus::CandidateData| {
            let bytes = wire.serialize(candidate).unwrap();
            ingress.on_broadcast(
                from.clone(),
                &ConsensusCommonFactory::create_block_payload(bytes),
                BroadcastSource::ConsensusOverlay,
            );
        };
        // The candidate bytes a member obtains by requestCandidate, if any.
        let query = |slot: u32, hash: &UInt256| -> Result<Option<Vec<u8>>> {
            let request = rtos_api::ton::rpc::consensus::simplex::RequestCandidate {
                id: rtos_api::ton::consensus::candidateid::CandidateId {
                    slot: slot as i32,
                    hash: hash.clone(),
                }
                .into_boxed(),
                want_candidate: true.into(),
                want_notar: false.into(),
            };
            let (send, receive) = std::sync::mpsc::channel();
            ingress.on_query(
                leader_adnl.clone(),
                &ConsensusCommonFactory::create_block_payload(wire.serialize(&request)?),
                Box::new(move |answer| {
                    let _ = send.send(answer);
                }),
            );
            let Ok(answer) = receive.recv_timeout(Duration::from_secs(10))? else {
                return Ok(None);
            };
            let answer = wire
                .deserialize(answer.data())?
                .downcast::<rtos_api::ton::consensus::simplex::CandidateAndCert>()
                .map_err(|_| anyhow::anyhow!("wrong requestCandidate answer type"))?;
            Ok(Some(answer.candidate().to_vec()).filter(|bytes| !bytes.is_empty()))
        };
        // Let start-up settle; nothing candidate-related has arrived yet.
        std::thread::sleep(Duration::from_millis(300));
        let baseline = recorder.sends();

        let good = ordinary_candidate(&runtime, &stores[leader_member], slot, b"authentic body")?;
        // Bad body: the leader signed one body, another body travels with it.
        let substituted =
            ordinary_candidate(&runtime, &stores[leader_member], slot, b"substituted body")?;
        let mut bad_body = good.tl.clone();
        let rtos_api::ton::consensus::CandidateData::Consensus_Block(ref mut block) = bad_body
        else {
            anyhow::bail!("ordinary candidate expected")
        };
        let rtos_api::ton::consensus::CandidateData::Consensus_Block(ref other) = substituted.tl
        else {
            anyhow::bail!("ordinary candidate expected")
        };
        block.candidate = other.candidate.clone();
        // Bad PQ signature over the authentic body.
        let mut bad_signature = good.tl.clone();
        let rtos_api::ton::consensus::CandidateData::Consensus_Block(ref mut block) = bad_signature
        else {
            anyhow::bail!("ordinary candidate expected")
        };
        block.signature[7] ^= 0x20;
        // Wrong leader: a validator signs and sends its own candidate for a
        // slot it does not lead.
        let wrong_leader =
            ordinary_candidate(&runtime, &stores[other_member], slot, b"usurper body")?;
        let wrong_leader_by_leader =
            ordinary_candidate(&runtime, &stores[other_member], slot, b"usurper relayed")?;

        deliver(&leader_adnl, &bad_body);
        deliver(&leader_adnl, &bad_signature);
        deliver(&other_adnl, &wrong_leader.tl);
        deliver(&leader_adnl, &wrong_leader_by_leader.tl);
        // Wrong source: the authentic leader-signed candidate from a member
        // that does not lead the slot, and from a non-member.
        deliver(&other_adnl, &good.tl);
        deliver(stranger.id(), &good.tl);

        // A peer asking for any rejected candidate gets nothing back.
        for (name, hash) in [
            ("wrong leader", &wrong_leader.hash),
            ("wrong leader via leader", &wrong_leader_by_leader.hash),
        ] {
            anyhow::ensure!(
                query(slot, hash)?.is_none(),
                "a {name} candidate was served to a peer"
            );
        }
        anyhow::ensure!(
            query(slot, &substituted.hash)?.is_none(),
            "a bad body was served to a peer"
        );
        // The query answers above passed the same receiver queue after every
        // delivery; the bad-signature ban on the leader also expires.
        std::thread::sleep(Duration::from_millis(300));
        anyhow::ensure!(
            recorder.sends() == baseline,
            "an unauthenticated candidate produced outbound sends: {:?}",
            &recorder.sends()[baseline.len()..]
        );
        anyhow::ensure!(
            effects.validated_roots().is_empty()
                && effects.authenticated.lock().unwrap().is_empty()
                && effects.observed.lock().unwrap().is_empty(),
            "an unauthenticated candidate reached the validator group"
        );

        // Positive control on the same session: the authentic candidate from
        // its leader is validated and authorized for relay.
        deliver(&leader_adnl, &good.tl);
        wait_for("validation of the authentic candidate", Duration::from_secs(10), || {
            !effects.validated_roots().is_empty()
        })?;
        anyhow::ensure!(
            effects.validated_roots() == vec![good.block.root_hash.clone()],
            "validation requests: {:?}",
            effects.validated_roots()
        );
        anyhow::ensure!(*effects.authenticated.lock().unwrap() == vec![good.block.clone()]);
        anyhow::ensure!(*effects.observed.lock().unwrap() == vec![good.block.clone()]);
        anyhow::ensure!(
            query(slot, &good.hash)? == Some(wire.serialize(&good.tl)?),
            "the authentic candidate is served to a peer"
        );
        anyhow::ensure!(recorder.sends() == baseline, "outbound before the validation decision");
        let callback = effects.validations.lock().unwrap()[0].1.take();
        callback.ok_or_else(|| anyhow::anyhow!("decision taken twice"))?(Ok(
            std::time::SystemTime::now(),
        ));
        wait_for("the notarization vote", Duration::from_secs(10), || {
            let sends = recorder.sends();
            sends.contains(&Outbound::Message(leader_adnl.clone()))
                && sends.contains(&Outbound::Message(other_adnl.clone()))
        })?;
        let added = recorder.sends()[baseline.len()..].to_vec();
        anyhow::ensure!(
            added.iter().all(|send| matches!(send, Outbound::Message(_))),
            "the authentic candidate caused a non-vote send: {added:?}"
        );
        Ok(())
    })();
    let stopped = session.stop_checked();
    let drained = session.threads_drained();
    result.unwrap();
    stopped.unwrap();
    assert!(drained);
}
