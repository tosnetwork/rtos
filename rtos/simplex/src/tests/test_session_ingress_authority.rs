// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A running session's Receiver gives no authority to a key set other than the
//! session's own.
use super::{Listener, RejectFinalitySink};
use crate::{
    authenticated_fixture::TestDirectory,
    block::{RawCandidateId, SlotIndex, ValidatorIndex},
    certificate::{Certificate, VoteSignature},
    session::SessionImpl,
    session_processor::SessionProcessor,
    simplex_state::{SkipVote, Vote},
    tests::test_receiver::authenticated_receiver::CaptureManager,
    utils, SessionListener,
};
use consensus_common::{
    BlockPayloadPtr, BroadcastSource, ConsensusCommonFactory, ConsensusOverlayListener,
};
use rtos_api::{
    ton::{
        consensus::{candidatedata, candidateid::CandidateId as TlCandidateId},
        rpc::consensus::simplex::RequestCandidate,
    },
    IntoBoxed,
};
use rtos_block::{Ed25519KeyOption, Result, ShardIdent, UInt256, ValidatorDescr, ZeroizingBytes};
use rtos_pq_consensus::ConsensusKeyStore;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Messages the session's validators would send, signed by `keys`.
struct Signer<'a> {
    session: UInt256,
    profile: rtos_api::WireProfile,
    keys: [&'a ConsensusKeyStore; 2],
}

impl Signer<'_> {
    fn vote_signature(&self, key: &ConsensusKeyStore, vote: &Vote) -> Vec<u8> {
        let unsigned = utils::vote_to_tl_unsigned(vote).unwrap();
        let preimage =
            utils::create_data_to_sign(&self.session, &utils::serialize_unsigned_vote(&unsigned));
        key.sign_consensus(&preimage).unwrap().bytes.to_vec()
    }

    fn payload<T: rtos_api::BoxedSerialize>(&self, object: &T) -> BlockPayloadPtr {
        ConsensusCommonFactory::create_block_payload(self.profile.serialize(object).unwrap())
    }

    /// A skip vote of validator `index` for `slot`.
    fn skip_vote(&self, index: usize, slot: u32) -> BlockPayloadPtr {
        let vote = Vote::Skip(SkipVote { slot: SlotIndex::new(slot) });
        let signature = self.vote_signature(self.keys[index], &vote);
        self.payload(
            &rtos_api::ton::consensus::simplex::vote::Vote {
                vote: utils::vote_to_tl_unsigned(&vote).unwrap(),
                signature,
            }
            .into_boxed(),
        )
    }

    /// A skip certificate for `slot` carrying both validators' signatures.
    fn skip_certificate(&self, slot: u32) -> BlockPayloadPtr {
        let vote = Vote::Skip(SkipVote { slot: SlotIndex::new(slot) });
        let signatures = self
            .keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                VoteSignature::new(
                    ValidatorIndex::new(index as u32),
                    self.vote_signature(key, &vote),
                )
            })
            .collect();
        self.payload(&Certificate::new(vote, signatures).to_tl().unwrap())
    }

    /// An empty candidate for `slot` led by validator `index`.
    fn candidate(&self, index: usize, slot: u32) -> (RawCandidateId, BlockPayloadPtr) {
        let parent = (SlotIndex::new(slot - 1), UInt256::from([5; 32]));
        let block = crate::pq_fixture::block_id("empty");
        let hash = utils::compute_candidate_id_hash_empty(&block, (parent.0, &parent.1));
        let preimage = utils::create_data_to_sign(
            &self.session,
            &utils::create_candidate_id_to_sign(SlotIndex::new(slot), &hash),
        );
        let candidate = candidatedata::Empty {
            slot: slot as i32,
            parent: TlCandidateId { slot: (slot - 1) as i32, hash: parent.1 }.into_boxed(),
            block,
            signature: self.keys[index].sign_consensus(&preimage).unwrap().bytes.to_vec(),
        }
        .into_boxed();
        (RawCandidateId { slot: SlotIndex::new(slot), hash }, self.payload(&candidate))
    }
}

/// A running authenticated session receives, through the Receiver its overlay
/// feeds, a skip vote, a skip certificate and a candidate. Signed by the
/// session's own validator keys, each one reaches the session: the FSM counts
/// the vote and holds the certificate, and the candidate is stored. Signed by
/// another key set at the same validator indices, each one is refused: the
/// Receiver delivers neither the vote nor the candidate, and the session holds
/// no vote weight, no certificate and no candidate for their slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn running_session_receiver_refuses_wrong_set_vote_certificate_and_candidate() {
    use adnl::{
        node::{AdnlNode, AdnlNodeConfig},
        DhtNode, NetworkStack, OverlayNode, RldpNode,
    };
    let store = |seed| ConsensusKeyStore::from_seed(&[seed; 32], 0).unwrap();
    let own = [store(0xa1), store(0xa2)];
    let other = [store(0xb1), store(0xb2)];
    let (_, transport) = crate::pq_fixture::members();
    let descriptor = |index: u8, key: &ConsensusKeyStore, adnl: &UInt256| {
        ValidatorDescr::with_pq_params(
            UInt256::from([index + 1; 32]),
            key.consensus_key().clone(),
            u64::from(index) + 1,
            adnl.clone(),
        )
    };
    let committee: Vec<_> = (0..2)
        .map(|i| {
            descriptor(i, &own[i as usize], &UInt256::from(*transport[i as usize].id().data()))
        })
        .collect();
    // A non-validator member of the overlay that forwards certificates.
    let forwarder =
        Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x7a; 32]).unwrap().id().clone();
    let mut total = committee.clone();
    total.push(descriptor(8, &store(0xc1), &UInt256::from(*forwarder.data())));
    let local = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x71; 32]).unwrap();
    let (runtime, key, options) = crate::authenticated_fixture::runtime_with_total_set(
        committee,
        total,
        local,
        ShardIdent::masterchain(),
        0,
        false,
    );
    let validators = [transport[0].id().clone(), transport[1].id().clone()];
    let signer = |keys| Signer {
        session: runtime.session_id().clone(),
        profile: options.wire_profile,
        keys,
    };
    let (own, other) = (signer([&own[0], &own[1]]), signer([&other[0], &other[1]]));

    let (_, config) =
        AdnlNodeConfig::from_ip_address_and_private_keys("127.0.0.1:0", vec![([0x71; 32], 0)])
            .unwrap();
    let adnl = AdnlNode::with_config(config).await.unwrap();
    let dht = DhtNode::with_adnl_node(adnl.clone(), 0).unwrap();
    let overlay =
        OverlayNode::with_params_and_profile(adnl.clone(), &[25; 32], 0, rtos_api::WireProfile::T0)
            .unwrap();
    let rldp = RldpNode::with_params(adnl.clone(), vec![overlay.clone()], None).unwrap();
    overlay.set_rldp(rldp.clone()).unwrap();
    let stack = Arc::new(NetworkStack { adnl: adnl.clone(), dht, overlay, rldp, quic: None });
    adnl.start_over_udp(vec![stack.overlay.clone(), stack.dht.clone(), stack.rldp.clone()])
        .await
        .unwrap();
    let actual = ConsensusCommonFactory::create_adnl_overlay_manager(
        tokio::runtime::Handle::current(),
        stack,
        None,
        false,
    )
    .unwrap();
    let manager =
        Arc::new(CaptureManager { actual, ingress: Mutex::new(None), overlay: Mutex::new(None) });
    let directory = TestDirectory::new();
    let listener: Arc<dyn SessionListener + Send + Sync> = Arc::new(Listener::default());
    let session = crate::SessionFactory::create_authenticated_session(
        &options,
        runtime.clone(),
        &key,
        directory.path().join("observer").to_string_lossy().into_owned(),
        manager.clone(),
        Arc::downgrade(&listener),
        None,
        Some(Arc::new(RejectFinalitySink)),
    )
    .unwrap();
    session.start(vec![runtime.pin().zerostate.clone()], runtime.pin().zerostate.clone());

    let result = (|| -> Result<()> {
        let ingress: Arc<dyn ConsensusOverlayListener + Send + Sync> = manager
            .ingress
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("the session registered no overlay listener"))?;
        let queue = session
            .as_any()
            .downcast_ref::<SessionImpl>()
            .ok_or_else(|| anyhow::anyhow!("not a SessionImpl"))?
            .main_task_queue
            .clone();
        // Runs `read` on the session's processor after everything the
        // Receiver has already posted to it.
        let inspect = |read: Box<dyn FnOnce(&mut SessionProcessor) -> bool + Send>| {
            let (send, receive) = std::sync::mpsc::channel();
            queue.post_closure(Box::new(move |processor: &mut SessionProcessor| {
                let _ = send.send(read(processor));
            }));
            receive.recv_timeout(Duration::from_secs(10))
        };
        let eventually =
            |what: &str,
             read: &dyn Fn() -> Box<dyn FnOnce(&mut SessionProcessor) -> bool + Send>| {
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    if inspect(read())? {
                        return Ok(());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                anyhow::bail!("{what} never reached the session")
            };
        let slots = options.slots_per_leader_window;
        anyhow::ensure!(slots > 0);
        // Validator 0 leads even windows.
        let (own_candidate_slot, other_candidate_slot) = (20 * slots + 1, 22 * slots + 1);

        // The session's own keys: each message reaches the session.
        ingress.on_message(validators[1].clone(), &own.skip_vote(1, 5));
        eventually("a vote of the session's set", &|| {
            Box::new(|p| p.skip_state_for_test(SlotIndex::new(5)).0 > 0)
        })?;
        ingress.on_message(forwarder.clone(), &own.skip_certificate(7));
        eventually("a certificate of the session's set", &|| {
            Box::new(|p| p.skip_state_for_test(SlotIndex::new(7)).1)
        })?;
        let (own_id, payload) = own.candidate(0, own_candidate_slot);
        ingress.on_broadcast(validators[0].clone(), &payload, BroadcastSource::ConsensusOverlay);
        eventually("a candidate of the session's set", &|| {
            let id = own_id.clone();
            Box::new(move |p| p.has_received_candidate_for_test(&id))
        })?;

        // Another key set for the same validators, each message from a
        // sender that has not misbehaved before.
        ingress.on_message(validators[1].clone(), &other.skip_vote(1, 6));
        ingress.on_message(forwarder.clone(), &other.skip_certificate(8));
        let (other_id, payload) = other.candidate(0, other_candidate_slot);
        ingress.on_broadcast(validators[0].clone(), &payload, BroadcastSource::ConsensusOverlay);
        // A query passes the Receiver's queue after the three messages, so its
        // answer means the Receiver has handled them and posted whatever it
        // delivers to the session before the inspection below.
        let query = RequestCandidate {
            id: TlCandidateId { slot: own_candidate_slot as i32, hash: own_id.hash.clone() }
                .into_boxed(),
            want_candidate: true.into(),
            want_notar: false.into(),
        };
        let (send, receive) = std::sync::mpsc::channel();
        ingress.on_query(
            runtime.local_adnl().clone(),
            &own.payload(&query),
            Box::new(move |result| {
                let _ = send.send(result.is_ok());
            }),
        );
        receive.recv_timeout(Duration::from_secs(10))?;
        let (send, receive) = std::sync::mpsc::channel();
        queue.post_closure(Box::new(move |processor: &mut SessionProcessor| {
            let _ = send.send(processor.delivered_for_test());
        }));
        let delivered = receive.recv_timeout(Duration::from_secs(10))?;
        // The Receiver checks vote and candidate signatures itself and drops a
        // refused one. Certificates are checked by the session's consensus
        // controller, the first verifier on their path, as in the native pool.
        for message in [("vote", 5), ("certificate", 7), ("candidate", own_candidate_slot)] {
            anyhow::ensure!(delivered.contains(&message), "{message:?} was not delivered");
        }
        for message in [("vote", 6), ("candidate", other_candidate_slot)] {
            anyhow::ensure!(
                !delivered.contains(&message),
                "the Receiver delivered {message:?} signed by another key set"
            );
        }
        let vote = inspect(Box::new(|p| p.skip_state_for_test(SlotIndex::new(6)).0 > 0))?;
        let certificate = inspect(Box::new(|p| p.skip_state_for_test(SlotIndex::new(8)).1))?;
        let candidate = inspect(Box::new(move |p| p.has_received_candidate_for_test(&other_id)))?;
        anyhow::ensure!(!vote, "the session counted a vote signed by another key set");
        anyhow::ensure!(!certificate, "the session holds a certificate signed by another key set");
        anyhow::ensure!(!candidate, "the session stored a candidate signed by another key set");
        Ok(())
    })();
    let stopped = session.stop_checked();
    let drained = session.threads_drained();
    drop(session);
    drop(manager);
    adnl.stop_checked().await.unwrap();
    stopped.unwrap();
    assert!(drained);
    result.unwrap();
}
