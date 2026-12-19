// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Transport source authorization at a running session's group entry.
//!
//! A four-member post-quantum committee runs live sessions on nodes 0 and 1:
//! two of four votes, below the three-of-four quorum, so no certificate forms
//! by itself and every slot of the first window waits for a third vote. Two
//! further identities join the same authenticated private overlay with their
//! own transport keys:
//!
//! - member 3, a committee member that also acts as a creator (it leads
//!   slots of its own window) and as a relay of the running nodes' votes;
//! - an observer, a total-set member outside the committee, which protocol 2
//!   admits to the private overlay without a validator index.
//!
//! Once both running nodes have skip-voted a slot S, these identities try to
//! sign as someone else for S, one message at a time:
//!
//! - the creator sends a skip vote signed with member 2's key;
//! - the relay forwards node 0's genuine skip vote under its own transport;
//! - the observer sends a skip vote signed with member 2's key, and one
//!   signed with its own key;
//! - the creator and the observer each send a skip certificate carrying both
//!   running nodes' genuine signatures and a member-2 signature made with
//!   their own key.
//!
//! Each message must reach the running nodes' receiver and be refused there,
//! by both nodes: a vote is checked against the key of the transport it
//! arrived from, a transport without a validator index cannot vote at all,
//! and a certificate's every signature is checked against its claimed signer.
//! Any accepted forgery would complete a quorum for S, and the running nodes
//! relay every certificate they form, so the members' inbox must see none.
//! The control is member 3's own skip vote for S: it completes the quorum,
//! and both running nodes then relay the skip certificate for S.
#![cfg(feature = "integration-test-support")]

mod pq_support;

use consensus_common::{
    BroadcastSource, ConsensusOverlayListener, ConsensusOverlayLogReplayListener,
    ConsensusOverlayManagerPtr, ConsensusOverlayPtr, QueryResponseCallback,
};
use rtos_api::{
    ton::consensus::simplex::{
        certificate::Certificate as TlCertificate, unsignedvote::SkipVote, vote::Vote as TlVote,
        votesignature::VoteSignature, votesignatureset::VoteSignatureSet,
        Certificate as CertificateBoxed, UnsignedVote, Vote as TlVoteBoxed,
    },
    IntoBoxed,
};
use rtos_block::{Ed25519KeyOption, ShardIdent, UInt256, ZeroizingBytes};
use rtos_pq_consensus::ConsensusKeyStore;
use simplex::{
    utils::{create_data_to_sign, serialize_unsigned_vote},
    BlockHash, BlockPayloadPtr, BlockSourceInfo, PublicKey, PublicKeyHash, SessionListener,
    SessionOptions, SessionPtr, ValidatorBlockCandidateCallback,
    ValidatorBlockCandidateDecisionCallback,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, Weak,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

const TEST: &str = "simplex_source_authorization";
const NODES: usize = 4;
const RUNNING: [usize; 2] = [0, 1];
const CREATOR: usize = 3;
const IMPERSONATED: usize = 2;

// ---------------------------------------------------------------------------
// What the running sessions report
// ---------------------------------------------------------------------------

/// A vote whose signature does not verify under its transport's member key.
const FORGED_VOTE_LOG: &str = "MISBEHAVIOR: Dropping invalid vote from validator";
/// A vote from a transport that has no validator index.
const NON_VALIDATOR_LOG: &str = "dropping vote from non-validator transport";
/// Certificate verification refused / succeeded.
const CERT_REFUSED_LOG: &str = "on_certificate: REJECTED from";
const CERT_VERIFIED_LOG: &str = "on_certificate: verified certificate";

static FORGED_VOTES: AtomicUsize = AtomicUsize::new(0);
static NON_VALIDATOR_VOTES: AtomicUsize = AtomicUsize::new(0);
static CERTS_REFUSED: AtomicUsize = AtomicUsize::new(0);
static CERTS_VERIFIED: AtomicUsize = AtomicUsize::new(0);

struct VerdictLog;

impl log::Log for VerdictLog {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.target().starts_with("simplex") && metadata.level() <= log::Level::Debug
    }
    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = record.args().to_string();
        for (needle, counter) in [
            (FORGED_VOTE_LOG, &FORGED_VOTES),
            (NON_VALIDATOR_LOG, &NON_VALIDATOR_VOTES),
            (CERT_REFUSED_LOG, &CERTS_REFUSED),
            (CERT_VERIFIED_LOG, &CERTS_VERIFIED),
        ] {
            if message.contains(needle) {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
    fn flush(&self) {}
}

fn verdicts() -> [usize; 4] {
    [&FORGED_VOTES, &NON_VALIDATOR_VOTES, &CERTS_REFUSED, &CERTS_VERIFIED]
        .map(|counter| counter.load(Ordering::SeqCst))
}

// ---------------------------------------------------------------------------
// A session listener that never collates: the sessions only need to vote
// ---------------------------------------------------------------------------

struct QuietListener;

impl SessionListener for QuietListener {
    fn on_candidate(
        &self,
        _source_info: BlockSourceInfo,
        _root_hash: BlockHash,
        _data: BlockPayloadPtr,
        _collated_data: BlockPayloadPtr,
        callback: ValidatorBlockCandidateDecisionCallback,
    ) {
        callback(Err(rtos_block::error!("this test validates no candidate")));
    }
    fn on_generate_slot(
        &self,
        _source_info: BlockSourceInfo,
        _request: simplex::AsyncCollationRequestPtr,
        _parent: consensus_common::CollationParentHint,
        callback: ValidatorBlockCandidateCallback,
    ) {
        callback(Err(rtos_block::error!("this test collates no block")));
    }
    fn on_block_committed(
        &self,
        _source_info: BlockSourceInfo,
        _root_hash: BlockHash,
        _file_hash: BlockHash,
        _data: BlockPayloadPtr,
        _signatures: rtos_block::BlockSignaturesVariant,
        _approve_signatures: Vec<(PublicKeyHash, BlockPayloadPtr)>,
        _stats: consensus_common::SessionStats,
    ) {
        panic!("a Simplex session never commits through the catchain callback");
    }
    fn on_block_skipped(&self, _round: u32) {}
    fn get_approved_candidate(
        &self,
        _source: PublicKey,
        _root_hash: BlockHash,
        _file_hash: BlockHash,
        _collated_data_hash: BlockHash,
        _callback: ValidatorBlockCandidateCallback,
    ) {
        panic!("a Simplex session never asks for an approved candidate");
    }
}

// ---------------------------------------------------------------------------
// The adversaries' overlay endpoints
// ---------------------------------------------------------------------------

/// What the running nodes send one adversary identity: their skip votes,
/// raw and by (sender, slot), and the slots of skip certificates they relay.
#[derive(Default)]
struct Inbox {
    skip_votes: Mutex<HashMap<(PublicKeyHash, u32), (Vec<u8>, Vec<u8>)>>,
    skip_certificates: Mutex<HashMap<u32, HashSet<PublicKeyHash>>>,
}

impl Inbox {
    fn skip_vote(&self, from: &PublicKeyHash, slot: u32) -> Option<(Vec<u8>, Vec<u8>)> {
        self.skip_votes.lock().unwrap().get(&(from.clone(), slot)).cloned()
    }
    fn certificate_senders(&self, slot: u32) -> usize {
        self.skip_certificates.lock().unwrap().get(&slot).map_or(0, |from| from.len())
    }
}

impl ConsensusOverlayListener for Inbox {
    fn on_message(&self, adnl_id: PublicKeyHash, data: &BlockPayloadPtr) {
        let Ok(message) = rtos_api::WireProfile::T0.deserialize(data.data()) else {
            return;
        };
        match message.downcast::<TlVoteBoxed>() {
            Ok(TlVoteBoxed::Consensus_Simplex_Vote(vote)) => {
                if let UnsignedVote::Consensus_Simplex_SkipVote(skip) = &vote.vote {
                    self.skip_votes.lock().unwrap().insert(
                        (adnl_id, skip.slot as u32),
                        (data.data().to_vec(), vote.signature.to_vec()),
                    );
                }
            }
            Err(message) => {
                if let Ok(CertificateBoxed::Consensus_Simplex_Certificate(cert)) =
                    message.downcast::<CertificateBoxed>()
                {
                    if let UnsignedVote::Consensus_Simplex_SkipVote(skip) = &cert.vote {
                        self.skip_certificates
                            .lock()
                            .unwrap()
                            .entry(skip.slot as u32)
                            .or_default()
                            .insert(adnl_id);
                    }
                }
            }
        }
    }
    fn on_broadcast(
        &self,
        _source_key_hash: PublicKeyHash,
        _data: &BlockPayloadPtr,
        _source: BroadcastSource,
    ) {
    }
    fn on_query(
        &self,
        _adnl_id: PublicKeyHash,
        _data: &BlockPayloadPtr,
        response_callback: QueryResponseCallback,
    ) {
        response_callback(Err(rtos_block::error!("an adversary answers no query")));
    }
}

impl ConsensusOverlayLogReplayListener for Inbox {
    fn on_time_changed(&self, _timestamp: SystemTime) {}
}

/// One adversary identity on the authenticated private overlay.
struct Endpoint {
    transport: consensus_common::PrivateKey,
    overlay: ConsensusOverlayPtr,
    overlay_id: PublicKeyHash,
    inbox: Arc<Inbox>,
    _listener: Arc<dyn ConsensusOverlayListener + Send + Sync>,
    _replay: Arc<dyn ConsensusOverlayLogReplayListener + Send + Sync>,
}

impl Endpoint {
    fn join(
        overlays: &ConsensusOverlayManagerPtr,
        transport: consensus_common::PrivateKey,
        runtime: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
    ) -> Self {
        let inbox = Arc::new(Inbox::default());
        let listener: Arc<dyn ConsensusOverlayListener + Send + Sync> = inbox.clone();
        let replay: Arc<dyn ConsensusOverlayLogReplayListener + Send + Sync> = inbox.clone();
        let overlay_id = runtime.overlay_short_id().unwrap();
        let overlay = overlays
            .start_authenticated_overlay(
                &transport,
                &overlay_id,
                runtime,
                Arc::downgrade(&listener),
                Arc::downgrade(&replay),
                consensus_common::OverlayTransportType::Simplex,
            )
            .unwrap();
        Self { transport, overlay, overlay_id, inbox, _listener: listener, _replay: replay }
    }

    fn send(&self, receivers: &[PublicKeyHash], bytes: &[u8]) {
        let payload =
            consensus_common::ConsensusCommonFactory::create_block_payload(bytes.to_vec());
        for receiver in receivers {
            self.overlay.send_message(receiver, self.transport.id(), &payload, false);
        }
    }
}

// ---------------------------------------------------------------------------
// Votes and certificates
// ---------------------------------------------------------------------------

fn skip(slot: u32) -> UnsignedVote {
    SkipVote { slot: slot as i32 }.into_boxed()
}

fn sign(store: &ConsensusKeyStore, session: &UInt256, vote: &UnsignedVote) -> Vec<u8> {
    let bytes = create_data_to_sign(session, &serialize_unsigned_vote(vote));
    store.sign_consensus(&bytes).unwrap().bytes.to_vec()
}

fn vote_bytes(vote: &UnsignedVote, signature: Vec<u8>) -> Vec<u8> {
    let boxed: TlVoteBoxed =
        TlVote { vote: vote.clone(), signature: signature.into() }.into_boxed();
    rtos_api::WireProfile::T0.serialize(&boxed).unwrap()
}

fn certificate_bytes(vote: &UnsignedVote, signatures: &[(i32, Vec<u8>)]) -> Vec<u8> {
    let votes = signatures
        .iter()
        .map(|(who, signature)| {
            VoteSignature { who: *who, signature: signature.clone().into() }.into_boxed()
        })
        .collect();
    let cert: CertificateBoxed =
        TlCertificate { vote: vote.clone(), signatures: VoteSignatureSet { votes }.into_boxed() }
            .into_boxed();
    rtos_api::WireProfile::T0.serialize(&cert).unwrap()
}

fn wait_until(what: &str, timeout: Duration, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + timeout;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

#[test]
fn creator_relay_and_observer_cannot_sign_as_another_member() {
    log::set_logger(&VerdictLog).unwrap();
    log::set_max_level(log::LevelFilter::Debug);

    let transports: Vec<consensus_common::PrivateKey> =
        (0..NODES).map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap()).collect();
    let observer_transport = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
    let shard = ShardIdent::masterchain();
    let committee = pq_support::PqCommittee::new(TEST, transports.clone(), shard.clone(), 4)
        .with_observers(vec![observer_transport.clone()]);
    let overlays = pq_support::authenticated(pq_support::in_process_overlay_manager(NODES + 1));
    let options = committee.options(&SessionOptions {
        target_rate: Duration::from_millis(200),
        first_block_timeout: Duration::from_millis(500),
        wait_for_db_init: true,
        // A refused vote or certificate bans its sender; a ban this short has
        // always expired before the next message, so each one reaches the
        // check under test instead of being dropped by the ban.
        bad_signature_ban_duration: Duration::from_millis(1),
        ..Default::default()
    });

    let db = std::env::temp_dir().join(format!("{TEST}-{}", std::process::id()));
    let listener: Arc<dyn SessionListener + Send + Sync> = Arc::new(QuietListener);
    let sessions: Vec<SessionPtr> = RUNNING
        .iter()
        .map(|&index| {
            committee
                .create_session(
                    index,
                    &options,
                    db.join(format!("node{index}")).to_string_lossy().into_owned(),
                    overlays.clone(),
                    Arc::downgrade(&listener) as Weak<dyn SessionListener + Send + Sync>,
                )
                .unwrap()
        })
        .collect();

    // Both adversary identities are admitted to the same private overlay: the
    // creator as validator 3, the observer without a validator index.
    let creator_runtime = committee.runtime(CREATOR);
    let observer_runtime = committee.observer_runtime(0);
    assert_eq!(
        creator_runtime.local_role(),
        consensus_common::session_runtime::LocalRole::Validator(CREATOR as u32)
    );
    assert_eq!(
        observer_runtime.local_role(),
        consensus_common::session_runtime::LocalRole::Observer
    );
    assert_eq!(creator_runtime.session_id(), observer_runtime.session_id());
    let creator = Endpoint::join(&overlays, transports[CREATOR].clone(), creator_runtime.clone());
    let observer = Endpoint::join(&overlays, observer_transport.clone(), observer_runtime);

    let (prev, min_mc) = (vec![pq_support::zerostate()], pq_support::zerostate());
    for session in &sessions {
        session.start(prev.clone(), min_mc.clone());
    }

    // Wait for a slot both running nodes have skip-voted.
    let running: Vec<PublicKeyHash> = RUNNING.iter().map(|&i| transports[i].id().clone()).collect();
    let slot = {
        let found = Mutex::new(None);
        wait_until("both running nodes to skip-vote one slot", Duration::from_secs(60), || {
            let votes = creator.inbox.skip_votes.lock().unwrap();
            let slots = votes.keys().filter(|(from, _)| from == &running[0]).map(|(_, s)| *s);
            let common = slots.filter(|s| votes.contains_key(&(running[1].clone(), *s))).min();
            *found.lock().unwrap() = common;
            common.is_some()
        });
        found.into_inner().unwrap().unwrap()
    };
    assert_eq!(creator.inbox.certificate_senders(slot), 0, "a quorum formed without a third vote");

    let session = creator_runtime.session_id().clone();
    let stores: Vec<ConsensusKeyStore> = (0..NODES)
        .map(|index| ConsensusKeyStore::from_seed(&pq_support::seed(TEST, index), 0).unwrap())
        .collect();
    let observer_store =
        ConsensusKeyStore::from_seed(&pq_support::seed(&format!("{TEST}/observer"), 0), 0).unwrap();
    let vote = skip(slot);
    let (relayed, node0_signature) = creator.inbox.skip_vote(&running[0], slot).unwrap();
    let (_, node1_signature) = creator.inbox.skip_vote(&running[1], slot).unwrap();
    let genuine = |forged: Vec<u8>| {
        vec![
            (0, node0_signature.clone()),
            (1, node1_signature.clone()),
            (IMPERSONATED as i32, forged),
        ]
    };

    // Each attempt: who sends what, and which refusal both nodes must report
    // (an index into `verdicts()`).
    let attempts: Vec<(&str, &Endpoint, Vec<u8>, usize)> = vec![
        (
            "creator votes with member 2's signature",
            &creator,
            vote_bytes(&vote, sign(&stores[IMPERSONATED], &session, &vote)),
            0,
        ),
        ("relay forwards node 0's vote as its own transport", &creator, relayed.clone(), 0),
        (
            "observer votes with member 2's signature",
            &observer,
            vote_bytes(&vote, sign(&stores[IMPERSONATED], &session, &vote)),
            1,
        ),
        (
            "observer votes with its own signature",
            &observer,
            vote_bytes(&vote, sign(&observer_store, &session, &vote)),
            1,
        ),
        (
            "creator certifies member 2 with its own key",
            &creator,
            certificate_bytes(&vote, &genuine(sign(&stores[CREATOR], &session, &vote))),
            2,
        ),
        (
            "observer certifies member 2 with its own key",
            &observer,
            certificate_bytes(&vote, &genuine(sign(&observer_store, &session, &vote))),
            2,
        ),
    ];
    for (name, endpoint, bytes, refusal) in &attempts {
        let before = verdicts();
        endpoint.send(&running, bytes);
        wait_until(&format!("both nodes to refuse: {name}"), Duration::from_secs(10), || {
            verdicts()[*refusal] >= before[*refusal] + RUNNING.len()
                || verdicts()[3] > before[3]
                || creator.inbox.certificate_senders(slot) > 0
        });
        assert_eq!(verdicts()[3], before[3], "{name}: a certificate verified");
        assert_eq!(creator.inbox.certificate_senders(slot), 0, "{name}: completed a quorum");
    }
    // Wait out any straggler: no forgery may complete the quorum late.
    thread::sleep(Duration::from_millis(500));
    assert_eq!(creator.inbox.certificate_senders(slot), 0, "a forgery completed the quorum");
    assert_eq!(observer.inbox.certificate_senders(slot), 0);
    assert_eq!(verdicts()[3], 0, "a forged certificate verified");

    // Control: member 3's own skip vote completes the quorum, and both running
    // nodes relay the skip certificate they formed for the slot.
    creator.send(&running, &vote_bytes(&vote, sign(&stores[CREATOR], &session, &vote)));
    wait_until("both nodes to relay the skip certificate", Duration::from_secs(10), || {
        creator.inbox.certificate_senders(slot) >= RUNNING.len()
    });
    let [forged, non_validator, refused, _] = verdicts();

    overlays.stop_overlay(&creator.overlay_id, &creator.overlay);
    overlays.stop_overlay(&observer.overlay_id, &observer.overlay);
    for session in &sessions {
        session.stop();
    }
    drop(sessions);
    let _ = std::fs::remove_dir_all(&db);
    println!(
        "slot {slot}: {} attempts refused by {} live nodes (forged votes {forged}, \
         non-validator votes {non_validator}, refused certificates {refused}); control relayed",
        attempts.len(),
        RUNNING.len()
    );
}
