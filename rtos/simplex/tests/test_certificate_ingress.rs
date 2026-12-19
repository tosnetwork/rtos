// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Refused certificate variants pushed through a running session's ingress.
//!
//! A four-member post-quantum committee runs live sessions on nodes 0 and 1
//! (two of four votes: below quorum, so no certificate forms by itself and
//! every slot of the first window stays open). Node 3 is an adversary that
//! joins the same authenticated overlay with its own transport key and sends
//! crafted `consensus.simplex.certificate` messages, one at a time, to both
//! running nodes. Each message passes overlay delivery, the receiver's
//! source, ban, slot window and dedup gates, and reaches the controller's
//! certificate verification.
//!
//! For every refused variant of the quorum matrix (below-quorum signer set,
//! repeated, out-of-range or negative signer, a corrupted or empty
//! signature, a signature over another role, slot, block or session, or by
//! another committee) both nodes must report the verification refusal, and
//! no node may report a verified certificate. A full-quorum control
//! certificate sent the same way is then verified by both nodes, so the
//! refusals are not an artifact of a path that accepts nothing.
#![cfg(feature = "integration-test-support")]

mod pq_support;

use consensus_common::{
    BroadcastSource, ConsensusOverlayListener, ConsensusOverlayLogReplayListener,
    ConsensusOverlayManager, ConsensusOverlayPtr, QueryResponseCallback,
};
use rtos_api::{
    ton::consensus::{
        candidateid::CandidateId,
        simplex::{
            certificate::Certificate as TlCertificate,
            unsignedvote::{FinalizeVote, NotarizeVote, SkipVote},
            votesignature::VoteSignature,
            votesignatureset::VoteSignatureSet,
            Certificate as CertificateBoxed, UnsignedVote,
        },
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
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Weak,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

const TEST: &str = "simplex_certificate_ingress_matrix";
const NODES: usize = 4;
const RUNNING: [usize; 2] = [0, 1];
const ADVERSARY: usize = 3;

// ---------------------------------------------------------------------------
// What the running sessions report about certificate verification
// ---------------------------------------------------------------------------

/// Logged by the consensus controller when certificate verification refuses.
const REFUSED_LOG: &str = "on_certificate: REJECTED from";
/// Logged by the consensus controller when a certificate verifies.
const VERIFIED_LOG: &str = "on_certificate: verified certificate";

static REFUSED: AtomicUsize = AtomicUsize::new(0);
static VERIFIED: AtomicUsize = AtomicUsize::new(0);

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
        if message.contains(REFUSED_LOG) {
            REFUSED.fetch_add(1, Ordering::SeqCst);
        } else if message.contains(VERIFIED_LOG) {
            VERIFIED.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn flush(&self) {}
}

// ---------------------------------------------------------------------------
// A session listener that never collates: the sessions only need to listen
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
// The adversary's overlay endpoint
// ---------------------------------------------------------------------------

/// Counts what the running nodes send the adversary, which shows they are live.
#[derive(Default)]
struct AdversaryInbox {
    messages: AtomicUsize,
}

impl ConsensusOverlayListener for AdversaryInbox {
    fn on_message(&self, _adnl_id: PublicKeyHash, _data: &BlockPayloadPtr) {
        self.messages.fetch_add(1, Ordering::SeqCst);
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
        response_callback(Err(rtos_block::error!("the adversary answers no query")));
    }
}

impl ConsensusOverlayLogReplayListener for AdversaryInbox {
    fn on_time_changed(&self, _timestamp: SystemTime) {}
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Role {
    Notarize,
    Finalize,
    Skip,
}
const ROLES: [Role; 3] = [Role::Notarize, Role::Finalize, Role::Skip];

fn unsigned(role: Role, slot: u32, hash: &UInt256) -> UnsignedVote {
    let id = CandidateId { slot: slot as i32, hash: hash.clone() }.into_boxed();
    match role {
        Role::Notarize => NotarizeVote { id }.into_boxed(),
        Role::Finalize => FinalizeVote { id }.into_boxed(),
        Role::Skip => SkipVote { slot: slot as i32 }.into_boxed(),
    }
}

/// Signs as members of a committee whose keys come from `stores`.
struct Signers {
    stores: Vec<ConsensusKeyStore>,
}

impl Signers {
    fn of_test(test: &str) -> Self {
        let stores = (0..NODES)
            .map(|index| ConsensusKeyStore::from_seed(&pq_support::seed(test, index), 0).unwrap())
            .collect();
        Self { stores }
    }

    fn sign_all(&self, session: &UInt256, vote: &UnsignedVote) -> Vec<Vec<u8>> {
        let bytes = create_data_to_sign(session, &serialize_unsigned_vote(vote));
        self.stores
            .iter()
            .map(|store| store.sign_consensus(&bytes).unwrap().bytes.to_vec())
            .collect()
    }
}

fn certificate(vote: &UnsignedVote, signatures: &[(i32, Vec<u8>)]) -> CertificateBoxed {
    let votes = signatures
        .iter()
        .map(|(who, signature)| {
            VoteSignature { who: *who, signature: signature.clone() }.into_boxed()
        })
        .collect();
    TlCertificate { vote: vote.clone(), signatures: VoteSignatureSet { votes }.into_boxed() }
        .into_boxed()
}

fn pick(signatures: &[Vec<u8>], signers: &[usize]) -> Vec<(i32, Vec<u8>)> {
    signers.iter().map(|&i| (i as i32, signatures[i].clone())).collect()
}

/// Every refused variant of the quorum matrix for a four-member committee of
/// equal weight (quorum: three of four).
fn refused_variants(
    own: &Signers,
    other_committee: &Signers,
    session: &UInt256,
    slot: u32,
) -> Vec<(String, CertificateBoxed)> {
    let hash = UInt256::from([0x42; 32]);
    let everyone: Vec<usize> = (0..NODES).collect();
    let mut variants = Vec::new();
    for role in ROLES {
        let vote = unsigned(role, slot, &hash);
        let signatures = own.sign_all(session, &vote);
        let mut add = |case: &str, cert: CertificateBoxed| {
            variants.push((format!("{role:?} slot {slot}: {case}"), cert));
        };

        // Two of four: below quorum, in either order.
        add("below quorum", certificate(&vote, &pick(&signatures, &[0, 1])));
        add("below quorum reversed", certificate(&vote, &pick(&signatures, &[3, 2])));
        // A repeated signer padding two signers up to three entries.
        let mut duplicate = pick(&signatures, &[0, 1]);
        duplicate.push(duplicate[0].clone());
        add("duplicate signer", certificate(&vote, &duplicate));
        // Out-of-range and negative signer indexes beside a full quorum.
        for who in [NODES as i32, i32::MAX, -1] {
            let mut bad = pick(&signatures, &everyone);
            bad.push((who, signatures[0].clone()));
            add(&format!("signer index {who}"), certificate(&vote, &bad));
        }
        // One corrupted or empty signature beside full valid weight.
        for position in [0, ADVERSARY] {
            let mut corrupted = pick(&signatures, &everyone);
            corrupted[position].1[0] ^= 1;
            add(&format!("corrupted signature {position}"), certificate(&vote, &corrupted));
            let mut empty = pick(&signatures, &everyone);
            empty[position].1.clear();
            add(&format!("empty signature {position}"), certificate(&vote, &empty));
        }
        // Signatures over another role, slot, block or session.
        for other in ROLES.into_iter().filter(|other| *other != role) {
            let foreign = own.sign_all(session, &unsigned(other, slot, &hash));
            add(&format!("signed as {other:?}"), certificate(&vote, &pick(&foreign, &everyone)));
        }
        let other_slot = own.sign_all(session, &unsigned(role, slot + 1, &hash));
        add("signed for another slot", certificate(&vote, &pick(&other_slot, &everyone)));
        if role != Role::Skip {
            let other_block =
                own.sign_all(session, &unsigned(role, slot, &UInt256::from([0x43; 32])));
            add("signed for another block", certificate(&vote, &pick(&other_block, &everyone)));
        }
        let other_session = own.sign_all(&UInt256::from([0x5E; 32]), &vote);
        add("signed in another session", certificate(&vote, &pick(&other_session, &everyone)));
        // A full certificate from a committee of equal weights but other keys.
        let rotated = other_committee.sign_all(session, &vote);
        add("signed by another committee", certificate(&vote, &pick(&rotated, &everyone)));
    }
    variants
}

// ---------------------------------------------------------------------------
// The test
// ---------------------------------------------------------------------------

fn wait_until(what: &str, timeout: Duration, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + timeout;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn refused_certificate_variants_are_refused_at_live_ingress() {
    log::set_logger(&VerdictLog).unwrap();
    log::set_max_level(log::LevelFilter::Debug);

    let transports: Vec<consensus_common::PrivateKey> =
        (0..NODES).map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap()).collect();
    let shard = ShardIdent::masterchain();
    let committee = pq_support::PqCommittee::new(TEST, transports.clone(), shard.clone(), 4);
    let overlays = pq_support::authenticated(pq_support::in_process_overlay_manager(NODES));
    let options = committee.options(&SessionOptions {
        target_rate: Duration::from_millis(200),
        first_block_timeout: Duration::from_millis(1000),
        wait_for_db_init: true,
        // A refused certificate bans its sender; a ban this short has always
        // expired before the next variant is sent, so every variant reaches
        // verification instead of being dropped by the ban.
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

    // The adversary joins the authenticated overlay as member 3.
    let adversary_runtime = committee.runtime(ADVERSARY);
    let inbox = Arc::new(AdversaryInbox::default());
    let inbox_listener: Arc<dyn ConsensusOverlayListener + Send + Sync> = inbox.clone();
    let inbox_replay: Arc<dyn ConsensusOverlayLogReplayListener + Send + Sync> = inbox.clone();
    let overlay_id = adversary_runtime.overlay_short_id().unwrap();
    let overlay: ConsensusOverlayPtr = overlays
        .start_authenticated_overlay(
            &transports[ADVERSARY],
            &overlay_id,
            adversary_runtime.clone(),
            Arc::downgrade(&inbox_listener),
            Arc::downgrade(&inbox_replay),
            consensus_common::OverlayTransportType::Simplex,
        )
        .unwrap();

    let (prev, min_mc) = (vec![pq_support::zerostate()], pq_support::zerostate());
    for session in &sessions {
        session.start(prev.clone(), min_mc.clone());
    }
    // Both nodes vote to every member, the adversary included, once live.
    wait_until("the running nodes to vote", Duration::from_secs(30), || {
        inbox.messages.load(Ordering::SeqCst) >= RUNNING.len()
    });

    let session_id = adversary_runtime.session_id().clone();
    let own = Signers::of_test(TEST);
    let other_committee = Signers::of_test("simplex_certificate_ingress_other_committee");
    let adversary = transports[ADVERSARY].id().clone();
    let receivers: Vec<PublicKeyHash> =
        RUNNING.iter().map(|&i| transports[i].id().clone()).collect();
    let send = |cert: &CertificateBoxed| {
        let bytes = rtos_api::WireProfile::T0.serialize(cert).unwrap();
        let payload = consensus_common::ConsensusCommonFactory::create_block_payload(bytes.into());
        for receiver in &receivers {
            overlay.send_message(receiver, &adversary, &payload, false);
        }
    };

    let mut variants = Vec::new();
    for slot in [0, 1] {
        variants.extend(refused_variants(&own, &other_committee, &session_id, slot));
    }
    for (name, cert) in &variants {
        let refused = REFUSED.load(Ordering::SeqCst);
        send(cert);
        // A verified variant ends the wait at once and fails below.
        wait_until(&format!("both nodes to refuse {name}"), Duration::from_secs(10), || {
            REFUSED.load(Ordering::SeqCst) >= refused + RUNNING.len()
                || VERIFIED.load(Ordering::SeqCst) > 0
        });
        assert_eq!(VERIFIED.load(Ordering::SeqCst), 0, "{name} was verified");
    }
    // Wait out any straggler so a late verdict cannot hide behind the control.
    thread::sleep(Duration::from_millis(200));
    assert_eq!(REFUSED.load(Ordering::SeqCst), variants.len() * RUNNING.len());
    assert_eq!(VERIFIED.load(Ordering::SeqCst), 0, "a refused variant was verified");

    // Control: the full committee's skip certificate for slot 0, sent the
    // same way, is verified by both running nodes.
    let vote = unsigned(Role::Skip, 0, &UInt256::default());
    let signatures = own.sign_all(&session_id, &vote);
    send(&certificate(&vote, &pick(&signatures, &(0..NODES).collect::<Vec<_>>())));
    wait_until("both nodes to verify the control", Duration::from_secs(10), || {
        VERIFIED.load(Ordering::SeqCst) >= RUNNING.len()
    });
    assert_eq!(REFUSED.load(Ordering::SeqCst), variants.len() * RUNNING.len());

    overlays.stop_overlay(&overlay_id, &overlay);
    for session in &sessions {
        session.stop();
    }
    drop(sessions);
    let _ = std::fs::remove_dir_all(&db);
    println!(
        "{} refused variants refused by {} live nodes each; control verified",
        variants.len(),
        RUNNING.len()
    );
}
