/*
 * RTOS project modifications (2026-10-10): project and crate naming; typed Simplex protocol and membership admission; explicit target wire profile integration.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Receiver implementation for Simplex consensus
//!
//! The Receiver is the network layer for Simplex consensus:
//! - Hides overlay operations, exposes deserialized TL objects
//! - Acts as an actor with its own thread
//! - Created by Session and passed to SessionProcessor
//!
//! Reference: rtos/catchain/src/receiver.rs
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────┐
//! │ Receiver                                                                │
//! │                                                                         │
//! │  ┌─────────────────────────────────────────────────────────────────┐    │
//! │  │ Processing Thread (SXRCV:{session_id})                          │    │
//! │  │                                                                 │    │
//! │  │  - Pull task queue for incoming messages                        │    │
//! │  │  - Deserialize TL, validate signatures                          │    │
//! │  │  - Deduplicate per-slot (avoid reprocessing same vote)          │    │
//! │  │  - Forward to ReceiverListener (SessionProcessor)               │    │
//! │  │  - Metrics dump (30s), activity tick, shuffle send order (10s)  │    │
//! │  └─────────────────────────────────────────────────────────────────┘    │
//! │                         ▲                       │                       │
//! │                         │ incoming              │ outgoing              │
//! │                         │                       ▼                       │
//! │  ┌───────────────────────────────────────────────────────────────────┐  │
//! │  │ ConsensusOverlay (from ConsensusOverlayManager)                   │  │
//! │  │  - Incoming: on_message(), on_broadcast()                         │  │
//! │  │  - Outgoing: send_message() (votes), send_broadcast_fec() (blocks)│  │
//! │  └───────────────────────────────────────────────────────────────────┘  │
//! └─────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Message Types
//!
//! - **Votes** (via `send_message`, max 1024 bytes): `simplexConsensus.vote` wrapping any vote type
//! - **Block Broadcasts** (via `send_broadcast_fec`, large): `consensus.candidate` with FEC
//!
//! # Deduplication
//!
//! Per-slot HashMap tracks received votes by `(source_idx, vote_hash)` to prevent
//! reprocessing duplicate messages from the network.

#![allow(clippy::too_many_arguments)]

use crate::{
    block::SlotIndex, utils::ACTIVITY_THRESHOLD, ActivityNodePtr, BlockPayloadPtr,
    ConsensusOverlayListener, ConsensusOverlayLogReplayListener, ConsensusOverlayManagerPtr,
    MetricsHandle, PrivateKey, PublicKeyHash, RawVoteData, SessionId, SessionOptions,
    ValidatorWeight,
};
use consensus_common::{
    check_execution_time, instrument,
    utils::{get_elapsed_time, MetricsDumper},
    ConsensusCommonFactory, ConsensusNode, ConsensusOverlayPtr, QueryResponseCallback,
};
use crossbeam::channel::{Receiver as CrossbeamReceiver, Sender as CrossbeamSender};
use rand::{seq::SliceRandom, Rng};
use rtos_api::{
    tag_from_data,
    ton::{
        consensus::{
            broadcastextra::BroadcastExtra,
            candidateid::CandidateId,
            overlayid::OverlayId,
            simplex::{
                candidateandcert::CandidateAndCert, vote::Vote as TlVote,
                CandidateAndCert as CandidateAndCertBoxed, Certificate, UnsignedVote,
                Vote as TlVoteBoxed, VoteSignatureSet as VoteSignatureSetBoxed,
            },
            CandidateData, CandidateParent, RequestError as ConsensusRequestError,
        },
        pub_::publickey::Overlay,
        rpc::consensus::simplex::RequestCandidate,
    },
    Constructor, IntoBoxed,
};
use rtos_block::{base64_encode, error, fail, KeyId, Result, ShardIdent, UInt256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    mem::discriminant,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Weak,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

// ======================================================================
// Constants
// ======================================================================
// Thread naming, metric cadences, candidate-request / standstill timing,
// and source-ban thresholds for the receiver.

/// Thread name prefix for receiver processing thread
const RECEIVER_THREAD_NAME: &str = "SXRCV";

const RECEIVER_METRICS_DUMP_PERIOD_MS: u64 = 30000; // Period for metrics dump
const RECEIVER_METRICS_IDLE_TIMEOUT: Duration =
    Duration::from_millis(RECEIVER_METRICS_DUMP_PERIOD_MS); // Idle timeout for metrics receiver
const RECEIVER_WARN_PROCESSING_LATENCY: Duration = Duration::from_millis(1000); // Max processing latency
const RECEIVER_LATENCY_WARN_DUMP_PERIOD: Duration = Duration::from_millis(2000); // Latency warning dump period
const RECEIVER_PROCESSING_PERIOD_MS: u64 = 100; // Processing period (timeout for queue pull)
const SHUFFLE_SEND_ORDER_PERIOD: Duration = Duration::from_secs(10); // Period to shuffle send order
const ACTIVE_WEIGHT_RECOMPUTE_PERIOD: Duration = Duration::from_secs(1); // Period to recompute active weight

// Candidate request constants (block repair / candidate resolver)
const CANDIDATE_QUERY_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(1);
const CANDIDATE_RETRY_WARN_INTERVAL: u32 = 50;
const CANDIDATE_SOFT_GIVEUP_REPORT_INTERVAL: Duration = Duration::from_secs(30);

// Standstill initial range - used before first finalization calls set_standstill_slots()
// After first finalization, SessionProcessor sets the actual range via set_standstill_slots()
const STANDSTILL_INITIAL_SLOT_BEGIN: u32 = 0;
const STANDSTILL_INITIAL_SLOT_END: u32 = 1_000_000;

// ======================================================================
// Receiver interface
// ======================================================================
// Public contract used by SessionProcessor and the overlay transport:
// the Receiver / ReceiverListener traits plus their pointer aliases.

/// Pointer to Receiver
pub(crate) type ReceiverPtr = Arc<dyn Receiver + Send + Sync>;

/// Pointer to ReceiverListener
pub(crate) type ReceiverListenerPtr = Weak<dyn ReceiverListener + Send + Sync>;

/// Receiver trait - interface for sending messages to the network
///
/// Used by SessionProcessor to broadcast votes, blocks, and manage standstill.
/// Implementation: ReceiverWrapper
pub(crate) trait Receiver: Send + Sync {
    /// Send an own vote to every other validator
    ///
    /// The caller has already applied the signed vote to local consensus
    /// state, and calls this only if that local accounting accepted it; there
    /// is no loopback here.
    ///
    /// # Arguments
    /// * `vote` - Signed TL vote to broadcast
    fn send_vote(&self, vote: TlVote);

    /// Send block candidate to all validators
    ///
    /// # Arguments
    /// * `slot` - Slot number of the candidate
    /// * `candidate_hash` - Computed candidate hash (for caching and debug verification)
    /// * `candidate` - TL candidate data to broadcast
    fn send_block_broadcast(&self, slot: u32, candidate_hash: UInt256, candidate: CandidateData);

    /// Isolated tests only: one opaque consensus message to every other validator.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_test_message_to_validators(&self, _bytes: Vec<u8>) {}

    /// Isolated tests only: serve an own candidate to requests without broadcasting it.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn cache_test_candidate(&self, _slot: u32, _hash: UInt256, _candidate: CandidateData) {}

    /// Isolated tests only: serialized candidate bytes broadcast for `slot`
    /// as they are, neither checked nor cached.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_test_raw_candidate(&self, _slot: u32, _bytes: Vec<u8>) {}

    /// Isolated tests only: candidate bytes for `slot` as one crafted
    /// two-step FEC broadcast carrying `fault`.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_test_fec_fault(
        &self,
        _slot: u32,
        _bytes: Vec<u8>,
        _fault: crate::adversary_wire_faults::FecFault,
        _label: String,
    ) {
    }

    /// Cache notarization certificate for query handling
    ///
    /// Called by SessionProcessor when notarization threshold is reached.
    /// The certificate is cached for responding to requestCandidate queries.
    ///
    /// # Arguments
    /// * `slot` - Slot number
    /// * `block_hash` - Block candidate hash
    /// * `notar_cert_data` - Serialized notarization certificate data
    fn cache_notarization_cert(&self, slot: u32, block_hash: UInt256, notar_cert_data: Vec<u8>);

    /// Cache candidate data bytes for query handling (startup recovery)
    ///
    /// Called during session startup to restore resolver cache from bootstrap.
    /// The candidate data is cached for responding to requestCandidate queries
    /// with `want_candidate=true`.
    ///
    /// # Arguments
    /// * `slot` - Slot number
    /// * `block_hash` - Block candidate hash
    /// * `candidate_data` - Serialized CandidateData bytes
    fn cache_candidate_bytes(&self, slot: u32, block_hash: UInt256, candidate_data: Vec<u8>);

    /// Cache an already-signed local vote for standstill replay (startup recovery)
    ///
    /// This does NOT send the vote to the network and does NOT loop it back to the FSM.
    /// It is used only on restart to rebuild C++-equivalent standstill behavior where
    /// `pool.cpp::alarm()` re-serializes the local validator's vote state.
    ///
    /// Votes are later filtered/pruned by `set_standstill_slots(begin, end)`.
    ///
    /// # Arguments
    /// * `vote` - Signed TL vote (wire-compatible) previously stored in DB
    fn cache_our_vote_for_standstill(&self, vote: TlVote);

    /// Notify receiver to cleanup old slots
    ///
    /// Cleans up old votes, dedup entries, and resolver cache.
    /// Should be called by SessionProcessor when a slot is finalized or skipped.
    ///
    /// # Arguments
    /// * `up_to_slot` - Clean up all data for slots < up_to_slot
    fn cleanup(&self, up_to_slot: u32);

    /// Update ingress slot lower bound for vote/certificate filtering.
    ///
    /// This tracks the consensus `first_non_finalized_slot` frontier and is
    /// intentionally independent from history retention cleanup.
    ///
    /// # Arguments
    /// * `slot` - First acceptable slot (inclusive) for ingress filtering
    fn set_ingress_slot_begin(&self, slot: u32);

    /// Update ingress progress cursor used for the future-slot horizon.
    ///
    /// This tracks the consensus `first_non_progressed_slot` / C++ `now_`
    /// cursor and controls how far ahead votes/certificates may be accepted.
    ///
    /// # Arguments
    /// * `slot` - First non-progressed slot for ingress horizon calculations
    fn set_ingress_progress_slot(&self, slot: u32);

    /// Cancel pending candidate-repair requests for a conclusively skipped slot.
    ///
    /// This mirrors the C++ model where skip/final/notar state advancement
    /// resolves obsolete pending work instead of continuing to retry it.
    fn cancel_candidate_requests_for_slot(&self, slot: u32);

    /// Resolve a missing candidate from local storage, then peers (block repair)
    ///
    /// Called by SessionProcessor when a finalization event requires a candidate
    /// that wasn't received via broadcast. The receiver will:
    /// 1. Probe local cache and exact-id DB fallback
    /// 2. Verify and deliver local contents, or query a peer for missing parts
    /// 3. Retry with different peers on timeout/failure
    ///
    /// # Arguments
    /// * `slot` - Slot number of the missing candidate
    /// * `block_hash` - Block hash of the missing candidate
    fn request_candidate(&self, slot: u32, block_hash: UInt256);

    /// Arm standstill detection.
    ///
    /// Called when the session is promoted to current and `Session::start(seqno)`
    /// has been invoked.  Before this call the standstill alarm is disarmed
    /// (overlay warms up silently).  Matches C++ behavior where the bridge
    /// publishes the Start event only after both `create_session` and `start`
    /// have completed.
    fn start(&self);

    /// Reschedule standstill alarm
    ///
    /// Resets the standstill timer to fire after `standstill_timeout`.
    /// Should be called by SessionProcessor ONLY on block finalization
    /// (not on slot skip) to match C++ behavior.
    ///
    /// Reference: C++ pool.cpp reschedule_standstill_resolution() called from on_finalization()
    fn reschedule_standstill(&self);

    /// Set the range of slots for standstill vote re-broadcast
    ///
    /// Sets `[begin, end)` range of slots whose votes will be re-broadcast on standstill.
    /// Also removes any stored votes for slots outside this range.
    /// This matches C++ behavior where `tracked_slots_interval()` = [first_non_finalized, current_window_end).
    ///
    /// # Arguments
    /// * `begin` - First slot (inclusive) - typically first_active_slot
    /// * `end` - Last slot (exclusive) - typically (current_window + 1) * slots_per_window
    ///
    /// Reference: C++ pool.cpp alarm() uses state_->tracked_slots_interval()
    fn set_standstill_slots(&self, begin: u32, end: u32);

    /// Send certificate to all validators
    ///
    /// Broadcasts a TL certificate to all validators.
    /// Called when a certificate is created locally (notar/skip threshold reached)
    /// or when relaying a newly-observed foreign certificate.
    ///
    /// # Arguments
    /// * `certificate` - TL certificate to broadcast
    ///
    /// Reference: C++ pool.cpp handle_certificate() broadcasts via OutgoingProtocolMessage
    fn send_certificate(&self, certificate: Certificate);

    /// Cache certificate bytes for standstill replay
    ///
    /// Caches serialized certificate bytes for re-broadcast during standstill.
    /// Called when a certificate is created locally or received (and stored) from peer.
    ///
    /// # Arguments
    /// * `slot` - Slot number
    /// * `kind` - Certificate kind (Notar, Skip, or Final)
    /// * `cert_bytes` - Serialized TL certificate bytes
    ///
    /// Reference: C++ pool.cpp alarm() iterates certs.serialize_to(messages)
    fn cache_standstill_certificate(
        &self,
        slot: u32,
        kind: StandstillCertificateType,
        cert_bytes: Vec<u8>,
    );

    /// Cache last finalization certificate for standstill replay
    ///
    /// Caches the most recent finalization certificate for standstill replay.
    /// This certificate is always re-broadcast during standstill, even if the slot
    /// is outside the tracked range.
    ///
    /// # Arguments
    /// * `slot` - Slot number of the finalized block
    /// * `cert_bytes` - Serialized TL certificate bytes
    ///
    /// Reference: C++ pool.cpp alarm() always includes last_final_cert_ first
    fn cache_last_final_certificate(&self, slot: u32, cert_bytes: Vec<u8>);

    /// Notify receiver that a certificate kind has been accepted by the FSM.
    ///
    /// This enables C++-equivalent `certs.needs()` pre-filtering on the receiver
    /// thread: once a (slot, kind) is accepted, duplicate certificates of the same
    /// kind for the same slot are dropped before they reach the Session main queue.
    ///
    /// Must be called only after `SimplexState` has successfully stored the cert
    /// (i.e. `set_notarize_certificate` / `set_skip_certificate` /
    /// `set_finalize_certificate` returned `Ok(true)`).
    ///
    /// Reference: C++ pool.cpp `CertificateBundle::needs()` checks whether a cert
    /// kind is already present or being_saved before processing.
    fn notify_certificate_accepted(&self, slot: u32, kind: StandstillCertificateType);

    /// Temporarily ban a validator source for sending bad vote/certificate signatures.
    ///
    /// Subsequent ingress messages from this source are dropped at the receiver
    /// thread until `bad_signature_ban_duration` (from `SessionOptions`) elapses.
    ///
    /// Reference: C++ `PoolImpl::ban(peer)` (`pool.cpp`).
    fn ban_source_for_bad_signature(&self, source_idx: u32);
    /// Ban the authenticated transport peer, including a non-validator observer.
    fn ban_peer_for_bad_signature(&self, peer: PublicKeyHash);

    /// Stop the receiver
    fn stop(&self);
}

/// Receiver listener trait - callback interface to SessionProcessor
///
/// All callbacks post closures to Session's main task queue.
/// Implementation: ReceiverListenerImpl in session.rs
pub(crate) trait ReceiverListener: Send + Sync {
    /// Incoming vote (any type)
    ///
    /// # Arguments
    /// * `source_idx` - Validator index of the sender
    /// * `vote` - Deserialized vote
    /// * `raw_vote` - Original serialized vote bytes (Arc-wrapped for memory-efficient sharing)
    fn on_vote(&self, source_idx: u32, vote: TlVoteBoxed, raw_vote: crate::RawVoteData);

    /// Incoming certificate from network
    ///
    /// Called when a `consensus.simplex.certificate` message is received.
    /// This enables Rust nodes to receive certificate broadcasts from C++ nodes.
    ///
    /// Reference: C++ pool.cpp `handle(IncomingProtocolMessage)` parses both
    /// `tl::vote` and `tl::certificate` on the same channel.
    ///
    /// # Arguments
    /// * `source_idx` - Validator index of the sender
    /// * `certificate` - Deserialized TL certificate object
    fn on_certificate(&self, source_idx: u32, certificate: Certificate);
    fn on_member_certificate(&self, source_idx: Option<u32>, certificate: Certificate) {
        if let Some(index) = source_idx {
            self.on_certificate(index, certificate);
        }
    }

    /// Preserve transport provenance across the receiver/processor queues.
    fn on_transport_certificate(
        &self,
        peer: PublicKeyHash,
        source_idx: Option<u32>,
        certificate: Certificate,
    ) {
        let _ = peer;
        self.on_member_certificate(source_idx, certificate);
    }

    /// Incoming block candidate (from broadcast or query response)
    ///
    /// Called when a candidate is received, either via broadcast or query response.
    /// SessionProcessor should validate the candidate and update state.
    ///
    /// # Arguments
    /// * `source_idx` - Validator index of the sender (broadcast source or query responder)
    /// * `candidate` - Deserialized candidate data
    /// * `notar_cert` - Serialized notarization certificate signature-set bytes (None for broadcasts)
    fn on_candidate_received(
        &self,
        source_idx: u32,
        candidate: CandidateData,
        notar_cert: Option<Vec<u8>>,
    );

    /// Incoming notarization signature-set bytes from requestCandidate repair path.
    ///
    /// Used when a query response carries notar bytes but the candidate body is still
    /// unavailable (or unchanged). This allows SessionProcessor to ingest notarization
    /// progress without waiting for a full candidate+notar pair callback.
    fn on_candidate_notar_received(
        &self,
        source_idx: u32,
        slot: SlotIndex,
        block_hash: UInt256,
        notar_cert: Vec<u8>,
    );

    /// Periodic activity update from receiver
    /// - active_weight: sum of weights for validators with recent activity
    /// - last_activity: last receive time per validator (None if never received)
    /// - snapshot: full per-source activity snapshot for dump diagnostics
    fn on_activity(
        &self,
        active_weight: ValidatorWeight,
        last_activity: Vec<Option<SystemTime>>,
        snapshot: ReceiverActivitySnapshot,
    );

    /// Standstill alarm fired and a fresh replay snapshot was built.
    ///
    /// The session layer uses this to emit the C++-style standstill diagnostic
    /// dump from `SimplexState` at the same logical trigger point as the
    /// receiver's standstill replay handling.
    fn on_standstill_trigger(&self, notification: StandstillTriggerNotification);

    /// Fallback for RequestCandidate queries when resolver_cache misses requested parts.
    ///
    /// Delegates to SessionProcessor which can reconstruct candidate body and/or notar
    /// from in-memory cache, metadata, and SimplexDB payload/certificate storage.
    ///
    /// This achieves parity with C++ `CandidateResolver::try_load_candidate_data_from_db()`.
    ///
    /// Reference: Simplex implementation plan Section 7.14a
    fn on_candidate_query_fallback(
        &self,
        slot: SlotIndex,
        block_hash: UInt256,
        want_candidate: bool,
        want_notar: bool,
        response_callback: QueryResponseCallback,
    );
}

// ======================================================================
// ReceiverImpl — shared state
// ======================================================================
// Single-threaded consensus receiver state. The sections below split its
// inherent impl by lifecycle layer; support types sit beside their owners.

pub(crate) struct ReceiverImpl {
    wire_profile: rtos_api::WireProfile,
    /// Session ID
    session_id: SessionId,
    /// Overlay for sending messages
    overlay: ConsensusOverlayPtr,
    /// Local validator key
    local_key: PrivateKey,
    /// Local ADNL ID
    local_adnl_id: PublicKeyHash,
    /// Local source index
    local_idx: Option<u32>,
    membership: consensus_common::simplex_protocol::SimplexMembership,
    /// Overlay members other than this node that are not validators: the
    /// observers of a protocol that puts them in the private overlay.
    observer_peers: Vec<PublicKeyHash>,
    /// Receiver listener (weak reference to SessionProcessor)
    listener: ReceiverListenerPtr,
    /// Per-source statistics
    sources: Vec<SourceStats>,
    /// ADNL ID to source index mapping
    adnl_to_idx: HashMap<PublicKeyHash, u32>,
    /// Public key hash to source index mapping
    pubkey_to_idx: HashMap<PublicKeyHash, u32>,
    /// Randomized send order (shuffled periodically)
    send_order: Vec<u32>,
    /// Last shuffle time
    last_shuffle_time: SystemTime,
    /// Deduplication: per-slot HashMaps for received votes
    /// Note: Cleaned up via cleanup_slot() when slots are finalized
    /// Key: (source_idx, signature_hash), Value: received flag
    dedup_votes: HashMap<u32, HashMap<DeduplicationKey, bool>>,
    /// Accepted certificate kinds per slot (feedback from SessionProcessor).
    /// C++ parity: mirrors `CertificateBundle::needs()` — once a (slot, kind) is
    /// accepted by the FSM, duplicate incoming certificates of the same kind are
    /// dropped before they enter the Session main queue.
    /// Cleaned up together with `dedup_votes` in `cleanup()`.
    accepted_certs: HashMap<u32, u8>,
    /// Shard identifier for this consensus session (for BlockIdExt construction)
    shard: ShardIdent,
    /// Decompression and part limits of received candidates (C++
    /// `Candidate::deserialize`): block plus collated data plus 1 KiB.
    candidate_limits: crate::utils::CandidateLimits,
    /// Maximum answer size for candidate request queries (network budget).
    /// Matches C++ PR #2195: max_block_size + max_collated_data_size + (1 << 20).
    max_candidate_query_answer_size: u64,
    /// Protocol version from consensus config (determines BOC serialization flags)
    proto_version: u32,
    /// Candidate resolver runtime config sourced from SessionOptions.
    candidate_resolve_config: CandidateResolveConfig,
    /// Outbound byte metrics (inbound bytes are counted in `OverlayListenerImpl`).
    out_messages_bytes: metrics::Counter,
    out_broadcasts_bytes: metrics::Counter,
    out_bytes: metrics::Counter,
    /// Metrics (counts)
    out_messages_count: metrics::Counter,
    out_broadcasts_count: metrics::Counter,
    /// Activity node for liveness tracking
    _activity_node: ActivityNodePtr,
    /// Standstill timeout duration
    standstill_timeout: Duration,
    /// Standstill replay egress budget in bytes/sec, before shard scaling.
    standstill_max_egress_bytes_per_s: u32,
    /// Standstill replay egress floor in bytes/sec.
    standstill_min_egress_bytes_per_s: u32,
    /// Peers a newly obtained certificate is sent to.
    certificate_gossip_neighbors: u32,
    /// Next standstill alarm timestamp (reset on finalization and after re-broadcast)
    standstill_alarm: Option<SystemTime>,
    /// Standstill slot range [begin, end) for vote re-broadcast
    /// Only votes in this range will be re-broadcast on standstill.
    /// Reference: C++ pool.cpp tracked_slots_interval() = [first_non_finalized, current_window_end)
    ///
    /// Initialized to [STANDSTILL_INITIAL_SLOT_BEGIN, STANDSTILL_INITIAL_SLOT_END) to allow
    /// standstill re-broadcast before first finalization.
    /// After first finalization, SessionProcessor calls set_standstill_slots() with the actual range.
    standstill_slot_begin: u32,
    standstill_slot_end: u32,
    /// Our votes that we've sent (for re-broadcast on standstill)
    /// Stored when send_vote_impl() is called
    /// Format: (slot, signed_vote)
    our_votes: Vec<(u32, TlVote)>,
    /// Dedup set for `our_votes` replay cache.
    our_vote_keys: HashSet<StandstillVoteKey>,
    /// The standstill resolution in progress, if any.
    standstill_replay: Option<StandstillReplay<StandstillReplayItem>>,
    /// When the resolution in progress may send its next message.
    standstill_replay_wake: Option<Instant>,
    /// A standstill was detected while a resolution was still running; a fresh
    /// one starts as soon as it ends (C++ coalesces the notification).
    standstill_restart_pending: bool,
    /// The zero-budget refusal has been logged.
    standstill_zero_budget_logged: bool,
    /// Candidate resolver cache (local to this thread)
    resolver_cache: CandidateResolverCache,
    /// Delayed actions to execute at scheduled times
    /// Used for candidate request retries, query timeouts, etc.
    delayed_actions: Vec<ReceiverDelayedAction>,
    /// Pending candidate requests (outbound): (slot, block_hash) → request state
    /// Used to track ongoing block repair requests to other validators
    pending_requests: HashMap<(SlotIndex, UInt256), CandidateRequestState>,
    /// Per-peer inbound requestCandidate rate limiters.
    candidate_query_rate_limiters: HashMap<PublicKeyHash, SlidingWindowRateLimiter>,
    /// Temporary bad-signature peer bans (C++ parity:
    /// `pool.cpp` `bad_signature_bans_` driven by `bad_signature_ban_duration`).
    bad_signature_ban_state: BadSignatureBanState,
    /// Task queues for posting callbacks from overlay responses
    task_queues: Arc<ReceiverTaskQueues>,
    /// Standstill certificate cache: slot → certificate bundle bytes
    /// Cached for re-broadcast during standstill. Cleaned up with slot cleanup.
    /// Reference: C++ pool.cpp CertificateBundle per slot
    standstill_certs: HashMap<u32, StandstillCertificateBundleBuffers>,
    /// Last finalization certificate for standstill replay
    /// Always re-broadcast during standstill, even if slot is outside tracked range.
    /// Format: (slot, serialized_cert_bytes)
    /// Reference: C++ pool.cpp last_final_cert_
    last_final_cert: Option<(u32, Vec<u8>)>,
    /// Ingress slot lower bound for DoS protection.
    /// Updated from SessionProcessor's finalized frontier.
    /// Used to reject far-future votes/certificates before expensive operations
    /// (signature verification, dedup HashMap insertion).
    first_active_slot: u32,
    /// Ingress progress cursor for far-future DoS protection.
    /// Updated from SessionProcessor's progress frontier (`first_non_progressed_slot` / C++ `now_`).
    /// Used as the base for the acceptable future horizon.
    ingress_progress_slot: u32,
    /// Session slots-per-leader-window config (for C++-parity slot bounds).
    slots_per_leader_window: u32,
    /// Session max-leader-window-desync config (for C++-parity slot bounds).
    max_leader_window_desync: u32,
    candidate_requests_counter: metrics::Counter,
    candidate_request_retries_counter: metrics::Counter,
    candidate_request_timeouts_counter: metrics::Counter,
    candidate_request_giveups_counter: metrics::Counter,
    standstill_triggers_counter: metrics::Counter,
    standstill_votes_rebroadcast_counter: metrics::Counter,
    standstill_certs_rebroadcast_counter: metrics::Counter,
    health_counters: Arc<ReceiverHealthCounters>,
}

// ======================================================================
// ReceiverImpl — construction & teardown
// ======================================================================
// Task-queue plumbing and shutdown. The constructor lives in
// ReceiverWrapper::create; only Drop and the queue accessor live here.

/// Task type for ReceiverImpl delayed actions
type ReceiverTaskPtr = Box<dyn FnOnce(&mut ReceiverImpl) + Send>;

struct TaskDesc<F: ?Sized> {
    task: Box<F>,
    creation_time: SystemTime,
}

struct ReceiverTaskQueues {
    /// Receiver for processing thread tasks
    task_receiver: CrossbeamReceiver<TaskDesc<dyn FnOnce(&mut ReceiverImpl) + Send>>,
    /// Sender for processing thread tasks
    task_sender: CrossbeamSender<TaskDesc<dyn FnOnce(&mut ReceiverImpl) + Send>>,
    /// Counter for queue posts
    post_counter: metrics::Counter,
    /// Counter for queue pulls
    pull_counter: metrics::Counter,
}

impl ReceiverTaskQueues {
    fn post_closure(&self, job: Box<dyn FnOnce(&mut ReceiverImpl) + Send>) {
        let desc = TaskDesc { task: job, creation_time: SystemTime::now() };
        if let Err(err) = self.task_sender.send(desc) {
            log::error!("SimplexReceiver: failed to post closure: {}", err);
        }
        self.post_counter.increment(1);
    }

    fn new(metrics_receiver: &MetricsHandle) -> Self {
        let (task_sender, task_receiver) =
            crossbeam::channel::unbounded::<TaskDesc<dyn FnOnce(&mut ReceiverImpl) + Send>>();

        let post_counter =
            metrics_receiver.sink().register_counter(&"simplex_receiver_main_queue.posts".into());
        let pull_counter =
            metrics_receiver.sink().register_counter(&"simplex_receiver_main_queue.pulls".into());

        Self { task_receiver, task_sender, post_counter, pull_counter }
    }
}

impl Drop for ReceiverImpl {
    fn drop(&mut self) {
        log::info!("Dropping ReceiverImpl for session {}", self.session_id.to_hex_string());

        self.stop();

        log::info!("Dropped ReceiverImpl for session {}", self.session_id.to_hex_string());
    }
}

impl ReceiverImpl {
    /// Get task queues for callback posting
    /// Note: This requires storing a reference to task_queues in ReceiverImpl
    fn get_task_queues(&self) -> Arc<ReceiverTaskQueues> {
        // This will be initialized during creation
        // For now, we need to add this field
        self.task_queues.clone()
    }
}

// ======================================================================
// ReceiverImpl — session lifecycle
// ======================================================================
// Overlay attach/detach and the start/stop transitions.

impl ReceiverImpl {
    /// Arm standstill detection after session promotion to current.
    fn start(&mut self) {
        log::info!(
            "SimplexReceiver {}: started, standstill detection armed",
            self.session_id.to_hex_string(),
        );
        self.reschedule_standstill();
    }

    /// Stop the receiver
    fn stop(&mut self) {
        log::info!("Stopping ReceiverImpl for session {}", self.session_id.to_hex_string());

        // Note: Overlay cleanup is handled by overlay manager
    }
}

// ======================================================================
// ReceiverImpl — delayed actions & timeouts
// ======================================================================
// Scheduling of future work and the next-wakeup computation.

/// Delayed action with expiration time
///
/// Used to schedule future operations like candidate request retries,
/// query timeouts, etc.
struct ReceiverDelayedAction {
    /// Time when action should be executed
    expiration_time: SystemTime,
    /// Handler closure to execute
    handler: ReceiverTaskPtr,
}

impl ReceiverImpl {
    /// Post a delayed action to be executed at a future time
    ///
    /// The handler will be called when `expiration_time` is reached during
    /// the main processing loop (via `process_delayed_actions()`).
    ///
    /// # Arguments
    /// * `expiration_time` - When to execute the action
    /// * `handler` - Closure to execute (takes `&mut ReceiverImpl`)
    fn post_delayed_action<F>(&mut self, expiration_time: SystemTime, handler: F)
    where
        F: FnOnce(&mut ReceiverImpl) + Send + 'static,
    {
        let delayed_action = ReceiverDelayedAction { expiration_time, handler: Box::new(handler) };

        self.delayed_actions.push(delayed_action);
    }

    /// Process all expired delayed actions
    ///
    /// Iterates through delayed actions and executes those whose expiration time
    /// has been reached. Called from the main processing loop.
    fn process_delayed_actions(&mut self) {
        let now = SystemTime::now();
        let mut i = 0;

        while i < self.delayed_actions.len() {
            if self.delayed_actions[i].expiration_time <= now {
                // Remove and execute expired action
                let delayed_action = self.delayed_actions.swap_remove(i);
                (delayed_action.handler)(self);
                // Don't increment i - swap_remove moved last element to position i
            } else {
                // Not expired yet, move to next
                i += 1;
            }
        }
    }

    /// Compute the next timeout for the processing loop
    ///
    /// Returns the minimum of the default processing period and the time
    /// until the next delayed action should fire.
    fn compute_next_timeout(&self) -> Duration {
        let default_timeout = Duration::from_millis(RECEIVER_PROCESSING_PERIOD_MS);
        let now = SystemTime::now();

        // Find the earliest delayed action
        let earliest_action = self
            .delayed_actions
            .iter()
            .filter_map(|a| a.expiration_time.duration_since(now).ok())
            .min();

        let timeout = match earliest_action {
            Some(until_action) => default_timeout.min(until_action),
            None => default_timeout,
        };
        // The standstill resolution sleeps until its next message may go (C++
        // coro_sleep); the loop wakes at that deadline rather than on a poll.
        match self.standstill_replay_wake {
            Some(at) => timeout.min(at.saturating_duration_since(Instant::now())),
            None => timeout,
        }
    }
}

// ======================================================================
// ReceiverImpl — low-level inbound/outbound
// ======================================================================
// Overlay bridge, ingress callbacks, payload classification, and the
// outbound send primitives shared by the consensus pipelines.

struct OverlayListenerImpl {
    session_id: SessionId,
    task_queues: Arc<ReceiverTaskQueues>,
    in_messages_bytes: metrics::Counter,
    in_broadcasts_bytes: metrics::Counter,
    in_queries_bytes: metrics::Counter,
    in_bytes: metrics::Counter,
    in_messages_count: metrics::Counter,
    in_broadcasts_count: metrics::Counter,
    in_queries_count: metrics::Counter,
    /// Version 1 routes candidates exclusively through the block-sync overlay.
    protocol: consensus_common::simplex_protocol::SimplexProtocol,
    /// Counter for dropped candidate broadcasts on the consensus overlay
    in_broadcasts_dropped_observers: metrics::Counter,
}

impl ConsensusOverlayLogReplayListener for OverlayListenerImpl {
    fn on_time_changed(&self, _timestamp: SystemTime) {
        // TODO: Implement time replay support if needed
    }
}

impl ConsensusOverlayListener for OverlayListenerImpl {
    fn on_message(&self, adnl_id: PublicKeyHash, data: &BlockPayloadPtr) {
        instrument!();

        self.in_messages_count.increment(1);
        self.in_messages_bytes.increment(data.data().len() as u64);
        self.in_bytes.increment(data.data().len() as u64);

        let adnl_id = adnl_id.clone();
        let data = data.clone();

        if log::log_enabled!(log::Level::Trace) {
            let elapsed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_else(|_| Duration::new(0, 0))
                .as_millis();
            log::trace!(
                "SimplexReceiver {}: on_message, size={}, source={}, timestamp={}",
                self.session_id.to_hex_string(),
                data.data().len(),
                key_to_base64(&adnl_id),
                elapsed
            );
        }

        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.receive_message_from_overlay(adnl_id, data);
        }));
    }

    fn on_broadcast(
        &self,
        source_key_hash: PublicKeyHash,
        data: &BlockPayloadPtr,
        source: consensus_common::BroadcastSource,
    ) {
        instrument!();

        self.in_broadcasts_count.increment(1);
        self.in_broadcasts_bytes.increment(data.data().len() as u64);
        self.in_bytes.increment(data.data().len() as u64);

        // Drop candidates on the consensus overlay when block-sync is the canonical path
        // (C++ ref: `private-overlay.cpp` early-return when block sync is enabled)
        if self.protocol.enable_block_sync()
            && source == consensus_common::BroadcastSource::ConsensusOverlay
            && is_candidate_payload(data)
        {
            self.in_broadcasts_dropped_observers.increment(1);
            log::warn!(
                "SimplexReceiver {}: dropping candidate broadcast from {} on consensus overlay",
                self.session_id.to_hex_string(),
                key_to_base64(&source_key_hash),
            );
            return;
        }

        let source_key_hash = source_key_hash.clone();
        let data = data.clone();

        if log::log_enabled!(log::Level::Trace) {
            let elapsed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_else(|_| Duration::new(0, 0))
                .as_millis();
            log::trace!(
                "SimplexReceiver {}: on_broadcast, size={}, source={}, overlay={:?}, timestamp={}",
                self.session_id.to_hex_string(),
                data.data().len(),
                key_to_base64(&source_key_hash),
                source,
                elapsed
            );
        }

        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.receive_broadcast_from_overlay(source_key_hash, data);
        }));
    }

    fn on_query(
        &self,
        adnl_id: PublicKeyHash,
        data: &BlockPayloadPtr,
        response_callback: QueryResponseCallback,
    ) {
        instrument!();

        self.in_queries_count.increment(1);
        self.in_queries_bytes.increment(data.data().len() as u64);
        self.in_bytes.increment(data.data().len() as u64);

        let adnl_id = adnl_id.clone();
        let data = data.clone();

        if log::log_enabled!(log::Level::Trace) {
            let elapsed = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_else(|_| Duration::new(0, 0))
                .as_millis();
            log::trace!(
                "SimplexReceiver {}: on_query, size={}, source={}, timestamp={}",
                self.session_id.to_hex_string(),
                data.data().len(),
                key_to_base64(&adnl_id),
                elapsed
            );
        }

        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.handle_query(adnl_id, data, response_callback);
        }));
    }
}

impl Drop for OverlayListenerImpl {
    fn drop(&mut self) {
        log::info!("Dropped OverlayListenerImpl for session {}", self.session_id.to_hex_string());
    }
}

/// TL constructor sniff (first 4 bytes) to detect a candidate-data broadcast
fn is_candidate_payload(data: &BlockPayloadPtr) -> bool {
    let bytes = data.data();
    if bytes.len() < 4 {
        return false;
    }
    let tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    tag == rtos_api::ton::consensus::candidatedata::Block::constructor_const()
        || tag == rtos_api::ton::consensus::candidatedata::Empty::constructor_const()
}

/// Helper to convert PublicKeyHash to base64 string
fn key_to_base64(key: &PublicKeyHash) -> String {
    base64_encode(key.data())
}

impl ReceiverImpl {
    // ------------------------------------------------------------------
    // Inbound overlay callbacks
    // ------------------------------------------------------------------

    /// Receive message from overlay
    fn receive_message_from_overlay(&mut self, adnl_id: PublicKeyHash, data: BlockPayloadPtr) {
        check_execution_time!(50_000);
        instrument!();

        if self.membership.role(&adnl_id).is_err() {
            return;
        }
        if self.bad_signature_ban_state.is_banned(&adnl_id, SystemTime::now()) {
            return;
        }
        let source_idx = self.adnl_to_idx.get(&adnl_id).copied();
        // Capture raw bytes before deserialization (for misbehavior proofs)
        // Wrap in RawVoteData (Arc) early for memory-efficient sharing
        let raw_vote: RawVoteData = data.data().to_vec().into();

        // Deserialize TL message
        // Reference: C++ pool.cpp `handle(IncomingProtocolMessage)` parses both
        // `tl::vote` and `tl::certificate` on the same channel.
        let message = match self.wire_profile.deserialize(data.data()) {
            Ok(msg) => msg,
            Err(err) => {
                log::warn!(
                    "SimplexReceiver {}: failed to deserialize message from source {:?}: {}",
                    self.session_id.to_hex_string(),
                    source_idx,
                    err
                );
                return;
            }
        };

        // Try Vote first (most common message type)
        // downcast returns Err(self) on failure, so we can try the next type
        let message = match message.downcast::<TlVoteBoxed>() {
            Ok(vote) => {
                // C++ Pool bans a transport member that sends votes without a
                // validator role. Certificate forwarding remains permitted.
                if !self.bad_signature_ban_state.admit_vote(
                    adnl_id.clone(),
                    source_idx.is_some(),
                    SystemTime::now(),
                ) {
                    log::warn!(
                        "SimplexReceiver {}: dropping vote from non-validator transport {}",
                        self.session_id.to_hex_string(),
                        key_to_base64(&adnl_id)
                    );
                    return;
                }
                let Some(source_idx) = source_idx else {
                    return;
                };
                // Avoid logging full TL vote (includes signature bytes) on the hot path.
                let (kind, slot, hash_prefix) = match vote.vote() {
                    UnsignedVote::Consensus_Simplex_NotarizeVote(v) => {
                        ("notarize", *v.id.slot() as u32, hex::encode(&v.id.hash().as_slice()[..4]))
                    }
                    UnsignedVote::Consensus_Simplex_FinalizeVote(v) => {
                        ("finalize", *v.id.slot() as u32, hex::encode(&v.id.hash().as_slice()[..4]))
                    }
                    UnsignedVote::Consensus_Simplex_SkipVote(v) => {
                        ("skip", v.slot as u32, "-".to_string())
                    }
                };
                log::trace!(
                    "SimplexReceiver {}: received vote from source {:?} kind={} slot={} hash={}",
                    self.session_id.to_hex_string(),
                    source_idx,
                    kind,
                    slot,
                    hash_prefix
                );
                self.process_vote(source_idx, vote, raw_vote);
                return;
            }
            Err(message) => message,
        };

        // Try Certificate
        let _message = match message.downcast::<Certificate>() {
            Ok(cert) => {
                // Avoid logging full TL certificate (includes signature bytes) on the hot path.
                let sigs = cert.signatures().votes().len();
                let (kind, slot, hash_prefix) = match cert.vote() {
                    UnsignedVote::Consensus_Simplex_NotarizeVote(v) => {
                        ("notarize", *v.id.slot() as u32, hex::encode(&v.id.hash().as_slice()[..4]))
                    }
                    UnsignedVote::Consensus_Simplex_FinalizeVote(v) => {
                        ("finalize", *v.id.slot() as u32, hex::encode(&v.id.hash().as_slice()[..4]))
                    }
                    UnsignedVote::Consensus_Simplex_SkipVote(v) => {
                        ("skip", v.slot as u32, "-".to_string())
                    }
                };
                log::trace!(
                    "SimplexReceiver {}: received certificate from source {:?} kind={} slot={} hash={} sigs={}",
                    self.session_id.to_hex_string(),
                    source_idx,
                    kind,
                    slot,
                    hash_prefix,
                    sigs
                );
                self.process_incoming_certificate(adnl_id, source_idx, cert);
                return;
            }
            Err(message) => message,
        };

        // Unknown message type
        log::warn!(
            "SimplexReceiver {}: unknown message type from source {:?}",
            self.session_id.to_hex_string(),
            source_idx
        );
    }

    /// Receive broadcast from overlay
    fn receive_broadcast_from_overlay(
        &mut self,
        source_key_hash: PublicKeyHash,
        data: BlockPayloadPtr,
    ) {
        check_execution_time!(50_000);
        instrument!();

        // Find source index by public key hash
        let source_idx = match self.pubkey_to_idx.get(&source_key_hash) {
            Some(idx) => *idx,
            None => {
                log::warn!(
                    "SimplexReceiver {}: received broadcast from unknown source {}",
                    self.session_id.to_hex_string(),
                    key_to_base64(&source_key_hash)
                );
                return;
            }
        };

        // Process broadcast (deserialization happens inside)
        self.process_block_broadcast(source_idx, data.data().to_vec());
    }

    /// Handle incoming query (requestCandidate)
    ///
    /// Reference: C++ CandidateResolver processes requestCandidate queries.
    /// On cache miss, delegates to SessionProcessor via `on_candidate_query_fallback`
    /// which can reconstruct the response from in-memory or DB-backed storage.
    fn handle_query(
        &mut self,
        adnl_id: PublicKeyHash,
        data: BlockPayloadPtr,
        response_callback: QueryResponseCallback,
    ) {
        check_execution_time!(50_000);

        if self.membership.role(&adnl_id).is_err() {
            response_callback(Err(error!("Query source is not an authenticated overlay member")));
            return;
        }
        let request_data = data.data();
        let object = match self.wire_profile.deserialize(request_data) {
            Ok(object) => object,
            Err(e) => {
                log::warn!(
                    "SimplexReceiver {}: on_query failed to deserialize: {}",
                    self.session_id.to_hex_string(),
                    e
                );
                response_callback(Err(error!("Failed to deserialize query: {}", e)));
                return;
            }
        };

        let _object = match object.downcast::<RequestCandidate>() {
            Ok(req) => {
                let slot = SlotIndex::new(*req.id.slot() as u32);
                let block_hash = UInt256::from_slice(req.id.hash().as_slice());
                let want_candidate: bool = req.want_candidate.into();
                let want_notar: bool = req.want_notar.into();

                if !self.check_candidate_query_rate_limit(&adnl_id) {
                    log::warn!(
                        "SimplexReceiver {}: requestCandidate rate-limited \
                        slot={} hash={} from {}",
                        self.session_id.to_hex_string(),
                        slot,
                        &block_hash.to_hex_string()[..8],
                        key_to_base64(&adnl_id),
                    );
                    response_callback(Err(error!("too many requests")));
                    return;
                }

                log::trace!(
                    "SimplexReceiver {}: requestCandidate slot={} hash={} want_candidate={} want_notar={}",
                    self.session_id.to_hex_string(),
                    slot,
                    &block_hash.to_hex_string()[..8],
                    want_candidate,
                    want_notar
                );

                let candidate_bytes = if want_candidate {
                    self.resolver_cache.get_candidate(slot, &block_hash).cloned()
                } else {
                    Some(Vec::new())
                };
                let notar_bytes = if want_notar {
                    self.resolver_cache.get_notar_cert(slot, &block_hash).cloned()
                } else {
                    Some(Vec::new())
                };
                let candidate_miss = want_candidate && candidate_bytes.is_none();
                let notar_miss = want_notar && notar_bytes.is_none();

                if candidate_miss || notar_miss {
                    if let Some(listener) = self.listener.upgrade() {
                        log::debug!(
                            "SimplexReceiver {}: requestCandidate cache MISS \
                            for slot={slot} hash={} (candidate_miss={}, notar_miss={}), \
                            delegating to SessionProcessor",
                            self.session_id.to_hex_string(),
                            &block_hash.to_hex_string()[..8],
                            candidate_miss,
                            notar_miss,
                        );
                        listener.on_candidate_query_fallback(
                            slot,
                            block_hash,
                            want_candidate,
                            want_notar,
                            response_callback,
                        );
                    } else {
                        log::warn!(
                            "SimplexReceiver {}: requestCandidate cache MISS but listener dropped",
                            self.session_id.to_hex_string(),
                        );
                        response_callback(Err(error!("Session listener dropped")));
                    }
                    return;
                }

                let candidate_bytes = candidate_bytes.unwrap_or_default();
                let notar_bytes = notar_bytes.unwrap_or_default();

                let response = CandidateAndCert {
                    candidate: candidate_bytes.into(),
                    notar: notar_bytes.into(),
                };

                let result = match self.wire_profile.serialize(&response.into_boxed()) {
                    Ok(response_bytes) => {
                        log::trace!(
                            "SimplexReceiver {}: requestCandidate response size={}",
                            self.session_id.to_hex_string(),
                            response_bytes.len()
                        );
                        Ok(ConsensusCommonFactory::create_block_payload(response_bytes))
                    }
                    Err(e) => {
                        log::error!(
                            "SimplexReceiver {}: failed to serialize requestCandidate response: {}",
                            self.session_id.to_hex_string(),
                            e
                        );
                        Err(error!("Failed to serialize response: {}", e))
                    }
                };

                response_callback(result);
                return;
            }
            Err(object) => object,
        };

        log::warn!(
            "SimplexReceiver {}: on_query unknown request type (tl_tag=#{:08x})",
            self.session_id.to_hex_string(),
            tag_from_data(request_data),
        );
        response_callback(Err(error!("Unknown query type")));
    }

    // ------------------------------------------------------------------
    // Outbound send primitives
    // ------------------------------------------------------------------

    /// Send a signed vote to all validators
    ///
    /// # Arguments
    /// * `vote` - Already signed TL vote to broadcast
    /// * `is_rebroadcast` - If true, this is a re-broadcast (no loopback, no save, marked as retransmission)
    fn send_vote_impl(&mut self, vote: TlVote, is_rebroadcast: bool) {
        let Some(local_idx) = self.local_idx else {
            return;
        };
        check_execution_time!(20_000);
        instrument!();

        // Store vote for potential standstill re-broadcast (only on first send)
        if !is_rebroadcast {
            #[cfg(any(test, feature = "isolated-consensus-signing"))]
            crate::adversary_test_control::record_own_vote(&self.session_id, &vote);
            self.cache_vote_for_standstill(vote.clone());
        }

        // Serialize vote for network transmission
        let serialized =
            self.wire_profile.serialize(&vote.clone().into_boxed()).expect("fixed wire carrier");
        let raw_vote: RawVoteData = serialized.into();
        let payload = consensus_common::ConsensusCommonFactory::create_block_payload(
            raw_vote.to_raw_buffer(),
        );

        // C++ pool.cpp apply_own_vote: a newly cast vote goes to every private
        // overlay member but this node (BroadcastToAll), which includes the
        // observers where the protocol makes them members. A standstill replay
        // goes to the validators only (BroadcastToValidators).
        let observers = if is_rebroadcast { 0 } else { self.observer_peers.len() };
        log::trace!(
            "SimplexReceiver {}: {} vote to {} validators and {} observers, size={}",
            self.session_id.to_hex_string(),
            if is_rebroadcast { "re-broadcasting" } else { "sending" },
            self.send_order.len(),
            observers,
            payload.data().len()
        );

        // Update metrics (bytes are per-message, multiplied by recipient count)
        let msg_size = payload.data().len() as u64;
        let recipient_count = self
            .send_order
            .iter()
            .filter(|&&idx| Some(idx) != self.local_idx)
            .count()
            .saturating_add(observers) as u64;
        self.out_messages_bytes.increment(msg_size.saturating_mul(recipient_count));
        self.out_bytes.increment(msg_size.saturating_mul(recipient_count));
        self.out_messages_count.increment(recipient_count);

        if !is_rebroadcast {
            for observer in &self.observer_peers {
                self.overlay.send_message(observer, &self.local_adnl_id, &payload, false);
            }
        }

        // Send to all validators in shuffled order
        for &target_idx in &self.send_order {
            if Some(target_idx) == self.local_idx {
                continue; // Skip self
            }

            if let Some(stats) = self.sources.get_mut(target_idx as usize) {
                stats.out_messages += 1;
                stats.last_send_time = Some(SystemTime::now());

                // Send via overlay
                // Note: is_retransmission=false because we never relay other validators' votes
                let is_retransmission = false;
                self.overlay.send_message(
                    &stats.adnl_id,
                    &self.local_adnl_id,
                    &payload,
                    is_retransmission,
                );
            }
        }

        // No loopback: the session applied this vote locally before asking for
        // it to be sent, and sends only a vote that local accounting accepted.
        let _ = (local_idx, raw_vote);
    }

    /// Send block candidate to all validators
    ///
    /// Handles both regular blocks (`Consensus_Block`) and empty blocks (`Consensus_Empty`).
    /// Also caches the candidate locally for the candidate resolver to serve to peers.
    ///
    /// # Arguments
    /// * `slot` - Slot number of the candidate
    /// * `candidate_hash` - Precomputed candidate hash (verified in debug builds)
    /// * `candidate` - TL candidate data to broadcast
    fn send_block_broadcast_impl(
        &mut self,
        slot: u32,
        candidate_hash: UInt256,
        candidate: CandidateData,
    ) {
        if self.local_idx.is_none() {
            return;
        }
        check_execution_time!(50_000);
        instrument!();

        // In debug builds, verify the passed slot and hash match what we'd compute
        #[cfg(debug_assertions)]
        {
            let (computed_slot, computed_hash): (i32, UInt256) = match &candidate {
                CandidateData::Consensus_Block(block) => {
                    let parent_info = match &block.parent {
                        CandidateParent::Consensus_CandidateWithoutParents => None,
                        CandidateParent::Consensus_CandidateParent(p) => {
                            let id_slot = *p.id.slot();
                            let id_hash = p.id.hash().clone();
                            Some((id_slot, id_hash))
                        }
                    };

                    let (block_id, collated_file_hash) =
                        match crate::utils::extract_block_info_from_candidate(
                            &block.candidate,
                            &self.shard,
                            self.candidate_limits,
                            self.proto_version,
                        ) {
                            Ok(Some(info)) => (Some(info.block_id), Some(info.collated_file_hash)),
                            Ok(None) => (None, None),
                            Err(_) => (None, None),
                        };

                    let slot_idx = crate::block::SlotIndex(block.slot as u32);
                    let hash = crate::utils::compute_candidate_id_hash(
                        slot_idx,
                        block_id.as_ref(),
                        collated_file_hash.as_ref(),
                        parent_info.as_ref().map(|(s, h)| (crate::block::SlotIndex(*s as u32), h)),
                    );

                    (block.slot, hash)
                }
                CandidateData::Consensus_Empty(empty) => {
                    let parent_slot = crate::block::SlotIndex(*empty.parent.slot() as u32);
                    let parent_hash = empty.parent.hash();
                    let hash = crate::utils::compute_candidate_id_hash_empty(
                        &empty.block,
                        (parent_slot, parent_hash),
                    );
                    (empty.slot, hash)
                }
            };

            debug_assert_eq!(
                slot as i32, computed_slot,
                "send_block_broadcast_impl: slot mismatch (passed={}, computed={})",
                slot, computed_slot
            );
            debug_assert_eq!(
                candidate_hash,
                computed_hash,
                "send_block_broadcast_impl: hash mismatch (passed={}, computed={})",
                candidate_hash.to_hex_string(),
                computed_hash.to_hex_string()
            );
        }

        // Serialize candidate (CandidateData is already boxed)
        let serialized = match self.wire_profile.serialize(&candidate) {
            Ok(bytes) => bytes,
            Err(error) => {
                log::error!("Candidate wire serialization failed: {error}");
                return;
            }
        };

        // Cache candidate for query responses (candidate resolver)
        // This allows other validators to request the candidate from us via requestCandidate
        let slot_idx = crate::block::SlotIndex(slot as u32);
        self.resolver_cache.cache_candidate(slot_idx, candidate_hash.clone(), serialized.clone());

        log::trace!(
            "SimplexReceiver {}: cached own candidate slot={} hash={} for resolver",
            self.session_id.to_hex_string(),
            slot,
            &candidate_hash.to_hex_string()[..8]
        );

        let payload = consensus_common::ConsensusCommonFactory::create_block_payload(serialized);

        log::trace!(
            "SimplexReceiver {}: sending block candidate, slot={}, size={}",
            self.session_id.to_hex_string(),
            slot,
            payload.data().len()
        );

        // Update metrics
        let msg_size = payload.data().len() as u64;
        self.out_broadcasts_count.increment(1);
        self.out_broadcasts_bytes.increment(msg_size);
        self.out_bytes.increment(msg_size);

        // Update local source stats
        if let Some(stats) = self.local_idx.and_then(|index| self.sources.get_mut(index as usize)) {
            stats.out_broadcasts += 1;
            stats.last_send_time = Some(SystemTime::now());
        }

        // Build consensus.broadcastExtra with slot info (required for C++ interop)
        let broadcast_extra = BroadcastExtra { slot: slot as i32 };
        let extra =
            self.wire_profile.serialize(&broadcast_extra.into_boxed()).expect("fixed wire carrier");

        // Send via overlay FEC broadcast
        self.overlay.send_broadcast_fec_ex(
            &self.local_adnl_id,
            self.local_key.id(),
            payload,
            Some(extra),
        );
    }

    /// The `consensus.broadcastExtra` a candidate broadcast for `slot` carries.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn test_broadcast_extra(&self, slot: u32) -> Result<Vec<u8>> {
        let extra = BroadcastExtra { slot: i32::try_from(slot)? };
        self.wire_profile.serialize(&extra.into_boxed())
    }

    /// Isolated tests only: candidate bytes broadcast as they are.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_raw_candidate_broadcast(&mut self, slot: u32, bytes: Vec<u8>) {
        if self.local_idx.is_none() {
            return;
        }
        let extra = match self.test_broadcast_extra(slot) {
            Ok(extra) => extra,
            Err(error) => {
                log::error!("ADVERSARY_TEST: raw candidate for slot {slot} not sent: {error}");
                return;
            }
        };
        let size = bytes.len();
        let payload = ConsensusCommonFactory::create_block_payload(bytes.into());
        self.overlay.send_broadcast_fec_ex(
            &self.local_adnl_id,
            self.local_key.id(),
            payload,
            Some(extra),
        );
        log::warn!("ADVERSARY_TEST: raw candidate broadcast slot={slot} size={size}");
    }

    /// Isolated tests only: candidate bytes as a crafted two-step FEC broadcast.
    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_fec_fault_broadcast(
        &mut self,
        slot: u32,
        bytes: Vec<u8>,
        fault: crate::adversary_wire_faults::FecFault,
        label: String,
    ) {
        if self.local_idx.is_none() {
            return;
        }
        let extra = match self.test_broadcast_extra(slot) {
            Ok(extra) => extra,
            Err(error) => {
                log::error!("ADVERSARY_TEST: {label} not sent: {error}");
                return;
            }
        };
        #[cfg(feature = "wire-fault-injection")]
        {
            use crate::adversary_wire_faults::FecFault;
            let fault = match fault {
                FecFault::Valid => adnl::TwostepFecFault::Valid,
                FecFault::CorruptSymbols => adnl::TwostepFecFault::CorruptSymbols,
                FecFault::PartNotSmallerThanData => adnl::TwostepFecFault::PartNotSmallerThanData,
                FecFault::EmptyPart => adnl::TwostepFecFault::EmptyPart,
                FecFault::SeqnoOutOfRange => adnl::TwostepFecFault::SeqnoOutOfRange,
                FecFault::TruncatedDataSize => adnl::TwostepFecFault::TruncatedDataSize,
                FecFault::TooManySymbols => adnl::TwostepFecFault::TooManySymbols,
                FecFault::DeclaredDataSize(size) => adnl::TwostepFecFault::DeclaredDataSize(size),
            };
            let payload = ConsensusCommonFactory::create_block_payload(bytes.into());
            self.overlay.send_broadcast_twostep_fec_fault(payload, extra, fault, label);
        }
        #[cfg(not(feature = "wire-fault-injection"))]
        log::error!(
            "ADVERSARY_TEST: {label} {fault:?} not sent ({} bytes, {} extra): \
             built without wire-fault-injection",
            bytes.len(),
            extra.len()
        );
    }

    /// Standstill replay of a certificate: every validator but this node
    /// (C++ `BroadcastToValidators`), whatever the protocol.
    fn send_serialized_certificate_to_validators(&mut self, bytes: Vec<u8>) {
        let payload = ConsensusCommonFactory::create_block_payload(bytes.into());
        let targets: Vec<PublicKeyHash> = self
            .send_order
            .iter()
            .filter(|&&idx| Some(idx) != self.local_idx)
            .filter_map(|&idx| self.sources.get(idx as usize).map(|stats| stats.adnl_id.clone()))
            .collect();
        self.send_certificate_payload_to(&payload, targets);
    }

    /// Shuffle send order for fairness
    fn shuffle_send_order(&mut self) {
        let mut rng = rand::thread_rng();
        self.send_order.shuffle(&mut rng);
        self.last_shuffle_time = SystemTime::now();

        log::trace!("SimplexReceiver {}: shuffled send order", self.session_id.to_hex_string());
    }
}

// ======================================================================
// ReceiverImpl — votes, certificates & broadcasts
// ======================================================================
// Ingress bounds and slot maintenance, message processing, certificate
// emission / accepted bookkeeping, and bad-signature source bans.

#[derive(Hash, Eq, PartialEq, Clone)]
struct DeduplicationKey {
    source_idx: u32,
    vote_hash: UInt256,
}

/// Tracks temporary peer bans for sources that send bad vote/certificate
/// signatures.
///
/// Mirrors C++ `PoolImpl::bad_signature_bans_` (`pool.cpp`):
/// - `record()` arms a ban with absolute expiry `now + duration`.
/// - `is_banned()` returns whether a source is currently banned and lazily
///   evicts expired entries so the map cannot grow unbounded.
///
/// Keys are authenticated ADNL transport identities, matching C++ PoolImpl.
/// Validator-index callbacks are translated at the receiver boundary.
#[derive(Debug, Default)]
struct BadSignatureBanState {
    duration: Duration,
    bans: HashMap<PublicKeyHash, SystemTime>,
}

impl BadSignatureBanState {
    fn new(duration: Duration) -> Self {
        Self { duration, bans: HashMap::new() }
    }

    fn ban_duration(&self) -> Duration {
        self.duration
    }

    /// Arm a ban for an authenticated peer. `now` is parameterized for deterministic
    /// unit tests; production callers pass `SystemTime::now()`.
    fn record(&mut self, peer: PublicKeyHash, now: SystemTime) {
        let expiry = now.checked_add(self.duration).unwrap_or(now);
        self.bans.insert(peer, expiry);
    }

    /// Return true if the source is currently banned, evicting expired entries.
    fn is_banned(&mut self, peer: &PublicKeyHash, now: SystemTime) -> bool {
        let Some(expiry) = self.bans.get(peer).copied() else {
            return false;
        };
        if now < expiry {
            return true;
        }
        self.bans.remove(peer);
        false
    }

    fn admit_vote(&mut self, peer: PublicKeyHash, is_validator: bool, now: SystemTime) -> bool {
        if self.is_banned(&peer, now) {
            return false;
        }
        if !is_validator {
            self.record(peer, now);
            return false;
        }
        true
    }

    #[cfg(test)]
    fn active_bans(&self) -> usize {
        self.bans.len()
    }
}

impl ReceiverImpl {
    const ACCEPTED_CERT_NOTAR: u8 = 1;
    const ACCEPTED_CERT_SKIP: u8 = 2;
    const ACCEPTED_CERT_FINAL: u8 = 4;

    // ------------------------------------------------------------------
    // Ingress bounds & slot maintenance
    // ------------------------------------------------------------------

    /// Advance ingress slot lower bound used by pre-filter bounds checks.
    fn set_ingress_slot_begin_impl(&mut self, slot: SlotIndex) {
        let slot_value = slot.value();
        if slot_value <= self.first_active_slot {
            return;
        }

        log::trace!(
            "SimplexReceiver {}: set_ingress_slot_begin {} -> {}",
            self.session_id.to_hex_string(),
            self.first_active_slot,
            slot_value
        );
        self.first_active_slot = slot_value;
        if self.ingress_progress_slot < self.first_active_slot {
            self.ingress_progress_slot = self.first_active_slot;
        }
    }

    /// Advance ingress progress cursor used for the future-slot upper bound.
    fn set_ingress_progress_slot_impl(&mut self, slot: SlotIndex) {
        let slot_value = slot.value().max(self.first_active_slot);
        if slot_value <= self.ingress_progress_slot {
            return;
        }

        log::trace!(
            "SimplexReceiver {}: set_ingress_progress_slot {} -> {}",
            self.session_id.to_hex_string(),
            self.ingress_progress_slot,
            slot_value
        );
        self.ingress_progress_slot = slot_value;
    }

    /// Cleanup old slots data
    ///
    /// Called when SessionProcessor finalizes or skips a slot.
    /// Cleans up old votes, dedup entries, and resolver cache.
    ///
    ///
    /// # Arguments
    ///
    /// * `up_to_slot` - Clean up all data for slots < up_to_slot
    ///
    /// Reference: C++ pool.cpp notify_finalized()
    fn cleanup(&mut self, up_to_slot: SlotIndex) {
        log::trace!(
            "SimplexReceiver {}: cleanup up_to_slot={}",
            self.session_id.to_hex_string(),
            up_to_slot
        );

        // A resolution in progress is not cut here: the new final certificate
        // that comes with finalization ends it at its next slot boundary.

        // Clean up old votes (keep votes for slot >= up_to_slot)
        let old_count = self.our_votes.len();
        self.our_votes.retain(|(s, _)| *s >= up_to_slot.value());
        if self.our_votes.len() != old_count {
            self.rebuild_standstill_vote_keys();
        }
        if self.our_votes.len() < old_count {
            log::trace!(
                "SimplexReceiver {}: cleaned up {} old votes (up_to_slot={})",
                self.session_id.to_hex_string(),
                old_count - self.our_votes.len(),
                up_to_slot
            );
        }

        // Clean up deduplication entries (keep entries for slot >= up_to_slot)
        self.dedup_votes.retain(|&slot, _| slot >= up_to_slot.value());

        // Clean up accepted certificate bitmap for old slots
        self.accepted_certs.retain(|&slot, _| slot >= up_to_slot.value());

        // Clean up resolver cache for old slots
        self.cleanup_resolver_cache(up_to_slot);

        // Clean up in-flight candidate requests for old slots
        self.pending_requests.retain(|(slot, _), _| *slot >= up_to_slot);

        // Clean up standstill certificate cache
        let old_cert_count = self.standstill_certs.len();
        self.standstill_certs.retain(|&slot, _| slot >= up_to_slot.value());
        if self.standstill_certs.len() < old_cert_count {
            log::trace!(
                "SimplexReceiver {}: cleaned up {} old standstill cert bundles (up_to_slot={})",
                self.session_id.to_hex_string(),
                old_cert_count - self.standstill_certs.len(),
                up_to_slot
            );
        }

        // Note: standstill timer is NOT reset here - it's done separately via
        // reschedule_standstill() which is only called on finalization, not on skip.
        // Reference: C++ pool.cpp only calls reschedule_standstill_resolution() in on_finalization()
    }

    /// Returns `true` if a vote or certificate slot is outside the C++ ingress range
    /// `[first_active_slot, first_too_new_vote_slot())`.
    fn is_ingress_slot_out_of_bounds(&self, slot: u32) -> bool {
        slot < self.first_active_slot || slot >= self.first_too_new_vote_slot()
    }

    /// Returns the exclusive upper ingress bound shared by votes and certificates.
    ///
    /// Mirrors C++ `pool.cpp`:
    /// `(now_ / slots_per_leader_window + max_desync + 1) * slots_per_leader_window`
    fn first_too_new_vote_slot(&self) -> u32 {
        let current_window = self.ingress_progress_slot / self.slots_per_leader_window;
        current_window
            .saturating_add(self.max_leader_window_desync)
            .saturating_add(1)
            .saturating_mul(self.slots_per_leader_window)
    }

    /// Get slot from vote (boxed enum version)
    fn get_vote_slot(vote: &TlVoteBoxed) -> u32 {
        match vote.vote() {
            UnsignedVote::Consensus_Simplex_NotarizeVote(v) => *v.id.slot() as u32,
            UnsignedVote::Consensus_Simplex_FinalizeVote(v) => *v.id.slot() as u32,
            UnsignedVote::Consensus_Simplex_SkipVote(v) => v.slot as u32,
        }
    }

    /// Get slot from inner vote struct (avoids clone+box overhead)
    fn get_vote_slot_from_inner(vote: &TlVote) -> u32 {
        match &vote.vote {
            UnsignedVote::Consensus_Simplex_NotarizeVote(v) => *v.id.slot() as u32,
            UnsignedVote::Consensus_Simplex_FinalizeVote(v) => *v.id.slot() as u32,
            UnsignedVote::Consensus_Simplex_SkipVote(v) => v.slot as u32,
        }
    }

    /// Event identity of a vote for deduplication: the hash of the unsigned
    /// vote. ML-DSA signatures are randomized, so one vote can travel under
    /// many valid signatures; keying on the signature would let every
    /// re-signed copy through to verification and the listener.
    fn compute_vote_event_hash(vote: &TlVoteBoxed) -> UInt256 {
        UInt256::calc_file_hash(&crate::utils::serialize_unsigned_vote(vote.vote()))
    }

    // ------------------------------------------------------------------
    // Message processing
    // ------------------------------------------------------------------

    /// Process incoming vote message
    ///
    /// # Arguments
    /// * `source_idx` - Validator index of the sender
    /// * `vote` - Deserialized vote
    /// * `raw_vote` - Original serialized vote bytes (Arc-wrapped for memory-efficient sharing)
    fn process_vote(&mut self, source_idx: u32, vote: TlVoteBoxed, raw_vote: RawVoteData) {
        //check_execution_time!(20_000); //TODO: LK: restore during performance testing
        instrument!();

        // C++ parity (`pool.cpp` `is_banned()` precheck): drop messages from
        // temporarily banned peers before any per-vote bookkeeping.
        if self.is_source_temporarily_banned(source_idx) {
            log::trace!(
                "SimplexReceiver {}: dropping vote from temporarily banned source {}",
                self.session_id.to_hex_string(),
                source_idx
            );
            return;
        }

        // Update source stats
        if let Some(stats) = self.sources.get_mut(source_idx as usize) {
            stats.in_messages += 1;
            stats.last_recv_time = Some(SystemTime::now());
        }

        // Keep the receiver prefilter cheap; SessionProcessor mirrors the C++
        // warning behavior while the receiver only traces Rust-side drops.
        let slot = Self::get_vote_slot(&vote);
        if self.is_ingress_slot_out_of_bounds(slot) {
            log::trace!(
                "SimplexReceiver {}: dropped vote from source {} - slot {} outside [{}, {})",
                self.session_id.to_hex_string(),
                source_idx,
                slot,
                self.first_active_slot,
                self.first_too_new_vote_slot()
            );
            return;
        }

        // C++ parity: deduplicate BEFORE signature verification to avoid wasted
        // crypto on replays (standstill rebroadcasts from multiple peers). The
        // key is the event (source and unsigned vote), not the carrier: a
        // re-signed copy of an accepted vote is a duplicate, while a
        // conflicting vote has a different unsigned vote and still reaches
        // SessionProcessor for misbehavior handling. Only verified votes are
        // inserted, so a copy with a forged signature cannot shadow the real one.
        let vote_hash = Self::compute_vote_event_hash(&vote);
        let dedup_key = DeduplicationKey { source_idx, vote_hash };

        if self.dedup_votes.get(&slot).map_or(false, |m| m.contains_key(&dedup_key)) {
            log::trace!(
                "SimplexReceiver {}: duplicate vote from source {} slot {}, skipping",
                self.session_id.to_hex_string(),
                source_idx,
                slot
            );
            if let Some(stats) = self.sources.get_mut(source_idx as usize) {
                stats.duplicate_votes += 1;
            }
            return;
        }

        // Verify signature after dedup check (expensive operation)
        if let Err(err) = self.verify_vote_signature(source_idx, &vote) {
            log::warn!(
                "SimplexReceiver {}: MISBEHAVIOR: Dropping invalid vote from validator {}: {}",
                self.session_id.to_hex_string(),
                source_idx,
                err
            );
            #[cfg(test)]
            self.health_counters.rejected_vote_signatures.fetch_add(1, Ordering::Release);
            // C++ parity: `pool.cpp` calls `ban(message->source)` on bad vote sig.
            self.ban_source_for_bad_signature_impl(source_idx);
            return;
        }

        // Insert into dedup table only after signature verification succeeds
        self.dedup_votes.entry(slot).or_default().insert(dedup_key, true);

        if let Some(stats) = self.sources.get_mut(source_idx as usize) {
            let now = SystemTime::now();
            stats.last_vote_recv_time = Some(now);
            match vote.vote() {
                UnsignedVote::Consensus_Simplex_NotarizeVote(_) => stats.votes_in_notarize += 1,
                UnsignedVote::Consensus_Simplex_FinalizeVote(_) => stats.votes_in_finalize += 1,
                UnsignedVote::Consensus_Simplex_SkipVote(_) => stats.votes_in_skip += 1,
            }
        }

        // Forward to listener with raw bytes for misbehavior proof storage
        if let Some(listener) = self.listener.upgrade() {
            listener.on_vote(source_idx, vote, raw_vote);
        }
    }

    /// Process incoming certificate
    ///
    /// Handles `consensus.simplex.certificate` messages received on the vote channel.
    /// C++ nodes broadcast certificates when thresholds are reached (notarization, skip, finalize).
    ///
    /// Reference: C++ pool.cpp `handle(IncomingProtocolMessage)` parses `tl::certificate`
    /// and calls `handle_foreign_certificate(cert)`.
    ///
    /// # Arguments
    /// * `peer` - Authenticated ADNL transport sender, including observers
    /// * `source_idx` - Optional validator index of the sender
    /// * `certificate` - Deserialized TL certificate object
    fn process_incoming_certificate(
        &mut self,
        peer: PublicKeyHash,
        source_idx: Option<u32>,
        certificate: Certificate,
    ) {
        instrument!();

        // C++ parity (`pool.cpp` `is_banned()` precheck): skip processing of
        // certificate messages from temporarily banned peers entirely.
        if self.bad_signature_ban_state.is_banned(&peer, SystemTime::now()) {
            log::trace!(
                "SimplexReceiver {}: dropping certificate from temporarily banned source {:?}",
                self.session_id.to_hex_string(),
                source_idx
            );
            return;
        }

        // Update source stats
        if let Some(stats) = source_idx.and_then(|index| self.sources.get_mut(index as usize)) {
            stats.in_messages += 1;
            stats.last_recv_time = Some(SystemTime::now());
        }

        // Avoid logging full TL certificate (includes signature bytes) on the hot path.
        let (kind, slot, hash_prefix, sigs) = match &certificate {
            Certificate::Consensus_Simplex_Certificate(c) => {
                let sigs = c.signatures.votes().len();
                match &c.vote {
                    UnsignedVote::Consensus_Simplex_NotarizeVote(v) => (
                        "notarize",
                        *v.id.slot() as u32,
                        hex::encode(&v.id.hash().as_slice()[..4]),
                        sigs,
                    ),
                    UnsignedVote::Consensus_Simplex_FinalizeVote(v) => (
                        "finalize",
                        *v.id.slot() as u32,
                        hex::encode(&v.id.hash().as_slice()[..4]),
                        sigs,
                    ),
                    UnsignedVote::Consensus_Simplex_SkipVote(v) => {
                        ("skip", v.slot as u32, "-".to_string(), sigs)
                    }
                }
            }
        };
        log::trace!(
            "SimplexReceiver {}: received certificate from source {:?} kind={} slot={} hash={} sigs={}",
            self.session_id.to_hex_string(),
            source_idx,
            kind,
            slot,
            hash_prefix,
            sigs
        );

        // Fixed C++ pool.cpp uses the same exclusive upper ingress bound for
        // certificates and votes, before verification or slot bookkeeping.
        if self.is_ingress_slot_out_of_bounds(slot) {
            log::trace!(
                "SimplexReceiver {}: dropped certificate from source {:?} - slot {} outside [{}, {}) kind={}",
                self.session_id.to_hex_string(),
                source_idx,
                slot,
                self.first_active_slot,
                self.first_too_new_vote_slot(),
                kind
            );
            return;
        }

        // C++ parity: `certs.needs()` — drop certificates whose kind is already
        // accepted by the FSM for this slot. This prevents duplicate certificate
        // replays (especially during standstill) from flooding the Session main queue.
        let cert_kind = match kind {
            "notarize" => StandstillCertificateType::Notar,
            "finalize" => StandstillCertificateType::Final,
            "skip" => StandstillCertificateType::Skip,
            _ => StandstillCertificateType::Notar,
        };
        if self.is_certificate_kind_accepted(slot, cert_kind) {
            log::trace!(
                "SimplexReceiver {}: dropped duplicate certificate from source {:?} - \
                slot {} kind={} already accepted by FSM",
                self.session_id.to_hex_string(),
                source_idx,
                slot,
                kind
            );
            return;
        }

        if let Some(stats) = source_idx.and_then(|index| self.sources.get_mut(index as usize)) {
            let now = SystemTime::now();
            match kind {
                "notarize" => {
                    stats.certs_in_notar += 1;
                    stats.last_notar_cert_recv_time = Some(now);
                }
                "finalize" => {
                    stats.certs_in_final += 1;
                    stats.last_final_cert_recv_time = Some(now);
                }
                "skip" => {
                    stats.certs_in_skip += 1;
                }
                _ => {}
            }
        }

        // Forward to listener for verification and application
        // SessionProcessor will verify the certificate signatures and update SimplexState
        if let Some(listener) = self.listener.upgrade() {
            listener.on_transport_certificate(peer, source_idx, certificate);
        }
    }

    /// Process incoming block candidate
    ///
    /// Deserializes, verifies signature, caches for resolver, and forwards to listener.
    ///
    /// # Arguments
    /// * `source_idx` - Validator index of the sender
    /// * `candidate_bytes` - Serialized candidate data (TL)
    fn process_block_broadcast(&mut self, source_idx: u32, candidate_bytes: Vec<u8>) {
        check_execution_time!(50_000);
        instrument!();

        // C++ parity (`pool.cpp` `is_banned()` precheck): broadcasts from
        // temporarily banned peers are dropped before deserialization to avoid
        // amplification of repeated bad-actor traffic.
        if self.is_source_temporarily_banned(source_idx) {
            log::trace!(
                "SimplexReceiver {}: dropping block broadcast from temporarily banned source {}",
                self.session_id.to_hex_string(),
                source_idx
            );
            return;
        }

        // Deserialize TL message
        let candidate = match self.wire_profile.deserialize(&candidate_bytes) {
            Ok(message) => match message.downcast::<CandidateData>() {
                Ok(c) => c,
                Err(_) => {
                    log::warn!(
                        "SimplexReceiver {}: unknown broadcast type from source {}",
                        self.session_id.to_hex_string(),
                        source_idx
                    );
                    return;
                }
            },
            Err(err) => {
                log::warn!(
                    "SimplexReceiver {}: failed to deserialize broadcast from source {}: {}",
                    self.session_id.to_hex_string(),
                    source_idx,
                    err
                );
                return;
            }
        };

        log::trace!(
            "SimplexReceiver {}: received block candidate from source {}, slot={}",
            self.session_id.to_hex_string(),
            source_idx,
            candidate.slot()
        );

        // C++ parity (`Candidate::deserialize` with the overlay source): a
        // candidate broadcast is accepted only from the leader of its slot.
        // Checked before the signature and before the candidate enters the
        // resolver cache, so a member can neither plant a candidate for a slot
        // it does not lead nor have it served to peers.
        let Ok(broadcast_slot) = u32::try_from(*candidate.slot()) else {
            log::warn!(
                "SimplexReceiver {}: MISBEHAVIOR: negative candidate slot {} from source {}",
                self.session_id.to_hex_string(),
                candidate.slot(),
                source_idx
            );
            return;
        };
        let expected_leader = self.slot_leader_index(crate::block::SlotIndex(broadcast_slot));
        if source_idx != expected_leader {
            log::warn!(
                "SimplexReceiver {}: MISBEHAVIOR: candidate broadcast source {} does not match \
                 expected leader {} of slot {}",
                self.session_id.to_hex_string(),
                source_idx,
                expected_leader,
                broadcast_slot
            );
            return;
        }

        // Extract common fields and compute hash based on variant type
        // Empty blocks use different TL type for hash (candidateHashDataEmpty vs candidateHashDataOrdinary)
        let (slot, signature, candidate_hash): (i32, &[u8], UInt256) = match &candidate {
            CandidateData::Consensus_Block(block) => {
                // Non-empty block: extract parent and candidate bytes
                let parent_info = match &block.parent {
                    CandidateParent::Consensus_CandidateWithoutParents => None,
                    CandidateParent::Consensus_CandidateParent(p) => {
                        let id_slot = *p.id.slot();
                        let id_hash = p.id.hash().clone();
                        Some((id_slot, id_hash))
                    }
                };

                // Sizes are checked by the decoder below with the reference
                // limits: on the compressed data and the decompressed parts,
                // not on the whole candidate TL object.

                // Extract block info from candidate bytes
                let (block_id, collated_file_hash) =
                    match crate::utils::extract_block_info_from_candidate(
                        &block.candidate,
                        &self.shard,
                        self.candidate_limits,
                        self.proto_version,
                    ) {
                        Ok(Some(info)) => (Some(info.block_id), Some(info.collated_file_hash)),
                        Ok(None) => (None, None),
                        Err(e) => {
                            log::warn!(
                                "SimplexReceiver {}: failed to extract block info from candidate: {}",
                                self.session_id.to_hex_string(),
                                e
                            );
                            return;
                        }
                    };

                // Compute hash using candidateHashDataOrdinary
                let slot_idx = crate::block::SlotIndex(block.slot as u32);
                let hash = crate::utils::compute_candidate_id_hash(
                    slot_idx,
                    block_id.as_ref(),
                    collated_file_hash.as_ref(),
                    parent_info.as_ref().map(|(s, h)| (crate::block::SlotIndex(*s as u32), h)),
                );

                (block.slot, &block.signature[..], hash)
            }
            CandidateData::Consensus_Empty(empty) => {
                // Empty block: use candidateHashDataEmpty with parent CandidateId
                let parent_slot = crate::block::SlotIndex(*empty.parent.slot() as u32);
                let parent_hash = empty.parent.hash();

                // Compute hash using candidateHashDataEmpty
                // Reference: C++ CandidateId::create_hash_data() uses consensus_candidateHashDataEmpty
                let hash = crate::utils::compute_candidate_id_hash_empty(
                    &empty.block,
                    (parent_slot, parent_hash),
                );

                (empty.slot, &empty.signature[..], hash)
            }
        };

        // Get source public key for signature verification
        let public_key = match self.sources.get(source_idx as usize) {
            Some(stats) => stats.public_key.clone(),
            None => {
                log::warn!(
                    "SimplexReceiver {}: received candidate from unknown source {}",
                    self.session_id.to_hex_string(),
                    source_idx
                );
                return;
            }
        };

        // Convert slot for utility functions
        let slot_idx = crate::block::SlotIndex(slot as u32);

        // Verify signature
        if !crate::utils::check_candidate_signature(
            &self.session_id,
            slot_idx,
            &candidate_hash,
            signature,
            &public_key,
        ) {
            log::warn!(
                "SimplexReceiver {}: MISBEHAVIOR: Invalid candidate signature from validator {}, slot={}",
                self.session_id.to_hex_string(),
                source_idx,
                slot
            );
            // C++ parity: bad-signature traffic results in a temporary ban so
            // repeated forged broadcasts cannot starve the receiver thread.
            self.ban_source_for_bad_signature_impl(source_idx);
            return;
        }

        // Update source stats
        if let Some(stats) = self.sources.get_mut(source_idx as usize) {
            stats.in_broadcasts += 1;
            stats.last_recv_time = Some(SystemTime::now());
        }

        log::trace!(
            "SimplexReceiver {}: verified candidate signature from validator {}, slot={}",
            self.session_id.to_hex_string(),
            source_idx,
            slot
        );

        // Cache candidate for query responses (candidate resolver)
        // Reference: C++ CandidateResolver caches candidates on CandidateReceived event
        self.resolver_cache.cache_candidate(slot_idx, candidate_hash.clone(), candidate_bytes);

        if let Some(stats) = self.sources.get_mut(source_idx as usize) {
            stats.candidates_received += 1;
            stats.last_candidate_recv_time = Some(SystemTime::now());
        }

        // Forward to listener (no deduplication for blocks - SessionProcessor handles it)
        // None notar_cert for broadcasts - certificate comes separately or via query
        if let Some(listener) = self.listener.upgrade() {
            listener.on_candidate_received(source_idx, candidate, None);
        }
    }

    /// Verify vote signature with session-scoped signature verification
    ///
    /// Uses the same session-scoped signature scheme as sign_vote() in utils.
    fn verify_vote_signature(&self, source_idx: u32, vote: &TlVoteBoxed) -> Result<()> {
        // Get source public key
        let source = self
            .sources
            .get(source_idx as usize)
            .ok_or_else(|| error!("Unknown source index: {}", source_idx))?;

        // Verify with session-scoped signature (matches sign_vote)
        if !crate::utils::verify_vote_signature(vote, &self.session_id, &source.public_key) {
            fail!("signature error: Verification equation was not satisfied")
        }

        Ok(())
    }

    // ------------------------------------------------------------------
    // Certificate emission & accepted bookkeeping
    // ------------------------------------------------------------------

    /// Send certificate to all validators
    ///
    /// Broadcasts a TL certificate to all validators using the same channel as votes.
    ///
    /// # Arguments
    /// * `certificate` - TL certificate to broadcast
    fn send_certificate_impl(&mut self, certificate: Certificate) {
        check_execution_time!(20_000);
        instrument!();

        // Serialize TL boxed object (Certificate is already boxed enum type)
        let serialized = self.wire_profile.serialize(&certificate).expect("fixed wire carrier");
        let payload = ConsensusCommonFactory::create_block_payload(serialized.into());

        // C++ pool.cpp handle_saved_certificate: BroadcastToRandom with
        // certificate_gossip_neighbors peers, sampled from every overlay member
        // but this node (observers may be members).
        let targets = select_gossip_targets(
            self.membership.members(),
            &self.local_adnl_id,
            self.certificate_gossip_neighbors as usize,
            &mut rand::thread_rng(),
        );
        self.send_certificate_payload_to(&payload, targets);
    }

    fn send_certificate_payload_to(
        &mut self,
        payload: &BlockPayloadPtr,
        targets: Vec<PublicKeyHash>,
    ) {
        let count = targets.len() as u64;
        let bytes = payload.data().len() as u64 * count;
        self.out_messages_bytes.increment(bytes);
        self.out_bytes.increment(bytes);
        self.out_messages_count.increment(count);
        for target in targets {
            if let Ok(index) = self.membership.validator_index(&target) {
                if let Some(stats) = self.sources.get_mut(index as usize) {
                    stats.out_messages += 1;
                    stats.last_send_time = Some(SystemTime::now());
                }
            }
            self.overlay.send_message(&target, &self.local_adnl_id, payload, false);
        }
    }

    /// Mark a certificate kind as accepted by the FSM for receiver-side dedup.
    fn notify_certificate_accepted_impl(&mut self, slot: u32, kind: StandstillCertificateType) {
        log::trace!(
            "SimplexReceiver {}: marking certificate accepted slot={} kind={:?}",
            self.session_id.to_hex_string(),
            slot,
            kind
        );
        self.mark_certificate_kind_accepted(slot, kind);
    }

    fn cert_kind_bit(kind: StandstillCertificateType) -> u8 {
        match kind {
            StandstillCertificateType::Notar => Self::ACCEPTED_CERT_NOTAR,
            StandstillCertificateType::Skip => Self::ACCEPTED_CERT_SKIP,
            StandstillCertificateType::Final => Self::ACCEPTED_CERT_FINAL,
        }
    }

    fn is_certificate_kind_accepted(&self, slot: u32, kind: StandstillCertificateType) -> bool {
        self.accepted_certs.get(&slot).map_or(false, |bits| bits & Self::cert_kind_bit(kind) != 0)
    }

    fn mark_certificate_kind_accepted(&mut self, slot: u32, kind: StandstillCertificateType) {
        let entry = self.accepted_certs.entry(slot).or_insert(0);
        *entry |= Self::cert_kind_bit(kind);
    }

    // ------------------------------------------------------------------
    // Source bans
    // ------------------------------------------------------------------

    /// Legacy validator-index notifications resolve to the same transport ban.
    fn ban_source_for_bad_signature_impl(&mut self, source_idx: u32) {
        if let Some(stats) = self.sources.get(source_idx as usize) {
            self.ban_peer_for_bad_signature_impl(stats.adnl_id.clone());
        }
    }

    fn ban_peer_for_bad_signature_impl(&mut self, peer: PublicKeyHash) {
        if self.membership.role(&peer).is_err() {
            return;
        }
        self.bad_signature_ban_state.record(peer.clone(), SystemTime::now());
        log::warn!(
            "SimplexReceiver {}: temporarily banning transport {} for {:?}",
            self.session_id.to_hex_string(),
            key_to_base64(&peer),
            self.bad_signature_ban_state.ban_duration()
        );
    }

    fn is_source_temporarily_banned(&mut self, source_idx: u32) -> bool {
        self.sources
            .get(source_idx as usize)
            .map(|stats| stats.adnl_id.clone())
            .is_some_and(|peer| self.bad_signature_ban_state.is_banned(&peer, SystemTime::now()))
    }
}

// ======================================================================
// ReceiverImpl — standstill
// ======================================================================
// Liveness fallback: scheduling, the bounded replay queue, egress shaping,
// and the vote/certificate replay caches.

/// Choose the peers a newly obtained certificate is sent to.
///
/// C++ `private-overlay.cpp` `BroadcastToRandom{certificate_gossip_neighbors}`:
/// a uniform sample without replacement of `min(count, n)` peers from the
/// overlay members other than this node (observers included when they are
/// members). The membership set is already sorted and duplicate-free.
pub(crate) fn select_gossip_targets<'a, R: Rng + ?Sized>(
    members: impl Iterator<Item = &'a PublicKeyHash>,
    local: &PublicKeyHash,
    count: usize,
    rng: &mut R,
) -> Vec<PublicKeyHash> {
    let others: Vec<&PublicKeyHash> = members.filter(|member| *member != local).collect();
    let take = count.min(others.len());
    others.choose_multiple(rng, take).map(|member| (*member).clone()).collect()
}

/// Standstill resolution egress budget (C++ `pool.cpp`
/// `standstill_resolution_task`).
///
/// At time `now` a resolution may have sent `quota + (now - quota_time) * rate`
/// bytes, never accumulating more than one second of budget. A message costs its
/// size times the validator count (self included). A message larger than the
/// budget is sent once its wait has passed and leaves the quota negative, so it
/// is paced rather than starved.
#[derive(Clone, Debug)]
pub(crate) struct StandstillEgress {
    rate: f64,
    quota: f64,
    quota_time: Instant,
}

impl StandstillEgress {
    /// `max(min, max / 2^prefix_len)` bytes per second.
    pub(crate) fn rate(min_bytes_per_s: u32, max_bytes_per_s: u32, shard_prefix_len: u8) -> f64 {
        let scale = 2f64.powi(i32::from(shard_prefix_len));
        f64::from(min_bytes_per_s).max(f64::from(max_bytes_per_s) / scale)
    }

    /// A fresh resolution: the quota is mostly cleared so it does not start with
    /// a burst (C++ resets it to zero, 10 ms in the past).
    pub(crate) fn new(rate: f64, now: Instant) -> Self {
        let quota_time = now.checked_sub(Duration::from_millis(10)).unwrap_or(now);
        Self { rate, quota: 0.0, quota_time }
    }

    /// Charge `cost` bytes if the message may go now. Otherwise return when it
    /// may, or `None` when it never can (a zero rate).
    pub(crate) fn try_send(
        &mut self,
        cost: f64,
        now: Instant,
    ) -> std::result::Result<(), Option<Instant>> {
        if self.quota < cost {
            if !self.rate.is_finite() || self.rate <= 0.0 {
                return Err(None);
            }
            let wait = Duration::from_secs_f64((cost - self.quota) / self.rate);
            let ready = self.quota_time.checked_add(wait).ok_or(None)?;
            if now < ready {
                return Err(Some(ready));
            }
            let elapsed = now.saturating_duration_since(self.quota_time).as_secs_f64();
            self.quota = (self.quota + elapsed * self.rate).min(self.rate);
            self.quota_time = now;
        }
        self.quota -= cost;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn quota(&self) -> f64 {
        self.quota
    }
}

/// What a standstill resolution does next.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StandstillStep<T> {
    /// Send this message now.
    Send(T),
    /// The next message may go at this time.
    WaitUntil(Instant),
    /// The next message can never go under the current budget (a zero rate).
    Blocked,
    /// The resolution is over: the tracked range is exhausted, or a new final
    /// certificate arrived and the remaining slots are not walked.
    Done,
}

/// One standstill resolution (C++ `pool.cpp` `standstill_resolution_task`).
///
/// The last final certificate goes first. Then each tracked slot in turn: its
/// certificates, then this node's votes that no certificate covers. A slot's
/// messages are built when its turn comes, from the state at that moment, and
/// the resolution stops at a slot boundary once a newer final certificate has
/// been obtained; messages already built for the current slot still go.
#[derive(Debug)]
pub(crate) struct StandstillReplay<T> {
    final_cert_slot: Option<u32>,
    next_slot: u32,
    current: VecDeque<(T, f64)>,
    egress: StandstillEgress,
}

impl<T> StandstillReplay<T> {
    pub(crate) fn new(
        last_final_cert: Option<(u32, T, f64)>,
        begin: u32,
        rate: f64,
        now: Instant,
    ) -> Self {
        let mut current = VecDeque::new();
        let final_cert_slot = last_final_cert.map(|(slot, message, cost)| {
            current.push_back((message, cost));
            slot
        });
        Self {
            final_cert_slot,
            next_slot: begin,
            current,
            egress: StandstillEgress::new(rate, now),
        }
    }

    /// Next step at `now`. `final_cert_slot` is the slot of the newest final
    /// certificate held now, `begin..end` the tracked range now, and
    /// `slot_messages` builds one slot's messages with their costs.
    pub(crate) fn step(
        &mut self,
        now: Instant,
        final_cert_slot: Option<u32>,
        begin: u32,
        end: u32,
        mut slot_messages: impl FnMut(u32) -> Vec<(T, f64)>,
    ) -> StandstillStep<T> {
        loop {
            if let Some((_, cost)) = self.current.front() {
                return match self.egress.try_send(*cost, now) {
                    Ok(()) => match self.current.pop_front() {
                        Some((message, _)) => StandstillStep::Send(message),
                        None => StandstillStep::Done,
                    },
                    Err(Some(at)) => StandstillStep::WaitUntil(at),
                    Err(None) => StandstillStep::Blocked,
                };
            }
            if final_cert_slot != self.final_cert_slot {
                return StandstillStep::Done;
            }
            let slot = self.next_slot.max(begin);
            if slot >= end {
                return StandstillStep::Done;
            }
            self.next_slot = slot.saturating_add(1);
            self.current.extend(slot_messages(slot));
        }
    }
}

/// Certificate kind for standstill cache
///
/// Used to distinguish certificate types when caching for standstill replay.
/// Reference: C++ pool.cpp CertificateBundle (notar, skip, final)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum StandstillCertificateType {
    /// Notarization certificate
    Notar,
    /// Skip certificate
    Skip,
    /// Finalization certificate
    Final,
}

/// Standstill trigger notification sent to the session layer.
///
/// The receiver owns replay queue construction and pacing, while the
/// `SessionProcessor` owns the C++-style pool-state diagnostic dump sourced
/// from `SimplexState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StandstillTriggerNotification {
    pub begin: u32,
    pub end: u32,
    pub cert_count: u32,
    pub vote_count: u32,
}

#[derive(Hash, Eq, PartialEq, Clone)]
struct StandstillVoteKey {
    slot: u32,
    kind: u8,
    candidate_hash: Option<UInt256>,
}

enum StandstillReplayItem {
    Vote(TlVote),
    Certificate(Vec<u8>),
}

/// Serialized certificate bytes bundle for standstill replay
///
/// Stores serialized TL certificate bytes per slot for standstill re-broadcast.
/// Reference: C++ pool.cpp CertificateBundle::serialize_to()
#[derive(Default, Clone)]
struct StandstillCertificateBundleBuffers {
    /// Serialized notarization certificate bytes
    notar: Option<Vec<u8>>,
    /// Serialized skip certificate bytes
    skip: Option<Vec<u8>>,
    /// Serialized finalization certificate bytes
    final_: Option<Vec<u8>>,
}

impl ReceiverImpl {
    // ------------------------------------------------------------------
    // Scheduling
    // ------------------------------------------------------------------

    /// Reschedule standstill alarm
    ///
    /// Reference: C++ pool.cpp reschedule_standstill_resolution()
    fn reschedule_standstill(&mut self) {
        self.standstill_alarm = Some(SystemTime::now() + self.standstill_timeout);
        log::trace!(
            "SimplexReceiver {}: standstill alarm rescheduled to {:?}",
            self.session_id.to_hex_string(),
            self.standstill_timeout
        );
    }

    /// Check and handle standstill
    ///
    /// Called from the main processing loop, which also wakes at the deadline
    /// of the resolution in progress. When the alarm expires, a standstill
    /// resolution starts (or, if one is still running, a fresh one is queued
    /// behind it); the running resolution sends whatever its budget allows.
    ///
    /// Reference: C++ pool.cpp alarm() + standstill_resolution_task()
    fn check_standstill(&mut self) {
        check_execution_time!(10_000);
        // C++ standstill_resolution_task: only a validator resolves standstills.
        if self.local_idx.is_none() {
            return;
        }
        self.drain_standstill_replay();

        let now = SystemTime::now();

        // Check if standstill alarm has expired
        let should_trigger = match self.standstill_alarm {
            Some(alarm_time) => now >= alarm_time,
            None => false,
        };

        if !should_trigger {
            return;
        }

        let begin = self.standstill_slot_begin;
        let end = self.standstill_slot_end;

        self.standstill_triggers_counter.increment(1);
        self.health_counters.standstill_triggers.fetch_add(1, Ordering::Relaxed);
        let cert_count = self.collect_standstill_certificate_payloads(begin, end).len() as u32;
        let vote_count = self.collect_standstill_votes_for_replay(begin, end).len() as u32;
        self.standstill_certs_rebroadcast_counter.increment(u64::from(cert_count));
        self.standstill_votes_rebroadcast_counter.increment(u64::from(vote_count));

        if let Some(listener) = self.listener.upgrade() {
            listener.on_standstill_trigger(StandstillTriggerNotification {
                begin,
                end,
                cert_count,
                vote_count,
            });
        } else {
            log::warn!(
                "SimplexReceiver {}: Standstill detected, re-broadcasting {} certs + {} votes \
                (range [{}, {}))",
                self.session_id.to_hex_string(),
                cert_count,
                vote_count,
                begin,
                end
            );
        }

        let blocked = self.standstill_replay.is_some() && self.standstill_replay_wake.is_none();
        if self.standstill_replay.is_none() || blocked {
            // A resolution that can never send (a zero budget) holds nothing a
            // fresh one would not hold too, so it is replaced rather than waited on.
            self.start_standstill_replay();
        } else {
            self.standstill_restart_pending = true;
        }
        self.drain_standstill_replay();

        // Reschedule standstill timer (reschedule after re-broadcast)
        self.reschedule_standstill();
    }

    /// Set the range of slots for standstill vote re-broadcast
    ///
    /// Sets `[begin, end)` range and removes votes outside this range. A
    /// resolution in progress keeps going and walks the new range (C++ reads
    /// `tracked_slots_interval()` at every slot).
    /// Reference: C++ pool.cpp tracked_slots_interval() = [first_non_finalized, current_window_end)
    fn set_standstill_slots_impl(&mut self, begin: u32, end: u32) {
        if self.standstill_slot_begin == begin && self.standstill_slot_end == end {
            return;
        }

        log::trace!(
            "SimplexReceiver {}: set_standstill_slots [{}, {})",
            self.session_id.to_hex_string(),
            begin,
            end
        );

        self.standstill_slot_begin = begin;
        self.standstill_slot_end = end;

        // Remove votes outside the range
        let old_count = self.our_votes.len();
        self.our_votes.retain(|(slot, _)| *slot >= begin && *slot < end);
        if self.our_votes.len() != old_count {
            self.rebuild_standstill_vote_keys();
        }
        if self.our_votes.len() < old_count {
            log::trace!(
                "SimplexReceiver {}: removed {} votes outside standstill range",
                self.session_id.to_hex_string(),
                old_count - self.our_votes.len()
            );
        }
    }

    // ------------------------------------------------------------------
    // Replay
    // ------------------------------------------------------------------

    /// The standstill egress budget of this session, in bytes per second.
    fn standstill_egress_rate(&self) -> f64 {
        StandstillEgress::rate(
            self.standstill_min_egress_bytes_per_s,
            self.standstill_max_egress_bytes_per_s,
            self.shard.prefix_len(),
        )
    }

    /// What one replayed message costs against the budget: its size times the
    /// validator count, this node included (C++ `validator_set.size()`).
    fn standstill_message_cost(&self, item: &StandstillReplayItem) -> f64 {
        let bytes = match item {
            StandstillReplayItem::Vote(vote) => {
                self.wire_profile.serialize(&vote.clone().into_boxed()).map_or(0, |b| b.len())
            }
            StandstillReplayItem::Certificate(bytes) => bytes.len(),
        };
        bytes as f64 * self.send_order.len() as f64
    }

    fn start_standstill_replay(&mut self) {
        let rate = self.standstill_egress_rate();
        let last_final = self.last_final_cert.as_ref().map(|(slot, bytes)| {
            let item = StandstillReplayItem::Certificate(bytes.clone());
            let cost = self.standstill_message_cost(&item);
            (*slot, item, cost)
        });
        log::warn!(
            "SimplexReceiver {}: standstill resolution broadcast started",
            self.session_id.to_hex_string()
        );
        self.standstill_replay = Some(StandstillReplay::new(
            last_final,
            self.standstill_slot_begin,
            rate,
            Instant::now(),
        ));
        self.standstill_replay_wake = None;
        self.standstill_restart_pending = false;
    }

    /// One slot's replay messages, built from the state at its turn: its
    /// certificates (notar, skip, final), then this node's votes no
    /// certificate of the same kind covers (C++ `CertificateBundle::serialize_to`
    /// and `VotesState::serialize_to`).
    fn standstill_slot_messages(&self, slot: u32) -> Vec<(StandstillReplayItem, f64)> {
        let mut items = Vec::new();
        let bundle = self.standstill_certs.get(&slot);
        if let Some(bundle) = bundle {
            for bytes in [&bundle.notar, &bundle.skip, &bundle.final_].into_iter().flatten() {
                items.push(StandstillReplayItem::Certificate(bytes.clone()));
            }
        }
        let mut votes: Vec<&TlVote> = self
            .our_votes
            .iter()
            .filter(|(vote_slot, vote)| {
                *vote_slot == slot
                    && match &vote.vote {
                        UnsignedVote::Consensus_Simplex_NotarizeVote(_) => {
                            bundle.is_none_or(|b| b.notar.is_none())
                        }
                        UnsignedVote::Consensus_Simplex_SkipVote(_) => {
                            bundle.is_none_or(|b| b.skip.is_none())
                        }
                        UnsignedVote::Consensus_Simplex_FinalizeVote(_) => {
                            bundle.is_none_or(|b| b.final_.is_none())
                        }
                    }
            })
            .map(|(_, vote)| vote)
            .collect();
        votes.sort_by_key(|vote| Self::standstill_vote_key(vote).kind);
        items.extend(votes.into_iter().map(|vote| StandstillReplayItem::Vote(vote.clone())));
        items
            .into_iter()
            .map(|item| {
                let cost = self.standstill_message_cost(&item);
                (item, cost)
            })
            .collect()
    }

    /// Send what the running resolution's budget allows now, and remember
    /// when to come back for the rest.
    fn drain_standstill_replay(&mut self) {
        loop {
            let Some(mut replay) = self.standstill_replay.take() else {
                return;
            };
            let final_cert_slot = self.last_final_cert.as_ref().map(|(slot, _)| *slot);
            let (begin, end) = (self.standstill_slot_begin, self.standstill_slot_end);
            let step = replay.step(Instant::now(), final_cert_slot, begin, end, |slot| {
                self.standstill_slot_messages(slot)
            });
            match step {
                StandstillStep::Send(item) => {
                    self.standstill_replay = Some(replay);
                    self.standstill_replay_wake = None;
                    self.send_standstill_replay_item(item);
                }
                StandstillStep::WaitUntil(at) => {
                    self.standstill_replay = Some(replay);
                    self.standstill_replay_wake = Some(at);
                    return;
                }
                StandstillStep::Blocked => {
                    // Kept, not sent, and not polled: nothing can change the
                    // budget until a fresh resolution replaces this one.
                    if !self.standstill_zero_budget_logged {
                        self.standstill_zero_budget_logged = true;
                        log::error!(
                            "SimplexReceiver {}: standstill egress budget is zero; the \
                             resolution is held without sending",
                            self.session_id.to_hex_string()
                        );
                    }
                    self.standstill_replay = Some(replay);
                    self.standstill_replay_wake = None;
                    return;
                }
                StandstillStep::Done => {
                    log::warn!(
                        "SimplexReceiver {}: standstill resolution broadcast stopped",
                        self.session_id.to_hex_string()
                    );
                    self.standstill_replay_wake = None;
                    if !self.standstill_restart_pending {
                        return;
                    }
                    self.start_standstill_replay();
                }
            }
        }
    }

    fn send_standstill_replay_item(&mut self, item: StandstillReplayItem) {
        match item {
            StandstillReplayItem::Vote(vote) => self.send_vote_impl(vote, true),
            StandstillReplayItem::Certificate(bytes) => {
                self.send_serialized_certificate_to_validators(bytes)
            }
        }
    }

    fn collect_standstill_certificate_payloads(&self, begin: u32, end: u32) -> Vec<Vec<u8>> {
        let mut cert_bytes_list: Vec<Vec<u8>> = Vec::new();

        if let Some((_slot, bytes)) = &self.last_final_cert {
            cert_bytes_list.push(bytes.clone());
        }

        let mut slots: Vec<u32> = self
            .standstill_certs
            .keys()
            .copied()
            .filter(|slot| *slot >= begin && *slot < end)
            .collect();
        slots.sort_unstable();
        for slot in slots {
            if let Some(bundle) = self.standstill_certs.get(&slot) {
                if let Some(bytes) = &bundle.notar {
                    cert_bytes_list.push(bytes.clone());
                }
                if let Some(bytes) = &bundle.skip {
                    cert_bytes_list.push(bytes.clone());
                }
                if let Some(bytes) = &bundle.final_ {
                    cert_bytes_list.push(bytes.clone());
                }
            }
        }

        cert_bytes_list
    }

    fn collect_standstill_votes_for_replay(&self, begin: u32, end: u32) -> Vec<TlVote> {
        let mut votes: Vec<_> = self
            .our_votes
            .iter()
            .filter(|(slot, vote)| {
                if *slot < begin || *slot >= end {
                    return false;
                }

                let bundle = self.standstill_certs.get(slot);
                match &vote.vote {
                    UnsignedVote::Consensus_Simplex_NotarizeVote(_) => {
                        bundle.map_or(true, |b| b.notar.is_none())
                    }
                    UnsignedVote::Consensus_Simplex_SkipVote(_) => {
                        bundle.map_or(true, |b| b.skip.is_none())
                    }
                    UnsignedVote::Consensus_Simplex_FinalizeVote(_) => {
                        bundle.map_or(true, |b| b.final_.is_none())
                    }
                }
            })
            .map(|(_, vote)| vote.clone())
            .collect();

        votes.sort_by(|left, right| {
            let left_key = Self::standstill_vote_key(left);
            let right_key = Self::standstill_vote_key(right);
            left_key.slot.cmp(&right_key.slot).then(left_key.kind.cmp(&right_key.kind))
        });
        votes
    }

    // ------------------------------------------------------------------
    // Vote / certificate replay cache
    // ------------------------------------------------------------------

    /// Cache a signed local vote for standstill replay (startup recovery only)
    ///
    /// This mirrors the C++ behavior where the pool keeps the local voting state
    /// and re-serializes it during standstill (`pool.cpp::alarm()`).
    ///
    /// This does NOT send the vote to the network.
    fn cache_our_vote_for_standstill_impl(&mut self, vote: TlVote) {
        let slot = Self::get_vote_slot_from_inner(&vote);
        log::trace!(
            "SimplexReceiver {}: caching local vote for standstill slot={} kind={:?}",
            self.session_id.to_hex_string(),
            slot,
            discriminant(&vote.vote)
        );
        self.cache_vote_for_standstill(vote);
    }

    fn cache_vote_for_standstill(&mut self, vote: TlVote) {
        let key = Self::standstill_vote_key(&vote);
        if !self.our_vote_keys.insert(key) {
            return;
        }
        let slot = Self::get_vote_slot_from_inner(&vote);
        self.our_votes.push((slot, vote));
        self.standstill_slot_end = self.standstill_slot_end.max(slot.saturating_add(1));
    }

    fn standstill_vote_key(vote: &TlVote) -> StandstillVoteKey {
        match &vote.vote {
            UnsignedVote::Consensus_Simplex_NotarizeVote(v) => StandstillVoteKey {
                slot: *v.id.slot() as u32,
                kind: 0,
                candidate_hash: Some(v.id.hash().clone()),
            },
            UnsignedVote::Consensus_Simplex_SkipVote(v) => {
                StandstillVoteKey { slot: v.slot as u32, kind: 1, candidate_hash: None }
            }
            UnsignedVote::Consensus_Simplex_FinalizeVote(v) => StandstillVoteKey {
                slot: *v.id.slot() as u32,
                kind: 2,
                candidate_hash: Some(v.id.hash().clone()),
            },
        }
    }

    fn rebuild_standstill_vote_keys(&mut self) {
        self.our_vote_keys.clear();
        for (_, vote) in &self.our_votes {
            self.our_vote_keys.insert(Self::standstill_vote_key(vote));
        }
    }

    /// Cache certificate bytes for standstill replay
    fn cache_standstill_certificate_impl(
        &mut self,
        slot: u32,
        kind: StandstillCertificateType,
        cert_bytes: Vec<u8>,
    ) {
        let bundle = self.standstill_certs.entry(slot).or_default();
        // Keep standstill end large enough to include cached certs for new slots.
        self.standstill_slot_end = self.standstill_slot_end.max(slot.saturating_add(1));

        match kind {
            StandstillCertificateType::Notar => {
                if bundle.notar.is_none() {
                    log::trace!(
                        "SimplexReceiver {}: caching notar cert for slot {} ({}B)",
                        self.session_id.to_hex_string(),
                        slot,
                        cert_bytes.len()
                    );
                    bundle.notar = Some(cert_bytes);
                }
            }
            StandstillCertificateType::Skip => {
                if bundle.skip.is_none() {
                    log::trace!(
                        "SimplexReceiver {}: caching skip cert for slot {} ({}B)",
                        self.session_id.to_hex_string(),
                        slot,
                        cert_bytes.len()
                    );
                    bundle.skip = Some(cert_bytes);
                }
            }
            StandstillCertificateType::Final => {
                if bundle.final_.is_none() {
                    log::trace!(
                        "SimplexReceiver {}: caching final cert for slot {} ({}B)",
                        self.session_id.to_hex_string(),
                        slot,
                        cert_bytes.len()
                    );
                    bundle.final_ = Some(cert_bytes);
                }
            }
        }
    }

    /// Cache last finalization certificate for standstill replay
    fn cache_last_final_certificate_impl(&mut self, slot: u32, cert_bytes: Vec<u8>) {
        log::trace!(
            "SimplexReceiver {}: caching last final cert for slot {} ({}B)",
            self.session_id.to_hex_string(),
            slot,
            cert_bytes.len()
        );
        self.last_final_cert = Some((slot, cert_bytes));
    }
}

// ======================================================================
// ReceiverImpl — candidate repair
// ======================================================================
// Client-side block-repair resolver: request issue, peer selection,
// response validation, serving, and the resolver cache.

/*
    Candidate Request (Block Repair)

    This implements the client-side candidate resolver for requesting missing blocks
    from peers. The complete flow involves both ReceiverImpl and SessionProcessor:

    ┌─────────────────────────────────────────────────────────────────────────────────┐
    │ Candidate Request Flow (with delayed request for slow broadcasts)               │
    │                                                                                 │
    │  1. SessionProcessor::process_simplex_events():                                 │
    │     ├── BlockFinalized event received                                           │
    │     ├── can_finalize_block(&e) returns false (no candidate data)                │
    │     ├── schedule_request_candidate(slot, block_hash)                            │
    │     │   ├── Check requested_candidates set → skip if already scheduled          │
    │     │   ├── Add to requested_candidates set (mark as scheduled)                 │
    │     │   └── Post delayed action (CANDIDATE_REQUEST_DELAY = 1s)                  │
    │     └── Push event back for later processing                                    │
    │                                                                                 │
    │  1b. SessionProcessor delayed action fires (after 1 second):                    │
    │     ├── Check if received_candidates now has candidate                          │
    │     │   ├── YES: Broadcast arrived while waiting → remove from requested, done  │
    │     │   └── NO: Still missing → call receiver.request_candidate()               │
    │                                                                                 │
    │  2. ReceiverWrapper::request_candidate() posts to task queue                    │
    │                                                                                 │
    │  3. ReceiverImpl::request_candidate_impl():                                     │
    │     ├── Check pending_requests → skip if already pending                        │
    │     ├── Create CandidateRequestState                                            │
    │     ├── Pick peer (random selection)                                            │
    │     ├── Build RequestCandidate TL, send query                                   │
    │     └── Post delayed action for timeout                                         │
    │                                                                                 │
    │  4. On response:                                                                │
    │     ├── Deserialize CandidateAndCert                                            │
    │     ├── Remove from pending_requests                                            │
    │     └── Call listener.on_candidate_received(source_idx, candidate, Some(cert))  │
    │                                                                                 │
    │  5. On timeout (via process_delayed_actions in Receiver):                       │
    │     ├── If retry_count < max → retry with next peer (random)                    │
    │     └── Else → log warning, remove from pending_requests                        │
    │                                                                                 │
    │  6. SessionProcessor::on_candidate_received():                                  │
    │     ├── Store in received_candidates                                            │
    │     ├── If notar_cert:                                                          │
    │     │   ├── Deserialize TL → parse with signature verification                  │
    │     │   ├── Verify has_sufficient_weight (≥2/3) — reject if invalid             │
    │     │   └── If valid: set_notarize_certificate()                                │
    │     ├── Remove from requested_candidates set                                    │
    │     └── Next check_all() will process deferred BlockFinalized event             │
    └─────────────────────────────────────────────────────────────────────────────────┘

    Reference: C++ CandidateResolver in validator/consensus/candidate-resolver.cpp
*/

/// Runtime candidate resolver knobs sourced from SessionOptions noncritical params.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CandidateResolveConfig {
    pub timeout: Duration,
    pub timeout_multiplier: f64,
    pub timeout_cap: Duration,
    pub cooldown: Duration,
    pub rate_limit: u32,
}

impl CandidateResolveConfig {
    pub(crate) fn from_session_options(options: &SessionOptions) -> Self {
        Self {
            timeout: options.candidate_resolve_timeout,
            timeout_multiplier: options.candidate_resolve_timeout_multiplier,
            timeout_cap: options.candidate_resolve_timeout_cap,
            cooldown: options.candidate_resolve_cooldown,
            rate_limit: options.candidate_resolve_rate_limit,
        }
    }
}

impl Default for CandidateResolveConfig {
    fn default() -> Self {
        Self::from_session_options(&SessionOptions::default())
    }
}

/// State for a pending candidate request
///
/// Tracks retry count, timing, and which validator was queried.
/// Used to implement retry logic with peer rotation.
struct CandidateRequestState {
    /// Time when the request was initiated
    start_time: SystemTime,
    /// Identifies one local DB lookup across cancellation/recreation of this id.
    local_lookup: Option<Arc<()>>,
    /// Number of retry attempts so far
    retry_count: u32,
    /// Current timeout for this request (grows with exponential backoff)
    current_timeout: Duration,
    /// Monotonic attempt id for stale timeout/response filtering.
    attempt_id: u64,
    /// True while exactly one outbound query is in-flight for this request.
    in_flight: bool,
    /// Requested candidate body flag for the current in-flight attempt.
    in_flight_want_candidate: bool,
    /// Requested notar cert flag for the current in-flight attempt.
    in_flight_want_notar: bool,
    /// The overlay member being queried: a validator, or an observer where
    /// the protocol makes observers members (C++ OutgoingOverlayRequest
    /// without a destination picks any other private overlay member).
    source: Option<PublicKeyHash>,
    /// Accumulated notar bytes from partial responses (C++ CandidateAndCert::merge parity).
    /// Peers may return notar-only when the candidate body is unavailable; we cache it
    /// here so that when a body-only response arrives later, the merged result is complete.
    cached_notar: Option<Vec<u8>>,
    /// Accumulated candidate bytes from partial responses.
    /// Peers may return candidate-only while notar is still missing; cache the body so
    /// a later notar-only response can complete the merged result.
    cached_candidate: Option<Vec<u8>>,
    /// Number of soft-giveup reports emitted for this request.
    giveup_reports: u32,
    /// Per-peer dedup window for identical partial repairs.
    /// Keyed by the peer's transport identity; the peer should not be
    /// re-queried for this `(slot, hash)` before the stored timestamp.
    peer_retry_not_before: HashMap<PublicKeyHash, SystemTime>,
}

/// Single-threaded cache for candidate resolver
///
/// Stores serialized candidate data and notarization certificates
/// for responding to requestCandidate queries from peers.
/// Local to ReceiverImpl - no Mutex needed as it's single-threaded.
struct CandidateResolverCache {
    /// Cached candidate data: (slot, block_hash) → serialized candidate bytes
    candidates: HashMap<(SlotIndex, UInt256), Vec<u8>>,
    /// Cached notarization certificates: (slot, block_hash) → serialized VoteSignatureSet bytes
    notar_certs: HashMap<(SlotIndex, UInt256), Vec<u8>>,
}

impl CandidateResolverCache {
    fn new() -> Self {
        Self { candidates: HashMap::new(), notar_certs: HashMap::new() }
    }

    /// Cache candidate data
    fn cache_candidate(&mut self, slot: SlotIndex, block_hash: UInt256, data: Vec<u8>) {
        self.candidates.insert((slot, block_hash), data);
    }

    /// Cache notarization certificate
    fn cache_notar_cert(&mut self, slot: SlotIndex, block_hash: UInt256, data: Vec<u8>) {
        self.notar_certs.insert((slot, block_hash), data);
    }

    /// Get cached candidate data
    fn get_candidate(&self, slot: SlotIndex, block_hash: &UInt256) -> Option<&Vec<u8>> {
        self.candidates.get(&(slot, block_hash.clone()))
    }

    /// Get cached notarization certificate
    fn get_notar_cert(&self, slot: SlotIndex, block_hash: &UInt256) -> Option<&Vec<u8>> {
        let key = (slot, block_hash.clone());
        self.notar_certs.get(&key)
    }

    /// Remove a cached candidate entry (e.g. after deserialization failure)
    fn remove_candidate(&mut self, slot: SlotIndex, block_hash: &UInt256) {
        self.candidates.remove(&(slot, block_hash.clone()));
    }

    /// Cleanup old entries for slots less than the given slot
    fn cleanup_before(&mut self, up_to_slot: SlotIndex) {
        self.candidates.retain(|(s, _), _| *s >= up_to_slot);
        self.notar_certs.retain(|(s, _), _| *s >= up_to_slot);
    }
}

#[derive(Default)]
struct SlidingWindowRateLimiter {
    timestamps: VecDeque<SystemTime>,
}

impl SlidingWindowRateLimiter {
    fn allow(&mut self, now: SystemTime, window: Duration, limit: u32) -> bool {
        if limit == 0 {
            return false;
        }

        while let Some(front) = self.timestamps.front() {
            let expired = now.duration_since(*front).map_or(false, |elapsed| elapsed >= window);
            if !expired {
                break;
            }
            self.timestamps.pop_front();
        }

        if self.timestamps.len() as u32 >= limit {
            return false;
        }
        self.timestamps.push_back(now);
        true
    }
}

impl ReceiverImpl {
    // ------------------------------------------------------------------
    // Request issue path
    // ------------------------------------------------------------------

    /// Request a missing candidate from peers.
    ///
    /// C++ parity: one in-flight request per id; retries happen only after
    /// the prior attempt resolves (response/timeout), with backoff + cooldown.
    fn request_candidate_impl(&mut self, slot: SlotIndex, block_hash: UInt256) {
        check_execution_time!(50_000);

        let key = (slot, block_hash.clone());
        if self.pending_requests.contains_key(&key) {
            log::trace!(
                "SimplexReceiver {}: request_candidate slot={} hash={} - already pending",
                self.session_id.to_hex_string(),
                slot,
                &block_hash.to_hex_string()[..8],
            );
            return;
        }

        // C++ ResolveCandidate returns complete local state to its awaiter. Startup
        // restores our serving cache separately from CandidateBook, so cache presence
        // alone cannot stand in for delivering the body to SessionProcessor.
        if self.deliver_cached_candidate(slot, &block_hash) {
            return;
        }

        self.pending_requests.insert(
            key,
            CandidateRequestState {
                start_time: SystemTime::now(),
                local_lookup: None,
                retry_count: 0,
                current_timeout: self.candidate_resolve_config.timeout,
                attempt_id: 0,
                in_flight: false,
                in_flight_want_candidate: false,
                in_flight_want_notar: false,
                source: None,
                cached_notar: None,
                cached_candidate: None,
                giveup_reports: 0,
                peer_retry_not_before: HashMap::new(),
            },
        );

        // C++ ResolveCandidate probes exact-id local contents/NotarCert before
        // selecting a peer. The same owned SXMAIN fallback serves this lookup;
        // its result still crosses the normal identity/signature checks below.
        if let Some(listener) = self.listener.upgrade() {
            let token = Arc::new(());
            self.pending_requests.get_mut(&(slot, block_hash.clone())).unwrap().local_lookup =
                Some(token.clone());
            let queues = self.get_task_queues();
            let reply_hash = block_hash.clone();
            let reply_token = token.clone();
            listener.on_candidate_query_fallback(
                slot,
                block_hash.clone(),
                true,
                true,
                Box::new(move |result| {
                    queues.post_closure(Box::new(move |receiver| {
                        receiver.finish_local_candidate_lookup(
                            slot,
                            reply_hash,
                            reply_token,
                            result,
                        );
                    }));
                }),
            );
            // A lost listener completion must not strand peer repair. The DB
            // fallback has bounded reads; this deadline only retires the lookup
            // token, never a DB/session owner. Late/cancelled replies are ignored.
            self.post_delayed_action(SystemTime::now() + Duration::from_secs(5), move |receiver| {
                receiver.finish_local_candidate_lookup(
                    slot,
                    block_hash,
                    token,
                    Err(error!("Local candidate lookup completion deadline")),
                );
            });
        } else {
            self.start_peer_candidate_request(slot, block_hash);
        }
    }

    fn finish_local_candidate_lookup(
        &mut self,
        slot: SlotIndex,
        block_hash: UInt256,
        token: Arc<()>,
        result: Result<BlockPayloadPtr>,
    ) {
        let key = (slot, block_hash.clone());
        let Some(state) = self.pending_requests.get_mut(&key) else {
            return;
        };
        if !state.local_lookup.as_ref().is_some_and(|current| Arc::ptr_eq(current, &token)) {
            return;
        }
        state.local_lookup = None;
        let response = result.and_then(|payload| {
            if payload.data().len() as u64 > self.max_candidate_query_answer_size {
                fail!("Local candidate response exceeds query budget");
            }
            self.wire_profile.deserialize_typed::<CandidateAndCertBoxed>(payload.data())
        });
        match response {
            Ok(response) => {
                let body = response.candidate();
                let notar = response.notar();
                if !body.is_empty() {
                    match Self::validate_repair_candidate_identity(
                        self.wire_profile,
                        &self.session_id,
                        &self.sources,
                        self.slots_per_leader_window,
                        &self.shard,
                        self.candidate_limits,
                        self.max_candidate_query_answer_size,
                        self.proto_version,
                        slot,
                        &block_hash,
                        body,
                    ) {
                        Ok(_) => self.resolver_cache.cache_candidate(
                            slot,
                            block_hash.clone(),
                            body.to_vec(),
                        ),
                        Err(reason) => {
                            log::warn!(target: "simplex_resolver", "Local candidate lookup rejected slot={slot}: {reason}")
                        }
                    }
                }
                if !notar.is_empty() {
                    match Self::validate_repair_notar_signature_set(
                        self.wire_profile,
                        &self.session_id,
                        &self.sources,
                        self.max_candidate_query_answer_size,
                        slot,
                        &block_hash,
                        notar,
                    ) {
                        Ok(_) => self.resolver_cache.cache_notar_cert(
                            slot,
                            block_hash.clone(),
                            notar.to_vec(),
                        ),
                        Err(reason) => {
                            log::warn!(target: "simplex_resolver", "Local NotarCert lookup rejected slot={slot}: {reason}")
                        }
                    }
                }
            }
            Err(error) => {
                log::debug!("Local candidate lookup did not resolve slot={slot}: {error}")
            }
        }
        // Local data has no peer sender to blame. Invalid local pieces are not
        // persisted or promoted and do not ban whichever peer is selected next.
        #[cfg(any(test, feature = "isolated-consensus-signing"))]
        let local_body_witness = if crate::cold_bootstrap_test_control::enabled() {
            self.resolver_cache
                .get_candidate(slot, &block_hash)
                .map(|bytes| (bytes.len(), UInt256::calc_file_hash(bytes)))
        } else {
            None
        };
        if self.deliver_cached_candidate(slot, &block_hash) {
            #[cfg(any(test, feature = "isolated-consensus-signing"))]
            if let Err(error) = crate::cold_bootstrap_test_control::record_delivery(
                &self.session_id,
                slot,
                &block_hash,
                local_body_witness,
            ) {
                log::warn!("TEST_COLD_BOOTSTRAP delivery witness failed: {error}");
            }
            log::info!(target: "simplex_resolver",
                "LOCAL_CANDIDATE_RECOVERY: session={} slot={} hash={} validated local lookup delivered",
                self.session_id.to_hex_string(),slot.value(),block_hash.to_hex_string());
            self.pending_requests.remove(&key);
        } else {
            self.start_peer_candidate_request(slot, block_hash);
        }
    }

    fn start_peer_candidate_request(&mut self, slot: SlotIndex, block_hash: UInt256) {
        let key = (slot, block_hash.clone());
        let Some(source) = self.select_peer_for_candidate_request(None, None, SystemTime::now())
        else {
            self.pending_requests.remove(&key);
            log::warn!(
                "SimplexReceiver {}: candidate slot={slot} unresolved locally; no peers available",
                self.session_id.to_hex_string()
            );
            return;
        };
        let Some(state) = self.pending_requests.get_mut(&key) else {
            return;
        };
        state.source = Some(source);
        self.candidate_requests_counter.increment(1);
        self.send_candidate_request(slot, block_hash);
    }

    /// Fulfill a local resolution through the same validated listener ingress as
    /// peer repair. A restored serving entry is not a SessionProcessor delivery.
    fn deliver_cached_candidate(&mut self, slot: SlotIndex, block_hash: &UInt256) -> bool {
        let key = (slot, block_hash.clone());
        let pending = self.pending_requests.get(&key);
        let candidate_bytes = pending
            .and_then(|state| state.cached_candidate.as_ref())
            .or_else(|| self.resolver_cache.get_candidate(slot, block_hash))
            .cloned();
        let notar_bytes = pending
            .and_then(|state| state.cached_notar.as_ref())
            .or_else(|| self.resolver_cache.get_notar_cert(slot, block_hash))
            .cloned();
        let (Some(candidate_bytes), Some(notar_bytes)) = (candidate_bytes, notar_bytes) else {
            return false;
        };
        let candidate = match Self::validate_repair_candidate_identity(
            self.wire_profile,
            &self.session_id,
            &self.sources,
            self.slots_per_leader_window,
            &self.shard,
            self.candidate_limits,
            self.max_candidate_query_answer_size,
            self.proto_version,
            slot,
            block_hash,
            &candidate_bytes,
        ) {
            Ok(candidate) => candidate,
            Err(reason) => {
                log::warn!(
                    "SimplexReceiver {}: invalid cached candidate slot={slot}: {reason}",
                    self.session_id.to_hex_string()
                );
                self.resolver_cache.remove_candidate(slot, block_hash);
                if let Some(state) = self.pending_requests.get_mut(&key) {
                    state.cached_candidate = None;
                }
                return false;
            }
        };
        if let Err(reason) = Self::validate_repair_notar_signature_set(
            self.wire_profile,
            &self.session_id,
            &self.sources,
            self.max_candidate_query_answer_size,
            slot,
            block_hash,
            &notar_bytes,
        ) {
            log::warn!(
                "SimplexReceiver {}: invalid cached notar slot={slot}: {reason}",
                self.session_id.to_hex_string()
            );
            self.resolver_cache.notar_certs.remove(&key);
            if let Some(state) = self.pending_requests.get_mut(&key) {
                state.cached_notar = None;
            }
            return false;
        }
        let Some(listener) = self.listener.upgrade() else {
            return false;
        };
        // Local cache fulfillment has no remote transport sender to attribute.
        let source_idx = self.local_idx.unwrap_or_else(|| self.slot_leader_index(slot));
        listener.on_candidate_received(source_idx, candidate, Some(notar_bytes));
        true
    }

    /// The validator index that leads `slot`.
    fn slot_leader_index(&self, slot: SlotIndex) -> u32 {
        let validators = u32::try_from(self.sources.len()).unwrap_or(u32::MAX);
        slot.value()
            .checked_div(self.slots_per_leader_window)
            .and_then(|window| window.checked_rem(validators))
            .unwrap_or(0)
    }

    /// Send one requestCandidate attempt for a pending request.
    fn send_candidate_request(&mut self, slot: SlotIndex, block_hash: UInt256) {
        let key = (slot, block_hash.clone());
        let (source, request_timeout, want_candidate, want_notar) = {
            let Some(state_ro) = self.pending_requests.get(&key) else {
                return;
            };
            if state_ro.local_lookup.is_some() {
                return;
            }
            let have_candidate = state_ro.cached_candidate.is_some()
                || self.resolver_cache.get_candidate(slot, &block_hash).is_some();
            let have_notar = state_ro.cached_notar.is_some()
                || self.resolver_cache.get_notar_cert(slot, &block_hash).is_some();
            let want_candidate = !have_candidate;
            let want_notar = !have_notar;
            (state_ro.source.clone(), state_ro.current_timeout, want_candidate, want_notar)
        };

        if !want_candidate && !want_notar {
            if self.deliver_cached_candidate(slot, &block_hash) {
                self.pending_requests.remove(&key);
            } else {
                // Invalid local pieces were evicted; request their replacements.
                self.retry_candidate_request(slot, block_hash, false, "invalid_cached_resolution");
            }
            return;
        }

        let attempt_id = {
            let Some(state) = self.pending_requests.get_mut(&key) else {
                return;
            };
            // Use monotonic attempt ids for stale timeout/response filtering.
            state.attempt_id = state.attempt_id.saturating_add(1);
            state.in_flight = true;
            state.in_flight_want_candidate = want_candidate;
            state.in_flight_want_notar = want_notar;
            state.attempt_id
        };

        let Some(peer_adnl_id) = source.filter(|peer| self.membership.role(peer).is_ok()) else {
            log::error!(
                "SimplexReceiver {}: send_candidate_request - no overlay member selected",
                self.session_id.to_hex_string(),
            );
            return;
        };

        let candidate_id = CandidateId { slot: slot.value() as i32, hash: block_hash.clone() };
        let request = RequestCandidate {
            id: candidate_id.into_boxed(),
            want_candidate: want_candidate.into(),
            want_notar: want_notar.into(),
        };
        let (serialized, query_name) = (self.wire_profile.serialize(&request), "requestCandidate");

        let serialized = match serialized {
            Ok(bytes) => bytes,
            Err(e) => {
                log::error!(
                    "SimplexReceiver {}: failed to serialize {}: {}",
                    self.session_id.to_hex_string(),
                    query_name,
                    e
                );
                return;
            }
        };
        let payload = ConsensusCommonFactory::create_block_payload(serialized);

        log::trace!(
            "SimplexReceiver {}: sending {query_name} slot={slot} hash={} \
            to {} (attempt={attempt_id} timeout={request_timeout:?} \
            want_candidate={want_candidate} want_notar={want_notar})",
            self.session_id.to_hex_string(),
            &block_hash.to_hex_string()[..8],
            key_to_base64(&peer_adnl_id),
        );

        // Capture data for callback (we need to move these into the closure)
        let slot_for_cb = slot;
        let hash_for_cb = block_hash.clone();
        let task_queues = self.get_task_queues();

        // Send query via RLDP overlay with explicit response size budget (C++ PR #2195 parity)
        let timeout_deadline = SystemTime::now() + request_timeout;
        self.overlay.send_query_via_rldp(
            peer_adnl_id,
            query_name.to_string(),
            Box::new(move |result: Result<consensus_common::BlockPayloadPtr>| {
                task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
                    receiver.handle_candidate_response(
                        slot_for_cb,
                        hash_for_cb,
                        result,
                        attempt_id,
                    );
                }));
            }),
            timeout_deadline,
            payload,
            self.max_candidate_query_answer_size,
            true, // RLDPv2
        );

        // Timeout callback for this exact attempt.
        let slot_clone = slot;
        let hash_clone = block_hash;
        self.post_delayed_action(SystemTime::now() + request_timeout, move |receiver| {
            receiver.handle_candidate_request_timeout(slot_clone, hash_clone, attempt_id);
        });
    }

    fn retry_candidate_request(
        &mut self,
        slot: SlotIndex,
        block_hash: UInt256,
        count_timeout: bool,
        reason: &'static str,
    ) {
        let key = (slot, block_hash.clone());
        let Some(state_ro) = self.pending_requests.get(&key) else {
            return;
        };
        let prev_source = state_ro.source.clone();
        let current_timeout = state_ro.current_timeout;
        let start_time = state_ro.start_time;
        let prev_giveup_reports = state_ro.giveup_reports;
        let now = SystemTime::now();

        let next_timeout = self.next_candidate_timeout(current_timeout);

        let (retry_count, emit_soft_giveup, partial_notar_phase) = {
            let Some(state) = self.pending_requests.get_mut(&key) else {
                return;
            };
            state.retry_count = state.retry_count.saturating_add(1);
            state.current_timeout = next_timeout;
            state.in_flight = false;
            state.in_flight_want_candidate = false;
            state.in_flight_want_notar = false;
            if let Some(prev_source) = &prev_source {
                state
                    .peer_retry_not_before
                    .insert(prev_source.clone(), now + CANDIDATE_QUERY_RATE_LIMIT_WINDOW);
            }

            let partial_notar_phase =
                state.cached_candidate.is_some() && state.cached_notar.is_none();

            let elapsed = now.duration_since(start_time).unwrap_or_default();
            let threshold_secs = CANDIDATE_SOFT_GIVEUP_REPORT_INTERVAL
                .as_secs()
                .saturating_mul((prev_giveup_reports as u64).saturating_add(1))
                .max(1);
            let emit_soft_giveup = elapsed >= Duration::from_secs(threshold_secs);
            if emit_soft_giveup {
                state.giveup_reports = state.giveup_reports.saturating_add(1);
            }
            (state.retry_count, emit_soft_giveup, partial_notar_phase)
        };

        let mut retry_delay = self.candidate_resolve_config.cooldown;
        if partial_notar_phase {
            // Completion policy for partial repairs:
            // once body is known and only notar is missing, avoid sub-second hammering.
            retry_delay = retry_delay.max(CANDIDATE_QUERY_RATE_LIMIT_WINDOW);
        }

        let mut wait_for_peer_window = false;
        let selected_source = self.pending_requests.get(&key).and_then(|state_ro| {
            self.select_peer_for_candidate_request(Some(state_ro), prev_source.as_ref(), now)
                .or_else(|| {
                    let (peer, ready_at) = self.earliest_peer_retry_ready(state_ro, now)?;
                    if let Ok(wait_for_peer) = ready_at.duration_since(now) {
                        retry_delay = retry_delay.max(wait_for_peer);
                        wait_for_peer_window = true;
                    }
                    Some(peer)
                })
        });
        let next_source = selected_source.or(prev_source);
        if let Some(state) = self.pending_requests.get_mut(&key) {
            state.source = next_source.clone();
        } else {
            return;
        }

        if count_timeout {
            self.candidate_request_timeouts_counter.increment(1);
        }
        self.candidate_request_retries_counter.increment(1);

        if retry_count % CANDIDATE_RETRY_WARN_INTERVAL == 0 {
            log::warn!(
                "SimplexReceiver {}: candidate request slot={slot} hash={} \
                still pending after {} retries (reason={})",
                self.session_id.to_hex_string(),
                &block_hash.to_hex_string()[..8],
                retry_count,
                reason
            );
        }

        if emit_soft_giveup {
            self.candidate_request_giveups_counter.increment(1);
            self.health_counters.candidate_giveups.fetch_add(1, Ordering::Relaxed);
            log::warn!(
                "SimplexReceiver {}: candidate request slot={slot} hash={} soft_giveup_report \
                retry_count={} reason={}",
                self.session_id.to_hex_string(),
                &block_hash.to_hex_string()[..8],
                retry_count,
                reason
            );
        }

        log::trace!(
            "SimplexReceiver {}: scheduling candidate retry slot={} hash={} \
            to {} in {:?} (retry {}, reason={}, next_query_timeout={:?}, \
            peer_window_wait={})",
            self.session_id.to_hex_string(),
            slot,
            &block_hash.to_hex_string()[..8],
            next_source.as_ref().map(key_to_base64).unwrap_or_default(),
            retry_delay,
            retry_count,
            reason,
            next_timeout,
            wait_for_peer_window
        );

        let slot_clone = slot;
        let hash_clone = block_hash;
        self.post_delayed_action(now + retry_delay, move |receiver: &mut ReceiverImpl| {
            receiver.send_candidate_request(slot_clone, hash_clone);
        });
    }

    /// Handle timeout for one specific attempt id.
    fn handle_candidate_request_timeout(
        &mut self,
        slot: SlotIndex,
        block_hash: UInt256,
        attempt_id: u64,
    ) {
        let key = (slot, block_hash.clone());
        let timed_out = match self.pending_requests.get_mut(&key) {
            Some(state) if state.attempt_id == attempt_id && state.in_flight => {
                state.in_flight = false;
                true
            }
            _ => false,
        };
        if !timed_out {
            log::trace!(
                "SimplexReceiver {}: candidate timeout slot={slot} hash={} attempt={attempt_id} \
                ignored (stale or completed)",
                self.session_id.to_hex_string(),
                &block_hash.to_hex_string()[..8]
            );
            return;
        }

        self.retry_candidate_request(slot, block_hash, true, "timeout");
    }

    fn next_candidate_timeout(&self, current_timeout: Duration) -> Duration {
        let next_timeout_ms = (current_timeout.as_millis() as f64
            * self.candidate_resolve_config.timeout_multiplier)
            as u128;
        Duration::from_millis(
            next_timeout_ms.min(self.candidate_resolve_config.timeout_cap.as_millis()) as u64,
        )
    }

    // ------------------------------------------------------------------
    // Peer selection
    // ------------------------------------------------------------------

    /// The peers a candidate request may go to: every private overlay member
    /// but this node, as C++ OutgoingOverlayRequest without a destination picks
    /// from other_overlay_nodes_ (observers included where they are members).
    fn candidate_request_peers(&self) -> Vec<PublicKeyHash> {
        let local_idx = self.local_idx;
        self.send_order
            .iter()
            .filter(|&&idx| Some(idx) != local_idx)
            .filter_map(|&idx| self.sources.get(idx as usize).map(|stats| stats.adnl_id.clone()))
            .chain(self.observer_peers.iter().cloned())
            .collect()
    }

    /// Select a peer for candidate request, skipping self and (optionally) a specific peer.
    /// If state is provided, enforce per-peer dedup windows for identical partial repairs.
    ///
    /// This reduces repeated queries to the same peer across retries, improving
    /// convergence when only a subset of peers have the requested candidate.
    fn select_peer_for_candidate_request(
        &self,
        state: Option<&CandidateRequestState>,
        exclude: Option<&PublicKeyHash>,
        now: SystemTime,
    ) -> Option<PublicKeyHash> {
        let peers = self.candidate_request_peers();
        let len = peers.len();
        if len == 0 {
            return None; // Only self or empty
        }

        // Start from a random position
        let mut rng = rand::thread_rng();
        let start_idx = rng.gen_range(0..len);
        let open = |peer: &PublicKeyHash| {
            state.is_none_or(|state_ro| Self::peer_retry_window_open(state_ro, peer, now))
        };
        let rotated = || peers.iter().cycle().skip(start_idx).take(len);

        // First pass: skip the excluded peer (if provided); fallback: ignore
        // exclude, but still respect dedup windows
        rotated()
            .find(|peer| Some(*peer) != exclude && open(peer))
            .or_else(|| rotated().find(|peer| open(peer)))
            .cloned()
    }

    fn peer_retry_window_open(
        state: &CandidateRequestState,
        peer: &PublicKeyHash,
        now: SystemTime,
    ) -> bool {
        state
            .peer_retry_not_before
            .get(peer)
            .map(|not_before| now.duration_since(*not_before).is_ok())
            .unwrap_or(true)
    }

    fn earliest_peer_retry_ready(
        &self,
        state: &CandidateRequestState,
        now: SystemTime,
    ) -> Option<(PublicKeyHash, SystemTime)> {
        self.candidate_request_peers()
            .into_iter()
            .filter_map(|peer| {
                let not_before = state.peer_retry_not_before.get(&peer).copied()?;
                if not_before.duration_since(now).is_ok() {
                    Some((peer, not_before))
                } else {
                    None
                }
            })
            .min_by_key(|(_, not_before)| not_before.duration_since(UNIX_EPOCH).unwrap_or_default())
    }

    // ------------------------------------------------------------------
    // Response handling & validation
    // ------------------------------------------------------------------

    /// Handle response from requestCandidate query
    fn handle_candidate_response(
        &mut self,
        slot: SlotIndex,
        block_hash: UInt256,
        result: Result<consensus_common::BlockPayloadPtr>,
        attempt_id: u64,
    ) {
        check_execution_time!(50_000);

        let key = (slot, block_hash.clone());

        let (source, want_candidate, want_notar) = match self.pending_requests.get_mut(&key) {
            Some(state) if state.attempt_id == attempt_id && state.in_flight => {
                state.in_flight = false;
                (state.source.clone(), state.in_flight_want_candidate, state.in_flight_want_notar)
            }
            Some(_) => {
                log::trace!(
                    "SimplexReceiver {}: stale candidate response slot={} hash={} attempt={} ignored",
                    self.session_id.to_hex_string(),
                    slot,
                    &block_hash.to_hex_string()[..8],
                    attempt_id
                );
                return;
            }
            None => {
                log::trace!(
                    "SimplexReceiver {}: candidate response for slot={} hash={} - no longer pending",
                    self.session_id.to_hex_string(),
                    slot,
                    &block_hash.to_hex_string()[..8]
                );
                return;
            }
        };
        // A responder outside the committee has no validator index; the
        // response is attributed to the slot's leader, as a local resolution is.
        let source_idx = source
            .as_ref()
            .and_then(|peer| self.adnl_to_idx.get(peer).copied())
            .unwrap_or_else(|| self.slot_leader_index(slot));

        match result {
            Ok(response_payload) => {
                // Deserialize response
                let response_data = response_payload.data();
                match self.wire_profile.deserialize(response_data) {
                    Ok(message) => match message.downcast::<CandidateAndCertBoxed>() {
                        Ok(response) => {
                            let candidate_bytes = response.candidate();
                            let notar_bytes = response.notar();

                            if !want_candidate && !candidate_bytes.is_empty() {
                                log::warn!(
                                    "SimplexReceiver {}: unexpected candidate bytes in \
                                    requestCandidate response for slot={} hash={} \
                                    (candidate was not requested)",
                                    self.session_id.to_hex_string(),
                                    slot,
                                    &block_hash.to_hex_string()[..8],
                                );
                                self.retry_candidate_request(
                                    slot,
                                    block_hash,
                                    false,
                                    "unexpected_candidate_when_not_requested",
                                );
                                return;
                            }
                            if !want_notar && !notar_bytes.is_empty() {
                                log::warn!(
                                    "SimplexReceiver {}: unexpected notar bytes in \
                                    requestCandidate response for slot={} hash={} \
                                    (notar was not requested)",
                                    self.session_id.to_hex_string(),
                                    slot,
                                    &block_hash.to_hex_string()[..8],
                                );
                                self.retry_candidate_request(
                                    slot,
                                    block_hash,
                                    false,
                                    "unexpected_notar_when_not_requested",
                                );
                                return;
                            }

                            log::trace!(
                                "SimplexReceiver {}: received candidate response slot={} hash={} \
                                candidate_len={} notar_len={} from validator {} (attempt={})",
                                self.session_id.to_hex_string(),
                                slot,
                                &block_hash.to_hex_string()[..8],
                                candidate_bytes.len(),
                                notar_bytes.len(),
                                source_idx,
                                attempt_id
                            );

                            // Validate body identity and notar signatures BEFORE touching the
                            // per-request merge state. Each part is handled independently: a
                            // valid body is retained even if the companion notar bytes are
                            // bad (and vice versa), matching C++'s partial CandidateAndCert
                            // merge semantics while avoiding cache poisoning.
                            let (cached_candidate_missing, cached_notar_missing) = self
                                .pending_requests
                                .get(&key)
                                .map(|state| {
                                    (state.cached_candidate.is_none(), state.cached_notar.is_none())
                                })
                                .unwrap_or((true, true));
                            let trusted_candidate_missing =
                                self.resolver_cache.get_candidate(slot, &block_hash).is_none();
                            let trusted_notar_missing =
                                self.resolver_cache.get_notar_cert(slot, &block_hash).is_none();

                            let mut invalid_response_reason: Option<&'static str> = None;
                            let mut candidate_for_merge: &[u8] = &[];
                            let mut notar_for_merge: &[u8] = &[];

                            let parsed_candidate = if !candidate_bytes.is_empty() {
                                match Self::validate_repair_candidate_identity(
                                    self.wire_profile,
                                    &self.session_id,
                                    &self.sources,
                                    self.slots_per_leader_window,
                                    &self.shard,
                                    self.candidate_limits,
                                    self.max_candidate_query_answer_size,
                                    self.proto_version,
                                    slot,
                                    &block_hash,
                                    candidate_bytes,
                                ) {
                                    Ok(parsed) => Some(parsed),
                                    Err(reason) => {
                                        log::warn!(
                                            "SimplexReceiver {}: rejecting requestCandidate \
                                            response body slot={slot} hash={} from validator {} \
                                            (attempt={attempt_id}): {reason}",
                                            self.session_id.to_hex_string(),
                                            &block_hash.to_hex_string()[..8],
                                            source_idx,
                                        );
                                        invalid_response_reason =
                                            Some("invalid_candidate_identity");
                                        None
                                    }
                                }
                            } else {
                                None
                            };
                            if parsed_candidate.is_some() {
                                candidate_for_merge = candidate_bytes;
                            }

                            if !notar_bytes.is_empty() {
                                match Self::validate_repair_notar_signature_set(
                                    self.wire_profile,
                                    &self.session_id,
                                    &self.sources,
                                    self.max_candidate_query_answer_size,
                                    slot,
                                    &block_hash,
                                    notar_bytes,
                                ) {
                                    Ok(()) => {
                                        notar_for_merge = notar_bytes;
                                    }
                                    Err(reason) => {
                                        log::warn!(
                                            "SimplexReceiver {}: rejecting requestCandidate response \
                                            notar slot={slot} hash={} from validator {} \
                                            (attempt={attempt_id}): {reason}",
                                            self.session_id.to_hex_string(),
                                            &block_hash.to_hex_string()[..8],
                                            source_idx,
                                        );
                                        if invalid_response_reason.is_none() {
                                            invalid_response_reason =
                                                Some("invalid_notar_signatures");
                                        }
                                    }
                                }
                            }

                            let candidate_part_new = !candidate_for_merge.is_empty()
                                && cached_candidate_missing
                                && trusted_candidate_missing;
                            let notar_part_new = !notar_for_merge.is_empty()
                                && cached_notar_missing
                                && trusted_notar_missing;

                            // C++ CandidateResolver stores validated repair-learned pieces in
                            // shared per-candidate state and serves future requestCandidate
                            // queries from that state. Rust's equivalent shared serving state is
                            // `resolver_cache`, so promote only successfully validated missing
                            // parts here. Invalid or unexpected bytes never reach the cache.
                            if !candidate_for_merge.is_empty() && trusted_candidate_missing {
                                self.resolver_cache.cache_candidate(
                                    slot,
                                    block_hash.clone(),
                                    candidate_for_merge.to_vec(),
                                );
                            }
                            if !notar_for_merge.is_empty() && trusted_notar_missing {
                                self.resolver_cache.cache_notar_cert(
                                    slot,
                                    block_hash.clone(),
                                    notar_for_merge.to_vec(),
                                );
                            }

                            // C++ CandidateAndCert::merge parity: fill missing partial fields
                            // only. The merge helper itself does not mutate `resolver_cache`;
                            // cache promotion is limited to the validated parts above.
                            let (merged_candidate_bytes, merged_notar) =
                                Self::merge_candidate_response_parts(
                                    &mut self.resolver_cache,
                                    self.pending_requests.get_mut(&key),
                                    slot,
                                    &block_hash,
                                    candidate_for_merge,
                                    notar_for_merge,
                                );

                            // Forward newly observed parts immediately. SessionProcessor can merge
                            // body/notar callbacks in any order. We reuse the candidate parsed
                            // during pre-validation to avoid double TL decoding.
                            let complete_pair =
                                !merged_candidate_bytes.is_empty() && !merged_notar.is_empty();
                            if candidate_part_new && !complete_pair {
                                let candidate = match parsed_candidate.clone() {
                                    Some(c) => c,
                                    None => {
                                        log::warn!(
                                            "SimplexReceiver {}: internal: candidate_part_new but \
                                            no pre-validated candidate for slot={slot} hash={}",
                                            self.session_id.to_hex_string(),
                                            &block_hash.to_hex_string()[..8]
                                        );
                                        if let Some(state) = self.pending_requests.get_mut(&key) {
                                            state.cached_candidate = None;
                                        }
                                        self.retry_candidate_request(
                                            slot,
                                            block_hash,
                                            false,
                                            "missing_prevalidated_candidate",
                                        );
                                        return;
                                    }
                                };

                                if let Some(listener) = self.listener.upgrade() {
                                    let notar_for_candidate = if notar_part_new {
                                        Some(notar_for_merge.to_vec())
                                    } else {
                                        None
                                    };
                                    listener.on_candidate_received(
                                        source_idx,
                                        candidate,
                                        notar_for_candidate,
                                    );
                                }
                            } else if notar_part_new
                                && (!complete_pair || !cached_candidate_missing)
                            {
                                if let Some(listener) = self.listener.upgrade() {
                                    listener.on_candidate_notar_received(
                                        source_idx,
                                        slot,
                                        block_hash.clone(),
                                        notar_for_merge.to_vec(),
                                    );
                                }
                            }

                            if let Some(reason) = invalid_response_reason {
                                if merged_candidate_bytes.is_empty() || merged_notar.is_empty() {
                                    self.retry_candidate_request(slot, block_hash, false, reason);
                                    return;
                                }
                            }

                            if merged_candidate_bytes.is_empty() {
                                log::debug!(
                                    "SimplexReceiver {}: body-empty response for slot={} hash={} \
                                    (notar_len={}), scheduling retry",
                                    self.session_id.to_hex_string(),
                                    slot,
                                    &block_hash.to_hex_string()[..8],
                                    notar_for_merge.len(),
                                );
                                self.retry_candidate_request(
                                    slot,
                                    block_hash,
                                    false,
                                    "missing_body_after_merge",
                                );
                                return;
                            }

                            if merged_notar.is_empty() {
                                log::debug!(
                                    "SimplexReceiver {}: candidate-only partial response for \
                                    slot={} hash={}, scheduling retry",
                                    self.session_id.to_hex_string(),
                                    slot,
                                    &block_hash.to_hex_string()[..8],
                                );
                                self.retry_candidate_request(
                                    slot,
                                    block_hash,
                                    false,
                                    "missing_notar_after_merge",
                                );
                                return;
                            }

                            // Restored serving-cache bodies have not reached the requester.
                            // Bodies learned by this pending request were forwarded above or
                            // in a previous partial response; keep their callback dedup.
                            if cached_candidate_missing
                                && !self.deliver_cached_candidate(slot, &block_hash)
                            {
                                self.retry_candidate_request(
                                    slot,
                                    block_hash,
                                    false,
                                    "cached_resolution_not_delivered",
                                );
                                return;
                            }
                            // Remove from pending only after delivery of the complete pair.
                            self.pending_requests.remove(&key);
                        }
                        Err(message) => {
                            if message.downcast::<ConsensusRequestError>().is_ok() {
                                log::debug!(
                                    "SimplexReceiver {}: peer returned requestError for slot={} hash={}",
                                    self.session_id.to_hex_string(),
                                    slot,
                                    &block_hash.to_hex_string()[..8]
                                );
                                self.retry_candidate_request(
                                    slot,
                                    block_hash,
                                    true,
                                    "request_error",
                                );
                            } else {
                                log::warn!(
                                    "SimplexReceiver {}: \
                                    unexpected response type for requestCandidate",
                                    self.session_id.to_hex_string()
                                );
                                self.retry_candidate_request(
                                    slot,
                                    block_hash,
                                    false,
                                    "unexpected_response_type",
                                );
                            }
                        }
                    },
                    Err(e) => {
                        log::warn!(
                            "SimplexReceiver {}: failed to deserialize candidate response: {}",
                            self.session_id.to_hex_string(),
                            e
                        );
                        self.retry_candidate_request(
                            slot,
                            block_hash,
                            false,
                            "response_deserialize_error",
                        );
                    }
                }
            }
            Err(e) => {
                log::trace!(
                    "SimplexReceiver {}: candidate request failed slot={} hash={} \
                    attempt={}: {}",
                    self.session_id.to_hex_string(),
                    slot,
                    &block_hash.to_hex_string()[..8],
                    attempt_id,
                    e
                );
                self.retry_candidate_request(slot, block_hash, true, "request_timeout_or_error");
            }
        }
    }

    /// Merge partial `requestCandidate` response pieces with pending-request state.
    ///
    /// C++ parity:
    /// - accumulate partial candidate/notar parts as they arrive in the
    ///   per-request pending state, filling only still-missing fields;
    /// - merge with previously cached parts;
    /// - completion is checked by caller via non-empty merged candidate+notar.
    ///
    /// Bytes received in a `requestCandidate` response are NOT trusted
    /// and MUST be validated by the caller before invoking this helper. As a
    /// belt-and-braces measure, this function never writes into the shared
    /// `resolver_cache`; only authenticated/trusted paths (broadcast handling
    /// after signature+hash verification, startup recovery,
    /// validated repair-response parts, and the `SessionProcessor`-driven
    /// `cache_notarization_cert`) may seed that cache.
    /// The `resolver_cache` is consulted read-only here as a fallback source for
    /// previously trusted candidate/notar parts for the same `(slot, block_hash)`.
    fn merge_candidate_response_parts(
        resolver_cache: &mut CandidateResolverCache,
        pending_state: Option<&mut CandidateRequestState>,
        slot: SlotIndex,
        block_hash: &UInt256,
        candidate_bytes: &[u8],
        notar_bytes: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let candidate_vec = candidate_bytes.to_vec();
        let notar_vec = notar_bytes.to_vec();

        if let Some(state) = pending_state {
            if state.cached_candidate.is_none() && !candidate_vec.is_empty() {
                state.cached_candidate = Some(candidate_vec);
            }
            if state.cached_notar.is_none() && !notar_vec.is_empty() {
                state.cached_notar = Some(notar_vec);
            }

            let merged_candidate = if let Some(cached_candidate) = state.cached_candidate.clone() {
                cached_candidate
            } else {
                resolver_cache.get_candidate(slot, block_hash).cloned().unwrap_or_default()
            };
            let merged_notar = if let Some(cached_notar) = state.cached_notar.clone() {
                cached_notar
            } else {
                resolver_cache.get_notar_cert(slot, block_hash).cloned().unwrap_or_default()
            };
            return (merged_candidate, merged_notar);
        }

        let merged_candidate = if !candidate_vec.is_empty() {
            candidate_vec
        } else {
            resolver_cache.get_candidate(slot, block_hash).cloned().unwrap_or_default()
        };
        let merged_notar = if !notar_vec.is_empty() {
            notar_vec
        } else {
            resolver_cache.get_notar_cert(slot, block_hash).cloned().unwrap_or_default()
        };
        (merged_candidate, merged_notar)
    }

    /// Recompute `(slot, candidate_hash)` for a `CandidateData` payload received
    /// via `requestCandidate` and confirm it equals the requested
    /// `(requested_slot, requested_hash)`.
    ///
    /// The hash is derived through the same `candidateHashDataOrdinary` /
    /// `candidateHashDataEmpty` path used by the broadcast handler
    /// (`process_block_broadcast`) and `send_block_broadcast_impl`, so a
    /// well-formed response from any honest validator that observed the original
    /// broadcast reproduces the requested identity bit-for-bit.
    ///
    /// On success returns the parsed `CandidateData` so the caller does not have
    /// to deserialize it again when forwarding to the listener.
    ///
    /// Any oversize, malformed, or identity-mismatched response is rejected
    /// here so it never reaches the listener nor the pending-request merge
    /// state. Exposed as an associated function (not a method) so unit tests
    /// can exercise it without a full `ReceiverImpl`.
    fn validate_repair_candidate_identity(
        wire_profile: rtos_api::WireProfile,
        session_id: &SessionId,
        sources: &[SourceStats],
        slots_per_leader_window: u32,
        shard: &ShardIdent,
        limits: impl Into<crate::utils::CandidateLimits>,
        max_candidate_query_answer_size: u64,
        proto_version: u32,
        requested_slot: SlotIndex,
        requested_hash: &UInt256,
        candidate_bytes: &[u8],
    ) -> std::result::Result<CandidateData, String> {
        let limits = limits.into();
        if candidate_bytes.len() as u64 > max_candidate_query_answer_size {
            return Err(format!(
                "candidate response size {} exceeds answer budget {}",
                candidate_bytes.len(),
                max_candidate_query_answer_size,
            ));
        }

        let message =
            wire_profile.deserialize(candidate_bytes).map_err(|e| format!("deserialize: {e}"))?;
        let candidate: CandidateData = message
            .downcast::<CandidateData>()
            .map_err(|_| "unexpected TL type (expected consensus.CandidateData)".to_string())?;

        let (parsed_slot, parsed_hash, signature): (SlotIndex, UInt256, &[u8]) = match &candidate {
            CandidateData::Consensus_Block(block) => {
                if block.candidate.is_empty() {
                    return Err("consensus.block has empty candidate bytes; use consensus.empty"
                        .to_string());
                }
                let parent_info = match &block.parent {
                    CandidateParent::Consensus_CandidateWithoutParents => None,
                    CandidateParent::Consensus_CandidateParent(p) => {
                        Some((*p.id.slot(), p.id.hash().clone()))
                    }
                };
                let (block_id, collated_file_hash) =
                    match crate::utils::extract_block_info_from_candidate(
                        &block.candidate,
                        shard,
                        limits,
                        proto_version,
                    ) {
                        Ok(Some(info)) => (Some(info.block_id), Some(info.collated_file_hash)),
                        Ok(None) => (None, None),
                        Err(e) => return Err(format!("extract block info: {e}")),
                    };
                let slot_idx = SlotIndex::new(block.slot as u32);
                let hash = crate::utils::compute_candidate_id_hash(
                    slot_idx,
                    block_id.as_ref(),
                    collated_file_hash.as_ref(),
                    parent_info.as_ref().map(|(s, h)| (SlotIndex::new(*s as u32), h)),
                );
                (slot_idx, hash, &block.signature)
            }
            CandidateData::Consensus_Empty(empty) => {
                let parent_slot = SlotIndex::new(*empty.parent.slot() as u32);
                let parent_hash = empty.parent.hash();
                let hash = crate::utils::compute_candidate_id_hash_empty(
                    &empty.block,
                    (parent_slot, parent_hash),
                );
                (SlotIndex::new(empty.slot as u32), hash, &empty.signature)
            }
        };

        if parsed_slot != requested_slot {
            return Err(format!(
                "slot mismatch: response={parsed_slot} requested={requested_slot}",
            ));
        }
        if parsed_hash != *requested_hash {
            return Err(format!(
                "candidate hash mismatch: response={} requested={}",
                parsed_hash.to_hex_string(),
                requested_hash.to_hex_string(),
            ));
        }

        if sources.is_empty() {
            return Err("empty validator set".to_string());
        }
        if slots_per_leader_window == 0 {
            return Err("slots_per_leader_window must be > 0".to_string());
        }
        let leader_window = requested_slot.value() / slots_per_leader_window;
        let expected_leader_idx = leader_window % (sources.len() as u32);
        let expected_leader_key = &sources[expected_leader_idx as usize].public_key;
        if !crate::utils::check_candidate_signature(
            session_id,
            requested_slot,
            requested_hash,
            signature,
            expected_leader_key,
        ) {
            return Err(format!(
                "invalid candidate leader signature for leader {expected_leader_idx}"
            ));
        }
        Ok(candidate)
    }

    /// Validate notar bytes received in a `requestCandidate` response against
    /// the requested `(slot, block_hash)`.
    ///
    /// Mirrors the strict C++ policy implemented by
    /// `crate::certificate::Certificate::from_tl_signatures` (which is also the
    /// `SessionProcessor::process_received_notar_cert` acceptance gate):
    /// - invalid validator indices are rejected;
    /// - duplicate validator indices are rejected;
    /// - signatures are verified against the session-scoped `dataToSign(session_id, vote)`
    ///   bytes for the requested `NotarizeVote{slot, block_hash}`;
    /// - aggregate weight must reach the 2/3 threshold.
    ///
    /// The validator set and weights are passed via `sources`, the same per-source
    /// data used to construct the canonical `SessionDescription` for this
    /// session, which keeps the check self-contained inside the receiver thread
    /// without requiring a description handle to be plumbed in.
    ///
    /// Exposed as an associated function (not a method) so unit tests can
    /// exercise it without a full `ReceiverImpl`.
    ///
    /// Notar bytes returned over `requestCandidate` are NOT trusted until this
    /// verification succeeds, so we never seed the resolver cache or the
    /// per-request pending state with them until they pass.
    fn validate_repair_notar_signature_set(
        wire_profile: rtos_api::WireProfile,
        session_id: &SessionId,
        sources: &[SourceStats],
        max_candidate_query_answer_size: u64,
        slot: SlotIndex,
        block_hash: &UInt256,
        notar_bytes: &[u8],
    ) -> std::result::Result<(), String> {
        use crate::{
            certificate::{ToTlUnsignedVote, VoteSignature},
            simplex_state::NotarizeVote,
        };

        if notar_bytes.len() as u64 > max_candidate_query_answer_size {
            return Err(format!(
                "notar response size {} exceeds answer budget {}",
                notar_bytes.len(),
                max_candidate_query_answer_size,
            ));
        }

        let message = wire_profile
            .deserialize(notar_bytes)
            .map_err(|e| format!("deserialize VoteSignatureSet: {e}"))?;
        let tl_sigs: VoteSignatureSetBoxed =
            message.downcast::<VoteSignatureSetBoxed>().map_err(|_| {
                "unexpected TL type for notar bytes (expected VoteSignatureSet)".to_string()
            })?;

        let vote = NotarizeVote { slot, block_hash: block_hash.clone() };
        let unsigned_vote =
            vote.to_tl_unsigned().map_err(|e| format!("build UnsignedVote: {e}"))?;
        let raw_vote_bytes = crate::utils::serialize_unsigned_vote(&unsigned_vote);
        let signed = crate::utils::create_data_to_sign(session_id, &raw_vote_bytes);

        // Fail-closed against a degenerate validator set: `threshold_66(0) == 0`
        // would make the `voted_weight < threshold` quorum check below evaluate
        // `0 < 0 == false`, accepting a notar response that carries no signatures.
        // A real session always has a non-empty set with positive total weight,
        // so reject these shapes outright to keep this signature gate sound.
        let num_validators = sources.len();
        if num_validators == 0 {
            return Err("empty validator set".to_string());
        }
        let mut voted = vec![false; num_validators];
        let mut total_weight: ValidatorWeight = 0;
        let mut voted_weight: ValidatorWeight = 0;
        for s in sources {
            total_weight = total_weight.saturating_add(s.weight);
        }
        if total_weight == 0 {
            return Err("zero total validator weight".to_string());
        }
        let threshold = crate::utils::threshold_66(total_weight);

        let votes = tl_sigs.votes();
        if votes.len() > num_validators {
            return Err(format!("{} signatures for {num_validators} validators", votes.len()));
        }
        // Signer set and weight before any signature is verified: a set that
        // cannot reach the threshold costs no verification. The verdict is
        // the same as verifying first.
        let mut checked = Vec::with_capacity(votes.len());
        for tl_sig in votes.iter() {
            let sig = VoteSignature::from_tl(tl_sig);
            let idx = sig.validator_idx.value();
            let (Some(seen), Some(src)) = (voted.get_mut(idx as usize), sources.get(idx as usize))
            else {
                return Err(format!(
                    "invalid validator index {idx} (num_validators={num_validators})",
                ));
            };
            if *seen {
                return Err(format!("duplicate validator index {idx}"));
            }
            *seen = true;
            voted_weight = voted_weight.saturating_add(src.weight);
            checked.push((src, idx, sig));
        }

        if voted_weight < threshold {
            return Err(format!("insufficient weight {voted_weight} < threshold {threshold}",));
        }
        for (src, idx, sig) in checked {
            #[cfg(any(test, feature = "isolated-consensus-signing"))]
            crate::adversary_test_control::slow_signature_verification();
            if src.public_key.verify_simplex(&signed, &sig.signature).is_err() {
                return Err(format!("invalid signature for validator {idx}"));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Serving & resolver cache
    // ------------------------------------------------------------------

    fn check_candidate_query_rate_limit(&mut self, adnl_id: &PublicKeyHash) -> bool {
        let limiter = self.candidate_query_rate_limiters.entry(adnl_id.clone()).or_default();
        limiter.allow(
            SystemTime::now(),
            CANDIDATE_QUERY_RATE_LIMIT_WINDOW,
            self.candidate_resolve_config.rate_limit,
        )
    }

    /// Cache notarization certificate for resolver queries
    fn cache_notarization_cert(&mut self, slot: SlotIndex, block_hash: UInt256, data: Vec<u8>) {
        log::trace!(
            "SimplexReceiver {}: caching notarization cert for slot={} hash={}",
            self.session_id.to_hex_string(),
            slot,
            &block_hash.to_hex_string()[..8]
        );
        self.resolver_cache.cache_notar_cert(slot, block_hash, data);
    }

    /// Cache candidate bytes for resolver queries (startup recovery)
    ///
    /// Called from ReceiverWrapper::cache_candidate_bytes during session startup
    /// to restore resolver cache from bootstrap data.
    fn cache_candidate_bytes(&mut self, slot: SlotIndex, block_hash: UInt256, data: Vec<u8>) {
        log::trace!(
            "SimplexReceiver {}: caching candidate bytes for slot={} hash={} (startup recovery)",
            self.session_id.to_hex_string(),
            slot,
            &block_hash.to_hex_string()[..8]
        );
        self.resolver_cache.cache_candidate(slot, block_hash, data);
    }

    /// Cleanup resolver cache for old slots
    ///
    /// Called from cleanup_slot_impl with up_to_slot from SessionProcessor
    fn cleanup_resolver_cache(&mut self, up_to_slot: SlotIndex) {
        self.resolver_cache.cleanup_before(up_to_slot);
        log::trace!(
            "SimplexReceiver {}: cleaned up resolver cache for slots < {}",
            self.session_id.to_hex_string(),
            up_to_slot
        );
    }

    // ------------------------------------------------------------------
    // Slot maintenance
    // ------------------------------------------------------------------

    fn cancel_candidate_requests_for_slot_impl(&mut self, slot: SlotIndex) {
        let before = self.pending_requests.len();
        self.pending_requests.retain(|(pending_slot, _), _| *pending_slot != slot);
        let removed = before.saturating_sub(self.pending_requests.len());

        if removed > 0 {
            log::trace!(
                "SimplexReceiver {}: cancelled {} pending candidate requests for slot {}",
                self.session_id.to_hex_string(),
                removed,
                slot
            );
        }
    }
}

// ======================================================================
// ReceiverImpl — diagnostics & telemetry
// ======================================================================
// Activity snapshots, debug dumps, and active-weight accounting.

/// Shared health counters between receiver and session processor.
///
/// The receiver atomically increments these counters when anomalies occur.
/// The session processor reads them periodically in `run_health_checks()`
/// to detect delta-based anomaly spikes.
pub(crate) struct ReceiverHealthCounters {
    pub standstill_triggers: AtomicU64,
    pub candidate_giveups: AtomicU64,
    #[cfg(test)]
    pub rejected_vote_signatures: AtomicU64,
}

impl ReceiverHealthCounters {
    pub fn new() -> Self {
        Self {
            standstill_triggers: AtomicU64::new(0),
            candidate_giveups: AtomicU64::new(0),
            #[cfg(test)]
            rejected_vote_signatures: AtomicU64::new(0),
        }
    }
}

#[derive(Clone)]
struct SourceStats {
    /// Source index
    source_idx: u32,
    /// ADNL ID
    adnl_id: PublicKeyHash,
    /// Public key (for signature verification)
    public_key: consensus_common::ValidatorIdentity,
    /// Weight
    weight: ValidatorWeight,
    /// Incoming messages count
    in_messages: u64,
    /// Outgoing messages count
    out_messages: u64,
    /// Incoming broadcasts count
    in_broadcasts: u64,
    /// Outgoing broadcasts count
    out_broadcasts: u64,
    /// Last receive time
    last_recv_time: Option<SystemTime>,
    /// Last send time
    last_send_time: Option<SystemTime>,
    // Typed vote counters
    votes_in_notarize: u64,
    votes_in_finalize: u64,
    votes_in_skip: u64,
    // Typed cert counters
    certs_in_notar: u64,
    certs_in_final: u64,
    certs_in_skip: u64,
    // Candidate counters
    candidates_received: u64,
    candidate_requests_sent: u64,
    candidate_requests_received: u64,
    // Typed last-receive timestamps
    last_vote_recv_time: Option<SystemTime>,
    last_notar_cert_recv_time: Option<SystemTime>,
    last_final_cert_recv_time: Option<SystemTime>,
    last_candidate_recv_time: Option<SystemTime>,
    // Duplicate counters
    duplicate_votes: u64,
    duplicate_broadcasts: u64,
}

impl SourceStats {
    fn new(
        source_idx: u32,
        adnl_id: PublicKeyHash,
        public_key: impl Into<consensus_common::ValidatorIdentity>,
        weight: ValidatorWeight,
    ) -> Self {
        Self {
            source_idx,
            adnl_id,
            public_key: public_key.into(),
            weight,
            in_messages: 0,
            out_messages: 0,
            in_broadcasts: 0,
            out_broadcasts: 0,
            last_recv_time: None,
            last_send_time: None,
            votes_in_notarize: 0,
            votes_in_finalize: 0,
            votes_in_skip: 0,
            certs_in_notar: 0,
            certs_in_final: 0,
            certs_in_skip: 0,
            candidates_received: 0,
            candidate_requests_sent: 0,
            candidate_requests_received: 0,
            last_vote_recv_time: None,
            last_notar_cert_recv_time: None,
            last_final_cert_recv_time: None,
            last_candidate_recv_time: None,
            duplicate_votes: 0,
            duplicate_broadcasts: 0,
        }
    }
}

/// Snapshot of per-source activity for the session dump.
///
/// Passed from receiver thread to session processor via `on_activity()`.
#[derive(Clone, Debug)]
pub(crate) struct SourceActivitySnapshot {
    pub source_idx: u32,
    pub adnl_id_base64: String,
    pub in_messages: u64,
    pub out_messages: u64,
    pub in_broadcasts: u64,
    pub out_broadcasts: u64,
    pub last_recv_time: Option<SystemTime>,
    pub votes_in_notarize: u64,
    pub votes_in_finalize: u64,
    pub votes_in_skip: u64,
    pub certs_in_notar: u64,
    pub certs_in_final: u64,
    pub certs_in_skip: u64,
    pub candidates_received: u64,
    pub candidate_requests_sent: u64,
    pub candidate_requests_received: u64,
    pub last_vote_recv_time: Option<SystemTime>,
    pub last_notar_cert_recv_time: Option<SystemTime>,
    pub last_final_cert_recv_time: Option<SystemTime>,
    pub last_candidate_recv_time: Option<SystemTime>,
    pub duplicate_votes: u64,
    pub duplicate_broadcasts: u64,
}

/// Aggregate snapshot of receiver activity for session dump.
#[derive(Clone, Debug)]
pub(crate) struct ReceiverActivitySnapshot {
    pub sources: Vec<SourceActivitySnapshot>,
}

impl ReceiverImpl {
    fn build_activity_snapshot(&self) -> ReceiverActivitySnapshot {
        let sources = self
            .sources
            .iter()
            .map(|s| SourceActivitySnapshot {
                source_idx: s.source_idx,
                adnl_id_base64: key_to_base64(&s.adnl_id),
                in_messages: s.in_messages,
                out_messages: s.out_messages,
                in_broadcasts: s.in_broadcasts,
                out_broadcasts: s.out_broadcasts,
                last_recv_time: s.last_recv_time,
                votes_in_notarize: s.votes_in_notarize,
                votes_in_finalize: s.votes_in_finalize,
                votes_in_skip: s.votes_in_skip,
                certs_in_notar: s.certs_in_notar,
                certs_in_final: s.certs_in_final,
                certs_in_skip: s.certs_in_skip,
                candidates_received: s.candidates_received,
                candidate_requests_sent: s.candidate_requests_sent,
                candidate_requests_received: s.candidate_requests_received,
                last_vote_recv_time: s.last_vote_recv_time,
                last_notar_cert_recv_time: s.last_notar_cert_recv_time,
                last_final_cert_recv_time: s.last_final_cert_recv_time,
                last_candidate_recv_time: s.last_candidate_recv_time,
                duplicate_votes: s.duplicate_votes,
                duplicate_broadcasts: s.duplicate_broadcasts,
            })
            .collect();
        ReceiverActivitySnapshot { sources }
    }

    /// Debug dump of receiver state
    fn debug_dump(&self) {
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }

        let session_id_short = &self.session_id.to_hex_string()[..8];
        let sources_count = self.sources.len();

        log::debug!(
            "SimplexReceiver {} debug dump (local_idx={:?}, sources_count={}):",
            session_id_short,
            self.local_idx,
            sources_count
        );

        let now = SystemTime::now();
        for stats in &self.sources {
            let last_recv_ago = stats
                .last_recv_time
                .and_then(|t| now.duration_since(t).ok())
                .map(|d| format!("{:.1}s", d.as_secs_f64()))
                .unwrap_or_else(|| "never".to_string());
            let last_send_ago = stats
                .last_send_time
                .and_then(|t| now.duration_since(t).ok())
                .map(|d| format!("{:.1}s", d.as_secs_f64()))
                .unwrap_or_else(|| "never".to_string());

            let local_marker =
                if Some(stats.source_idx) == self.local_idx { " (local)" } else { "" };
            let prefix = if Some(stats.source_idx) == self.local_idx { ">" } else { " " };

            log::debug!(
                "{} {}v{:03}/{:03}: msgs={:4}/{:4}, bcasts={:4}/{:4}, \
                last_recv={:>7}, last_send={:>7}, adnl_id={}{}",
                session_id_short,
                prefix,
                stats.source_idx,
                sources_count,
                stats.in_messages,
                stats.out_messages,
                stats.in_broadcasts,
                stats.out_broadcasts,
                last_recv_ago,
                last_send_ago,
                &key_to_base64(&stats.adnl_id)[..11],
                local_marker
            );
        }
    }

    /// Calculate active weight (sum of weights for nodes with recent activity)
    ///
    /// Always includes our own weight since we're always active locally.
    fn calculate_active_weight(&self, activity_threshold: Duration) -> ValidatorWeight {
        let now = SystemTime::now();
        let mut active_weight: ValidatorWeight = 0;

        for stats in &self.sources {
            // Always count our own weight - we're always active locally
            // (we don't receive messages from ourselves, so last_recv_time is None)
            if Some(stats.source_idx) == self.local_idx {
                active_weight += stats.weight;
                continue;
            }

            if let Some(last_recv) = stats.last_recv_time {
                if let Ok(elapsed) = now.duration_since(last_recv) {
                    if elapsed < activity_threshold {
                        active_weight += stats.weight;
                    }
                }
            }
        }

        active_weight
    }

    /// Get last activity time for each validator
    ///
    /// Reports self as always-active (consistent with calculate_active_weight).
    fn get_last_activity(&self) -> Vec<Option<SystemTime>> {
        let now = SystemTime::now();
        self.sources
            .iter()
            .map(
                |s| if Some(s.source_idx) == self.local_idx { Some(now) } else { s.last_recv_time },
            )
            .collect()
    }
}

// ======================================================================
// ReceiverWrapper — crate-internal interface & threads
// ======================================================================
// Thread-safe facade implementing the Receiver trait by posting closures
// to the receiver thread; owns settings, worker threads, and construction.

/// Bundle of runtime knobs handed to [`ReceiverWrapper::create`].
///
/// All fields are derived from [`SessionOptions`] and a few caller-provided
/// limits; grouping them into a single struct keeps the constructor signature
/// tractable and makes it easy for tests to start from
/// `ReceiverSettings::default()` and override the few fields they care about.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReceiverSettings {
    pub wire_profile: rtos_api::WireProfile,
    /// Maximum candidate body size accepted from peers (bytes).
    pub max_candidate_size: usize,
    /// Configured block data limit; a decompressed candidate's block data
    /// must fit it (C++ `Candidate::deserialize`).
    pub max_block_size: usize,
    /// Configured collated data limit for decompressed candidates.
    pub max_collated_data_size: usize,
    /// Maximum response size advertised to peers for `requestCandidate` queries (bytes).
    pub max_candidate_query_answer_size: u64,
    /// On-the-wire protocol version advertised in vote/candidate envelopes.
    pub proto_version: u32,
    /// Standstill alarm period - re-broadcasts cached votes/certs after this long
    /// without finalization progress.
    pub standstill_timeout: Duration,
    /// Standstill replay egress budget for the whole network, in bytes per
    /// second; a shard session gets `max / 2^prefix_len` of it.
    pub standstill_max_egress_bytes_per_s: u32,
    /// Floor of the standstill replay egress budget, in bytes per second
    /// (ConfigParam30 key 16).
    pub standstill_min_egress_bytes_per_s: u32,
    /// Peers a newly obtained certificate is sent to (ConfigParam30 key 15).
    pub certificate_gossip_neighbors: u32,
    /// Temporary peer ban after a bad vote/cert signature; mirrors C++
    /// `pool.cpp` `bad_signature_bans_`.
    pub bad_signature_ban_duration: Duration,
    /// Number of consecutive slots assigned to one leader before rotation.
    pub slots_per_leader_window: u32,
    /// Maximum number of leader windows ahead of `first_non_progressed_slot`
    /// that ingress checks accept.
    pub max_leader_window_desync: u32,
    /// Use QUIC overlay transport for this session (else ADNL UDP).
    pub use_quic: bool,
    /// ConfigParam 30 transport semantics, independent of `proto_version`.
    pub protocol: consensus_common::simplex_protocol::SimplexProtocol,
    /// `requestCandidate` retry pacing and rate-limit configuration.
    pub candidate_resolve_config: CandidateResolveConfig,
    /// Label set attached to per-session metrics republished to the global
    /// Prometheus recorder.
    pub prometheus_labels: crate::PrometheusLabels,
}

impl ReceiverSettings {
    /// Build settings from [`SessionOptions`] plus the externally-derived
    /// candidate-size limits (which depend on caller config and aren't
    /// stored on `SessionOptions` directly).
    pub(crate) fn from_session_options(
        options: &SessionOptions,
        max_candidate_size: usize,
        max_candidate_query_answer_size: u64,
    ) -> Self {
        Self {
            max_candidate_size,
            max_candidate_query_answer_size,
            max_block_size: options.max_block_size,
            max_collated_data_size: options.max_collated_data_size,
            wire_profile: options.wire_profile,
            proto_version: options.proto_version,
            standstill_timeout: options.standstill_timeout,
            standstill_max_egress_bytes_per_s: options.standstill_max_egress_bytes_per_s,
            standstill_min_egress_bytes_per_s: options.standstill_min_egress_bytes_per_s,
            certificate_gossip_neighbors: options.certificate_gossip_neighbors,
            bad_signature_ban_duration: options.bad_signature_ban_duration,
            slots_per_leader_window: options.slots_per_leader_window,
            max_leader_window_desync: options.max_leader_window_desync,
            use_quic: options.use_quic,
            protocol: options.protocol,
            candidate_resolve_config: CandidateResolveConfig::from_session_options(options),
            prometheus_labels: options.prometheus_labels,
        }
    }
}

impl Default for ReceiverSettings {
    fn default() -> Self {
        let options = SessionOptions::default();
        let max_candidate_size = options.max_block_size + options.max_collated_data_size + 1024;
        let max_candidate_query_answer_size: u64 =
            (options.max_block_size + options.max_collated_data_size) as u64 + (1 << 20);
        Self::from_session_options(&options, max_candidate_size, max_candidate_query_answer_size)
    }
}

struct ReceiverThreads {
    owner: consensus_common::thread_owner::ThreadOwner,
    stop_flag: Arc<AtomicBool>,
    session_id: SessionId,
    panicked_flag: Arc<AtomicBool>,
}
impl ReceiverThreads {
    fn new(session_id: SessionId, panicked_flag: Arc<AtomicBool>) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        Self {
            owner: consensus_common::thread_owner::ThreadOwner::new(stop_flag.clone()),
            stop_flag,
            session_id,
            panicked_flag,
        }
    }
    fn start_thread(
        &mut self,
        prefix: String,
        body: Box<dyn FnOnce(Arc<AtomicBool>, ActivityNodePtr) + Send>,
    ) -> Result<Arc<AtomicBool>> {
        let stop = self.stop_flag.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let panicked = self.panicked_flag.clone();
        let activity =
            ConsensusCommonFactory::create_activity_node(format!("{}_{}", prefix, self.session_id));
        let name = format!("{}:{}", prefix, self.session_id);
        self.owner.spawn(
            thread::Builder::new().name(name.clone()),
            name,
            stopped.clone(),
            move || {
                crate::utils::install_simplex_panic_hook_once();
                if let Err(payload) = catch_unwind(AssertUnwindSafe(|| body(stop, activity))) {
                    panicked.store(true, Ordering::Release);
                    std::panic::resume_unwind(payload);
                }
            },
        )?;
        Ok(stopped)
    }
    fn stop_threads(&self) {
        if let Err(error) = self.owner.join() {
            self.panicked_flag.store(true, Ordering::Release);
            log::error!("Simplex receiver join: {error}");
        }
    }
    fn remove_all_threads(&mut self) {
        self.stop_threads();
    }
}

pub(crate) struct ReceiverWrapper {
    session_id: SessionId,
    task_queues: Arc<ReceiverTaskQueues>,
    receiver_threads: ReceiverThreads,
    _metrics_receiver: MetricsHandle,
    _local_key: PrivateKey,
    overlay: ConsensusOverlayPtr,
    overlay_short_id: PublicKeyHash,
    overlay_manager: ConsensusOverlayManagerPtr,
    _overlay_listener: Arc<dyn ConsensusOverlayListener + Send + Sync>,
}

impl Receiver for ReceiverWrapper {
    fn send_vote(&self, vote: TlVote) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.send_vote_impl(vote, false /* is_rebroadcast */);
        }));
    }

    fn send_block_broadcast(&self, slot: u32, candidate_hash: UInt256, candidate: CandidateData) {
        let candidate = candidate.clone();
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.send_block_broadcast_impl(slot, candidate_hash, candidate);
        }));
    }

    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_test_message_to_validators(&self, bytes: Vec<u8>) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.send_serialized_certificate_to_validators(bytes);
        }));
    }

    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn cache_test_candidate(&self, slot: u32, hash: UInt256, candidate: CandidateData) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| match receiver
            .wire_profile
            .serialize(&candidate)
        {
            Ok(bytes) => receiver.resolver_cache.cache_candidate(SlotIndex(slot), hash, bytes),
            Err(error) => log::error!("Test candidate serialization failed: {error}"),
        }));
    }

    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_test_raw_candidate(&self, slot: u32, bytes: Vec<u8>) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.send_raw_candidate_broadcast(slot, bytes);
        }));
    }

    #[cfg(any(test, feature = "isolated-consensus-signing"))]
    fn send_test_fec_fault(
        &self,
        slot: u32,
        bytes: Vec<u8>,
        fault: crate::adversary_wire_faults::FecFault,
        label: String,
    ) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.send_fec_fault_broadcast(slot, bytes, fault, label);
        }));
    }

    fn cache_notarization_cert(&self, slot: u32, block_hash: UInt256, notar_cert_data: Vec<u8>) {
        let slot_idx = SlotIndex::new(slot);
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.cache_notarization_cert(slot_idx, block_hash, notar_cert_data);
        }));
    }

    fn cache_candidate_bytes(&self, slot: u32, block_hash: UInt256, candidate_data: Vec<u8>) {
        let slot_idx = SlotIndex::new(slot);
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.cache_candidate_bytes(slot_idx, block_hash, candidate_data);
        }));
    }

    fn cache_our_vote_for_standstill(&self, vote: TlVote) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.cache_our_vote_for_standstill_impl(vote);
        }));
    }

    fn cleanup(&self, up_to_slot: u32) {
        let up_to = SlotIndex::new(up_to_slot);
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.cleanup(up_to);
        }));
    }

    fn set_ingress_slot_begin(&self, slot: u32) {
        let slot = SlotIndex::new(slot);
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.set_ingress_slot_begin_impl(slot);
        }));
    }

    fn set_ingress_progress_slot(&self, slot: u32) {
        let slot = SlotIndex::new(slot);
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.set_ingress_progress_slot_impl(slot);
        }));
    }

    fn cancel_candidate_requests_for_slot(&self, slot: u32) {
        let slot = SlotIndex::new(slot);
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.cancel_candidate_requests_for_slot_impl(slot);
        }));
    }

    fn request_candidate(&self, slot: u32, block_hash: UInt256) {
        let slot_idx = SlotIndex::new(slot);
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.request_candidate_impl(slot_idx, block_hash);
        }));
    }

    fn start(&self) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.start();
        }));
    }

    fn reschedule_standstill(&self) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.reschedule_standstill();
        }));
    }

    fn set_standstill_slots(&self, begin: u32, end: u32) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.set_standstill_slots_impl(begin, end);
        }));
    }

    fn send_certificate(&self, certificate: Certificate) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.send_certificate_impl(certificate);
        }));
    }

    fn cache_standstill_certificate(
        &self,
        slot: u32,
        kind: StandstillCertificateType,
        cert_bytes: Vec<u8>,
    ) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.cache_standstill_certificate_impl(slot, kind, cert_bytes);
        }));
    }

    fn cache_last_final_certificate(&self, slot: u32, cert_bytes: Vec<u8>) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.cache_last_final_certificate_impl(slot, cert_bytes);
        }));
    }

    fn notify_certificate_accepted(&self, slot: u32, kind: StandstillCertificateType) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.notify_certificate_accepted_impl(slot, kind);
        }));
    }

    fn ban_source_for_bad_signature(&self, source_idx: u32) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.ban_source_for_bad_signature_impl(source_idx);
        }));
    }

    fn ban_peer_for_bad_signature(&self, peer: PublicKeyHash) {
        self.task_queues.post_closure(Box::new(move |receiver: &mut ReceiverImpl| {
            receiver.ban_peer_for_bad_signature_impl(peer);
        }));
    }

    fn stop(&self) {
        self.receiver_threads.stop_threads();
        self.overlay_manager.stop_overlay(&self.overlay_short_id, &self.overlay);
    }
}

impl Drop for ReceiverWrapper {
    fn drop(&mut self) {
        log::info!("Dropping ReceiverWrapper for session {}", self.session_id.to_hex_string());

        self.receiver_threads.stop_threads();
        self.receiver_threads.remove_all_threads();

        log::trace!("Stopping overlay for session {}", self.session_id.to_hex_string());
        self.overlay_manager.stop_overlay(&self.overlay_short_id, &self.overlay);
        log::trace!("Stopped overlay for session {}", self.session_id.to_hex_string());

        log::info!("Dropped ReceiverWrapper for session {}", self.session_id.to_hex_string());
    }
}

impl ReceiverWrapper {
    /// Create new receiver
    ///
    /// The notar certificate cache starts empty and is populated via
    /// `cache_notarization_cert()` calls from the startup recovery processor.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create<N: Clone + Into<crate::SimplexSessionNode>>(
        session_id: SessionId,
        shard: &ShardIdent,
        ids: &[N],
        local_key: &PrivateKey,
        overlay_manager: ConsensusOverlayManagerPtr,
        listener: ReceiverListenerPtr,
        panicked_flag: Arc<AtomicBool>,
        health_counters: Arc<ReceiverHealthCounters>,
        settings: ReceiverSettings,
    ) -> Result<ReceiverPtr> {
        Self::create_with_runtime(
            session_id,
            shard,
            ids,
            local_key,
            overlay_manager,
            listener,
            panicked_flag,
            health_counters,
            settings,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_with_runtime<N: Clone + Into<crate::SimplexSessionNode>>(
        session_id: SessionId,
        shard: &ShardIdent,
        ids: &[N],
        local_key: &PrivateKey,
        overlay_manager: ConsensusOverlayManagerPtr,
        listener: ReceiverListenerPtr,
        panicked_flag: Arc<AtomicBool>,
        health_counters: Arc<ReceiverHealthCounters>,
        settings: ReceiverSettings,
        runtime: Option<&consensus_common::session_runtime::AuthenticatedSessionRuntime>,
    ) -> Result<ReceiverPtr> {
        let ids: Vec<crate::SimplexSessionNode> = ids.iter().cloned().map(Into::into).collect();
        if runtime.is_none() {
            settings.protocol.admits_unauthenticated_runtime()?;
        }
        if let Some(runtime) = runtime {
            if runtime.session_id() != &session_id
                || runtime.shard() != shard
                || runtime.local_adnl() != local_key.id()
                || runtime.protocol() != settings.protocol
                || runtime.carrier_version() != settings.proto_version
                || runtime.slots_per_leader_window() != settings.slots_per_leader_window
                || runtime.wire_profile() != settings.wire_profile
            {
                fail!("Receiver differs from authenticated runtime");
            }
        }
        if settings.wire_profile != overlay_manager.wire_profile() {
            fail!("Simplex receiver/overlay wire profile mismatch");
        }
        let ordered_adnl: Vec<_> = ids.iter().map(|node| node.adnl_id.clone()).collect();
        let membership = match runtime {
            Some(runtime) => runtime.membership()?,
            None => consensus_common::simplex_protocol::SimplexMembership::new(
                &ordered_adnl,
                ordered_adnl.iter().cloned(),
            )?,
        };
        let local_node = ids.iter().find(|node| {
            if node.identity.pq_key().is_some() {
                &node.adnl_id == local_key.id()
            } else {
                node.identity.id() == local_key.id()
            }
        });
        if runtime.is_none() && local_node.is_none() {
            fail!("Local key not found in node list");
        }
        let local_adnl_id =
            local_node.map(|node| node.adnl_id.clone()).unwrap_or_else(|| local_key.id().clone());
        let local_idx = match membership.role(&local_adnl_id)? {
            consensus_common::simplex_protocol::OverlayMemberRole::Validator(index) => Some(index),
            consensus_common::simplex_protocol::OverlayMemberRole::Observer
                if runtime.is_some() =>
            {
                None
            }
            _ => fail!("Observer requires authenticated runtime"),
        };

        // Destructure once at the top so the rest of the function reads as if
        // each setting were still a free-standing parameter.
        let ReceiverSettings {
            wire_profile,
            max_candidate_size,
            max_block_size,
            max_collated_data_size,
            max_candidate_query_answer_size,
            proto_version,
            standstill_timeout,
            standstill_max_egress_bytes_per_s,
            standstill_min_egress_bytes_per_s,
            certificate_gossip_neighbors,
            bad_signature_ban_duration,
            slots_per_leader_window,
            max_leader_window_desync,
            use_quic,
            protocol,
            candidate_resolve_config,
            prometheus_labels,
        } = settings;
        log::info!(
            "Creating SimplexReceiver for session {} (shard={}) with {} nodes",
            session_id.to_hex_string(),
            shard,
            ids.len()
        );

        // Create metrics receiver (owned by this receiver instance)
        let metrics_receiver = MetricsHandle::new(Some(RECEIVER_METRICS_IDLE_TIMEOUT));

        // Compute overlay ID (must match C++ implementation)
        let (overlay_id, overlay_short_id) = Self::compute_overlay_id(&session_id, &ids)?;

        log::info!(
            "SimplexReceiver {}: overlay_id={}, overlay_short_id={}, quic={}, blocksync_overlay={}",
            session_id.to_hex_string(),
            overlay_id.to_hex_string(),
            overlay_short_id,
            use_quic,
            protocol.enable_block_sync(),
        );

        // Create task queues
        let task_queues = Arc::new(ReceiverTaskQueues::new(&metrics_receiver));

        // Create metrics counters
        let in_messages_bytes =
            metrics_receiver.sink().register_counter(&"simplex_receiver_in_messages_bytes".into());
        let out_messages_bytes =
            metrics_receiver.sink().register_counter(&"simplex_receiver_out_messages_bytes".into());
        let in_broadcasts_bytes = metrics_receiver
            .sink()
            .register_counter(&"simplex_receiver_in_broadcasts_bytes".into());
        let out_broadcasts_bytes = metrics_receiver
            .sink()
            .register_counter(&"simplex_receiver_out_broadcasts_bytes".into());
        let in_bytes =
            metrics_receiver.sink().register_counter(&"simplex_receiver_in_bytes".into());
        let out_bytes =
            metrics_receiver.sink().register_counter(&"simplex_receiver_out_bytes".into());
        let in_queries_bytes =
            metrics_receiver.sink().register_counter(&"simplex_receiver_in_queries_bytes".into());

        // Create metrics counters (counts)
        let in_messages_count =
            metrics_receiver.sink().register_counter(&"simplex_receiver_in_messages_count".into());
        let out_messages_count =
            metrics_receiver.sink().register_counter(&"simplex_receiver_out_messages_count".into());
        let in_broadcasts_count = metrics_receiver
            .sink()
            .register_counter(&"simplex_receiver_in_broadcasts_count".into());
        let out_broadcasts_count = metrics_receiver
            .sink()
            .register_counter(&"simplex_receiver_out_broadcasts_count".into());
        let in_queries_count =
            metrics_receiver.sink().register_counter(&"simplex_receiver_in_queries_count".into());

        // Create overlay listener
        let in_broadcasts_dropped_observers = metrics_receiver
            .sink()
            .register_counter(&"simplex_receiver_in_broadcasts_dropped_observers".into());
        let overlay_listener = Arc::new(OverlayListenerImpl {
            session_id: session_id.clone(),
            task_queues: task_queues.clone(),
            in_messages_bytes: in_messages_bytes.clone(),
            in_broadcasts_bytes: in_broadcasts_bytes.clone(),
            in_queries_bytes,
            in_bytes: in_bytes.clone(),
            in_messages_count,
            in_broadcasts_count,
            in_queries_count,
            protocol,
            in_broadcasts_dropped_observers,
        });

        let overlay_data_listener: Arc<dyn ConsensusOverlayListener + Send + Sync> =
            overlay_listener.clone();
        let overlay_replay_listener: Arc<dyn ConsensusOverlayLogReplayListener + Send + Sync> =
            overlay_listener;

        // Convert SessionNode to ConsensusNode for overlay manager
        let consensus_nodes: Vec<ConsensusNode> = ids
            .iter()
            .map(|n| ConsensusNode { adnl_id: n.adnl_id.clone(), public_key: n.identity.clone() })
            .collect();

        // Start overlay
        let transport_type = if use_quic {
            consensus_common::OverlayTransportType::SimplexQuic
        } else {
            consensus_common::OverlayTransportType::Simplex
        };
        // Block-sync overlay params (including overlay_id) live on the
        // validator-side ConsensusOverlayManagerImpl; simplex passes None.
        let overlay = if let Some(runtime) = runtime {
            if runtime.overlay_short_id()? != overlay_short_id {
                fail!("Receiver overlay seed differs from authenticated committee");
            }
            overlay_manager.start_authenticated_overlay(
                local_key,
                &overlay_short_id,
                Arc::new(runtime.clone()),
                Arc::downgrade(&overlay_data_listener),
                Arc::downgrade(&overlay_replay_listener),
                transport_type,
            )?
        } else {
            overlay_manager.start_overlay(
                local_key,
                &overlay_short_id,
                &consensus_nodes,
                Arc::downgrade(&overlay_data_listener),
                Arc::downgrade(&overlay_replay_listener),
                transport_type,
                None,
            )?
        };

        // Build sources and mappings
        let mut sources = Vec::with_capacity(ids.len());
        let mut adnl_to_idx = HashMap::new();
        let mut pubkey_to_idx: HashMap<PublicKeyHash, u32> = HashMap::new();
        let mut send_order = Vec::with_capacity(ids.len());

        for (idx, node) in ids.iter().enumerate() {
            let idx = idx as u32;
            let pubkey_hash =
                if node.identity.pq_key().is_some() { &node.adnl_id } else { node.identity.id() };

            sources.push(SourceStats::new(
                idx,
                node.adnl_id.clone(),
                node.identity.clone(),
                node.weight,
            ));
            adnl_to_idx.insert(node.adnl_id.clone(), idx);
            pubkey_to_idx.insert(pubkey_hash.clone(), idx);
            send_order.push(idx);
        }
        let observer_peers: Vec<PublicKeyHash> = membership
            .members()
            .filter(|member| {
                *member != &local_adnl_id
                    && matches!(
                        membership.role(member),
                        Ok(consensus_common::simplex_protocol::OverlayMemberRole::Observer)
                    )
            })
            .cloned()
            .collect();

        // Create thread management
        let mut receiver_threads = ReceiverThreads::new(session_id.clone(), panicked_flag);

        // Clone overlay_short_id for wrapper (before it's moved into the thread)
        let overlay_short_id_for_wrapper = overlay_short_id.clone();

        // Clone data for processing thread
        let session_id_clone = session_id.clone();
        let shard_clone = shard.clone();
        let overlay_clone = overlay.clone();
        let task_queues_clone = task_queues.clone();
        let listener_clone = listener.clone();
        let local_key_clone = local_key.clone();
        let metrics_receiver_clone = metrics_receiver.clone();
        let out_messages_bytes_clone = out_messages_bytes.clone();
        let out_broadcasts_bytes_clone = out_broadcasts_bytes.clone();
        let out_bytes_clone = out_bytes.clone();
        let out_messages_count_clone = out_messages_count.clone();
        let out_broadcasts_count_clone = out_broadcasts_count.clone();
        let health_counters_clone = health_counters.clone();
        let prometheus_labels_clone = prometheus_labels;
        let prometheus_shard_label = shard.to_string();

        // Start processing thread
        receiver_threads.start_thread(
            RECEIVER_THREAD_NAME.to_string(),
            Box::new(move |stop_flag: Arc<AtomicBool>, activity_node: ActivityNodePtr| {
                // Create resolver cache (empty - populated via cache_notarization_cert)
                let resolver_cache = CandidateResolverCache::new();

                // Create ReceiverImpl inside the processing thread
                let mut receiver_impl = ReceiverImpl {
                    wire_profile,
                    session_id: session_id_clone.clone(),
                    overlay: overlay_clone,
                    local_key: local_key_clone,
                    local_adnl_id: local_adnl_id.clone(),
                    local_idx,
                    membership,
                    observer_peers,
                    listener: listener_clone,
                    sources,
                    adnl_to_idx,
                    pubkey_to_idx,
                    send_order,
                    last_shuffle_time: SystemTime::now(),
                    dedup_votes: HashMap::new(),
                    accepted_certs: HashMap::new(),
                    shard: shard_clone,
                    candidate_limits: crate::utils::CandidateLimits {
                        payload: max_candidate_size,
                        block: max_block_size.min(max_candidate_size),
                        collated: max_collated_data_size.min(max_candidate_size),
                        combined: None,
                    },
                    max_candidate_query_answer_size,
                    proto_version,
                    candidate_resolve_config,
                    out_messages_bytes: out_messages_bytes_clone,
                    out_broadcasts_bytes: out_broadcasts_bytes_clone,
                    out_bytes: out_bytes_clone,
                    out_messages_count: out_messages_count_clone,
                    out_broadcasts_count: out_broadcasts_count_clone,
                    _activity_node: activity_node.clone(),
                    standstill_timeout,
                    standstill_max_egress_bytes_per_s,
                    standstill_min_egress_bytes_per_s,
                    certificate_gossip_neighbors,
                    standstill_alarm: None, // Armed by Receiver::start() when session becomes current
                    standstill_slot_begin: STANDSTILL_INITIAL_SLOT_BEGIN,
                    standstill_slot_end: STANDSTILL_INITIAL_SLOT_END,
                    our_votes: Vec::new(),
                    our_vote_keys: HashSet::new(),
                    standstill_replay: None,
                    standstill_replay_wake: None,
                    standstill_restart_pending: false,
                    standstill_zero_budget_logged: false,
                    resolver_cache,
                    delayed_actions: Vec::new(),
                    pending_requests: HashMap::new(),
                    candidate_query_rate_limiters: HashMap::new(),
                    bad_signature_ban_state: BadSignatureBanState::new(
                        bad_signature_ban_duration,
                    ),
                    task_queues: task_queues_clone.clone(),
                    standstill_certs: HashMap::new(),
                    last_final_cert: None,
                    first_active_slot: 0,
                    ingress_progress_slot: 0,
                    slots_per_leader_window,
                    max_leader_window_desync,
                    candidate_requests_counter: metrics_receiver_clone
                        .sink()
                        .register_counter(&"simplex_candidate_requests".into()),
                    candidate_request_retries_counter: metrics_receiver_clone
                        .sink()
                        .register_counter(&"simplex_candidate_request_retries".into()),
                    candidate_request_timeouts_counter: metrics_receiver_clone
                        .sink()
                        .register_counter(&"simplex_candidate_request_timeouts".into()),
                    candidate_request_giveups_counter: metrics_receiver_clone
                        .sink()
                        .register_counter(&"simplex_candidate_request_giveups".into()),
                    standstill_triggers_counter: metrics_receiver_clone
                        .sink()
                        .register_counter(&"simplex_standstill_triggers".into()),
                    standstill_votes_rebroadcast_counter: metrics_receiver_clone
                        .sink()
                        .register_counter(&"simplex_standstill_votes_rebroadcast".into()),
                    standstill_certs_rebroadcast_counter: metrics_receiver_clone
                        .sink()
                        .register_counter(&"simplex_standstill_certs_rebroadcast".into()),
                    health_counters: health_counters_clone,
                };

                // Create metrics dumper
                let mut metrics_dumper = MetricsDumper::new();
                // Byte metrics
                metrics_dumper.add_derivative_metric("simplex_receiver_in_messages_bytes");
                metrics_dumper.add_derivative_metric("simplex_receiver_out_messages_bytes");
                metrics_dumper.add_derivative_metric("simplex_receiver_in_broadcasts_bytes");
                metrics_dumper.add_derivative_metric("simplex_receiver_out_broadcasts_bytes");
                metrics_dumper.add_derivative_metric("simplex_receiver_in_bytes");
                metrics_dumper.add_derivative_metric("simplex_receiver_out_bytes");
                // Count metrics
                metrics_dumper.add_derivative_metric("simplex_receiver_in_messages_count");
                metrics_dumper.add_derivative_metric("simplex_receiver_out_messages_count");
                metrics_dumper.add_derivative_metric("simplex_receiver_in_broadcasts_count");
                metrics_dumper.add_derivative_metric("simplex_receiver_out_broadcasts_count");
                metrics_dumper.add_derivative_metric("simplex_receiver_in_queries_count");
                // Queue metrics
                metrics_dumper.add_derivative_metric("simplex_receiver_main_queue.posts");
                metrics_dumper.add_derivative_metric("simplex_receiver_main_queue.pulls");
                metrics_dumper.add_derivative_metric("simplex_candidate_requests");
                metrics_dumper.add_derivative_metric("simplex_candidate_request_retries");
                metrics_dumper.add_derivative_metric("simplex_candidate_request_timeouts");
                metrics_dumper.add_derivative_metric("simplex_candidate_request_giveups");
                metrics_dumper.add_derivative_metric("simplex_standstill_triggers");
                metrics_dumper.add_derivative_metric("simplex_standstill_votes_rebroadcast");
                metrics_dumper.add_derivative_metric("simplex_standstill_certs_rebroadcast");

                // Processing loop.
                //
                // The first metric dump is intentionally pushed out by one full
                // dump period so we never emit an all-zero snapshot at session
                // start (overlay handshake, peer discovery, and bootstrap recovery
                // are still in flight). Reporting that snapshot would trigger
                // SIMPLEX_HEALTH `low_activity` warnings and pollute downstream
                // monitors that read these dumps from the log stream.
                let mut last_warn_dump_time = SystemTime::now();
                let mut next_metrics_dump_time =
                    SystemTime::now() + Duration::from_millis(RECEIVER_METRICS_DUMP_PERIOD_MS);
                let mut next_active_weight_time = SystemTime::now();
                let loop_iterations_counter = metrics_receiver_clone
                    .sink()
                    .register_counter(&"simplex_receiver_main_loop_iterations".into());

                loop {
                    activity_node.tick();
                    loop_iterations_counter.increment(1);

                    // Check stop flag
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }

                    // Pull task from queue with timeout (computed based on pending delayed actions)
                    let timeout = receiver_impl.compute_next_timeout();
                    //todo: check timeouts
                    match task_queues_clone.task_receiver.recv_timeout(timeout) {
                        Ok(task_desc) => {
                            check_execution_time!(50_000);

                            // Check latency and queue size
                            let processing_latency = get_elapsed_time(&task_desc.creation_time);
                            let queue_size = task_queues_clone.task_receiver.len();

                            // Trace log queue size for debugging
                            log::trace!(
                                "SimplexReceiver {}: processing task, queue_size={}, latency={:.3}ms",
                                &session_id_clone.to_hex_string()[..8],
                                queue_size,
                                processing_latency.as_secs_f64() * 1000.0
                            );

                            if processing_latency > RECEIVER_WARN_PROCESSING_LATENCY {
                                if let Ok(warn_elapsed) = last_warn_dump_time.elapsed() {
                                    if warn_elapsed > RECEIVER_LATENCY_WARN_DUMP_PERIOD {
                                        log::warn!(
                                            "SimplexReceiver {} task queue latency is {:.3}s \
                                            (expected max latency is {:.3}s), queue_size={}",
                                            session_id_clone.to_hex_string(),
                                            processing_latency.as_secs_f64(),
                                            RECEIVER_WARN_PROCESSING_LATENCY.as_secs_f64(),
                                            queue_size
                                        );
                                        last_warn_dump_time = SystemTime::now();
                                    }
                                }
                            }

                            task_queues_clone.pull_counter.increment(1);

                            // Execute task
                            {
                                check_execution_time!(20_000);
                                (task_desc.task)(&mut receiver_impl);
                            }
                        }
                        Err(crossbeam::channel::RecvTimeoutError::Timeout) => {
                            // Timeout - continue loop
                        }
                        Err(crossbeam::channel::RecvTimeoutError::Disconnected) => {
                            log::warn!(
                                "SimplexReceiver {} task queue disconnected",
                                session_id_clone.to_hex_string()
                            );
                            break;
                        }
                    }

                    check_execution_time!(100_000);

                    // Process expired delayed actions
                    {
                        check_execution_time!(10_000);
                        receiver_impl.process_delayed_actions();
                    }

                    // Shuffle send order periodically
                    if let Ok(elapsed) = receiver_impl.last_shuffle_time.elapsed() {
                        if elapsed > SHUFFLE_SEND_ORDER_PERIOD {
                            check_execution_time!(1_000);
                            receiver_impl.shuffle_send_order();
                        }
                    }

                    // Recompute and report activity periodically (separate from metrics dump)
                    if next_active_weight_time.elapsed().is_ok() {
                        check_execution_time!(10_000);
                        let active_weight =
                            receiver_impl.calculate_active_weight(ACTIVITY_THRESHOLD);
                        let last_activity = receiver_impl.get_last_activity();
                        let snapshot = receiver_impl.build_activity_snapshot();
                        if let Some(listener) = receiver_impl.listener.upgrade() {
                            listener.on_activity(active_weight, last_activity, snapshot);
                        }
                        next_active_weight_time =
                            SystemTime::now() + ACTIVE_WEIGHT_RECOMPUTE_PERIOD;
                    }

                    // Dump metrics periodically
                    if next_metrics_dump_time.elapsed().is_ok() {
                        check_execution_time!(10_000);
                        metrics_dumper.update(&metrics_receiver_clone);

                        let session_id_str = session_id_clone.to_hex_string();

                        if log::log_enabled!(log::Level::Info) {
                            log::info!("SimplexReceiver {} metrics:", &session_id_str);

                            {
                                check_execution_time!(5_000);
                                metrics_dumper.dump(|string| {
                                    log::info!("{}{}", session_id_str, string);
                                });
                            }
                        }

                        receiver_impl.debug_dump();

                        // Republish the same receiver snapshot to the global
                        // Prometheus recorder so it surfaces on the node's
                        // `/metrics` endpoint. `.speed` derivative keys are
                        // dropped on purpose; see `prometheus_publisher`
                        // module docs for label semantics.
                        {
                            check_execution_time!(5_000);
                            let session_id8 = &session_id_str
                                [..8.min(session_id_str.len())];
                            crate::prometheus_publisher::publish_snapshot(
                                &metrics_dumper,
                                prometheus_labels_clone,
                                crate::prometheus_publisher::SessionIdentity {
                                    shard: &prometheus_shard_label,
                                    session_id8,
                                },
                            );
                        }

                        next_metrics_dump_time = SystemTime::now()
                            + Duration::from_millis(RECEIVER_METRICS_DUMP_PERIOD_MS);
                    }

                    // Check for standstill and re-broadcast if needed
                    {
                        check_execution_time!(10_000);
                        receiver_impl.check_standstill();
                    }
                }
            }),
        )?;

        // Create wrapper
        let wrapper = ReceiverWrapper {
            session_id,
            task_queues,
            receiver_threads,
            _metrics_receiver: metrics_receiver,
            _local_key: local_key.clone(),
            overlay,
            overlay_short_id: overlay_short_id_for_wrapper,
            overlay_manager,
            _overlay_listener: overlay_data_listener,
        };

        log::info!("Created SimplexReceiver for session {}", wrapper.session_id.to_hex_string());

        Ok(Arc::new(wrapper))
    }

    /// Compute overlay ID matching C++ consensus.overlayId
    ///
    /// CRITICAL: Must match C++ implementation exactly.
    /// See: rtos-cpp/validator/consensus/private-overlay.cpp
    fn compute_overlay_id<N: Clone + Into<crate::SimplexSessionNode>>(
        session_id: &SessionId,
        nodes: &[N],
    ) -> Result<(SessionId, PublicKeyHash)> {
        // C++ reference (`validator/consensus/private-overlay.cpp`):
        // - overlay_seed = tl::overlayId(session_id, nodes_short_ids_in_validator_set_order)
        // - overlay_full_id = OverlayIdFull{ serialize_tl_object(overlay_seed, true) }  (name bytes)
        // - overlay_short_id = overlay_full_id.compute_short_id()
        //
        // IMPORTANT: Do NOT sort nodes here; order must match validator set (SessionDescription).
        let nodes_int256: Vec<UInt256> = nodes
            .iter()
            .cloned()
            .map(Into::into)
            .map(|n: crate::SimplexSessionNode| {
                UInt256::from(*if n.identity.pq_key().is_some() {
                    n.adnl_id.data()
                } else {
                    n.identity.id().data()
                })
            })
            .collect();

        // Create overlay seed TL object (consensus.overlayId)
        let overlay_seed =
            OverlayId { session_id: session_id.clone(), nodes: nodes_int256.into_iter().collect() };

        // Serialize overlay seed (this is OverlayIdFull "name" in C++)
        let serialized = consensus_common::serialize_tl_boxed_object!(&overlay_seed.into_boxed());

        // For diagnostics we also keep a compact 32-byte hash of the seed.
        let overlay_id = UInt256::calc_file_hash(&serialized);

        // Compute overlay short id exactly like C++ OverlayIdFull::compute_short_id():
        // pubkey = pub.overlay(name = serialized_overlay_seed_bytes)
        // short_id = sha256(serialize(pubkey))
        let overlay_pubkey = Overlay { name: serialized }.into_boxed();
        let overlay_short_id = KeyId::from_data(adnl::common::hash_boxed(&overlay_pubkey)?);

        Ok((overlay_id, overlay_short_id))
    }
}

// ======================================================================
// Tests
// ======================================================================

#[cfg(test)]
#[path = "tests/test_candidate_resolver.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/test_slot_bounds.rs"]
mod slot_bounds_tests;

#[cfg(test)]
mod payload_classifier_tests {
    //! `is_candidate_payload` must match `consensus.block` / `consensus.empty` only;
    //! other consensus TL (votes, certs) and truncated payloads must not match

    use super::*;
    use consensus_common::ConsensusCommonFactory;
    use rtos_api::ton::consensus::{
        broadcastextra::BroadcastExtra,
        candidatedata::{Block as ConsensusBlock, Empty as ConsensusEmpty},
    };

    fn serialize<T: rtos_api::BareSerialize + rtos_api::IntoBoxed>(obj: T) -> Vec<u8>
    where
        <T as rtos_api::IntoBoxed>::Boxed: rtos_api::BoxedSerialize,
    {
        rtos_api::serialize_boxed(&obj.into_boxed()).unwrap()
    }

    #[test]
    fn consensus_block_is_candidate() {
        let block: ConsensusBlock = Default::default();
        let bytes = serialize(block);
        let payload = ConsensusCommonFactory::create_block_payload(bytes);
        assert!(
            is_candidate_payload(&payload),
            "consensus.block must be classified as a candidate"
        );
    }

    #[test]
    fn consensus_empty_is_candidate() {
        let empty: ConsensusEmpty = Default::default();
        let bytes = serialize(empty);
        let payload = ConsensusCommonFactory::create_block_payload(bytes);
        assert!(
            is_candidate_payload(&payload),
            "consensus.empty must be classified as a candidate"
        );
    }

    #[test]
    fn broadcast_extra_is_not_candidate() {
        // broadcastExtra is the envelope, not a candidate
        let extra: BroadcastExtra = Default::default();
        let bytes = serialize(extra);
        let payload = ConsensusCommonFactory::create_block_payload(bytes);
        assert!(!is_candidate_payload(&payload));
    }

    #[test]
    fn empty_payload_is_not_candidate() {
        let payload = ConsensusCommonFactory::create_block_payload(Vec::new());
        assert!(!is_candidate_payload(&payload));
    }

    #[test]
    fn truncated_payload_is_not_candidate() {
        // Less than 4 bytes => no constructor tag to read
        let payload = ConsensusCommonFactory::create_block_payload(vec![0x12, 0x22, 0x79]);
        assert!(!is_candidate_payload(&payload));
    }

    #[test]
    fn random_4_bytes_is_not_candidate() {
        // Some random 4-byte tag that isn't either constructor
        let payload = ConsensusCommonFactory::create_block_payload(vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(!is_candidate_payload(&payload));
    }
}

#[cfg(test)]
#[path = "tests/test_live_pq_receiver.rs"]
mod live_pq_tests;

#[cfg(test)]
mod protocol_broadcast_tests {
    use super::*;
    use consensus_common::simplex_protocol::SimplexProtocol;

    #[test]
    fn typed_protocol_preserves_actual_broadcast_callback_routing() {
        for protocol in [SimplexProtocol::Private, SimplexProtocol::BlockSync] {
            for source in [
                consensus_common::BroadcastSource::ConsensusOverlay,
                consensus_common::BroadcastSource::BlockSyncOverlay,
            ] {
                let metrics = MetricsHandle::new(None);
                let queues = Arc::new(ReceiverTaskQueues::new(&metrics));
                let listener = OverlayListenerImpl {
                    session_id: UInt256::default(),
                    task_queues: queues.clone(),
                    protocol,
                    in_messages_bytes: metrics::Counter::noop(),
                    in_broadcasts_bytes: metrics::Counter::noop(),
                    in_queries_bytes: metrics::Counter::noop(),
                    in_bytes: metrics::Counter::noop(),
                    in_messages_count: metrics::Counter::noop(),
                    in_broadcasts_count: metrics::Counter::noop(),
                    in_queries_count: metrics::Counter::noop(),
                    in_broadcasts_dropped_observers: metrics::Counter::noop(),
                };
                let tag = rtos_api::ton::consensus::candidatedata::Empty::constructor_const();
                let payload = consensus_common::ConsensusCommonFactory::create_block_payload(
                    tag.to_le_bytes().to_vec(),
                );
                listener.on_broadcast(rtos_block::KeyId::from_data([1; 32]), &payload, source);
                let expected = !(protocol.enable_block_sync()
                    && source == consensus_common::BroadcastSource::ConsensusOverlay);
                assert_eq!(
                    queues.task_receiver.try_recv().is_ok(),
                    expected,
                    "{protocol:?} {source:?}"
                );
            }
        }
    }
}
