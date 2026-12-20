/*
 * RTOS project modifications (2026-10-10): project and crate naming; typed Simplex protocol and membership admission; explicit target wire profile integration.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Simplex receiver unit tests
//!
//! Tests receiver communication with multiple instances using in-process overlay.
//! Similar structure to `test_consensus.rs` and `catchain/tests/test_catchain_network.rs`
//!
//! Note: This test was moved from `tests/test_receiver.rs` to internal tests.
//! It now uses `crate::` imports to access internal types like `Receiver`,
//! `ReceiverListener`, etc.

use crate::{
    block::{SlotIndex, ValidatorIndex},
    certificate::{Certificate as CertGeneric, NotarCert, VoteSignature as CertVoteSignature},
    receiver::{Receiver, ReceiverListener, ReceiverListenerPtr},
    simplex_state::{NotarizeVote, Vote as FsmVote},
    utils::sign_vote,
    ConsensusOverlayManagerPtr, PrivateKey, RawVoteData, SessionFactory, SessionId, SessionNode,
    ValidatorWeight,
};
use colored::Colorize;
use rand::Rng;
use rtos_api::{
    serialize_boxed,
    ton::consensus::{
        candidatedata::Block as CandidateDataBlock,
        candidateid::CandidateId as TlCandidateId,
        simplex::{
            candidateandcert::CandidateAndCert as TlCandidateAndCert,
            certificate::Certificate,
            unsignedvote::{FinalizeVote, SkipVote},
            vote::Vote as TlVote,
            votesignature::VoteSignature,
            votesignatureset::VoteSignatureSet,
            Certificate as CertificateBoxed, Vote as TlVoteBoxed,
        },
        CandidateData, CandidateParent,
    },
    IntoBoxed,
};
use rtos_block::{
    error, sha256_digest, BlockIdExt, Ed25519KeyOption, Error, ShardIdent, UInt256, ZeroizingBytes,
};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{stdout, LineWriter, Write},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

include!("../../../../common/src/info.rs");

/// Build a TL-serialized `VoteSignatureSet` for a `NotarizeVote(slot, block_hash)`
/// signed by `signing_keys` and serialized as the receiver expects.
///
/// Used by the resolver/repair tests below to seed a `requestCandidate`
/// notar response that passes receiver-side validation (real signatures over
/// the session-scoped vote bytes, no duplicates, quorum weight).
fn build_valid_notar_bytes(
    session_id: &SessionId,
    slot: u32,
    block_hash: &UInt256,
    signing_keys: &[(u32, &PrivateKey)],
) -> Vec<u8> {
    let vote = NotarizeVote { slot: SlotIndex::new(slot), block_hash: block_hash.clone() };
    let fsm_vote = FsmVote::Notarize(vote.clone());
    let mut signatures = Vec::with_capacity(signing_keys.len());
    for (idx, key) in signing_keys {
        let signed = sign_vote(&fsm_vote, session_id, key).expect("sign_vote failed");
        signatures
            .push(CertVoteSignature::new(ValidatorIndex::new(*idx), signed.signature().to_vec()));
    }
    let cert: NotarCert = CertGeneric::new(vote, signatures);
    let tl_set = cert.to_tl_vote_signature_set();
    serialize_boxed(&tl_set).expect("serialize VoteSignatureSet")
}

/*
    Test configuration
*/

/// Test configuration for receiver tests
#[derive(Clone, Debug)]
struct ReceiverTestConfig {
    /// Number of receiver instances
    receiver_count: usize,
    /// Number of votes to send from each receiver
    votes_per_receiver: u32,
    /// Number of broadcasts to send from each receiver
    broadcasts_per_receiver: u32,
    /// Acceptable loss factor (0.0 = no loss allowed, 0.1 = 10% loss allowed)
    acceptable_loss_factor: f64,
    /// Test name for logging
    test_name: String,
    /// Delay between sends in milliseconds
    send_delay_ms: u64,
    /// Wait time after sending for messages to propagate
    propagation_wait_ms: u64,
}

impl Default for ReceiverTestConfig {
    fn default() -> Self {
        Self {
            receiver_count: 5,
            votes_per_receiver: 10,
            broadcasts_per_receiver: 5,
            acceptable_loss_factor: 0.0,
            test_name: "receiver_test".to_string(),
            send_delay_ms: 10,
            propagation_wait_ms: 2000,
        }
    }
}

/*
    Test receiver listener
*/

/// Statistics collected by the receiver listener
struct ReceiverStats {
    /// Number of votes received
    votes_received: AtomicU32,
    received_vote_bytes: Mutex<Vec<(u32, Vec<u8>)>>,
    received_candidates: Mutex<Vec<CandidateData>>,
    received_candidate_notars: Mutex<Vec<Option<Vec<u8>>>>,
    /// Number of broadcasts received
    broadcasts_received: AtomicU32,
    /// Number of certificates received
    certificates_received: AtomicU32,
    /// Received certificates (for content assertions)
    received_certificates: Mutex<Vec<CertificateBoxed>>,
    /// Total active weight updates received
    active_weight_updates: AtomicU32,
    /// Last active weight value
    last_active_weight: AtomicU64,
    /// Number of standstill trigger notifications received
    standstill_triggers: AtomicU32,
    /// Number of candidate-notar-only callbacks received
    candidate_notar_parts_received: AtomicU32,
    /// Latest standstill trigger notifications
    standstill_notifications: Mutex<Vec<crate::receiver::StandstillTriggerNotification>>,
    /// Receiver index for logging
    receiver_idx: u32,
}

impl ReceiverStats {
    fn new(receiver_idx: u32) -> Self {
        Self {
            votes_received: AtomicU32::new(0),
            received_vote_bytes: Mutex::new(Vec::new()),
            received_candidates: Mutex::new(Vec::new()),
            received_candidate_notars: Mutex::new(Vec::new()),
            broadcasts_received: AtomicU32::new(0),
            certificates_received: AtomicU32::new(0),
            received_certificates: Mutex::new(Vec::new()),
            active_weight_updates: AtomicU32::new(0),
            last_active_weight: AtomicU64::new(0),
            standstill_triggers: AtomicU32::new(0),
            candidate_notar_parts_received: AtomicU32::new(0),
            standstill_notifications: Mutex::new(Vec::new()),
            receiver_idx,
        }
    }
}

/// Test implementation of ReceiverListener
struct TestReceiverListener {
    stats: Arc<ReceiverStats>,
    fallback_candidate_payloads: Mutex<HashMap<(u32, UInt256), Vec<u8>>>,
    fallback_notar_payloads: Mutex<HashMap<(u32, UInt256), Vec<u8>>>,
    hold_local_fallback: AtomicBool,
    held_local_fallbacks: Mutex<Vec<consensus_common::QueryResponseCallback>>,
}

impl TestReceiverListener {
    fn create(receiver_idx: u32) -> (Arc<Self>, Arc<ReceiverStats>) {
        let stats = Arc::new(ReceiverStats::new(receiver_idx));
        let listener = Arc::new(Self {
            stats: stats.clone(),
            fallback_candidate_payloads: Mutex::new(HashMap::new()),
            fallback_notar_payloads: Mutex::new(HashMap::new()),
            hold_local_fallback: AtomicBool::new(false),
            held_local_fallbacks: Mutex::new(Vec::new()),
        });
        (listener, stats)
    }

    fn set_query_fallback_payloads(
        &self,
        slot: u32,
        block_hash: UInt256,
        candidate_bytes: Vec<u8>,
        notar_bytes: Vec<u8>,
    ) {
        self.fallback_candidate_payloads
            .lock()
            .unwrap()
            .insert((slot, block_hash.clone()), candidate_bytes);
        self.fallback_notar_payloads.lock().unwrap().insert((slot, block_hash), notar_bytes);
    }
}

impl ReceiverListener for TestReceiverListener {
    fn on_vote(&self, source_idx: u32, vote: TlVoteBoxed, _raw_vote: RawVoteData) {
        self.stats
            .received_vote_bytes
            .lock()
            .unwrap()
            .push((source_idx, serialize_boxed(&vote).unwrap()));
        let count = self.stats.votes_received.fetch_add(1, Ordering::Relaxed) + 1;
        log::trace!(
            "Receiver {} received vote from source {}: count={}, vote={:?}",
            self.stats.receiver_idx,
            source_idx,
            count,
            vote
        );
    }

    fn on_candidate_received(
        &self,
        source_idx: u32,
        candidate: CandidateData,
        notar_cert: Option<Vec<u8>>,
    ) {
        self.stats.received_candidate_notars.lock().unwrap().push(notar_cert);
        self.stats.received_candidates.lock().unwrap().push(candidate.clone());
        let count = self.stats.broadcasts_received.fetch_add(1, Ordering::Release) + 1;
        log::trace!(
            "Receiver {} received candidate from source {}: count={}, slot={}",
            self.stats.receiver_idx,
            source_idx,
            count,
            candidate.slot()
        );
    }

    fn on_candidate_notar_received(
        &self,
        source_idx: u32,
        slot: crate::block::SlotIndex,
        _block_hash: UInt256,
        _notar_cert: Vec<u8>,
    ) {
        let count = self.stats.candidate_notar_parts_received.fetch_add(1, Ordering::Relaxed) + 1;
        log::trace!(
            "Receiver {} received notar-only callback from source {}: count={}, slot={}",
            self.stats.receiver_idx,
            source_idx,
            count,
            slot
        );
    }

    fn on_activity(
        &self,
        active_weight: ValidatorWeight,
        _last_activity: Vec<Option<SystemTime>>,
        _snapshot: crate::receiver::ReceiverActivitySnapshot,
    ) {
        self.stats.active_weight_updates.fetch_add(1, Ordering::Relaxed);
        self.stats.last_active_weight.store(active_weight, Ordering::Relaxed);
        log::trace!(
            "Receiver {} activity updated: active_weight={}",
            self.stats.receiver_idx,
            active_weight
        );
    }

    fn on_standstill_trigger(&self, notification: crate::receiver::StandstillTriggerNotification) {
        self.stats.standstill_triggers.fetch_add(1, Ordering::Relaxed);
        self.stats.standstill_notifications.lock().unwrap().push(notification);
    }

    fn on_certificate(&self, source_idx: u32, certificate: CertificateBoxed) {
        let count = self.stats.certificates_received.fetch_add(1, Ordering::Relaxed) + 1;
        self.stats.received_certificates.lock().unwrap().push(certificate.clone());

        log::trace!(
            "Receiver {} received certificate from source {}: count={}, {:?}",
            self.stats.receiver_idx,
            source_idx,
            count,
            certificate
        );
    }

    fn on_candidate_query_fallback(
        &self,
        slot: crate::block::SlotIndex,
        block_hash: UInt256,
        want_candidate: bool,
        want_notar: bool,
        response_callback: consensus_common::QueryResponseCallback,
    ) {
        if self.hold_local_fallback.load(Ordering::Acquire) {
            self.held_local_fallbacks.lock().unwrap().push(response_callback);
            return;
        }
        let has_configured_fallback = {
            let candidates = self.fallback_candidate_payloads.lock().unwrap();
            let notars = self.fallback_notar_payloads.lock().unwrap();
            !candidates.is_empty() || !notars.is_empty()
        };

        if has_configured_fallback {
            let key = (slot.value(), block_hash);
            let candidate = if want_candidate {
                self.fallback_candidate_payloads
                    .lock()
                    .unwrap()
                    .get(&key)
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let notar = if want_notar {
                self.fallback_notar_payloads.lock().unwrap().get(&key).cloned().unwrap_or_default()
            } else {
                Vec::new()
            };

            let response = TlCandidateAndCert { candidate: candidate.into(), notar: notar.into() };
            let result = match serialize_boxed(&response.into_boxed()) {
                Ok(bytes) => {
                    Ok(consensus_common::ConsensusCommonFactory::create_block_payload(bytes))
                }
                Err(e) => Err(error!("Failed to serialize fallback response: {}", e)),
            };
            response_callback(result);
            return;
        }

        log::trace!(
            "Receiver {} candidate_query_fallback: no-op (test mock)",
            self.stats.receiver_idx
        );
        response_callback(Err(error!("Not implemented in test mock")));
    }
}

impl Drop for TestReceiverListener {
    fn drop(&mut self) {
        log::info!("Dropping TestReceiverListener for receiver {}", self.stats.receiver_idx);
    }
}

/*
    Receiver instance
*/

/// A receiver instance for testing
struct ReceiverInstance {
    idx: u32,
    receiver: Arc<dyn Receiver + Send + Sync>,
    stats: Arc<ReceiverStats>,
    _listener: Arc<TestReceiverListener>,
    health_counters: Arc<crate::receiver::ReceiverHealthCounters>,
    private_key: PrivateKey,
    session_id: SessionId,
}

impl ReceiverInstance {
    fn create<N: Clone + Into<crate::SimplexSessionNode>>(
        idx: u32,
        session_id: SessionId,
        nodes: &[N],
        private_key: PrivateKey,
        overlay_manager: ConsensusOverlayManagerPtr,
    ) -> Result<Self, Error> {
        Self::create_with_protocol(
            idx,
            session_id,
            nodes,
            private_key,
            overlay_manager,
            Default::default(),
        )
    }

    fn create_with_protocol<N: Clone + Into<crate::SimplexSessionNode>>(
        idx: u32,
        session_id: SessionId,
        nodes: &[N],
        private_key: PrivateKey,
        overlay_manager: ConsensusOverlayManagerPtr,
        protocol: consensus_common::simplex_protocol::SimplexProtocol,
    ) -> Result<Self, Error> {
        Self::create_with_profile(
            idx,
            session_id,
            nodes,
            private_key,
            overlay_manager,
            protocol,
            rtos_api::WireProfile::Legacy,
        )
    }

    fn create_with_profile<N: Clone + Into<crate::SimplexSessionNode>>(
        idx: u32,
        session_id: SessionId,
        nodes: &[N],
        private_key: PrivateKey,
        overlay_manager: ConsensusOverlayManagerPtr,
        protocol: consensus_common::simplex_protocol::SimplexProtocol,
        wire_profile: rtos_api::WireProfile,
    ) -> Result<Self, Error> {
        let (listener, stats) = TestReceiverListener::create(idx);
        let listener_arc: Arc<dyn ReceiverListener + Send + Sync> = listener.clone();
        let listener_weak: ReceiverListenerPtr = Arc::downgrade(&listener_arc);

        // Use masterchain shard and default size limits for tests
        let shard = ShardIdent::masterchain();
        let max_candidate_size = 8 << 20; // 8 MB
        let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);
        let panicked_flag = Arc::new(AtomicBool::new(false));

        let health_counters = Arc::new(crate::receiver::ReceiverHealthCounters::new());
        let receiver = crate::receiver::ReceiverWrapper::create(
            session_id.clone(),
            &shard,
            nodes,
            &private_key,
            overlay_manager,
            listener_weak,
            panicked_flag,
            health_counters.clone(),
            crate::receiver::ReceiverSettings {
                max_candidate_size,
                max_candidate_query_answer_size,
                protocol,
                wire_profile,
                ..Default::default()
            },
        )?;

        Ok(Self {
            idx,
            receiver,
            stats,
            _listener: listener,
            health_counters,
            private_key,
            session_id,
        })
    }

    fn send_vote(&self, slot: u32) {
        // Create a simple skip vote (simpler than notarize, no block_id needed)
        // Use TL types directly and sign WITH session wrapper (matches C++ pool.cpp)
        let unsigned_vote = SkipVote { slot: slot as i32 };
        let unsigned_vote_boxed = unsigned_vote.into_boxed();

        // Serialize for signing (boxed, as in C++)
        let serialized = consensus_common::serialize_tl_boxed_object!(&unsigned_vote_boxed);

        // Wrap in dataToSign and sign (matches C++ pool.cpp)
        let data_to_sign = crate::utils::create_data_to_sign(&self.session_id, &serialized);
        let signature = self.private_key.sign(&data_to_sign).expect("Failed to sign vote");

        let vote = TlVote { vote: unsigned_vote_boxed, signature: signature.to_vec().into() };

        self.receiver.send_vote(vote);
    }

    fn send_broadcast(&self, slot: u32) {
        // Create a block broadcast with properly serialized candidate data
        // Empty candidate bytes represent an empty block, which uses None for block_id in hash computation
        // To test non-empty blocks, we serialize a proper validatorSession.candidate TL object

        // Create a parent from previous slot (if slot > 0)
        // Using u32 for parent slot to avoid depending on internal SlotIndex type
        let parent_info: Option<(u32, &UInt256)> = if slot > 0 {
            None // TODO: Track actual parent hashes for multi-slot tests
        } else {
            None
        };
        let parent = CandidateParent::Consensus_CandidateWithoutParents;

        // Create dummy block data and serialize as validatorSession.candidate
        let block_data = vec![1u8, 2, 3, 4]; // Dummy data
        let collated_data = vec![]; // Empty collated data
                                    // Simplex accepts only compressed candidates over BOC data.
        let block_boc = crate::tests::candidate_fixture::bytes_boc(&block_data);
        let (block_data, collated_data) =
            crate::tests::candidate_fixture::decoded(&block_boc, &collated_data);
        let root_hash = UInt256::from_slice(&sha256_digest(&block_data));

        let candidate_bytes = crate::tests::candidate_fixture::compressed_candidate(
            slot as i32,
            root_hash.clone(),
            &block_boc,
            &collated_data,
        );

        // Compute file_hash and collated_file_hash the same way as generated_block
        let file_hash = UInt256::from_slice(&sha256_digest(&block_data));
        let collated_file_hash = UInt256::from_slice(&sha256_digest(&collated_data));

        // Create BlockIdExt for hash computation (matches receiver's extract_block_info_from_candidate)
        let block_id =
            BlockIdExt { shard_id: ShardIdent::masterchain(), seq_no: slot, root_hash, file_hash };

        // Compute candidate ID hash using u32 wrapper (same as receiver will compute)
        let candidate_hash = crate::utils::compute_candidate_id_hash_u32(
            slot,
            Some(&block_id),
            Some(&collated_file_hash),
            parent_info,
        );

        // Sign the candidate with session-scoped signature using u32 wrapper
        let signature = crate::utils::sign_candidate_u32(
            &self.session_id,
            slot,
            &candidate_hash,
            &self.private_key,
        )
        .expect("Failed to sign candidate");

        let broadcast = CandidateData::Consensus_Block(CandidateDataBlock {
            slot: slot as i32,
            candidate: candidate_bytes.into(),
            parent,
            signature: signature.into(),
        });

        self.receiver.send_block_broadcast(slot, candidate_hash, broadcast);
    }

    fn stop(&self) {
        self.receiver.stop();
    }
}

/*
    Test runner
*/

/// Run a parameterized receiver test
fn run_receiver_test<F>(
    config: ReceiverTestConfig,
    overlay_manager: ConsensusOverlayManagerPtr,
    post_test_functor: F,
) where
    F: FnOnce(&[ReceiverInstance]),
{
    // Initialize logger
    if !is_test_logging_enabled() {
        return;
    }

    let datetime: chrono::DateTime<chrono::offset::Utc> = SystemTime::now().into();
    let out_log_file_name = format!(
        "debug-simplex-receiver-{}-{}.log",
        config.test_name,
        datetime.format("%Y-%m-%d-%H.%M.%S")
    );
    let logs_path = Path::new("../../target/logs");
    fs::create_dir_all(logs_path).expect("unable to create output log path");
    let file =
        File::create(logs_path.join(out_log_file_name)).expect("unable to create output log file");
    let file = Arc::new(Mutex::new(LineWriter::new(file)));

    // Error counter - test will fail if any errors are logged
    let error_count = Arc::new(AtomicU32::new(0));
    let error_count_for_logger = error_count.clone();

    env_logger::Builder::new()
        .format(move |buf, record| {
            // Track errors
            if record.level() == log::Level::Error {
                error_count_for_logger.fetch_add(1, Ordering::Relaxed);
            }

            let message = format!("{}", record.args());
            let level = format!("{}", record.level());
            let line = match record.line() {
                Some(line) => format!("({})", line),
                None => "".to_string(),
            };
            let source = format!("{}{}", record.target(), line);
            let thread_id = thread::current().id();

            let mut file = file.lock().unwrap();
            let log_line = format!(
                "{} [{: <5}] - {:?} - {: <45}| {}",
                chrono::Local::now().format("%Y-%m-%dT%H:%M:%S.%f"),
                level,
                thread_id,
                source,
                message
            );

            file.write_all(log_line.as_bytes())?;
            file.write_all(b"\n")?;

            let (message, level) = match record.level() {
                log::Level::Error => (message.red(), level.red()),
                log::Level::Warn => (message.yellow(), level.yellow()),
                log::Level::Trace => (message.dimmed(), level.dimmed()),
                log::Level::Info => {
                    if record.target() == module_path!() {
                        (message.bright_green().bold(), level.bright_green().bold())
                    } else {
                        (message.bright_white().bold(), level.bright_white().bold())
                    }
                }
                _ => (message.normal(), level.normal()),
            };

            match record.level() {
                log::Level::Trace | log::Level::Debug => Ok(()),
                _ => {
                    writeln!(
                        buf,
                        "{} [{: <5}] - {:?} - {: <45}| {}",
                        chrono::Local::now().format("%Y-%m-%dT%H:%M:%S.%f"),
                        level,
                        thread_id,
                        source,
                        message
                    )?;

                    stdout().flush()
                }
            }
        })
        .filter_level(log::LevelFilter::Trace)
        .try_init()
        .unwrap_or_else(|_| {
            // Logger already initialized
        });

    log::info!("=== STARTING TEST: {} ===", config.test_name);
    log::info!(
        "Config: receivers={}, votes_per_receiver={}, broadcasts_per_receiver={}, loss_factor={}",
        config.receiver_count,
        config.votes_per_receiver,
        config.broadcasts_per_receiver,
        config.acceptable_loss_factor
    );

    // Generate session nodes
    let mut nodes = Vec::with_capacity(config.receiver_count);
    let mut private_keys = Vec::with_capacity(config.receiver_count);

    for _i in 0..config.receiver_count {
        let private_key =
            Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate private key");
        let adnl_id = private_key.id();

        nodes.push(SessionNode {
            adnl_id: adnl_id.clone(),
            public_key: private_key.clone(),
            weight: 1,
        });
        private_keys.push(private_key);
    }

    // Generate session ID
    let mut rng = rand::thread_rng();
    let session_id: UInt256 = UInt256::from(rng.r#gen::<[u8; 32]>());

    log::info!("Session ID: {}", session_id.to_hex_string());

    // Create receivers (each receiver creates its own metrics receiver internally)
    let mut receivers = Vec::with_capacity(config.receiver_count);

    for i in 0..config.receiver_count {
        let receiver = ReceiverInstance::create(
            i as u32,
            session_id.clone(),
            &nodes,
            private_keys[i].clone(),
            overlay_manager.clone(),
        )
        .expect("Failed to create receiver");

        log::info!("Created receiver {}", i);
        receivers.push(receiver);
    }

    // Wait for receivers to initialize
    thread::sleep(Duration::from_millis(5000));

    // Send votes from each receiver
    log::info!("Sending {} votes from each receiver...", config.votes_per_receiver);
    for slot in 0..config.votes_per_receiver {
        for receiver in &receivers {
            receiver.send_vote(slot);
        }
        if config.send_delay_ms > 0 {
            thread::sleep(Duration::from_millis(config.send_delay_ms));
        }
    }

    // Send broadcasts from each receiver
    log::info!("Sending {} broadcasts from each receiver...", config.broadcasts_per_receiver);
    // A candidate broadcast is accepted only from the leader of its slot, so
    // each receiver broadcasts in its own leader windows.
    let window = crate::receiver::ReceiverSettings::default().slots_per_leader_window;
    let rotation = window * config.receiver_count as u32;
    for index in 0..config.broadcasts_per_receiver {
        for receiver in &receivers {
            let slot = (index / window) * rotation + receiver.idx * window + index % window;
            receiver.send_broadcast(slot);
        }
        if config.send_delay_ms > 0 {
            thread::sleep(Duration::from_millis(config.send_delay_ms));
        }
    }

    // Wait for messages to propagate
    log::info!("Waiting {}ms for message propagation...", config.propagation_wait_ms);
    thread::sleep(Duration::from_millis(config.propagation_wait_ms));

    // Collect and log statistics
    log::info!("=== STATISTICS ===");

    let n = config.receiver_count as u32;
    // Expected votes: each receiver sends votes_per_receiver votes to (n-1) other receivers
    let expected_votes_per_receiver = config.votes_per_receiver * (n - 1);
    // Expected broadcasts: each receiver sends broadcasts_per_receiver broadcasts to (n-1) other receivers
    let expected_broadcasts_per_receiver = config.broadcasts_per_receiver * (n - 1);

    let mut total_votes_received = 0u32;
    let mut total_broadcasts_received = 0u32;

    for receiver in &receivers {
        let votes = receiver.stats.votes_received.load(Ordering::Relaxed);
        let broadcasts = receiver.stats.broadcasts_received.load(Ordering::Relaxed);

        log::info!(
            "Receiver {}: votes={}/{} (expected), broadcasts={}/{} (expected)",
            receiver.idx,
            votes,
            expected_votes_per_receiver,
            broadcasts,
            expected_broadcasts_per_receiver
        );

        total_votes_received += votes;
        total_broadcasts_received += broadcasts;
    }

    let total_expected_votes = expected_votes_per_receiver * n;
    let total_expected_broadcasts = expected_broadcasts_per_receiver * n;

    log::info!(
        "Total: votes={}/{}, broadcasts={}/{}",
        total_votes_received,
        total_expected_votes,
        total_broadcasts_received,
        total_expected_broadcasts
    );

    // Stop all receivers
    log::info!("Stopping receivers...");
    for receiver in &receivers {
        receiver.stop();
    }

    // Wait for shutdown
    thread::sleep(Duration::from_millis(500));

    // Call post-test functor
    post_test_functor(&receivers);

    // Assert expected values with acceptable loss
    let min_expected_votes =
        ((total_expected_votes as f64) * (1.0 - config.acceptable_loss_factor)) as u32;
    let min_expected_broadcasts =
        ((total_expected_broadcasts as f64) * (1.0 - config.acceptable_loss_factor)) as u32;

    log::info!(
        "Assertions: min_votes={}, min_broadcasts={}",
        min_expected_votes,
        min_expected_broadcasts
    );

    assert!(
        total_votes_received >= min_expected_votes,
        "Not enough votes received: {} < {} (min expected with {}% loss)",
        total_votes_received,
        min_expected_votes,
        config.acceptable_loss_factor * 100.0
    );

    assert!(
        total_broadcasts_received >= min_expected_broadcasts,
        "Not enough broadcasts received: {} < {} (min expected with {}% loss)",
        total_broadcasts_received,
        min_expected_broadcasts,
        config.acceptable_loss_factor * 100.0
    );

    // Assert no errors were logged during the test
    let errors = error_count.load(Ordering::Relaxed);
    assert!(
        errors == 0,
        "Test failed: {} ERROR log message(s) were emitted during the test. Check logs for details.",
        errors
    );

    log::info!("=== FINISHED TEST: {} ===", config.test_name);
}

/*
    Test cases
*/

#[test]
fn test_receiver_basic() {
    let overlay_manager = SessionFactory::create_in_process_overlay_manager(5);

    run_receiver_test(
        ReceiverTestConfig {
            receiver_count: 5,
            votes_per_receiver: 10,
            broadcasts_per_receiver: 5,
            acceptable_loss_factor: 0.0,
            test_name: "receiver_basic".to_string(),
            send_delay_ms: 20,
            propagation_wait_ms: 3000,
        },
        overlay_manager,
        |_receivers| {
            // Basic test: just verify message counts
        },
    );
}

/// Regression test for partial requestCandidate responses:
/// requester must receive candidate body callback even when notarization bytes are still missing.
#[test]
fn test_receiver_candidate_resolver_forwards_candidate_before_notar() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20;
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    let (listener0, _stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_secs(10),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");
    thread::sleep(Duration::from_millis(500));

    let slot = 11u32;
    let block_data = vec![0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let collated_data: Vec<u8> = vec![];
    // Simplex accepts only compressed candidates over BOC data.
    let block_boc = crate::tests::candidate_fixture::bytes_boc(&block_data);
    let (block_data, collated_data) =
        crate::tests::candidate_fixture::decoded(&block_boc, &collated_data);
    let root_hash = UInt256::from_slice(&sha256_digest(&block_data));
    let file_hash = UInt256::from_slice(&sha256_digest(&block_data));
    let collated_file_hash = UInt256::from_slice(&sha256_digest(&collated_data));

    let candidate_bytes = crate::tests::candidate_fixture::compressed_candidate(
        slot as i32,
        root_hash.clone(),
        &block_boc,
        &collated_data,
    );

    let block_id = BlockIdExt {
        shard_id: shard.clone(),
        seq_no: slot,
        root_hash: root_hash.clone(),
        file_hash: file_hash.clone(),
    };
    let candidate_hash = crate::utils::compute_candidate_id_hash_u32(
        slot,
        Some(&block_id),
        Some(&collated_file_hash),
        None,
    );
    let slots_per_leader_window = crate::SessionOptions::default().slots_per_leader_window;
    let leader_idx = ((slot / slots_per_leader_window) % (keys.len() as u32)) as usize;
    let signature =
        crate::utils::sign_candidate_u32(&session_id, slot, &candidate_hash, &keys[leader_idx])
            .expect("Failed to sign candidate");
    let candidate = CandidateData::Consensus_Block(CandidateDataBlock {
        slot: slot as i32,
        candidate: candidate_bytes.into(),
        parent: CandidateParent::Consensus_CandidateWithoutParents,
        signature: signature.into(),
    });

    receiver0.send_block_broadcast(slot, candidate_hash.clone(), candidate.clone());

    // Force partial query response behavior: candidate body available, notar bytes missing.
    let serialized_candidate =
        serialize_boxed(&candidate).expect("Failed to serialize candidate for fallback response");
    listener0.set_query_fallback_payloads(
        slot,
        candidate_hash.clone(),
        serialized_candidate.clone(),
        vec![],
    );
    thread::sleep(Duration::from_secs(2));

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_secs(10),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");
    thread::sleep(Duration::from_millis(1000));

    receiver1.request_candidate(slot, candidate_hash.clone());
    // Allow multiple retries; callback dedup should still keep a single body callback.
    thread::sleep(Duration::from_secs(6));

    let received_before_notar = stats1.broadcasts_received.load(Ordering::Relaxed);
    let notar_callbacks_before = stats1.candidate_notar_parts_received.load(Ordering::Relaxed);

    // Provide notar bytes later; requester should receive exactly one notar-only callback.
    // The receiver validates notar bytes against the session validator set, so
    // use a real quorum-signed NotarizeVote rather than opaque dummy bytes.
    let valid_notar = build_valid_notar_bytes(
        &session_id,
        slot,
        &candidate_hash,
        &[(0u32, &keys[0]), (1u32, &keys[1])],
    );
    listener0.set_query_fallback_payloads(
        slot,
        candidate_hash.clone(),
        serialized_candidate,
        valid_notar,
    );
    thread::sleep(Duration::from_secs(4));

    let received_after_notar = stats1.broadcasts_received.load(Ordering::Relaxed);
    let notar_callbacks_after = stats1.candidate_notar_parts_received.load(Ordering::Relaxed);

    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(500));

    assert_eq!(
        received_before_notar, 1,
        "requester must receive exactly one candidate callback before notar arrives; got {}",
        received_before_notar
    );
    assert_eq!(
        notar_callbacks_before, 0,
        "notar-only callback should not be fired before notar bytes are available"
    );
    assert_eq!(
        received_after_notar, 1,
        "candidate callback must be deduplicated after notar phase; got {}",
        received_after_notar
    );
    assert_eq!(
        notar_callbacks_after, 1,
        "requester must receive exactly one notar-only callback after notar arrives; got {}",
        notar_callbacks_after
    );
}

/// Test candidate resolver: emulates situation where late-joining receivers
/// request candidates they missed via the candidate resolver mechanism.
///
/// Flow:
/// 1. Create receiver 0 and broadcast a candidate
/// 2. Wait for broadcast to be cached
/// 3. Create receivers 1 and 2 (they missed the broadcast)
/// 4. Receivers 1 and 2 request the candidate via request_candidate()
/// 5. Assert all receivers have received the candidate
#[test]
fn test_receiver_candidate_resolver() {
    // Initialize logging for test
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(3);
    let session_id = UInt256::rand();

    // Create 3 validators
    let keys: Vec<_> = (0..3)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    // Use masterchain shard and default size limits
    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20; // 8 MB
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    // === Step 1: Create receiver 0 and broadcast a candidate ===
    log::info!("Step 1: Creating receiver 0 and broadcasting candidate...");

    let (listener0, stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let panicked_flag0 = Arc::new(AtomicBool::new(false));
    let health_counters0 = Arc::new(crate::receiver::ReceiverHealthCounters::new());
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        panicked_flag0,
        health_counters0,
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_secs(10),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    // Wait for receiver to initialize
    thread::sleep(Duration::from_millis(500));

    // Create and send a block broadcast
    let slot = 5u32;
    let block_data = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
    let collated_data: Vec<u8> = vec![];
    // Simplex accepts only compressed candidates over BOC data.
    let block_boc = crate::tests::candidate_fixture::bytes_boc(&block_data);
    let (block_data, collated_data) =
        crate::tests::candidate_fixture::decoded(&block_boc, &collated_data);
    let root_hash = UInt256::from_slice(&sha256_digest(&block_data));
    let file_hash = UInt256::from_slice(&sha256_digest(&block_data));
    let collated_file_hash = UInt256::from_slice(&sha256_digest(&collated_data));

    // Serialize as validatorSession.candidate
    let candidate_bytes = crate::tests::candidate_fixture::compressed_candidate(
        slot as i32,
        root_hash.clone(),
        &block_boc,
        &collated_data,
    );

    // Create BlockIdExt for hash computation
    let block_id = BlockIdExt {
        shard_id: shard.clone(),
        seq_no: slot,
        root_hash: root_hash.clone(),
        file_hash: file_hash.clone(),
    };

    // Compute candidate ID hash
    let candidate_hash = crate::utils::compute_candidate_id_hash_u32(
        slot,
        Some(&block_id),
        Some(&collated_file_hash),
        None, // no parent
    );

    // Sign the candidate
    let slots_per_leader_window = crate::SessionOptions::default().slots_per_leader_window;
    let leader_idx = ((slot / slots_per_leader_window) % (keys.len() as u32)) as usize;
    let signature =
        crate::utils::sign_candidate_u32(&session_id, slot, &candidate_hash, &keys[leader_idx])
            .expect("Failed to sign candidate");

    let broadcast = CandidateData::Consensus_Block(CandidateDataBlock {
        slot: slot as i32,
        candidate: candidate_bytes.into(),
        parent: CandidateParent::Consensus_CandidateWithoutParents,
        signature: signature.into(),
    });

    // Send the broadcast (will be cached in receiver 0's resolver cache)
    receiver0.send_block_broadcast(slot, candidate_hash.clone(), broadcast);
    // requestCandidate asks for both candidate+notar. Seed notar in receiver 0's
    // resolver cache so late joiners can complete merged CandidateAndCert.
    // Notar bytes are validated against the session validator set before
    // merging, so the cached notar must be a real quorum-signed VoteSignatureSet
    // for the broadcast (slot, candidate_hash).
    let cached_notar = build_valid_notar_bytes(
        &session_id,
        slot,
        &candidate_hash,
        &[(0u32, &keys[0]), (1u32, &keys[1]), (2u32, &keys[2])],
    );
    receiver0.cache_notarization_cert(slot, candidate_hash.clone(), cached_notar);
    log::info!(
        "Receiver 0 broadcast candidate for slot {} with hash {}",
        slot,
        &candidate_hash.to_hex_string()[..8]
    );

    // Wait for broadcast to be processed and cached
    thread::sleep(Duration::from_millis(500));

    // === Step 2: Wait to simulate late joiners ===
    log::info!("Step 2: Waiting 4 seconds to simulate late-joining receivers...");
    thread::sleep(Duration::from_secs(4));

    // === Step 3: Create receivers 1 and 2 (they missed the broadcast) ===
    log::info!("Step 3: Creating receivers 1 and 2 (late joiners)...");

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let panicked_flag1 = Arc::new(AtomicBool::new(false));
    let health_counters1 = Arc::new(crate::receiver::ReceiverHealthCounters::new());
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        panicked_flag1,
        health_counters1,
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_secs(10),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    let (listener2, stats2) = TestReceiverListener::create(2);
    let listener2_arc: Arc<dyn ReceiverListener + Send + Sync> = listener2.clone();
    let panicked_flag2 = Arc::new(AtomicBool::new(false));
    let health_counters2 = Arc::new(crate::receiver::ReceiverHealthCounters::new());
    let receiver2 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[2],
        overlay_manager.clone(),
        Arc::downgrade(&listener2_arc),
        panicked_flag2,
        health_counters2,
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_secs(10),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 2");

    // Wait for receivers to initialize
    thread::sleep(Duration::from_millis(1000));

    // === Step 4: Receivers 1 and 2 request the candidate ===
    log::info!("Step 4: Receivers 1 and 2 requesting candidate via candidate resolver...");

    receiver1.request_candidate(slot, candidate_hash.clone());
    receiver2.request_candidate(slot, candidate_hash.clone());

    // Wait for request/response cycle (includes network + processing time)
    log::info!("Waiting for candidate resolver requests to complete...");
    thread::sleep(Duration::from_secs(10));

    // === Step 5: Assert all receivers have the candidate ===
    log::info!("Step 5: Checking results...");

    let r0_broadcasts = stats0.broadcasts_received.load(Ordering::Relaxed);
    let r1_broadcasts = stats1.broadcasts_received.load(Ordering::Relaxed);
    let r2_broadcasts = stats2.broadcasts_received.load(Ordering::Relaxed);

    log::info!("Receiver 0: broadcasts_received = {}", r0_broadcasts);
    log::info!("Receiver 1: broadcasts_received = {}", r1_broadcasts);
    log::info!("Receiver 2: broadcasts_received = {}", r2_broadcasts);

    // Receiver 0 should NOT receive its own broadcast (it's the sender)
    // Receivers 1 and 2 should each receive the candidate via request_candidate response

    // Stop all receivers
    log::info!("Stopping receivers...");
    receiver0.stop();
    receiver1.stop();
    receiver2.stop();
    thread::sleep(Duration::from_millis(500));

    // Assert receivers 1 and 2 received the candidate
    assert!(
        r1_broadcasts >= 1,
        "Receiver 1 should have received the candidate via resolver, got {}",
        r1_broadcasts
    );
    assert!(
        r2_broadcasts >= 1,
        "Receiver 2 should have received the candidate via resolver, got {}",
        r2_broadcasts
    );

    println!(
        "✓ Candidate resolver test passed: late-joining receivers successfully retrieved missed candidate"
    );
}

/// Test that candidate resolver works with a large candidate payload (~1 MB)
/// that exercises the +1MB RLDP response budget (C++ PR #2195 parity).
///
/// Scenario:
/// 1. Receiver 0 broadcasts a ~1 MB candidate
/// 2. Receiver 1 joins late and requests the candidate via the resolver
/// 3. Assert receiver 1 receives the full large candidate
#[test]
fn test_receiver_candidate_resolver_large_payload() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20; // 8 MB (validation guard)
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    // === Step 1: Create receiver 0 and broadcast a ~1 MB candidate ===
    log::info!("Step 1: Creating receiver 0 and broadcasting large candidate...");

    let (listener0, stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_secs(10),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    thread::sleep(Duration::from_millis(500));

    // Build a ~1 MB block payload
    let slot = 7u32;
    let block_data = vec![0xABu8; 1 << 20]; // 1 MiB of data
    let collated_data: Vec<u8> = vec![];
    // Simplex accepts only compressed candidates over BOC data.
    let block_boc = crate::tests::candidate_fixture::bytes_boc(&block_data);
    let (block_data, collated_data) =
        crate::tests::candidate_fixture::decoded(&block_boc, &collated_data);
    let root_hash = UInt256::from_slice(&sha256_digest(&block_data));
    let file_hash = UInt256::from_slice(&sha256_digest(&block_data));
    let collated_file_hash = UInt256::from_slice(&sha256_digest(&collated_data));

    let candidate_bytes = crate::tests::candidate_fixture::compressed_candidate(
        slot as i32,
        root_hash.clone(),
        &block_boc,
        &collated_data,
    );

    let block_id = BlockIdExt {
        shard_id: shard.clone(),
        seq_no: slot,
        root_hash: root_hash.clone(),
        file_hash: file_hash.clone(),
    };

    let candidate_hash = crate::utils::compute_candidate_id_hash_u32(
        slot,
        Some(&block_id),
        Some(&collated_file_hash),
        None,
    );

    let slots_per_leader_window = crate::SessionOptions::default().slots_per_leader_window;
    let leader_idx = ((slot / slots_per_leader_window) % (keys.len() as u32)) as usize;
    let signature =
        crate::utils::sign_candidate_u32(&session_id, slot, &candidate_hash, &keys[leader_idx])
            .expect("Failed to sign candidate");

    let broadcast = CandidateData::Consensus_Block(CandidateDataBlock {
        slot: slot as i32,
        candidate: candidate_bytes.into(),
        parent: CandidateParent::Consensus_CandidateWithoutParents,
        signature: signature.into(),
    });

    receiver0.send_block_broadcast(slot, candidate_hash.clone(), broadcast);
    // requestCandidate asks for both candidate+notar. Seed notar in receiver 0's
    // resolver cache so late joiners can complete merged CandidateAndCert.
    // Notar bytes are validated against the session validator set before
    // merging, so the cached notar must be a real quorum-signed VoteSignatureSet
    // for the broadcast (slot, candidate_hash).
    let cached_notar = build_valid_notar_bytes(
        &session_id,
        slot,
        &candidate_hash,
        &[(0u32, &keys[0]), (1u32, &keys[1])],
    );
    receiver0.cache_notarization_cert(slot, candidate_hash.clone(), cached_notar);
    thread::sleep(Duration::from_millis(500));

    // === Step 2: Create receiver 1 (late joiner) ===
    log::info!("Step 2: Creating late-joining receiver 1...");
    thread::sleep(Duration::from_secs(4));

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_secs(10),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    thread::sleep(Duration::from_millis(1000));

    // === Step 3: Receiver 1 requests the large candidate ===
    log::info!("Step 3: Receiver 1 requesting large candidate via resolver...");
    receiver1.request_candidate(slot, candidate_hash.clone());

    log::info!("Waiting for large candidate resolver request to complete...");
    thread::sleep(Duration::from_secs(10));

    // === Step 4: Assert receiver 1 received the candidate ===
    let r0_broadcasts = stats0.broadcasts_received.load(Ordering::Relaxed);
    let r1_broadcasts = stats1.broadcasts_received.load(Ordering::Relaxed);
    log::info!("Receiver 0: broadcasts_received = {}", r0_broadcasts);
    log::info!("Receiver 1: broadcasts_received = {}", r1_broadcasts);

    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(500));

    assert!(
        r1_broadcasts >= 1,
        "Receiver 1 should have received the large candidate (~1 MB) via resolver, got {}",
        r1_broadcasts
    );

    println!(
        "✓ Large candidate resolver test passed: ~1 MB candidate successfully retrieved via RLDP path"
    );
}

// ============================================================================
// Certificate send + standstill re-broadcast tests
// ============================================================================

fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if predicate() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timeout waiting for condition");
}

fn make_skip_certificate(slot: u32) -> CertificateBoxed {
    let vote = SkipVote { slot: slot as i32 }.into_boxed();
    let sigs = vec![VoteSignature { who: 0, signature: vec![1, 2, 3].into() }.into_boxed()];
    let sig_set = VoteSignatureSet { votes: sigs.into() }.into_boxed();

    Certificate { vote, signatures: sig_set }.into_boxed()
}

fn make_finalize_certificate(slot: u32) -> CertificateBoxed {
    let id = TlCandidateId { slot: slot as i32, hash: UInt256::rand() }.into_boxed();

    let vote = FinalizeVote { id }.into_boxed();
    let sigs = vec![VoteSignature { who: 0, signature: vec![9, 9, 9].into() }.into_boxed()];
    let sig_set = VoteSignatureSet { votes: sigs.into() }.into_boxed();

    Certificate { vote, signatures: sig_set }.into_boxed()
}

fn certificate_slot(cert: &CertificateBoxed) -> u32 {
    let tl_vote = match cert {
        CertificateBoxed::Consensus_Simplex_Certificate(inner) => &inner.vote,
    };
    let vote = crate::utils::tl_unsigned_to_vote(tl_vote).expect("failed to parse unsigned vote");
    match vote {
        crate::simplex_state::Vote::Notarize(v) => v.slot.value(),
        crate::simplex_state::Vote::Finalize(v) => v.slot.value(),
        crate::simplex_state::Vote::Skip(v) => v.slot.value(),
    }
}

#[test]
fn test_certificate_serialization_matches_boxed_macro() {
    let cert = make_skip_certificate(1);
    let bytes_ton_api = serialize_boxed(&cert).expect("serialize_boxed");
    let bytes_macro = consensus_common::serialize_tl_boxed_object!(&cert);
    assert_eq!(
        bytes_ton_api, bytes_macro,
        "certificate serialization must be identical between rtos_api and serialize_tl_boxed_object!"
    );
}

#[test]
fn test_receiver_send_certificate_and_standstill_rebroadcasts_cached_certificates() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20;
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    // Create receivers with short standstill timeout to simulate retransmission
    let (listener0, _stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    thread::sleep(Duration::from_millis(500));

    // 1) Send a certificate normally
    let cert = make_skip_certificate(1);
    receiver0.send_certificate(cert.clone());

    wait_until(Duration::from_secs(2), || {
        stats1.certificates_received.load(Ordering::Relaxed) >= 1
    });

    // 2) Cache certificates for standstill replay (simulate "retransmission")
    let cert_bytes = serialize_boxed(&cert).expect("serialize cert");
    receiver0.cache_standstill_certificate(
        1,
        crate::receiver::StandstillCertificateType::Skip,
        cert_bytes,
    );

    let last_final = make_finalize_certificate(99);
    let last_final_bytes = serialize_boxed(&last_final).expect("serialize last_final");
    receiver0.cache_last_final_certificate(99, last_final_bytes);

    receiver0.set_standstill_slots(0, 10);
    receiver0.reschedule_standstill();

    wait_until(Duration::from_secs(3), || {
        stats1.certificates_received.load(Ordering::Relaxed) >= 3
    });

    // Stop receivers ASAP to avoid repeated alarm triggers affecting counts
    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(200));

    let received = stats1.received_certificates.lock().unwrap().clone();
    let slots: Vec<u32> = received.iter().map(certificate_slot).collect();

    let slot1_count = slots.iter().filter(|&&s| s == 1).count();
    assert!(
        slot1_count >= 2,
        "expected certificate for slot 1 to be received at least twice (send + standstill replay), got {:?}",
        slots
    );
    assert!(
        slots.iter().any(|&s| s == 99),
        "expected last_final certificate (slot 99) to be replayed on standstill, got {:?}",
        slots
    );
}

#[test]
fn test_receiver_standstill_rebroadcasts_cached_local_votes() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20;
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    // Create receivers with short standstill timeout to simulate retransmission
    let (listener0, _stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    thread::sleep(Duration::from_millis(500));

    // Cache a signed local vote WITHOUT sending it (restart-style)
    let vote = crate::simplex_state::Vote::Skip(crate::simplex_state::SkipVote {
        slot: crate::block::SlotIndex::new(3),
    });
    let tl_vote = crate::utils::sign_vote(&vote, &session_id, &keys[0]).expect("sign_vote failed");
    let signed = match tl_vote {
        TlVoteBoxed::Consensus_Simplex_Vote(inner) => inner,
    };
    receiver0.cache_our_vote_for_standstill(signed);

    receiver0.set_standstill_slots(0, 10);
    receiver0.reschedule_standstill();

    wait_until(Duration::from_secs(3), || stats1.votes_received.load(Ordering::Relaxed) >= 1);

    // Stop receivers ASAP to avoid repeated alarm triggers affecting counts
    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(200));

    assert!(
        stats1.votes_received.load(Ordering::Relaxed) >= 1,
        "expected receiver 1 to receive at least one vote via standstill re-broadcast"
    );
}

#[test]
fn test_receiver_standstill_replay_respects_egress_budget() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let cert = make_skip_certificate(5);
    let cert_bytes = serialize_boxed(&cert).expect("serialize cert");
    let low_egress_budget = (cert_bytes.len() as u32).max(1); // bytes/sec

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20;
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    let (listener0, _stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: low_egress_budget,
            standstill_min_egress_bytes_per_s: low_egress_budget,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: low_egress_budget,
            standstill_min_egress_bytes_per_s: low_egress_budget,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    thread::sleep(Duration::from_millis(500));

    // Cache one cert for standstill replay.
    receiver0.cache_standstill_certificate(
        5,
        crate::receiver::StandstillCertificateType::Skip,
        cert_bytes,
    );
    receiver0.set_standstill_slots(0, 10);
    receiver0.reschedule_standstill();

    // Budget is intentionally low: replay should not burst immediately.
    thread::sleep(Duration::from_millis(500));
    assert_eq!(
        stats1.certificates_received.load(Ordering::Relaxed),
        0,
        "standstill replay should be paced by egress budget, not sent in the first 500ms"
    );

    wait_until(Duration::from_secs(8), || {
        stats1.certificates_received.load(Ordering::Relaxed) >= 1
    });

    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(200));
}

#[test]
fn test_receiver_standstill_builds_each_slot_from_its_state_at_its_turn() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let vote = crate::simplex_state::Vote::Skip(crate::simplex_state::SkipVote {
        slot: crate::block::SlotIndex::new(3),
    });
    let tl_vote = crate::utils::sign_vote(&vote, &session_id, &keys[0]).expect("sign_vote failed");
    let vote_bytes = serialize_boxed(&tl_vote).expect("serialize vote");
    let signed_vote = match tl_vote {
        TlVoteBoxed::Consensus_Simplex_Vote(inner) => inner,
    };

    let cert = make_skip_certificate(3);
    let cert_bytes = serialize_boxed(&cert).expect("serialize cert");
    let low_egress_budget = (vote_bytes.len().max(cert_bytes.len()) as u32).max(1);

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20;
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    let (listener0, stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: low_egress_budget,
            standstill_min_egress_bytes_per_s: low_egress_budget,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: low_egress_budget,
            standstill_min_egress_bytes_per_s: low_egress_budget,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    thread::sleep(Duration::from_millis(500));

    // Slot 1 goes first and takes the low budget; slot 3 holds only our vote.
    receiver0.cache_standstill_certificate(
        1,
        crate::receiver::StandstillCertificateType::Skip,
        serialize_boxed(&make_skip_certificate(1)).expect("serialize cert"),
    );
    receiver0.cache_our_vote_for_standstill(signed_vote);
    receiver0.set_standstill_slots(0, 10);
    receiver0.reschedule_standstill();

    wait_until(Duration::from_secs(2), || stats0.standstill_triggers.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        stats1.certificates_received.load(Ordering::Relaxed),
        0,
        "the low egress budget paces the first message"
    );

    // Before slot 3's turn, a skip certificate for it is obtained. C++ builds a
    // slot's messages when its turn comes, so the vote it covers is not sent.
    receiver0.cache_standstill_certificate(
        3,
        crate::receiver::StandstillCertificateType::Skip,
        cert_bytes,
    );

    wait_until(Duration::from_secs(10), || {
        stats1.certificates_received.load(Ordering::Relaxed) >= 2
    });

    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(200));

    assert_eq!(
        stats1.votes_received.load(Ordering::Relaxed),
        0,
        "a vote covered by a certificate at its slot's turn is not replayed"
    );
}

#[test]
fn test_receiver_standstill_cache_deduplicates_equivalent_local_votes() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20;
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    let (listener0, _stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(600),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(600),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    thread::sleep(Duration::from_millis(500));

    let vote = crate::simplex_state::Vote::Skip(crate::simplex_state::SkipVote {
        slot: crate::block::SlotIndex::new(7),
    });
    let tl_vote = crate::utils::sign_vote(&vote, &session_id, &keys[0]).expect("sign_vote failed");
    let signed = match tl_vote {
        TlVoteBoxed::Consensus_Simplex_Vote(inner) => inner,
    };

    // Cache the same signed vote twice (restart-restored + local overlap).
    receiver0.cache_our_vote_for_standstill(signed.clone());
    receiver0.cache_our_vote_for_standstill(signed);

    receiver0.set_standstill_slots(0, 10);
    receiver0.reschedule_standstill();

    wait_until(Duration::from_secs(2), || stats1.votes_received.load(Ordering::Relaxed) >= 1);
    thread::sleep(Duration::from_millis(150));

    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(200));

    assert_eq!(
        stats1.votes_received.load(Ordering::Relaxed),
        1,
        "equivalent local votes should be replayed once during standstill"
    );
}

#[test]
fn test_receiver_standstill_cache_does_not_overwrite_existing_certificate() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Trace).try_init();

    let overlay_manager = SessionFactory::create_in_process_overlay_manager(2);
    let session_id = UInt256::rand();

    let keys: Vec<_> = (0..2)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();

    let shard = ShardIdent::masterchain();
    let max_candidate_size = 8 << 20;
    let max_candidate_query_answer_size: u64 = max_candidate_size as u64 + (1 << 20);

    let (listener0, _stats0) = TestReceiverListener::create(0);
    let listener0_arc: Arc<dyn ReceiverListener + Send + Sync> = listener0.clone();
    let receiver0 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[0],
        overlay_manager.clone(),
        Arc::downgrade(&listener0_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 0");

    let (listener1, stats1) = TestReceiverListener::create(1);
    let listener1_arc: Arc<dyn ReceiverListener + Send + Sync> = listener1.clone();
    let receiver1 = crate::receiver::ReceiverWrapper::create(
        session_id.clone(),
        &shard,
        &nodes,
        &keys[1],
        overlay_manager.clone(),
        Arc::downgrade(&listener1_arc),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings {
            max_candidate_size,
            max_candidate_query_answer_size,
            standstill_timeout: Duration::from_millis(200),
            standstill_max_egress_bytes_per_s: 50 << 17,
            ..Default::default()
        },
    )
    .expect("Failed to create receiver 1");

    thread::sleep(Duration::from_millis(500));

    let cert1 = make_skip_certificate(1);
    let cert2 = make_skip_certificate(2);

    let bytes1 = serialize_boxed(&cert1).expect("serialize cert1");
    let bytes2 = serialize_boxed(&cert2).expect("serialize cert2");

    // Cache cert1, then attempt to overwrite with cert2 (should be ignored)
    receiver0.cache_standstill_certificate(
        1,
        crate::receiver::StandstillCertificateType::Skip,
        bytes1,
    );
    receiver0.cache_standstill_certificate(
        1,
        crate::receiver::StandstillCertificateType::Skip,
        bytes2,
    );

    receiver0.set_standstill_slots(0, 3);
    receiver0.reschedule_standstill();

    wait_until(Duration::from_secs(3), || {
        stats1.certificates_received.load(Ordering::Relaxed) >= 1
    });

    receiver0.stop();
    receiver1.stop();
    thread::sleep(Duration::from_millis(200));

    let received = stats1.received_certificates.lock().unwrap().clone();
    let slots: Vec<u32> = received.iter().map(certificate_slot).collect();
    assert!(
        slots.iter().all(|&s| s == 1),
        "expected only slot 1 certificate to be replayed (no overwrite), got {:?}",
        slots
    );
}

#[test]
fn pq_live_receiver_verifies_votes_and_serves_candidates() {
    use crate::pq_fixture as f;
    for (protocol, wrong_member, wire_profile) in [
        consensus_common::simplex_protocol::SimplexProtocol::Private,
        consensus_common::simplex_protocol::SimplexProtocol::BlockSync,
    ]
    .into_iter()
    .flat_map(|protocol| [(protocol, false), (protocol, true)])
    .flat_map(|(protocol, wrong_member)| {
        [rtos_api::WireProfile::Legacy, rtos_api::WireProfile::T0]
            .map(|wire_profile| (protocol, wrong_member, wire_profile))
    }) {
        let (nodes, keys) = f::members();
        for (node, key) in nodes.iter().zip(&keys) {
            assert_eq!(&node.adnl_id, key.id());
            assert_ne!(node.identity.id(), key.id());
            assert_ne!(node.identity.pq_key().unwrap().key_id.as_slice(), key.id().data());
        }
        let overlay = consensus_common::ConsensusCommonFactory::create_in_process_overlay_manager_with_profile(2, wire_profile);
        let receiver0 = ReceiverInstance::create_with_profile(
            0,
            f::session(),
            &nodes,
            keys[0].clone(),
            overlay.clone(),
            protocol,
            wire_profile,
        )
        .unwrap();
        let receiver1 = ReceiverInstance::create_with_profile(
            1,
            f::session(),
            &nodes,
            keys[1].clone(),
            overlay,
            protocol,
            wire_profile,
        )
        .unwrap();
        receiver0.receiver.set_ingress_progress_slot(99);
        receiver1.receiver.set_ingress_progress_slot(99);
        thread::sleep(Duration::from_millis(200));
        let TlVoteBoxed::Consensus_Simplex_Vote(vote) = f::vote("skip", "skip", 0, f::CONTEXT);
        receiver0.receiver.send_vote(vote);
        let deadline = Instant::now() + Duration::from_secs(5);
        while receiver1.stats.votes_received.load(Ordering::Relaxed) == 0
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(receiver1.stats.votes_received.load(Ordering::Relaxed), 1);
        assert_eq!(
            *receiver1.stats.received_vote_bytes.lock().unwrap(),
            vec![(0, serialize_boxed(&f::vote("skip", "skip", 0, f::CONTEXT)).unwrap())]
        );
        let empty = rtos_api::ton::consensus::candidatedata::Empty {
            slot: 99,
            parent: TlCandidateId { slot: 98, hash: UInt256::from([5; 32]) }.into_boxed(),
            block: f::block_id("empty"),
            signature: f::bytes(&f::row("empty", "candidate", 1, f::CONTEXT), "signature"),
        }
        .into_boxed();
        let payload = wire_profile.serialize(&empty).unwrap();
        receiver0._listener.set_query_fallback_payloads(
            99,
            f::candidate_hash("empty"),
            payload,
            serialize_boxed(&f::signatures("empty", "notarize", f::CONTEXT)).unwrap(),
        );
        receiver1.receiver.request_candidate(99, f::candidate_hash("empty"));
        let deadline = Instant::now() + Duration::from_secs(5);
        while receiver1.stats.broadcasts_received.load(Ordering::Relaxed) == 0
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(receiver1.stats.broadcasts_received.load(Ordering::Relaxed), 1);
        // A vote this source has not sent yet: a copy of its accepted skip vote
        // is dropped as a duplicate before verification, as in the reference
        // pool, whatever signature it carries.
        let TlVoteBoxed::Consensus_Simplex_Vote(mut invalid) = if wrong_member {
            f::vote("empty", "notarize", 1, f::CONTEXT)
        } else {
            f::vote("empty", "notarize", 0, f::CONTEXT)
        };
        if !wrong_member {
            invalid.signature[0] ^= 1;
        }
        receiver0.receiver.send_vote(invalid);
        wait_until(Duration::from_secs(5), || {
            receiver1.health_counters.rejected_vote_signatures.load(Ordering::Acquire) == 1
        });
        assert_eq!(receiver1.stats.votes_received.load(Ordering::Relaxed), 1);
        receiver0.stop();
        receiver1.stop();
    }
}

/// ML-DSA signatures are randomized: one vote can be validly signed many times.
/// The receiver deduplicates by event (source and unsigned vote), so a
/// re-signed copy of an accepted vote is not delivered again, while a
/// conflicting vote from the same source still is.
#[test]
fn pq_receiver_drops_a_re_signed_copy_of_an_accepted_vote() {
    use rtos_api::ton::consensus::simplex::unsignedvote::NotarizeVote;
    use rtos_block::{Ed25519KeyOption, KeyOption, ValidatorDescr, ZeroizingBytes};
    use rtos_pq_consensus::ConsensusKeyStore;

    let stores: Vec<_> = (0..2).map(|_| ConsensusKeyStore::generate(0).unwrap()).collect();
    let mut nodes = Vec::new();
    let mut keys: Vec<Arc<dyn KeyOption>> = Vec::new();
    for (i, store) in stores.iter().enumerate() {
        let key =
            Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x60 + i as u8; 32]).unwrap();
        let descriptor = ValidatorDescr::with_pq_params(
            UInt256::from([i as u8 + 1; 32]),
            store.consensus_key().clone(),
            i as u64 + 1,
            UInt256::from(*key.id().data()),
        );
        nodes.push(crate::SimplexSessionNode::from_descriptor(&descriptor).unwrap());
        keys.push(key);
    }
    let session = UInt256::from([0x5e; 32]);
    let signed = |unsigned: &rtos_api::ton::consensus::simplex::UnsignedVote| {
        let data = crate::utils::create_data_to_sign(
            &session,
            &crate::utils::serialize_unsigned_vote(unsigned),
        );
        let signature = stores[0].sign_consensus(&data).unwrap().bytes;
        TlVote { vote: unsigned.clone(), signature }
    };
    let skip = SkipVote { slot: 99 }.into_boxed();
    let first = signed(&skip);
    let re_signed = signed(&skip);
    assert_ne!(first.signature, re_signed.signature, "ML-DSA signing is randomized");
    let conflicting = signed(
        &NotarizeVote { id: TlCandidateId { slot: 99, hash: UInt256::from([7; 32]) }.into_boxed() }
            .into_boxed(),
    );

    let profile = rtos_api::WireProfile::Legacy;
    let protocol = consensus_common::simplex_protocol::SimplexProtocol::Private;
    let overlay =
        consensus_common::ConsensusCommonFactory::create_in_process_overlay_manager_with_profile(
            2, profile,
        );
    let receiver0 = ReceiverInstance::create_with_profile(
        0,
        session.clone(),
        &nodes,
        keys[0].clone(),
        overlay.clone(),
        protocol,
        profile,
    )
    .unwrap();
    let receiver1 = ReceiverInstance::create_with_profile(
        1,
        session.clone(),
        &nodes,
        keys[1].clone(),
        overlay,
        protocol,
        profile,
    )
    .unwrap();
    receiver0.receiver.set_ingress_progress_slot(99);
    receiver1.receiver.set_ingress_progress_slot(99);
    thread::sleep(Duration::from_millis(200));
    let received = || receiver1.stats.votes_received.load(Ordering::Relaxed);

    receiver0.receiver.send_vote(first.clone());
    wait_until(Duration::from_secs(5), || received() == 1);
    receiver0.receiver.send_vote(re_signed);
    receiver0.receiver.send_vote(conflicting.clone());
    wait_until(Duration::from_secs(5), || received() >= 2);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(
        *receiver1.stats.received_vote_bytes.lock().unwrap(),
        vec![
            (0, serialize_boxed(&first.into_boxed()).unwrap()),
            (0, serialize_boxed(&conflicting.into_boxed()).unwrap()),
        ],
        "the re-signed copy must be dropped and the conflicting vote delivered"
    );
    assert_eq!(receiver1.health_counters.rejected_vote_signatures.load(Ordering::Acquire), 0);
    receiver0.stop();
    receiver1.stop();
}

#[test]
fn test_receiver_typed_protocol_and_membership_fail_before_overlay_start() {
    use consensus_common::simplex_protocol::SimplexProtocol;
    struct NoOverlayStart(AtomicU32);
    impl consensus_common::ConsensusOverlayManager for NoOverlayStart {
        fn start_overlay(
            &self,
            _: &PrivateKey,
            _: &Arc<adnl::PrivateOverlayShortId>,
            _: &[consensus_common::ConsensusNode],
            _: consensus_common::ConsensusOverlayListenerPtr,
            _: consensus_common::ConsensusOverlayLogReplayListenerPtr,
            _: consensus_common::OverlayTransportType,
            _: Option<consensus_common::BlockSyncOverlayParams>,
        ) -> rtos_block::Result<consensus_common::ConsensusOverlayPtr> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(error!("Unexpected overlay start"))
        }
        fn stop_overlay(
            &self,
            _: &Arc<adnl::PrivateOverlayShortId>,
            _: &consensus_common::ConsensusOverlayPtr,
        ) {
        }
    }
    let overlay = Arc::new(NoOverlayStart(AtomicU32::new(0)));
    let key = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
    let outsider = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
    let node = SessionNode { public_key: key.clone(), adnl_id: key.id().clone(), weight: 1 };
    let (listener, _) = TestReceiverListener::create(0);
    let listener: Arc<dyn ReceiverListener + Send + Sync> = listener;
    let create = |nodes: Vec<SessionNode>, protocol, local: &PrivateKey| {
        crate::receiver::ReceiverWrapper::create(
            UInt256::rand(),
            &ShardIdent::masterchain(),
            &nodes,
            local,
            overlay.clone(),
            Arc::downgrade(&listener),
            Arc::new(AtomicBool::new(false)),
            Arc::new(crate::receiver::ReceiverHealthCounters::new()),
            crate::receiver::ReceiverSettings { protocol, ..Default::default() },
        )
    };
    for protocol in [SimplexProtocol::Private, SimplexProtocol::BlockSync] {
        let error = create(vec![node.clone(), node.clone()], protocol, &key).err().unwrap();
        assert!(error.to_string().contains("Duplicate Simplex"), "{error}");
        let error = create(vec![node.clone()], protocol, &outsider).err().unwrap();
        assert!(error.to_string().contains("Local key not found"), "{error}");
        assert_eq!(overlay.0.load(Ordering::SeqCst), 0);
        let error = crate::receiver::ReceiverWrapper::create(
            UInt256::rand(),
            &ShardIdent::masterchain(),
            &[node.clone()],
            &key,
            overlay.clone(),
            Arc::downgrade(&listener),
            Arc::new(AtomicBool::new(false)),
            Arc::new(crate::receiver::ReceiverHealthCounters::new()),
            crate::receiver::ReceiverSettings {
                protocol,
                wire_profile: rtos_api::WireProfile::T0,
                ..Default::default()
            },
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("wire profile mismatch"), "{error}");
        assert_eq!(overlay.0.load(Ordering::SeqCst), 0);
    }
    let error = create(vec![node], SimplexProtocol::PrivateObserversPlumtree, &key).err().unwrap();
    assert!(error.to_string().contains("2 requires an authenticated runtime"), "{error}");
    assert_eq!(overlay.0.load(Ordering::SeqCst), 0);
    let options = crate::SessionOptions {
        protocol: SimplexProtocol::PrivateObserversPlumtree,
        ..Default::default()
    };
    let error = options.validate().unwrap_err().to_string();
    assert!(error.contains("2 requires an authenticated runtime"), "{error}");
    for protocol in [SimplexProtocol::Private, SimplexProtocol::BlockSync] {
        assert!(crate::SessionOptions { protocol, ..Default::default() }.validate().is_ok());
    }
}

#[test]
fn classical_target_receiver_real_candidate_repair_for_protocols_zero_one() {
    use consensus_common::simplex_protocol::SimplexProtocol;
    for protocol in [SimplexProtocol::Private, SimplexProtocol::BlockSync] {
        let profile = rtos_api::WireProfile::T0;
        let session = UInt256::rand();
        let keys: Vec<PrivateKey> =
            (0..2).map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap()).collect();
        let nodes: Vec<_> = keys
            .iter()
            .map(|key| SessionNode {
                public_key: key.clone(),
                adnl_id: key.id().clone(),
                weight: 1,
            })
            .collect();
        let overlay=consensus_common::ConsensusCommonFactory::create_in_process_overlay_manager_with_profile(2,profile);
        let a = ReceiverInstance::create_with_profile(
            0,
            session.clone(),
            &nodes,
            keys[0].clone(),
            overlay.clone(),
            protocol,
            profile,
        )
        .unwrap();
        let b = ReceiverInstance::create_with_profile(
            1,
            session.clone(),
            &nodes,
            keys[1].clone(),
            overlay,
            protocol,
            profile,
        )
        .unwrap();
        a.receiver.set_ingress_progress_slot(99);
        b.receiver.set_ingress_progress_slot(99);
        let parent_hash = UInt256::from([5; 32]);
        let block = rtos_block::BlockIdExt::with_params(
            ShardIdent::masterchain(),
            42,
            [21; 32].into(),
            [22; 32].into(),
        );
        let hash = crate::utils::compute_candidate_id_hash_empty(
            &block,
            (SlotIndex::new(98), &parent_hash),
        );
        let signature = crate::utils::sign_candidate_u32(&session, 99, &hash, &keys[1]).unwrap();
        let candidate = rtos_api::ton::consensus::candidatedata::Empty {
            slot: 99,
            parent: TlCandidateId { slot: 98, hash: parent_hash }.into_boxed(),
            block,
            signature,
        }
        .into_boxed();
        let wire = profile.serialize(&candidate).unwrap();
        assert_eq!(&wire[..4], &0x0740558cu32.to_le_bytes());
        b._listener.set_query_fallback_payloads(
            99,
            hash.clone(),
            wire.clone(),
            build_valid_notar_bytes(&session, 99, &hash, &[(0, &keys[0]), (1, &keys[1])]),
        );
        a.receiver.request_candidate(99, hash);
        wait_until(Duration::from_secs(5), || {
            a.stats.broadcasts_received.load(Ordering::Acquire) == 1
        });
        assert_eq!(
            profile.serialize(&a.stats.received_candidates.lock().unwrap()[0]).unwrap(),
            wire
        );
        a.stop();
        b.stop();
    }
}

#[path = "test_authenticated_receiver.rs"]
pub(crate) mod authenticated_receiver;

#[test]
fn test_receiver_certificate_ingress_boundary_reopens_after_progress() {
    // Owned in-process overlay, not a packet-source authentication assertion.
    let overlay = SessionFactory::create_in_process_overlay_manager(2);
    let session = UInt256::rand();
    let keys: Vec<_> =
        (0..2).map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap()).collect();
    let nodes: Vec<_> = keys
        .iter()
        .map(|key| SessionNode { public_key: key.clone(), adnl_id: key.id().clone(), weight: 1 })
        .collect();
    let create = |index: usize| {
        let (listener, stats) = TestReceiverListener::create(index as u32);
        let erased: Arc<dyn ReceiverListener + Send + Sync> = listener.clone();
        let receiver = crate::receiver::ReceiverWrapper::create(
            session.clone(),
            &ShardIdent::masterchain(),
            &nodes,
            &keys[index],
            overlay.clone(),
            Arc::downgrade(&erased),
            Arc::new(AtomicBool::new(false)),
            Arc::new(crate::receiver::ReceiverHealthCounters::new()),
            crate::receiver::ReceiverSettings {
                slots_per_leader_window: 4,
                max_leader_window_desync: 2,
                ..Default::default()
            },
        )
        .unwrap();
        (receiver, listener, stats)
    };
    let (sender, _sender_listener, _) = create(0);
    let (receiver, _receiver_listener, stats) = create(1);
    sender.send_certificate(make_skip_certificate(12));
    sender.send_certificate(make_skip_certificate(11));
    wait_until(Duration::from_secs(3), || stats.certificates_received.load(Ordering::Acquire) >= 1);
    assert_eq!(
        stats
            .received_certificates
            .lock()
            .unwrap()
            .iter()
            .map(certificate_slot)
            .collect::<Vec<_>>(),
        vec![11],
        "receiver must filter the exclusive boundary before the main-thread callback"
    );
    receiver.set_ingress_progress_slot(4);
    sender.send_certificate(make_skip_certificate(12));
    wait_until(Duration::from_secs(3), || stats.certificates_received.load(Ordering::Acquire) >= 2);
    assert_eq!(
        stats
            .received_certificates
            .lock()
            .unwrap()
            .iter()
            .map(certificate_slot)
            .collect::<Vec<_>>(),
        vec![11, 12]
    );
    sender.stop();
    receiver.stop();
}

#[test]
fn test_receiver_restored_complete_cache_delivers_historical_candidate() {
    restored_cache_delivery_case("complete");
}

#[test]
fn test_receiver_restored_partial_cache_delivers_historical_candidate() {
    restored_cache_delivery_case("body_only");
    restored_cache_delivery_case("notar_only");
}

#[test]
fn test_receiver_restored_invalid_cache_repairs_before_delivery() {
    restored_cache_delivery_case("wrong_identity");
    restored_cache_delivery_case("bad_notar");
}

#[test]
fn test_receiver_cold_local_lookup_precedes_peer_selection() {
    restored_cache_delivery_case("local_fallback");
}

#[test]
fn test_receiver_invalid_local_lookup_uses_verified_peer_repair() {
    restored_cache_delivery_case("local_bad_notar");
    restored_cache_delivery_case("local_wrong_identity");
}

#[test]
fn test_receiver_cancelled_local_lookup_cannot_fulfill_recreated_request() {
    restored_cache_delivery_case("local_cancel");
}

#[test]
fn test_receiver_local_lookup_timeout_reaches_peer_and_ignores_late_reply() {
    restored_cache_delivery_case("local_timeout");
}

fn restored_cache_delivery_case(mode: &str) {
    use consensus_common::simplex_protocol::SimplexProtocol;
    for protocol in [SimplexProtocol::Private, SimplexProtocol::BlockSync] {
        let profile = rtos_api::WireProfile::T0;
        let session = UInt256::rand();
        let keys: Vec<PrivateKey> =
            (0..2).map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap()).collect();
        let nodes: Vec<_> = keys
            .iter()
            .map(|key| SessionNode {
                public_key: key.clone(),
                adnl_id: key.id().clone(),
                weight: 1,
            })
            .collect();
        // No peer receiver exists: satisfying this request must use restored local bytes.
        let overlay = consensus_common::ConsensusCommonFactory::create_in_process_overlay_manager_with_profile(2, profile);
        let receiver = ReceiverInstance::create_with_profile(
            0,
            session.clone(),
            &nodes,
            keys[0].clone(),
            overlay.clone(),
            protocol,
            profile,
        )
        .unwrap();
        receiver.receiver.set_ingress_progress_slot(200);
        let slot = 99;
        // Simplex accepts only compressed candidates over BOC data.
        let body_boc = crate::tests::candidate_fixture::bytes_boc(&[7u8; 1024]);
        let collated_boc = crate::tests::candidate_fixture::bytes_boc(&[9u8; 128]);
        let (body, collated) = crate::tests::candidate_fixture::decoded(&body_boc, &collated_boc);
        let root_hash = UInt256::from_slice(&sha256_digest(&body));
        let file_hash = UInt256::from_slice(&sha256_digest(&body));
        let collated_hash = UInt256::from_slice(&sha256_digest(&collated));
        let block =
            BlockIdExt::with_params(ShardIdent::masterchain(), slot, root_hash.clone(), file_hash);
        let hash = crate::utils::compute_candidate_id_hash_u32(
            slot,
            Some(&block),
            Some(&collated_hash),
            None,
        );
        let leader =
            (slot / crate::SessionOptions::default().slots_per_leader_window) as usize % keys.len();
        let inner = crate::tests::candidate_fixture::compressed_candidate(
            slot as i32,
            root_hash,
            &body_boc,
            &collated_boc,
        );
        let candidate = CandidateDataBlock {
            slot: slot as i32,
            candidate: inner.into(),
            parent: CandidateParent::Consensus_CandidateWithoutParents,
            signature: crate::utils::sign_candidate_u32(&session, slot, &hash, &keys[leader])
                .unwrap()
                .into(),
        }
        .into_boxed();
        let wire = profile.serialize(&candidate).unwrap();
        let notar = build_valid_notar_bytes(&session, slot, &hash, &[(0, &keys[0]), (1, &keys[1])]);
        let peer = if mode != "complete" && mode != "local_fallback" && mode != "local_cancel" {
            let peer = ReceiverInstance::create_with_profile(
                1,
                session.clone(),
                &nodes,
                keys[1].clone(),
                overlay,
                protocol,
                profile,
            )
            .unwrap();
            peer._listener.set_query_fallback_payloads(
                slot,
                hash.clone(),
                wire.clone(),
                notar.clone(),
            );
            Some(peer)
        } else {
            None
        };
        if mode.starts_with("local_") {
            let mut local_body = wire.clone();
            if mode == "local_wrong_identity" {
                let mut wrong = candidate.clone();
                if let CandidateData::Consensus_Block(block) = &mut wrong {
                    block.slot -= 1;
                }
                local_body = profile.serialize(&wrong).unwrap();
            }
            let local_notar = if mode == "local_bad_notar" { vec![0; 12] } else { notar.clone() };
            receiver._listener.set_query_fallback_payloads(
                slot,
                hash.clone(),
                local_body,
                local_notar,
            );
        }
        if mode != "notar_only" && !mode.starts_with("local_") {
            let bytes = if mode == "wrong_identity" {
                let mut wrong = candidate.clone();
                if let CandidateData::Consensus_Block(block) = &mut wrong {
                    block.slot -= 1;
                }
                profile.serialize(&wrong).unwrap()
            } else {
                wire.clone()
            };
            receiver.receiver.cache_candidate_bytes(slot, hash.clone(), bytes);
        }
        if mode != "body_only" && !mode.starts_with("local_") {
            receiver.receiver.cache_notarization_cert(
                slot,
                hash.clone(),
                if mode == "bad_notar" { vec![0; 12] } else { notar.clone() },
            );
        }
        let local_reply = || {
            let response =
                TlCandidateAndCert { candidate: wire.clone().into(), notar: notar.clone().into() }
                    .into_boxed();
            consensus_common::ConsensusCommonFactory::create_block_payload(
                profile.serialize(&response).unwrap(),
            )
        };
        if mode == "local_cancel" || mode == "local_timeout" {
            receiver._listener.hold_local_fallback.store(true, Ordering::Release);
        }
        if mode == "local_cancel" {
            for expected in [1, 2] {
                receiver.receiver.request_candidate(slot, hash.clone());
                let until = std::time::Instant::now() + Duration::from_secs(3);
                while receiver._listener.held_local_fallbacks.lock().unwrap().len() < expected
                    && std::time::Instant::now() < until
                {
                    thread::sleep(Duration::from_millis(10));
                }
                assert_eq!(receiver._listener.held_local_fallbacks.lock().unwrap().len(), expected);
                if expected == 1 {
                    receiver.receiver.cancel_candidate_requests_for_slot(slot);
                }
            }
            let mut held =
                std::mem::take(&mut *receiver._listener.held_local_fallbacks.lock().unwrap());
            held.remove(0)(Ok(local_reply()));
            thread::sleep(Duration::from_millis(150));
            assert_eq!(
                receiver.stats.broadcasts_received.load(Ordering::Acquire),
                0,
                "cancelled lookup cannot fulfill the new request for the same id"
            );
            receiver._listener.hold_local_fallback.store(false, Ordering::Release);
            held.remove(0)(Ok(local_reply()));
        } else {
            receiver.receiver.request_candidate(slot, hash.clone());
        }
        let deadline = std::time::Instant::now()
            + Duration::from_secs(if mode == "local_timeout" { 8 } else { 5 });
        while receiver.stats.broadcasts_received.load(Ordering::Acquire) == 0
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        if mode == "local_timeout" {
            assert_eq!(
                receiver.stats.broadcasts_received.load(Ordering::Acquire),
                1,
                "a lost local completion must fall back to the live peer"
            );
            let held =
                std::mem::take(&mut *receiver._listener.held_local_fallbacks.lock().unwrap());
            assert_eq!(held.len(), 1);
            held.into_iter().next().unwrap()(Ok(local_reply()));
            thread::sleep(Duration::from_millis(150));
            assert_eq!(
                receiver.stats.broadcasts_received.load(Ordering::Acquire),
                1,
                "late local completion cannot duplicate the peer fulfillment"
            );
        }
        // Explicit subsequent requests must also be fulfilled, rather than suppressed by cache presence.
        if receiver.stats.broadcasts_received.load(Ordering::Acquire) == 1 {
            receiver.receiver.request_candidate(slot, hash);
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while receiver.stats.broadcasts_received.load(Ordering::Acquire) < 2
                && std::time::Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(10));
            }
        }
        receiver.stop();
        if let Some(peer) = peer {
            peer.stop();
        }
        assert_eq!(
            receiver.stats.broadcasts_received.load(Ordering::Acquire),
            2,
            "restored cache must fulfill each explicit request: {mode}"
        );
        let candidates = receiver.stats.received_candidates.lock().unwrap();
        assert!(candidates.iter().all(|candidate| profile.serialize(candidate).unwrap() == wire));
        assert_eq!(
            *receiver.stats.received_candidate_notars.lock().unwrap(),
            vec![Some(notar.clone()), Some(notar)]
        );
    }
}

/*
    Certificate fan-out and standstill egress (C++ pool.cpp / private-overlay.cpp)
*/

fn gossip_key(byte: u8) -> Arc<rtos_block::KeyId> {
    rtos_block::KeyId::from_data([byte; 32])
}

#[test]
fn test_select_gossip_targets_samples_others_without_replacement() {
    use rand::SeedableRng;
    let members: Vec<_> = (1..=6u8).map(gossip_key).collect();
    let local = gossip_key(3);
    let mut rng = rand::rngs::StdRng::seed_from_u64(7);
    for count in 0..=8usize {
        for _ in 0..50 {
            let targets =
                crate::receiver::select_gossip_targets(members.iter(), &local, count, &mut rng);
            assert_eq!(targets.len(), count.min(5), "count={count}");
            assert!(!targets.contains(&local), "never this node");
            let unique: std::collections::HashSet<_> = targets.iter().collect();
            assert_eq!(unique.len(), targets.len(), "no peer twice");
            assert!(targets.iter().all(|t| members.contains(t)));
        }
    }
    // Every other member, observers included, can be chosen.
    let mut seen = std::collections::HashSet::new();
    for _ in 0..500 {
        seen.extend(crate::receiver::select_gossip_targets(members.iter(), &local, 1, &mut rng));
    }
    assert_eq!(seen.len(), 5);
    // A seeded generator gives a reproducible choice.
    let pick = |seed| {
        let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
        crate::receiver::select_gossip_targets(members.iter(), &local, 2, &mut rng)
    };
    assert_eq!(pick(11), pick(11));
}

#[test]
fn test_standstill_egress_rate_is_max_of_floor_and_shard_share() {
    use crate::receiver::StandstillEgress;
    assert_eq!(StandstillEgress::rate(1 << 17, 50 << 17, 0), (50 << 17) as f64);
    assert_eq!(StandstillEgress::rate(1 << 17, 50 << 17, 2), (50 << 17) as f64 / 4.0);
    assert_eq!(StandstillEgress::rate(1 << 17, 50 << 17, 8), (1 << 17) as f64, "floor dominates");
    assert_eq!(StandstillEgress::rate(1000, 0, 0), 1000.0, "max 0 is not unshaped");
    assert_eq!(StandstillEgress::rate(0, 0, 0), 0.0);
}

#[test]
fn test_standstill_egress_budget_with_controlled_clock() {
    use crate::receiver::StandstillEgress;
    let t0 = Instant::now();
    let ms = Duration::from_millis;
    // 1000 B/s; a fresh resolution starts with 10 ms of history and no quota.
    let mut egress = StandstillEgress::new(1000.0, t0);
    // A 10-byte message fits the initial 10 ms allowance.
    assert_eq!(egress.try_send(10.0, t0), Ok(()));
    // The next one has to wait for its share: 10 more bytes = 10 ms.
    assert_eq!(egress.try_send(10.0, t0), Err(Some(t0 + ms(10))));
    // Oversleeping refills by the time actually elapsed, capped at one second.
    assert_eq!(egress.try_send(10.0, t0 + ms(5000)), Ok(()));
    assert!((egress.quota() - 990.0).abs() < 1e-6, "capped at 1000, minus 10");

    // A message larger than one second of budget is paced, not starved: it goes
    // when its wait has passed and leaves the quota in debt.
    let mut egress = StandstillEgress::new(1000.0, t0);
    let wait = egress.try_send(2500.0, t0).unwrap_err().unwrap();
    assert_eq!(wait, t0 + ms(2490));
    assert_eq!(egress.try_send(2500.0, wait), Ok(()));
    assert!((egress.quota() - (1000.0 - 2500.0)).abs() < 1e-6, "negative debt retained");
    // A second oversized message waits for the debt and itself.
    let second = egress.try_send(2500.0, wait).unwrap_err().unwrap();
    assert_eq!(second, wait + ms(4000));
    assert_eq!(egress.try_send(2500.0, second + ms(1)), Ok(()));

    // A zero budget never sends and never asks to be woken.
    let mut egress = StandstillEgress::new(0.0, t0);
    assert_eq!(egress.try_send(1.0, t0 + ms(100_000)), Err(None));
}

#[test]
fn test_standstill_replay_orders_slots_and_stops_at_new_final_certificate() {
    use crate::receiver::{StandstillReplay, StandstillStep};
    let t0 = Instant::now();
    let slot_messages = |slot: u32| -> Vec<(String, f64)> {
        vec![(format!("cert{slot}"), 1.0), (format!("vote{slot}"), 1.0)]
    };
    let mut replay = StandstillReplay::new(Some((9, "final9".to_string(), 1.0)), 10, 1e9, t0);
    let mut sent = Vec::new();
    // Last final certificate first, then slot 10 certificates before votes.
    for _ in 0..3 {
        match replay.step(t0, Some(9), 10, 13, slot_messages) {
            StandstillStep::Send(message) => sent.push(message),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(sent, ["final9", "cert10", "vote10"]);
    // A newer final certificate arrives mid-slot: the messages already built
    // for this slot still go, the next slot is not started.
    let mut replay = StandstillReplay::new(None, 10, 1e9, t0);
    assert_eq!(replay.step(t0, None, 10, 13, slot_messages), StandstillStep::Send("cert10".into()));
    assert_eq!(
        replay.step(t0, Some(11), 10, 13, slot_messages),
        StandstillStep::Send("vote10".into())
    );
    assert_eq!(replay.step(t0, Some(11), 10, 13, slot_messages), StandstillStep::Done);
    // The range is read at every slot: a range that grows is walked further.
    let mut replay = StandstillReplay::new(None, 10, 1e9, t0);
    let mut count = 0;
    while let StandstillStep::Send(_) = replay.step(t0, None, 10, 11 + count / 2, slot_messages) {
        count += 1;
        if count > 10 {
            break;
        }
    }
    assert!(count > 2, "slots added while the resolution runs are replayed");
    // Budget exhaustion yields a deadline, a zero budget blocks without one.
    let mut replay = StandstillReplay::new(None, 10, 100.0, t0);
    assert!(matches!(
        replay.step(t0, None, 10, 13, |_| vec![("big".to_string(), 50.0)]),
        StandstillStep::WaitUntil(_)
    ));
    let mut replay = StandstillReplay::new(None, 10, 0.0, t0);
    assert_eq!(replay.step(t0, None, 10, 13, slot_messages), StandstillStep::Blocked);
}

/// Start `count` in-process receivers sharing one overlay; receiver 0 uses
/// `neighbors` for its certificate fan-out.
fn start_fanout_receivers(
    count: usize,
    neighbors: u32,
) -> (
    Vec<crate::receiver::ReceiverPtr>,
    Vec<Arc<ReceiverStats>>,
    Vec<Arc<dyn ReceiverListener + Send + Sync>>,
) {
    let overlay_manager = SessionFactory::create_in_process_overlay_manager(count);
    let session_id = UInt256::rand();
    let keys: Vec<_> = (0..count)
        .map(|_| Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate key"))
        .collect();
    let nodes: Vec<SessionNode> = keys
        .iter()
        .map(|k| SessionNode { public_key: k.clone(), adnl_id: k.id().clone(), weight: 1 })
        .collect();
    let shard = ShardIdent::masterchain();
    let mut receivers = Vec::new();
    let mut stats = Vec::new();
    let mut listeners = Vec::new();
    for (index, key) in keys.iter().enumerate() {
        let (listener, listener_stats) = TestReceiverListener::create(index as u32);
        let listener_arc: Arc<dyn ReceiverListener + Send + Sync> = listener.clone();
        let receiver = crate::receiver::ReceiverWrapper::create(
            session_id.clone(),
            &shard,
            &nodes,
            key,
            overlay_manager.clone(),
            Arc::downgrade(&listener_arc),
            Arc::new(AtomicBool::new(false)),
            Arc::new(crate::receiver::ReceiverHealthCounters::new()),
            crate::receiver::ReceiverSettings {
                standstill_timeout: Duration::from_millis(300),
                certificate_gossip_neighbors: if index == 0 { neighbors } else { 20 },
                ..Default::default()
            },
        )
        .expect("Failed to create receiver");
        receivers.push(receiver);
        stats.push(listener_stats);
        listeners.push(listener_arc);
    }
    thread::sleep(Duration::from_millis(500));
    (receivers, stats, listeners)
}

fn certificates_received_by_peers(stats: &[Arc<ReceiverStats>]) -> Vec<u32> {
    stats[1..].iter().map(|s| s.certificates_received.load(Ordering::Relaxed)).collect()
}

#[test]
fn test_receiver_certificate_fanout_reaches_exactly_the_configured_neighbors() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Info).try_init();
    for (neighbors, expected) in [(2u32, 2u32), (20, 4), (0, 0)] {
        let (receivers, stats, _listeners) = start_fanout_receivers(5, neighbors);
        // The test listeners record and never relay, so every delivery is one
        // of receiver 0's own sends.
        receivers[0].send_certificate(make_skip_certificate(1));
        if expected > 0 {
            wait_until(Duration::from_secs(3), || {
                certificates_received_by_peers(&stats).iter().sum::<u32>() >= expected
            });
        }
        thread::sleep(Duration::from_millis(500));
        let per_peer = certificates_received_by_peers(&stats);
        for receiver in &receivers {
            receiver.stop();
        }
        assert_eq!(per_peer.iter().sum::<u32>(), expected, "neighbors={neighbors}: {per_peer:?}");
        assert!(per_peer.iter().all(|&n| n <= 1), "no peer receives it twice: {per_peer:?}");
    }
}

#[test]
fn test_receiver_standstill_replays_certificates_to_every_validator() {
    let _ = env_logger::Builder::new().filter_level(log::LevelFilter::Info).try_init();
    // Fan-out of one for fresh certificates; standstill replay is not gossip.
    let (receivers, stats, _listeners) = start_fanout_receivers(5, 1);
    let cert = make_skip_certificate(2);
    receivers[0].cache_standstill_certificate(
        2,
        crate::receiver::StandstillCertificateType::Skip,
        serialize_boxed(&cert).expect("serialize cert"),
    );
    receivers[0].set_standstill_slots(0, 10);
    receivers[0].reschedule_standstill();
    wait_until(Duration::from_secs(5), || {
        certificates_received_by_peers(&stats).iter().all(|&n| n >= 1)
    });
    for receiver in &receivers {
        receiver.stop();
    }
}
