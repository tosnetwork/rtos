/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Collation-only test for Simplex consensus
//!
//! Tests that a single-node session correctly triggers the collation callback.
//! This is the simplest possible consensus test - one node, one collation.

// These suites run post-quantum custody sessions, whose validator namespaces
// are provisioned through the integration-test-support feature:
//   cargo test -p simplex --features integration-test-support
#![cfg(feature = "integration-test-support")]

use colored::Colorize;
use rand::Rng;
use rtos_block::{
    sha256_digest, BlockIdExt, BlockSignaturesVariant, BocFlags, BocWriter, BuilderData,
    Ed25519KeyOption, ShardIdent, UInt256, ZeroizingBytes,
};
use simplex::*;
use std::{
    fs::{self, File},
    io::{LineWriter, Write},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

include!("../../../common/src/info.rs");

mod pq_support;

fn session_start_args(
    shard: &ShardIdent,
    initial_block_seqno: u32,
) -> (Vec<BlockIdExt>, BlockIdExt) {
    // The masterchain start anchor is the pinned zerostate; a masterchain
    // session starting at seqno 1 builds on that zerostate itself.
    let prev = if shard.is_masterchain() && initial_block_seqno <= 1 {
        pq_support::zerostate()
    } else {
        BlockIdExt::with_params(
            shard.clone(),
            initial_block_seqno.saturating_sub(1),
            UInt256::default(),
            UInt256::default(),
        )
    };
    (vec![prev], pq_support::zerostate())
}

/*
    Test constants
*/

/// Maximum time to wait for collation callback
const COLLATION_TIMEOUT: Duration = Duration::from_secs(25);

/// Test name for logging
const TEST_NAME: &str = "simplex_collation_only";

/*
    Test listener implementation
*/

/// Simple listener that tracks collation callbacks
struct CollationTestListener {
    /// Set to true when on_generate_slot is called
    collation_requested: Arc<AtomicBool>,
    /// Collation count
    collation_count: Arc<AtomicU32>,
    /// Set to true when the self-collated block reaches validation
    candidate_validated: Arc<AtomicBool>,
    /// Validation callback count
    candidate_count: Arc<AtomicU32>,
    /// Public key for generating candidates
    public_key: PublicKey,
    /// Next expected seqno for collation — updated on finalization
    next_expected_collation_seqno: Arc<AtomicU32>,
    /// Maximum finalized seqno observed (monotonically advances via fetch_max)
    max_finalized_seqno: Arc<AtomicU32>,
}

impl SessionListener for CollationTestListener {
    fn on_candidate(
        &self,
        source_info: simplex::BlockSourceInfo,
        root_hash: BlockHash,
        _data: BlockPayloadPtr,
        _collated_data: BlockPayloadPtr,
        callback: ValidatorBlockCandidateDecisionCallback,
    ) {
        log::info!(
            "CollationTestListener::on_candidate: slot={}, hash={:?}",
            source_info.priority.round,
            root_hash
        );
        self.candidate_validated.store(true, Ordering::Release);
        self.candidate_count.fetch_add(1, Ordering::Relaxed);
        // Accept the candidate
        callback(Ok(SystemTime::now()));
    }

    fn on_generate_slot(
        &self,
        source_info: simplex::BlockSourceInfo,
        request: simplex::AsyncCollationRequestPtr,
        parent: consensus_common::CollationParentHint,
        callback: ValidatorBlockCandidateCallback,
    ) {
        let slot = source_info.priority.round;
        let request_id = request.get_request_id();

        log::info!(
            "CollationTestListener::on_generate_slot: COLLATION REQUESTED for slot {} (request_id={})",
            slot,
            request_id
        );

        // Mark collation as requested
        self.collation_requested.store(true, Ordering::Release);
        self.collation_count.fetch_add(1, Ordering::Relaxed);

        let seqno = match &parent {
            consensus_common::CollationParentHint::Implicit => {
                panic!("Simplex collation test must not receive implicit parent hints")
            }
            consensus_common::CollationParentHint::Explicit(parent_ids) => {
                parent_ids.iter().map(|id| id.seq_no).max().unwrap_or(0) + 1
            }
        };

        // Generate dummy candidate with proper hashes
        // The collator must provide file_hash = sha256(data) and collated_file_hash = sha256(collated_data)
        // to match what the receiver will compute from the data.
        // Block data MUST be valid BOC — compress_candidate_data requires it.
        let block_data = {
            let mut b = BuilderData::new();
            b.append_raw(&[1u8, 2, 3, 4], 32).unwrap();
            let cell = b.into_cell().unwrap();
            let mut buf = Vec::new();
            BocWriter::with_flags([cell], BocFlags::all()).unwrap().write(&mut buf).unwrap();
            buf
        };
        let collated_data_bytes: Vec<u8> = vec![];

        // Compute hashes that match what receiver will compute
        let file_hash = UInt256::from_slice(&sha256_digest(&block_data));
        let collated_file_hash = UInt256::from_slice(&sha256_digest(&collated_data_bytes));

        // Durable source finality checks that the block id names its body: the
        // root hash is the body's root cell hash and the file hash its digest.
        let root_hash = rtos_block::read_single_root_boc(&block_data).unwrap().repr_hash().clone();

        log::debug!("on_generate_slot: slot={}, seqno={}", slot, seqno);

        let candidate = ValidatorBlockCandidate {
            public_key: self.public_key.clone(),
            id: BlockIdExt::with_params(
                ShardIdent::masterchain(),
                seqno, // Use tracked seqno
                root_hash,
                file_hash,
            ),
            collated_file_hash,
            data: consensus_common::ConsensusCommonFactory::create_block_payload(block_data),
            collated_data: consensus_common::ConsensusCommonFactory::create_block_payload(
                collated_data_bytes,
            ),
        };

        callback(Ok(Arc::new(candidate)));
    }

    fn on_block_committed(
        &self,
        _source_info: simplex::BlockSourceInfo,
        _root_hash: BlockHash,
        _file_hash: BlockHash,
        _data: BlockPayloadPtr,
        _signatures: BlockSignaturesVariant,
        _approve_signatures: Vec<(PublicKeyHash, BlockPayloadPtr)>,
        _stats: consensus_common::SessionStats,
    ) {
        panic!(
            "on_block_committed must not be called for Simplex sessions (finalized-driven only)"
        );
    }

    fn on_block_finalized(
        &self,
        block_id: BlockIdExt,
        source_info: simplex::BlockSourceInfo,
        _root_hash: BlockHash,
        _file_hash: BlockHash,
        _data: BlockPayloadPtr,
        _signatures: consensus_common::SessionFinality,
        _approve_signatures: Vec<(PublicKeyHash, BlockPayloadPtr)>,
    ) {
        let slot = source_info.priority.round;
        let seqno = block_id.seq_no;

        self.max_finalized_seqno.fetch_max(seqno + 1, Ordering::SeqCst);
        self.next_expected_collation_seqno.fetch_max(seqno + 1, Ordering::SeqCst);

        log::info!(
            "CollationTestListener::on_block_finalized: slot={}, seqno={}, block_id={}",
            slot,
            seqno,
            block_id,
        );
    }

    fn on_block_skipped(&self, _round: u32) {
        unreachable!("on_block_skipped should not be called in Simplex");
    }

    fn get_approved_candidate(
        &self,
        _source: PublicKey,
        root_hash: BlockHash,
        _file_hash: BlockHash,
        _collated_data_hash: BlockHash,
        _callback: ValidatorBlockCandidateCallback,
    ) {
        panic!(
            "unexpected legacy get_approved_candidate request in simplex collation test \
             (root_hash={}); active simplex flow must not use this callback",
            root_hash.to_hex_string()
        );
    }
}

/*
    Test runner
*/

fn run_collation_test() {
    const DB_PATH: &str = "../../target/test";

    // Initialize logger
    if !is_test_logging_enabled() {
        return;
    }

    let datetime: chrono::DateTime<chrono::offset::Utc> = SystemTime::now().into();
    let out_log_file_name =
        format!("debug-simplex-collation-test-{}.log", datetime.format("%Y-%m-%d-%H.%M.%S"));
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
                _ => writeln!(
                    buf,
                    "{} [{: <5}] - {:?} - {: <45}| {}",
                    chrono::Local::now().format("%Y-%m-%dT%H:%M:%S.%f"),
                    level,
                    thread_id,
                    source,
                    message
                ),
            }
        })
        .filter_level(log::LevelFilter::Debug)
        .try_init()
        .unwrap_or_else(|_| {
            // Logger already initialized
        });

    log::info!("=== STARTING COLLATION TEST ===");

    // Create single node
    let private_key =
        Ed25519KeyOption::<ZeroizingBytes>::generate().expect("Failed to generate private key");
    let adnl_id = private_key.id();
    let public_key = private_key.clone();

    let _ = adnl_id;
    // The node is a post-quantum committee member with a custodied consensus
    // key; its transport key stays the one generated above.
    let committee = pq_support::PqCommittee::new(
        TEST_NAME,
        vec![private_key.clone()],
        ShardIdent::masterchain(),
        1,
    );

    // Create overlay manager with 1 thread
    let overlay_manager = pq_support::authenticated(pq_support::in_process_overlay_manager(1));

    // Generate session ID
    let rand_name: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(7)
        .map(char::from)
        .collect();
    let db_path = format!("{}/{}_{}", DB_PATH, TEST_NAME, rand_name);

    // Session options - fast timing for quick test
    let session_opts = committee.options(&SessionOptions {
        proto_version: 0,
        target_rate: Duration::from_millis(500),
        first_block_timeout: Duration::from_millis(1000),
        slots_per_leader_window: 1,
        ..Default::default()
    });

    // Create listener with tracking
    let collation_requested = Arc::new(AtomicBool::new(false));
    let collation_count = Arc::new(AtomicU32::new(0));
    let candidate_validated = Arc::new(AtomicBool::new(false));
    let candidate_count = Arc::new(AtomicU32::new(0));

    let initial_block_seqno = 1; // First block will have seqno=1 (seqno 0 is zerostate)
    let listener = Arc::new(CollationTestListener {
        collation_requested: collation_requested.clone(),
        collation_count: collation_count.clone(),
        candidate_validated: candidate_validated.clone(),
        candidate_count: candidate_count.clone(),
        public_key,
        next_expected_collation_seqno: Arc::new(AtomicU32::new(initial_block_seqno)),
        max_finalized_seqno: Arc::new(AtomicU32::new(initial_block_seqno)),
    });

    let session_listener: Arc<dyn SessionListener + Send + Sync> = listener.clone();

    // Create session
    let shard = ShardIdent::masterchain();

    log::info!("Creating session with 1 node (self is leader for all slots)");

    let initial_block_seqno = 1; // First block seqno=1 (seqno 0 is zerostate)
    let session = committee
        .create_session(
            0,
            &session_opts,
            db_path,
            overlay_manager,
            Arc::downgrade(&session_listener),
        )
        .expect("Failed to create session");
    let (prev_blocks, min_masterchain_block_id) = session_start_args(&shard, initial_block_seqno);
    session.start(prev_blocks, min_masterchain_block_id);

    log::info!("Session created, waiting for collation callback...");

    // Wait for collation and self-validation callbacks
    let test_start = Instant::now();
    let mut collation_triggered = false;
    let mut validation_triggered = false;

    while test_start.elapsed() < COLLATION_TIMEOUT {
        if collation_requested.load(Ordering::Acquire) {
            collation_triggered = true;
        }
        if candidate_validated.load(Ordering::Acquire) {
            validation_triggered = true;
        }
        if collation_triggered && validation_triggered {
            log::info!("COLLATION+VALIDATION CALLBACKS TRIGGERED after {:?}", test_start.elapsed());
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Stop session
    session.stop();

    // Wait a bit for cleanup
    thread::sleep(Duration::from_millis(100));

    // Report results
    let final_count = collation_count.load(Ordering::Relaxed);
    let final_candidate_count = candidate_count.load(Ordering::Relaxed);
    log::info!(
        "Test completed: collation_triggered={}, validation_triggered={}, collation_count={}, candidate_count={}",
        collation_triggered,
        validation_triggered,
        final_count,
        final_candidate_count
    );

    // Assert
    assert!(
        collation_triggered,
        "Collation callback was NOT triggered within {:?}",
        COLLATION_TIMEOUT
    );
    assert!(
        validation_triggered,
        "Self-collated block did NOT reach on_candidate within {:?}",
        COLLATION_TIMEOUT
    );

    // Assert no errors were logged during the test
    let errors = error_count.load(Ordering::Relaxed);
    assert!(
        errors == 0,
        "Test failed: {} ERROR log message(s) were emitted during the test. Check logs for details.",
        errors
    );

    log::info!("=== COLLATION TEST PASSED ===");
}

/*
    Test entry point
*/

#[test]
fn test_single_node_collation() {
    run_collation_test();
}
