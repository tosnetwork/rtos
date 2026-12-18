// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Own-decision crash cut points across a real process restart.
//!
//! A child test process drives one own decision through the real controller
//! path, the signing journal and the custody signer, and exits with code 77 at
//! one cut point. A new process then reopens the same database and journal,
//! runs the startup recovery and checks the exact bytes, the signer calls of
//! both processes, what the restart sends, and that no conflicting decision is
//! signed or sent.
//!
//! The matrices are ignored in the parallel suite only because they spawn
//! processes: a child inherits, between fork and exec, the flock descriptions
//! other tests hold at that moment, which makes their own-lock assertions fail
//! spuriously. Run each on its own with `--ignored --exact`.
use super::*;
use crate::{
    receiver::{ReceiverListener, ReceiverPtr},
    signing_coordinator::tests::Harness,
};
use consensus_common::{
    ConsensusNode, ConsensusOverlay, ConsensusOverlayListenerPtr,
    ConsensusOverlayLogReplayListenerPtr, ConsensusOverlayManager, ConsensusOverlayManagerPtr,
    ConsensusOverlayPtr, OverlayTransportType, PrivateKey, QueryResponseCallback,
};
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

const ROOT_ENV: &str = "RTOS_CUT_MATRIX_ROOT";
const SCENARIO_ENV: &str = "RTOS_CUT_MATRIX_SCENARIO";
const CHILD: &str = "session_processor::tests::crash_cut_matrix::cut_matrix_child";
/// How long one child may take to reach its cut before it is killed.
const CHILD_DEADLINE: Duration = Duration::from_secs(120);
/// The exit code of a child that reached its cut.
const CUT_EXIT: i32 = 77;
/// Bytes the controller handed to the receiver's send interface.
const PUBLICATION_REQUESTED: &str = "publication-requested";
/// Bytes the receiver handed to the network transport.
const NETWORK_HANDOFF: &str = "network-handoff";

/// The candidate slot: with four slots per window and two validators, the
/// local validator (index 1) leads window 1, slots 4 to 7.
const CANDIDATE_SLOT: u32 = 4;
/// The candidate the crashed process produces.
const FIRST: u8 = 0x41;
/// A different candidate for the same slot.
const CONFLICTING: u8 = 0x42;

fn new_cut_root(prefix: &str) -> rtos_block::Result<PathBuf> {
    let root = env::temp_dir().join(format!("{prefix}-{}", UInt256::rand()));
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    let seed_path = root.join("public-test.seed");
    fs::write(&seed_path, [0x91u8; 32])?;
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600))?;
    Ok(root)
}

fn write_synced(path: &Path, bytes: &[u8]) -> rtos_block::Result<()> {
    let mut file = fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_optional(path: &Path) -> rtos_block::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Ends the process at once: no destructor, no atexit handler, no flush, as
/// a crash would. Safe to call from any thread.
fn crash_now() -> ! {
    unsafe extern "C" {
        fn _exit(status: std::ffi::c_int) -> !;
    }
    unsafe { _exit(CUT_EXIT) }
}

/// Runs `scenario` in a child process that exits at `crash_at` (a journal
/// commit boundary) or at the scenario's own cut, and returns the number of
/// signatures it produced.
fn run_child(root: &Path, scenario: &str, crash_at: Option<&str>) -> rtos_block::Result<usize> {
    let mut child = std::process::Command::new(env::current_exe()?);
    child
        .args(["--exact", CHILD, "--test-threads=1", "--nocapture"])
        .env(ROOT_ENV, root)
        .env(SCENARIO_ENV, scenario)
        .env("RTOS_SIGNING_PROBE_ROOT", root)
        .env("RTOS_SIGNING_PROBE_CUSTODY", "1")
        .env_remove("RTOS_SIGNING_CRASH_AT");
    if let Some(point) = crash_at {
        child.env("RTOS_SIGNING_CRASH_AT", point);
    }
    let stderr_path = root.join("child.stderr");
    child
        .stdin(std::process::Stdio::null())
        .stdout(fs::File::create(root.join("child.stdout"))?)
        .stderr(fs::File::create(&stderr_path)?);
    let mut running = child.spawn()?;
    let deadline = std::time::Instant::now() + CHILD_DEADLINE;
    let status = loop {
        if let Some(status) = running.try_wait()? {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let kill = running.kill();
            let reaped = running.wait();
            panic!(
                "{scenario} {crash_at:?}: the child did not reach its cut within {:?} and was \
                 killed (kill {kill:?}, reaped {reaped:?}): {}",
                CHILD_DEADLINE,
                fs::read_to_string(&stderr_path).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        status.code(),
        Some(CUT_EXIT),
        "{scenario} {crash_at:?}: the child must exit at its cut: {}",
        fs::read_to_string(&stderr_path)?
    );
    match fs::read_to_string(root.join("sign-count")) {
        Ok(count) => Ok(count.trim().parse::<usize>().map_err(|e| error!("sign-count: {e}"))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

/// Child side of every matrix; does nothing unless spawned by one.
#[test]
fn cut_matrix_child() -> rtos_block::Result<()> {
    let (Ok(root), Ok(scenario)) = (env::var(ROOT_ENV), env::var(SCENARIO_ENV)) else {
        return Ok(());
    };
    let root = PathBuf::from(root);
    match scenario.as_str() {
        "candidate" => candidate_child(&root, false),
        "candidate-post-send" => candidate_child(&root, true),
        "vote-post-send"
        | "vote-certificate-unsaved"
        | "vote-certificate-saved"
        | "vote-retired"
        | "vote-gc-marked"
        | "vote-gc-complete" => vote_child(&root, &scenario),
        other => Err(error!("unknown cut scenario {other}")),
    }
}

/*
    ========================================================================
    Real network handoff

    A receiver of the production type whose overlay records the bytes it is
    handed and ends the process there: the cut is after the network handoff.
    ========================================================================
*/

/// An overlay that is the network boundary: the first payload it is handed
/// is written to `path` and the process ends.
struct HandoffOverlay {
    path: PathBuf,
}

impl HandoffOverlay {
    fn handed(&self, payload: &BlockPayloadPtr) {
        let bytes = payload.data().to_vec();
        if let Err(error) = write_synced(&self.path, &bytes) {
            eprintln!("network handoff not recorded: {error}");
            std::process::abort();
        }
        crash_now()
    }
}

impl ConsensusOverlay for HandoffOverlay {
    fn send_message(
        &self,
        _: &PublicKeyHash,
        _: &PublicKeyHash,
        payload: &BlockPayloadPtr,
        _: bool,
    ) {
        self.handed(payload)
    }
    fn send_message_multicast(
        &self,
        _: &[PublicKeyHash],
        _: &PublicKeyHash,
        payload: &BlockPayloadPtr,
        _: bool,
    ) {
        self.handed(payload)
    }
    fn send_query(
        &self,
        _: &PublicKeyHash,
        _: &PublicKeyHash,
        _: &str,
        _: Duration,
        payload: &BlockPayloadPtr,
        _: QueryResponseCallback,
    ) {
        self.handed(payload)
    }
    fn send_query_via_rldp(
        &self,
        _: PublicKeyHash,
        _: String,
        _: QueryResponseCallback,
        _: SystemTime,
        payload: BlockPayloadPtr,
        _: u64,
        _: bool,
    ) {
        self.handed(&payload)
    }
    fn send_broadcast_fec_ex(
        &self,
        _: &PublicKeyHash,
        _: &PublicKeyHash,
        payload: BlockPayloadPtr,
        _: Option<Vec<u8>>,
    ) {
        self.handed(&payload)
    }
    fn get_impl(&self) -> &dyn std::any::Any {
        self
    }
}

struct HandoffManager {
    overlay: Arc<HandoffOverlay>,
    profile: rtos_api::WireProfile,
}

impl ConsensusOverlayManager for HandoffManager {
    fn wire_profile(&self) -> rtos_api::WireProfile {
        self.profile
    }
    fn start_overlay(
        &self,
        _: &PrivateKey,
        _: &Arc<adnl::PrivateOverlayShortId>,
        _: &[ConsensusNode],
        _: ConsensusOverlayListenerPtr,
        _: ConsensusOverlayLogReplayListenerPtr,
        _: OverlayTransportType,
        _: Option<consensus_common::BlockSyncOverlayParams>,
    ) -> rtos_block::Result<ConsensusOverlayPtr> {
        Ok(self.overlay.clone())
    }
    fn stop_overlay(&self, _: &Arc<adnl::PrivateOverlayShortId>, _: &ConsensusOverlayPtr) {}
}

/// Counts what the receiver delivers; the crash cuts deliver nothing.
#[derive(Default)]
struct CountingListener(std::sync::atomic::AtomicUsize);

impl CountingListener {
    fn note(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl ReceiverListener for CountingListener {
    fn on_vote(&self, _: u32, _: rtos_api::ton::consensus::simplex::Vote, _: crate::RawVoteData) {
        self.note()
    }
    fn on_certificate(&self, _: u32, _: CertificateBoxed) {
        self.note()
    }
    fn on_candidate_received(&self, _: u32, _: CandidateData, _: Option<Vec<u8>>) {
        self.note()
    }
    fn on_candidate_notar_received(&self, _: u32, _: SlotIndex, _: UInt256, _: Vec<u8>) {
        self.note()
    }
    fn on_activity(
        &self,
        _: crate::ValidatorWeight,
        _: Vec<Option<SystemTime>>,
        _: crate::receiver::ReceiverActivitySnapshot,
    ) {
        self.note()
    }
    fn on_standstill_trigger(&self, _: crate::receiver::StandstillTriggerNotification) {
        self.note()
    }
    fn on_candidate_query_fallback(
        &self,
        _: SlotIndex,
        _: UInt256,
        _: bool,
        _: bool,
        _: QueryResponseCallback,
    ) {
        self.note()
    }
}

/// A started receiver of the production type for the harness session, whose
/// network boundary is a [`HandoffOverlay`] writing to `root`. The listener is
/// returned so the caller keeps it alive.
fn handoff_receiver(
    h: &Harness,
    root: &Path,
) -> rtos_block::Result<(ReceiverPtr, Arc<dyn ReceiverListener + Send + Sync>)> {
    use crate::{pq_fixture as f, signing_coordinator::tests::custody_descriptor};
    let store = h.store.as_ref().ok_or_else(|| error!("the harness holds no custody store"))?;
    let (mut nodes, keys) = f::members();
    nodes[1] = crate::SimplexSessionNode::from_descriptor(&custody_descriptor(store))?;
    let manager: ConsensusOverlayManagerPtr = Arc::new(HandoffManager {
        overlay: Arc::new(HandoffOverlay { path: root.join(NETWORK_HANDOFF) }),
        profile: h.description.opts().wire_profile,
    });
    let listener: Arc<dyn ReceiverListener + Send + Sync> = Arc::new(CountingListener::default());
    let receiver = crate::receiver::ReceiverWrapper::create_with_runtime(
        h.description.get_session_id().clone(),
        h.description.get_shard(),
        &nodes,
        &keys[1],
        manager,
        Arc::downgrade(&listener),
        Arc::new(AtomicBool::new(false)),
        Arc::new(crate::receiver::ReceiverHealthCounters::new()),
        crate::receiver::ReceiverSettings::from_session_options(
            h.description.opts(),
            8 << 20,
            9 << 20,
        ),
        None,
    )?;
    receiver.start();
    Ok((receiver, listener))
}

/// Waits for the receiver's overlay to end the process; returns only if it
/// never does.
fn await_network_handoff() -> rtos_block::Result<()> {
    std::thread::sleep(CHILD_DEADLINE / 2);
    Err(error!("the receiver never handed the bytes to the network"))
}

/*
    ========================================================================
    Own-candidate cut points (P6-03.02)

    The leader publishes one empty candidate through the real collation
    controller: `publish_candidate` seals it through the signing journal
    (intent durable, sign, exact signed carrier durable) before candidate-info
    persistence, the generated-parent cache, the broadcast and self-receive.

    Reference difference, by design: the native block producer records the
    leader window in its own-decision log before signing and, after a restart,
    forfeits a window that log already holds; it keeps no signed candidate
    bytes. This journal records the candidate decision and its exact signed
    carrier per slot, so a restart resumes the same decision (signing an
    intent-only one once more), serves the exact durable bytes, and refuses
    any other candidate for the slot. Neither node signs a second, different
    candidate for the slot after a restart.
    ========================================================================
*/

fn candidate_parent() -> crate::block::CandidateParentInfo {
    crate::block::CandidateParentInfo {
        slot: SlotIndex::new(CANDIDATE_SLOT - 1),
        hash: UInt256::from([0x3c; 32]),
    }
}

/// The block an empty candidate refers to; `variant` selects one of several
/// different blocks, so different variants are conflicting candidates.
fn referenced_block(variant: u8) -> BlockIdExt {
    BlockIdExt::with_params(
        ShardIdent::masterchain(),
        3,
        UInt256::from([variant; 32]),
        UInt256::from([variant.wrapping_add(1); 32]),
    )
}

/// Moves `processor` into the leader window of [`CANDIDATE_SLOT`]: every
/// earlier slot gets a skip certificate.
fn enter_candidate_window(
    processor: &mut SessionProcessor,
    description: &SessionDescription,
) -> rtos_block::Result<()> {
    for slot in 0..CANDIDATE_SLOT {
        let slot = SlotIndex::new(slot);
        let certificate = Arc::new(crate::certificate::Certificate {
            vote: crate::simplex_state::SkipVote { slot },
            signatures: vec![
                crate::certificate::VoteSignature::new(ValidatorIndex::new(0), vec![0]),
                crate::certificate::VoteSignature::new(ValidatorIndex::new(1), vec![1]),
            ],
        });
        processor
            .simplex_state
            .set_skip_certificate(description, slot, certificate)
            .map_err(|e| error!("skip certificate for slot {slot}: {e:?}"))?;
    }
    let window = description.get_window_idx(SlotIndex::new(CANDIDATE_SLOT));
    if processor.simplex_state.get_current_leader_window_idx() != window {
        return Err(error!(
            "the processor is in leader window {:?}, not the candidate's {window:?}",
            processor.simplex_state.get_current_leader_window_idx()
        ));
    }
    if description.get_leader(SlotIndex::new(CANDIDATE_SLOT)) != description.get_self_idx() {
        return Err(error!("this node does not lead the candidate slot"));
    }
    Ok(())
}

/// Completes a collation of the empty candidate `variant` at
/// [`CANDIDATE_SLOT`] through the real collation controller.
fn complete_candidate(
    processor: &mut SessionProcessor,
    description: &SessionDescription,
    variant: u8,
) {
    let slot = SlotIndex::new(CANDIDATE_SLOT);
    let request_id = 4000 + u32::from(variant);
    processor.collation.insert_precollated(
        slot,
        PrecollatedBlock {
            request: AsyncRequestImpl::new(request_id, false, description.get_time()),
            result: None,
            parent: Some(candidate_parent()),
        },
    );
    processor.on_collation_complete(
        slot,
        request_id,
        CollationResult::Empty { parent_block_id: referenced_block(variant) },
    );
}

fn candidate_child(root: &Path, post_send: bool) -> rtos_block::Result<()> {
    let h = a142_harness_at(root.to_path_buf(), true)?;
    let (mut processor, receiver) = a142_processor(&h);
    let _listener = if post_send {
        let (network, listener) = handoff_receiver(&h, root)?;
        processor.receiver = network;
        Some(listener)
    } else {
        None
    };
    enter_candidate_window(&mut processor, &h.description)?;
    complete_candidate(&mut processor, &h.description, FIRST);
    // Only the publication-requested and post-send cuts get here; every
    // other cut exits in the journal.
    if post_send {
        return await_network_handoff();
    }
    // The mock receiver records the candidate handed to its send interface:
    // publication was requested, nothing went to the network.
    let requested = receiver.drain_broadcast_candidates();
    if requested.len() != 1 {
        return Err(error!("publication was requested {} times, not once", requested.len()));
    }
    let bytes = h.description.opts().wire_profile.serialize(&requested[0])?;
    write_synced(&root.join(PUBLICATION_REQUESTED), &bytes)?;
    crash_now()
}

/// What one candidate cut left behind and what the restart did with it.
#[derive(Debug, PartialEq, Eq)]
struct CandidateCutOutcome {
    /// Signatures the crashed process produced.
    child_signatures: usize,
    /// Own journal records (intents and signed records) found at restart.
    journal_records: usize,
    /// Whether the crashed process handed the candidate to the receiver.
    publication_requested: bool,
    /// Whether the crashed process's receiver handed it to the network.
    network_handoff: bool,
    /// Own candidate carriers the startup recovery restored for serving.
    recovered: usize,
    /// Signatures the restarted process produced during startup recovery.
    restart_signatures: usize,
    /// Votes or candidates the startup recovery sent.
    startup_sends: usize,
    /// Whether the restarted controller, asked to publish a different
    /// candidate for the slot, publishes nothing and signs nothing.
    conflict_refused: bool,
}

fn run_candidate_cut(
    scenario: &str,
    crash_at: Option<&str>,
) -> rtos_block::Result<CandidateCutOutcome> {
    let root = new_cut_root("rtos-candidate-cut")?;
    let child_signatures = run_child(&root, scenario, crash_at)?;
    let requested = read_optional(&root.join(PUBLICATION_REQUESTED))?;
    let handed = read_optional(&root.join(NETWORK_HANDOFF))?;

    // Restart: a different process opens the same database and journal and
    // runs the real startup recovery.
    let h = a142_harness_at(root.clone(), false)?;
    let journal_records = h.coordinator.record_count_for_test()?;
    let cancel = Arc::new(AtomicBool::new(false));
    let bootstrap = h.db.load_pq_bootstrap_cancellable(&cancel, Duration::from_millis(10))?;
    let (mut target, receiver) = a142_processor(&h);
    crate::startup_recovery::SessionStartupRecoveryProcessor::new(
        crate::pq_fixture::session(),
        h.description.clone(),
        bootstrap,
    )
    .apply_bootstrap(&mut target)?;
    let mut recovered = Vec::new();
    let mut startup_sends = 0;
    for action in receiver.drain_actions() {
        match action {
            ReceiverAction::CacheCandidateBytes { slot, candidate_data, .. }
                if slot == CANDIDATE_SLOT =>
            {
                recovered.push(candidate_data)
            }
            ReceiverAction::SendBlockBroadcast { .. } | ReceiverAction::SendVote { .. } => {
                startup_sends += 1
            }
            _ => {}
        }
    }
    let restart_signatures = h.signature_count();

    for (what, exposed) in [("handed to the receiver", &requested), ("sent", &handed)] {
        if let Some(exposed) = exposed {
            assert_eq!(
                recovered,
                vec![exposed.clone()],
                "{crash_at:?}: the bytes {what} are the bytes recovered"
            );
        }
    }
    let profile = h.description.opts().wire_profile;
    if let Some(bytes) = recovered.first() {
        // The same decision through the real controller publishes the
        // recovered bytes without a signature.
        let (mut again, again_receiver) = a142_processor(&h);
        enter_candidate_window(&mut again, &h.description)?;
        complete_candidate(&mut again, &h.description, FIRST);
        let published = again_receiver.drain_broadcast_candidates();
        assert_eq!(published.len(), 1, "{crash_at:?}: the recovered decision is published");
        assert_eq!(&profile.serialize(&published[0])?, bytes, "{crash_at:?}: exact bytes");
        assert_eq!(h.signature_count(), restart_signatures, "{crash_at:?}: no new signature");
    }
    // A different candidate for the slot, through a controller that has not
    // published anything yet: only the journal can stop it.
    let (mut fresh, fresh_receiver) = a142_processor(&h);
    enter_candidate_window(&mut fresh, &h.description)?;
    let before_conflict = h.signature_count();
    complete_candidate(&mut fresh, &h.description, CONFLICTING);
    let conflict_refused = fresh_receiver.drain_broadcast_candidates().is_empty();
    if conflict_refused {
        assert_eq!(h.signature_count(), before_conflict, "{crash_at:?}: nothing signed");
    }
    Ok(CandidateCutOutcome {
        child_signatures,
        journal_records,
        publication_requested: requested.is_some(),
        network_handoff: handed.is_some(),
        recovered: recovered.len(),
        restart_signatures,
        startup_sends,
        conflict_refused,
    })
}

/// README 7.4 cut points 1-5 for one own candidate, each in a real process
/// that exits at the cut and a new process that recovers:
/// 1 before the intent: nothing durable, nothing signed; the slot is free.
/// 2 intent durable, signer not called: startup recovery signs the same
///   candidate once and commits it, sending nothing.
/// 3 signer returned, bytes not durable: the first signature never left the
///   process; recovery signs the same candidate once more (an equally valid
///   object), and the decision cannot change.
/// 4 signed bytes durable, nothing published: recovered from the bytes, no
///   signer call.
/// 5 publication requested (the candidate handed to the receiver's send
///   interface): the recovered bytes equal the handed ones.
/// 5 sent (a production receiver handed the candidate to the network): the
///   recovered bytes equal the sent ones.
///
/// After every cut the startup recovery sends nothing, the same decision is
/// published with the recovered bytes and no new signature, and once any
/// decision record is durable a different candidate for the slot is neither
/// signed nor published.
#[test]
#[ignore = "spawns crash processes; run alone (see the module doc)"]
fn candidate_cut_point_matrix_recovers_exact_bytes_and_refuses_conflicts() -> rtos_block::Result<()>
{
    if env::var(ROOT_ENV).is_ok() {
        return Ok(());
    }
    let outcome = |child_signatures,
                   journal_records,
                   publication_requested,
                   network_handoff,
                   recovered,
                   restart_signatures| CandidateCutOutcome {
        child_signatures,
        journal_records,
        publication_requested,
        network_handoff,
        recovered,
        restart_signatures,
        startup_sends: 0,
        conflict_refused: journal_records > 0,
    };
    for (cut, scenario, crash_at, expected) in [
        ("1 before intent", "candidate", Some("before_intent"), outcome(0, 0, false, false, 0, 0)),
        ("2 intent durable", "candidate", Some("after_intent"), outcome(0, 1, false, false, 1, 1)),
        ("2 before signer", "candidate", Some("before_sign"), outcome(0, 1, false, false, 1, 1)),
        ("3 signer returned", "candidate", Some("after_sign"), outcome(1, 1, false, false, 1, 1)),
        (
            "3 bytes not durable",
            "candidate",
            Some("before_signed"),
            outcome(1, 1, false, false, 1, 1),
        ),
        ("4 bytes durable", "candidate", Some("after_signed"), outcome(1, 1, false, false, 1, 0)),
        ("5 publication requested", "candidate", None, outcome(1, 1, true, false, 1, 0)),
        ("5 sent", "candidate-post-send", None, outcome(1, 1, false, true, 1, 0)),
    ] {
        let observed = run_candidate_cut(scenario, crash_at)?;
        eprintln!("CANDIDATE_CUT cut={cut:?} crash_at={crash_at:?} {observed:?}");
        assert_eq!(observed, expected, "cut {cut}");
    }
    Ok(())
}

/*
    ========================================================================
    Own-vote cut points after publication (P6-03.03): the true post-send
    cut, certificate formation and persistence (cut 6), and journal
    retirement and session garbage collection (cut 7). Cuts 1-4 and
    "publication requested" are covered by
    `vote_cut_point_matrix_recovers_exact_bytes_and_refuses_conflicts`.
    ========================================================================
*/

/// A key deadline far in the future: only the journal's test clock reaches it.
const RETIRE_AT: u32 = 4_000_000_000;
/// The own vote's block.
const VOTED: u8 = 0xa1;
/// Another block for the same slot.
const OTHER: u8 = 0xb2;
/// A peer's signature in the certificate; the restart does not verify it.
const PEER_SIGNATURE: [u8; 4] = [0x5e; 4];
/// The serialized signature set of the certificate the child formed.
const CERTIFICATE_FORMED: &str = "certificate-formed";
/// "1" when the child relayed the certificate, "0" when it did not.
const CERTIFICATE_RELAYED: &str = "certificate-relayed";
/// Own votes handed to the receiver after the journal retired.
const SENT_AFTER_RETIREMENT: &str = "sent-after-retirement";

fn vote_cut_root_harness(
    root: &Path,
    scenario: &str,
    initialize: bool,
) -> rtos_block::Result<Harness> {
    let expire_at = if scenario == "vote-retired" { RETIRE_AT } else { 0 };
    a142_harness_expiring(root.to_path_buf(), initialize, expire_at)
}

/// Runs the processor's pending storage continuations until none is left.
fn drain_storage_results(processor: &mut SessionProcessor) -> rtos_block::Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        processor.process_pending_async_db_results();
        if processor.database.pending_is_empty() {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(error!("storage continuations did not complete"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn sent_vote_bytes(
    receiver: &MockReceiver,
    profile: rtos_api::WireProfile,
) -> rtos_block::Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut sent = Vec::new();
    for action in receiver.drain_actions() {
        if let ReceiverAction::SendVote { vote } = action {
            let signature = vote.signature.clone();
            sent.push((profile.serialize(&vote.into_boxed())?, signature));
        }
    }
    Ok(sent)
}

fn vote_child(root: &Path, scenario: &str) -> rtos_block::Result<()> {
    let h = vote_cut_root_harness(root, scenario, true)?;
    let (mut processor, receiver) = a142_processor(&h);
    let post_send = scenario == "vote-post-send";
    let _listener = if post_send {
        let (network, listener) = handoff_receiver(&h, root)?;
        processor.receiver = network;
        Some(listener)
    } else {
        None
    };
    let outcome = processor.with_consensus_backend(|controller, backend| {
        controller.broadcast_vote_after_persist(backend, vote_cut_vote(VOTED))
    });
    if post_send {
        return await_network_handoff();
    }
    if outcome != crate::consensus_controller::VoteCastOutcome::Submitted {
        return Err(error!("the own vote was not cast: {outcome:?}"));
    }
    let profile = h.description.opts().wire_profile;
    let sent = sent_vote_bytes(&receiver, profile)?;
    let [(bytes, signature)] = sent.as_slice() else {
        return Err(error!("{} votes handed to the receiver, not one", sent.len()));
    };
    write_synced(&root.join(PUBLICATION_REQUESTED), bytes)?;
    match scenario {
        "vote-certificate-unsaved" | "vote-certificate-saved" => {
            let certificate = Arc::new(crate::certificate::Certificate {
                vote: crate::simplex_state::NotarizeVote {
                    slot: SlotIndex::new(0),
                    block_hash: UInt256::from([VOTED; 32]),
                },
                signatures: vec![
                    crate::certificate::VoteSignature::new(
                        ValidatorIndex::new(0),
                        PEER_SIGNATURE.to_vec(),
                    ),
                    crate::certificate::VoteSignature::new(
                        ValidatorIndex::new(1),
                        signature.clone(),
                    ),
                ],
            });
            write_synced(
                &root.join(CERTIFICATE_FORMED),
                &serialize_boxed(&certificate.to_tl_vote_signature_set())?,
            )?;
            if scenario == "vote-certificate-unsaved" {
                processor.database.db().fail_next_notar_cert_save_for_test();
            }
            processor.handle_notarization_reached(crate::simplex_state::NotarizationReachedEvent {
                slot: SlotIndex::new(0),
                block_hash: UInt256::from([VOTED; 32]),
                certificate,
            });
            drain_storage_results(&mut processor)?;
            let relayed = receiver
                .drain_actions()
                .iter()
                .any(|action| matches!(action, ReceiverAction::SendCertificate { .. }));
            write_synced(&root.join(CERTIFICATE_RELAYED), if relayed { b"1" } else { b"0" })?;
        }
        "vote-retired" => {
            // The journal's clock passes the key deadline: the next decision
            // retires the journal durably and is refused.
            h.coordinator.test_time.store(u64::from(RETIRE_AT) + 1, Ordering::SeqCst);
            // `Submitted` also covers a vote whose journal step failed; what
            // counts is that nothing reaches the receiver.
            processor.with_consensus_backend(|controller, backend| {
                controller.broadcast_vote_after_persist(
                    backend,
                    crate::simplex_state::Vote::Finalize(crate::simplex_state::FinalizeVote {
                        slot: SlotIndex::new(0),
                        block_hash: UInt256::from([VOTED; 32]),
                    }),
                )
            });
            let after = sent_vote_bytes(&receiver, profile)?.len();
            write_synced(&root.join(SENT_AFTER_RETIREMENT), after.to_string().as_bytes())?;
        }
        "vote-gc-marked" => {
            // Session stop with destruction: the storage is closed and marked
            // for removal, which happens only when its last owner drops.
            processor.stop(true);
        }
        "vote-gc-complete" => {
            processor.stop(true);
            let database = root.join("db");
            drop(processor);
            drop(receiver);
            drop(h);
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            while database.exists() {
                if std::time::Instant::now() >= deadline {
                    return Err(error!("the destroyed session database was not removed"));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        other => return Err(error!("unknown vote cut scenario {other}")),
    }
    crash_now()
}

/// What one vote cut left behind and what the restart did with it.
#[derive(Debug, PartialEq, Eq)]
struct LateVoteCutOutcome {
    /// Signatures the crashed process produced.
    child_signatures: usize,
    /// Whether the restarted process could open the journal at all.
    journal_opened: bool,
    /// Own journal records found at restart.
    journal_records: usize,
    /// Whether the vote reached the receiver's send interface.
    publication_requested: bool,
    /// Whether a production receiver handed the vote to the network.
    network_handoff: bool,
    /// Whether the crashed process relayed the certificate, if it formed one.
    certificate_relayed: Option<bool>,
    /// Whether the restart finds the certificate, byte for byte.
    certificate_restored: bool,
    /// Own votes recovered for local application.
    recovered: usize,
    /// Signatures the restarted process produced.
    restart_signatures: usize,
    /// Whether a conflicting notarize vote for the slot is refused.
    conflict_refused: bool,
}

/// The journal rows of a namespace whose journal could not be opened: the
/// header and the exact signed bytes of each record.
fn raw_journal(root: &Path) -> rtos_block::Result<(serde_json::Value, Vec<Vec<u8>>)> {
    let db = crate::database::SimplexDb::open(root.join("db"), "own-signing")?;
    let rows =
        db.storage.get_by_prefix(crate::signing_coordinator::PREFIX.to_vec(), None).wait()?;
    db.close(None)?;
    let mut header = serde_json::Value::Null;
    let mut signed = Vec::new();
    for (key, value) in rows {
        let value: serde_json::Value = serde_json::from_slice(&value)?;
        if key == b"RSJ1H" {
            header = value;
        } else if let Some(bytes) = value.get("signed").and_then(|v| v.as_array()) {
            signed.push(
                bytes
                    .iter()
                    .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                    .collect::<Option<Vec<u8>>>()
                    .ok_or_else(|| error!("signed bytes are not bytes"))?,
            );
        }
    }
    Ok((header, signed))
}

fn run_late_vote_cut(scenario: &str) -> rtos_block::Result<LateVoteCutOutcome> {
    let root = new_cut_root("rtos-late-vote-cut")?;
    let child_signatures = run_child(&root, scenario, None)?;
    let requested = read_optional(&root.join(PUBLICATION_REQUESTED))?;
    let handed = read_optional(&root.join(NETWORK_HANDOFF))?;
    let formed = read_optional(&root.join(CERTIFICATE_FORMED))?;
    let certificate_relayed =
        read_optional(&root.join(CERTIFICATE_RELAYED))?.map(|flag| flag == b"1");
    let exposed: Vec<Vec<u8>> = requested.iter().chain(handed.iter()).cloned().collect();

    // Restart: a different process opens the same database and journal.
    let h = match vote_cut_root_harness(&root, scenario, false) {
        Ok(h) => h,
        Err(error) => {
            // A journal that refuses to open signs nothing; what it holds is
            // still the exact bytes that were handed out.
            eprintln!("LATE_VOTE_CUT {scenario}: the journal refused to open: {error}");
            let (header, signed) = raw_journal(&root)?;
            if scenario == "vote-retired" {
                assert_eq!(header.get("retired"), Some(&serde_json::Value::Bool(true)));
                assert_eq!(signed, exposed, "{scenario}: the retired journal keeps the bytes");
                assert_eq!(
                    read_optional(&root.join(SENT_AFTER_RETIREMENT))?.as_deref(),
                    Some(&b"0"[..]),
                    "nothing is sent after retirement"
                );
            }
            return Ok(LateVoteCutOutcome {
                child_signatures,
                journal_opened: false,
                journal_records: signed.len(),
                publication_requested: requested.is_some(),
                network_handoff: handed.is_some(),
                certificate_relayed,
                certificate_restored: false,
                recovered: 0,
                restart_signatures: 0,
                conflict_refused: true,
            });
        }
    };
    let journal_records = h.coordinator.record_count_for_test()?;
    let cancel = Arc::new(AtomicBool::new(false));
    let mut bootstrap = h.db.load_pq_bootstrap_cancellable(&cancel, Duration::from_millis(10))?;
    let certificates: Vec<_> = bootstrap
        .notar_certs
        .iter()
        .filter(|record| record.candidate_id.slot == SlotIndex::new(0))
        .collect();
    let certificate_restored = match (certificates.as_slice(), &formed) {
        ([], _) => false,
        ([record], Some(formed)) => {
            assert_eq!(record.candidate_id.hash, UInt256::from([VOTED; 32]));
            assert_eq!(&record.notar_cert_bytes.to_vec(), formed, "{scenario}: exact certificate");
            true
        }
        (other, _) => panic!("{scenario}: unexpected certificates {}", other.len()),
    };
    h.description.recover_own_journal(&mut bootstrap)?;
    let local = h.description.get_self_idx();
    let recovered: Vec<Vec<u8>> =
        bootstrap.votes.iter().filter(|r| r.node_idx == local).map(|r| r.data.clone()).collect();
    let restart_signatures = h.signature_count();
    if !exposed.is_empty() {
        assert_eq!(recovered, exposed, "{scenario}: the bytes handed out are recovered");
    }
    let profile = h.description.opts().wire_profile;
    if let Some(bytes) = recovered.first() {
        let again = h.description.sign_own_vote(&vote_cut_vote(VOTED))?;
        assert_eq!(&profile.serialize(&again.into_boxed())?, bytes, "{scenario}");
        assert_eq!(h.signature_count(), restart_signatures, "{scenario}: no new signature");
    }
    let before_conflict = h.signature_count();
    let conflict_refused = h.description.sign_own_vote(&vote_cut_vote(OTHER)).is_err();
    if conflict_refused {
        assert_eq!(h.signature_count(), before_conflict, "{scenario}: nothing signed");
    }
    Ok(LateVoteCutOutcome {
        child_signatures,
        journal_opened: true,
        journal_records,
        publication_requested: requested.is_some(),
        network_handoff: handed.is_some(),
        certificate_relayed,
        certificate_restored,
        recovered: recovered.len(),
        restart_signatures,
        conflict_refused,
    })
}

/// README 7.4 cut points after publication for one own notarize vote, each in
/// a real process that ends at the cut and a new process that recovers:
/// 5 sent: a production receiver handed the vote to the network; the
///   recovered bytes equal the sent ones, nothing is signed again.
/// 6 certificate formed, its write failed: it is not relayed and not
///   restored; the vote is recovered from its bytes.
/// 6 certificate persisted: relayed only after its write completed, and
///   restored byte for byte with the recovered vote.
/// 7 journal retired (the key deadline passed): the next vote is refused and
///   the retirement is durable, so the journal refuses to open and nothing is
///   signed; it still holds the exact sent bytes.
/// 7 session stopped for destruction, files not yet removed: recovered as
///   after any crash.
/// 7 session database removed: the journal's ownership marker remains, the
///   journal is gone, and the open fails closed instead of signing anew.
#[test]
#[ignore = "spawns crash processes; run alone (see the module doc)"]
fn late_vote_cut_point_matrix_recovers_exact_bytes_and_refuses_conflicts() -> rtos_block::Result<()>
{
    if env::var(ROOT_ENV).is_ok() {
        return Ok(());
    }
    let recovered = |publication_requested,
                     network_handoff,
                     certificate_relayed,
                     certificate_restored| LateVoteCutOutcome {
        child_signatures: 1,
        journal_opened: true,
        journal_records: 1,
        publication_requested,
        network_handoff,
        certificate_relayed,
        certificate_restored,
        recovered: 1,
        restart_signatures: 0,
        conflict_refused: true,
    };
    let refused = |journal_records| LateVoteCutOutcome {
        child_signatures: 1,
        journal_opened: false,
        journal_records,
        publication_requested: true,
        network_handoff: false,
        certificate_relayed: None,
        certificate_restored: false,
        recovered: 0,
        restart_signatures: 0,
        conflict_refused: true,
    };
    for (cut, scenario, expected) in [
        ("5 sent", "vote-post-send", recovered(false, true, None, false)),
        (
            "6 certificate unsaved",
            "vote-certificate-unsaved",
            recovered(true, false, Some(false), false),
        ),
        ("6 certificate saved", "vote-certificate-saved", recovered(true, false, Some(true), true)),
        ("7 journal retired", "vote-retired", refused(1)),
        ("7 marked for destruction", "vote-gc-marked", recovered(true, false, None, false)),
        ("7 database removed", "vote-gc-complete", refused(0)),
    ] {
        let observed = run_late_vote_cut(scenario)?;
        eprintln!("LATE_VOTE_CUT cut={cut:?} {observed:?}");
        assert_eq!(observed, expected, "cut {cut}");
    }
    Ok(())
}
