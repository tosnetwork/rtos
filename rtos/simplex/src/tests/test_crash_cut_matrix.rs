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
