/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//TODO: change async MutexWrapper to sync Mutex/SpinMutex to decrease lock latency

use super::{
    consensus::{
        get_hash, BlockHash, BlockPayloadPtr, CandidateObservedFlags, CollationParentHint,
        ConsensusOptions, ConsensusOverlayManagerPtr, ConsensusType,
        EnsureCandidateAvailabilityOptions, PrivateKey, PublicKey, PublicKeyHash, ResolverPurpose,
        Session, SessionHolderPtr, SessionId, SessionListener, SessionListenerPtr,
        ValidatorBlockCandidate, ValidatorBlockCandidateCallback,
        ValidatorBlockCandidateDecisionCallback,
    },
    fabric::*,
    validator_utils::{GeneralSessionInfo, PrevBlockHistory},
    *,
};
use crate::{
    engine_traits::EngineOperations,
    validator::{
        consensus_overlay::ConsensusOverlayManagerImpl,
        mutex_wrapper::MutexWrapper,
        state_resolver_cache::{ResolverBackend, StateResolverCache},
        validator_utils::{
            get_adnl_id, prevs_to_string, validator_query_candidate_to_validator_block_candidate,
            ValidatorListHash,
        },
    },
};
use futures::FutureExt;
use rtos_block::{
    error, fail, read_single_root_boc, Block, BlockIdExt, BlockSignaturesVariant, Deserializable,
    Result, ShardIdent, UInt256, UnixTime, ValidatorSet,
};
use std::{
    collections::VecDeque,
    fmt::{Display, Formatter},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        *,
    },
    time::*,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use validator_session_listener::{
    process_validation_queue, ValidationAction, ValidatorSessionListener,
};

/// Sentinel value for Simplex roundless mode.
///
/// When round == SIMPLEX_ROUNDLESS, ValidatorGroup bypasses round-based invariants:
/// - `finish_round()`: skips expected_current_round validation and advancement
/// - `on_generate_slot()`: skips collation round check
/// - `on_candidate()`: skips validation round check
///
/// This mirrors the constant in `simplex::SIMPLEX_ROUNDLESS` but is defined locally
/// to avoid feature-gating complexity in ValidatorGroup.
const SIMPLEX_ROUNDLESS: u32 = u32::MAX;

/// Check if round indicates Simplex roundless mode
#[inline]
fn is_simplex_roundless(round: u32) -> bool {
    round == SIMPLEX_ROUNDLESS
}

/// Snapshot of session state for monitoring dumps.
/// Captured atomically from the inner mutex to avoid multiple async calls.
pub struct SessionSnapshot {
    pub session_id: UInt256,
    pub shard: ShardIdent,
    pub cc_seqno: u32,
    pub status: ValidatorGroupStatus,
    pub consensus_type: ConsensusType,
    pub round: u32,
    pub mc_initial_seqno: u32,
    pub has_engine: bool,
    pub is_collator: bool,
    pub created_at: SystemTime,
    pub key_seqno: u32,
    pub last_accepted_mc_seqno: Option<u32>,
}

/// When true, non-accelerated consensus (Catchain / Simplex) will block the
/// validator-group message loop while a validation task runs.
/// Set to false (default) to let those tasks run in the background, keeping
/// the group responsive to incoming accept / collation messages.
const WAIT_FOR_VALIDATION: bool = false;

/// When true, non-accelerated consensus (Catchain / Simplex) will block the
/// validator-group message loop while a collation task runs.
const WAIT_FOR_COLLATION: bool = false;

/// C++ parity: simplex candidate-native validation deadline.
/// Matches `block-validator.cpp`: `validate_block_candidate(..., td::Timestamp::in(60.0))`.
const SIMPLEX_VALIDATION_TIMEOUT: Duration = Duration::from_secs(60);

/// C++ parity: legacy (catchain) validation deadline.
/// Matches `validator-group.cpp`: `run_validate_query(..., td::Timestamp::in(15.0))`.
const LEGACY_VALIDATION_TIMEOUT: Duration = Duration::from_secs(15);

/// C++ parity: collation request deadline.
/// Matches `validator-group.cpp` / `collation-manager.cpp`: `td::Timestamp::in(10.0)`.
const COLLATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Extra wall-clock margin added above the Simplex window-end hard deadline for the
/// outer collation guard, so the collator's internal `stop_flag` (the authoritative
/// hard cap) fires first. Catchain/tests without a hard deadline keep the static
/// `COLLATION_TIMEOUT`.
const COLLATION_TIMEOUT_BACKSTOP: Duration = Duration::from_secs(2);

/// The production entry a Simplex session was built on, one line per created
/// session: its ConfigParam 30 protocol, the features that protocol selects,
/// and whether the session's block-sync overlay was attached. Protocol 0 is the
/// classic private session, protocol 1 adds the block-sync overlay and protocol
/// 2 puts observers into the private overlay and enables Plumtree.
fn session_protocol_entry_line(
    shard: &ShardIdent,
    cc_seqno: u32,
    session_id: &UInt256,
    protocol: consensus_common::simplex_protocol::SimplexProtocol,
    block_sync_attached: bool,
) -> String {
    format!(
        "SESSION_PROTOCOL: shard={shard} cc_seqno={cc_seqno} session_id={session_id:x} \
         protocol_version={} block_sync={} observers_in_private_overlay={} plumtree={} \
         block_sync_overlay={}",
        protocol.version(),
        protocol.enable_block_sync(),
        protocol.observers_in_private_overlay(),
        protocol.enable_plumtree_broadcast(),
        block_sync_attached,
    )
}

/// Determines if block candidate should be broadcast publicly via FastSync overlay.
/// Mirrors C++ `need_send_candidate_broadcast` logic from validator-group.cpp.
///
/// Broadcast is sent when:
/// - It's the first block round (first_block_round == round)
/// - Priority is 0 (highest priority collator)
/// - It's NOT a masterchain block
fn need_send_candidate_broadcast(
    source_info: &validator_session::BlockSourceInfo,
    is_masterchain: bool,
) -> bool {
    source_info.priority.first_block_round == source_info.priority.round
        && source_info.priority.priority == 0
        && !is_masterchain
}

/// MC fork prevention: returns true if a masterchain candidate should be rejected
/// because it builds on a parent that is behind the last accepted MC block.
///
/// Mirrors C++ `block-validator.cpp` guard (commit 9aac62b8):
/// ```text
/// if (expected_seqno < last_accepted_block_) {
///     co_return td::Status::Error("Candidate builds upon older head");
/// }
/// ```
fn should_reject_stale_mc_candidate(
    last_accepted_block_id: Option<&BlockIdExt>,
    candidate_parent_block_id: &BlockIdExt,
) -> bool {
    matches!(
        last_accepted_block_id,
        Some(accepted_block_id) if candidate_parent_block_id < accepted_block_id
    )
}

fn should_wait_for_mc_validation_parent(
    last_accepted_block_id: Option<&BlockIdExt>,
    candidate_parent_block_id: &BlockIdExt,
) -> bool {
    matches!(
        last_accepted_block_id,
        Some(accepted_block_id) if accepted_block_id < candidate_parent_block_id
    ) || last_accepted_block_id.is_none()
}

fn initial_accepted_mc_head_from_start_inputs(
    shard: &ShardIdent,
    prev: &[BlockIdExt],
    min_masterchain_block_id: &BlockIdExt,
) -> Option<BlockIdExt> {
    if !shard.is_masterchain() {
        return None;
    }
    // C++ parity intent (block-validator Start uses state->as_normal()):
    // prefer exact session prev head when known, otherwise seed from the masterchain
    // start context so MC parent waits do not stall at accepted_head=<none>.
    prev.iter().max().cloned().or_else(|| Some(min_masterchain_block_id.clone()))
}

fn sync_last_accepted_mc_head_from_block(
    group_impl: &mut ValidatorGroupImpl,
    block_id: &BlockIdExt,
) {
    if group_impl.shard.is_masterchain() {
        let prev = group_impl.last_accepted_mc_seqno.unwrap_or(0);
        group_impl.last_accepted_mc_seqno = Some(prev.max(block_id.seq_no));
        match group_impl.last_accepted_mc_block_id.as_ref() {
            Some(current) if current >= block_id => {}
            _ => group_impl.last_accepted_mc_block_id = Some(block_id.clone()),
        }
    }
}

fn sync_last_notified_mc_finalized_seqno(
    group_impl: &mut ValidatorGroupImpl,
    applied_top: &BlockIdExt,
) {
    // C++ parity (`block-accepter.cpp`): keep external MC-finalized cursor monotonic.
    let prev = group_impl.last_notified_mc_finalized_seqno.unwrap_or(0);
    group_impl.last_notified_mc_finalized_seqno = Some(prev.max(applied_top.seq_no));
}

fn should_suppress_stale_finalized_rebroadcast(
    last_notified_mc_finalized_seqno: Option<u32>,
    block_seqno: u32,
) -> bool {
    // C++ parity (`block-accepter.cpp`):
    // if (last_mc_finalized_seqno_ >= 2 && block.id.seqno() < last_mc_finalized_seqno_ - 2) {
    //   broadcast_mode = 0;
    // }
    matches!(
        last_notified_mc_finalized_seqno,
        Some(last_seqno) if last_seqno >= 2 && block_seqno < last_seqno - 2
    )
}

async fn candidate_validation_reference_top(
    engine: &dyn EngineOperations,
    info: &rtos_block::BlockInfo,
    candidate: &BlockIdExt,
) -> Result<Option<BlockIdExt>> {
    let (_, reference) = info.read_master_id()?.master_block_id();
    let mc = engine.load_state(&reference).await?;
    if mc.block_id() != &reference || !reference.shard().is_masterchain() {
        fail!("Candidate validation reference state identity differs");
    }
    if candidate.shard().is_masterchain() {
        Ok(Some(mc.block_id().clone()))
    } else {
        Ok(mc
            .shard_state_extra()?
            .shards()
            .find_shard(candidate.shard())?
            .map(|shard| shard.block_id().clone()))
    }
}

/// C++ block-validator.cpp:36-45 cancels next-block promises on StopRequested.
/// This wait only observes an accepted head; it owns no block/state writes.
async fn wait_for_mc_validation_parent_until_stop(
    accepted_mc_block_rx: tokio::sync::watch::Receiver<Option<BlockIdExt>>,
    candidate_block_id: &BlockIdExt,
    candidate_parent_block_id: &BlockIdExt,
    stop: &tokio_util::sync::CancellationToken,
) -> Result<()> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => fail!("MC validation parent wait cancelled by group stop"),
        result = wait_for_mc_validation_parent(
            accepted_mc_block_rx, candidate_block_id, candidate_parent_block_id,
        ) => result,
    }
}

async fn wait_for_mc_validation_parent(
    mut accepted_mc_block_rx: tokio::sync::watch::Receiver<Option<BlockIdExt>>,
    candidate_block_id: &BlockIdExt,
    candidate_parent_block_id: &BlockIdExt,
) -> Result<()> {
    //TODO: LK: add max timeout for parents waiting
    let mut logged_wait = false;
    loop {
        let accepted_block_id = accepted_mc_block_rx.borrow_and_update().clone();
        if should_reject_stale_mc_candidate(accepted_block_id.as_ref(), candidate_parent_block_id) {
            metrics::counter!("simplex_mc_fork_prevention_rejected").increment(1);
            fail!(
                "MC fork prevention: candidate {} builds upon {} \
                 but we already accepted {}",
                candidate_block_id,
                candidate_parent_block_id,
                accepted_block_id.as_ref().expect("stale branch must have accepted head")
            );
        }
        if should_wait_for_mc_validation_parent(
            accepted_block_id.as_ref(),
            candidate_parent_block_id,
        ) {
            if !logged_wait {
                logged_wait = true;
                log::debug!(
                    "MC validation wait started for candidate {} \
                     (parent={}, accepted_head={})",
                    candidate_block_id,
                    candidate_parent_block_id,
                    accepted_block_id
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_else(|| "<none>".to_string()),
                );
            }

            match accepted_mc_block_rx.changed().await {
                Ok(()) => continue,
                Err(_) => {
                    fail!(
                        "MC validation wait cancelled for candidate {} \
                         while waiting for accepted parent {}",
                        candidate_block_id,
                        candidate_parent_block_id
                    );
                }
            }
        }
        if logged_wait {
            log::debug!(
                "MC validation wait resolved for candidate {} \
                 (parent={}, accepted_head={})",
                candidate_block_id,
                candidate_parent_block_id,
                accepted_block_id
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "<none>".to_string()),
            );
        }
        return Ok(());
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub enum ValidatorGroupStatus {
    Created,
    EngineCreated,
    Sync,
    Active,
    Stopping,
    Stopped,
}

impl Display for ValidatorGroupStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ValidatorGroupStatus::Created => write!(f, "created"),
            ValidatorGroupStatus::EngineCreated => write!(f, "engine_created"),
            ValidatorGroupStatus::Sync => write!(f, "sync"),
            ValidatorGroupStatus::Active => write!(f, "active"),
            ValidatorGroupStatus::Stopping => write!(f, "stopping"),
            ValidatorGroupStatus::Stopped => write!(f, "stopped"),
        }
    }
}

impl ValidatorGroupStatus {
    pub fn metric_label(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::EngineCreated => "engine_created",
            Self::Sync => "sync",
            Self::Active => "active",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
        }
    }
}

impl ValidatorGroupStatus {
    pub fn before(&self, of: &ValidatorGroupStatus) -> bool {
        self <= of
    }
}

#[derive(Clone, Default)]
pub struct PipelineContext {
    blocks: VecDeque<Block>,
    states: VecDeque<Arc<ShardStateStuff>>,
}
impl Display for PipelineContext {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        if self.states.is_empty() {
            write!(f, "empty")?;
        } else {
            write!(f, "all prevs: ")?;
            for s in &self.states {
                write!(f, "{} ", s.block_id())?;
            }
        }
        Ok(())
    }
}
impl PipelineContext {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add(&mut self, state: Arc<ShardStateStuff>, block: Block, max_size: usize) {
        if self.blocks.len() > max_size {
            self.states.pop_front();
            self.blocks.pop_front();
            log::warn!(
                target: "validator",
                "Accelerated consensus max precollated blocks limit {max_size} reached, dropping old states"
            );
        }
        self.states.push_back(state);
        self.blocks.push_back(block);
    }
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
    pub fn clear(&mut self) {
        self.blocks.clear();
        self.states.clear();
    }
    pub fn last_id(&self) -> Option<&BlockIdExt> {
        self.states.iter().last().map(|b| b.block_id())
    }
}

/// Pre-built context for emitting `consensus.lifecycle.*` records for this
/// session. Captured once at `ValidatorGroup::new` (where the validator set,
/// local key, and trace collector are all in scope) so the stop / never_ran /
/// aborted records can be emitted from `stop()` and `Drop` without the outer
/// `ValidatorGroup`. The epoch is captured here so a never-ran future (which
/// never reaches `start()`) still routes to the correct epoch file
pub(crate) struct LifecycleStopCtx {
    tc: simplex::TraceCollector,
    workchain: i32,
    shard_hex: String,
    cc_seqno: u32,
    session_id_hex: String,
    our_idx: u32,
    our_pubkey: String,
    epoch_utime_since: u32,
}

impl LifecycleStopCtx {
    fn emit_stopped(&self, final_status: simplex::LifecycleFinalStatus) {
        self.tc.record_lifecycle_stopped(simplex::LifecycleStopped {
            ts: 0.0,
            workchain: self.workchain,
            shard_hex: self.shard_hex.clone(),
            cc_seqno: self.cc_seqno,
            session_id: self.session_id_hex.clone(),
            our_idx: self.our_idx,
            our_pubkey: self.our_pubkey.clone(),
            epoch_utime_since: self.epoch_utime_since,
            final_status,
        });
    }
}

/// Build the lifecycle stop-context for a member session. Returns `None` when
/// no trace collector is configured or the local key is not found in the set.
///
/// `epoch_utime_since` is the `utime_since` of the governing validator set
/// (ConfigParam 34 cur/next). It MUST be passed explicitly: the per-session
/// `validator_set` here is the calc_subset result built with `utime_since = 0`
/// (zeroed to keep session_id/opts hashing matching C++), so reading
/// `validator_set.utime_since()` would always yield 0
fn build_lifecycle_ctx(
    tc: simplex::TraceCollector,
    shard: &ShardIdent,
    cc_seqno: u32,
    session_id: &SessionId,
    local_key: &PrivateKey,
    validator_set: &ValidatorSet,
    epoch_utime_since: u32,
) -> Option<LifecycleStopCtx> {
    let our_pubkey = match local_key.pub_key() {
        Ok(k) => hex::encode(k),
        Err(e) => {
            log::warn!(target: "validator", "lifecycle: cannot read local pubkey: {e}");
            return None;
        }
    };
    let local_id = local_key.id();
    let our_idx = validator_set
        .list()
        .iter()
        .position(|d| d.compute_node_id_short().is_ok_and(|id| id.as_slice() == local_id.data()));
    let our_idx = match our_idx {
        Some(i) => i as u32,
        None => {
            log::warn!(target: "validator",
                "lifecycle: local key not found in validator set for session {:x}", session_id);
            return None;
        }
    };
    Some(LifecycleStopCtx {
        tc,
        workchain: shard.workchain_id(),
        shard_hex: format!("{:016x}", shard.shard_prefix_with_tag()),
        cc_seqno,
        session_id_hex: session_id.to_hex_string(),
        our_idx,
        our_pubkey,
        epoch_utime_since,
    })
}

/// First delay before a failed group start is tried again; it doubles after
/// each further failure up to `START_RETRY_CAP`. These are the delays with
/// which the reference consensus group retries resolving its initial state.
pub(crate) const START_RETRY_INITIAL: Duration = Duration::from_secs(10);
pub(crate) const START_RETRY_CAP: Duration = Duration::from_secs(300);

/// Consecutive failed starts of one group and when the next may run.
#[derive(Debug, Default)]
pub(crate) struct StartBackoff {
    failures: u32,
    retry_at: Option<tokio::time::Instant>,
}

impl StartBackoff {
    /// The delay after the `failures`-th consecutive failure (counted from 1).
    pub(crate) fn delay_after(failures: u32) -> Duration {
        let doublings = failures.saturating_sub(1).min(31);
        START_RETRY_INITIAL
            .checked_mul(1u32 << doublings)
            .map_or(START_RETRY_CAP, |delay| delay.min(START_RETRY_CAP))
    }

    /// Records a failure at `now` and returns the delay before the next attempt.
    pub(crate) fn record_failure(&mut self, now: tokio::time::Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let delay = Self::delay_after(self.failures);
        self.retry_at = Some(now.checked_add(delay).unwrap_or(now));
        delay
    }

    pub(crate) fn record_success(&mut self) {
        self.failures = 0;
        self.retry_at = None;
    }

    pub(crate) fn failures(&self) -> u32 {
        self.failures
    }

    /// Whether an attempt may run at `now`.
    pub(crate) fn admits(&self, now: tokio::time::Instant) -> bool {
        self.retry_at.is_none_or(|at| now >= at)
    }

    /// Whether a failed start has waited out its delay at `now`.
    pub(crate) fn retry_due(&self, now: tokio::time::Instant) -> bool {
        self.failures > 0 && self.admits(now)
    }
}

pub struct ValidatorGroupImpl {
    local_id: PublicKeyHash,
    prev_block_ids: PrevBlockHistory, //Vec<BlockIdExt>,
    pipeline_context: PipelineContext,
    expected_current_round: u32,
    expected_collation_round: u32,
    is_collator: bool,
    is_accelerated_consensus_enabled: bool,
    is_pipeline_context_enabled: bool,

    shard: ShardIdent,
    session_id: SessionId,
    session: Option<SessionHolderPtr>,
    #[allow(dead_code)]
    consensus_type: ConsensusType,

    min_masterchain_block_id: Option<BlockIdExt>,
    cc_seqno: u32,
    min_ts: SystemTime,

    #[allow(dead_code)]
    replay_finished: bool,

    status: ValidatorGroupStatus,
    start_pending: bool,
    /// Spaces out the attempts to start a group whose start failed.
    start_backoff: StartBackoff,

    /// Highest MC block seqno accepted (committed) in this session.
    /// Used for MC fork prevention: reject candidates building on stale heads.
    last_accepted_mc_seqno: Option<u32>,
    /// Exact MC block identity accepted (or externally notified) as the current head.
    /// Used for C++-parity stale-branch rejection in MC validation.
    last_accepted_mc_block_id: Option<BlockIdExt>,
    /// Highest external MC-finalized notification seqno delivered via `notify_mc_finalized`.
    /// Used to suppress stale finalized block rebroadcasts (`block-accepter.cpp` parity).
    last_notified_mc_finalized_seqno: Option<u32>,

    /// Lifecycle JSONL emission context (`None` when stats collection is off or
    /// the local key is not in the set). The flags make `sessionStarted` /
    /// `sessionStopped` emission idempotent across the multiple GC paths and the
    /// `Drop` safety net.
    lifecycle: Option<LifecycleStopCtx>,
    /// Set once `start()` runs (session began validating). Decides `aborted`
    /// (started) vs `never_ran` (never started) at `Drop`.
    ever_started: bool,
    /// `sessionStarted` already emitted (avoid duplicate started records).
    started_emitted: bool,
    /// A terminal `sessionStopped` record was already emitted.
    stopped_emitted: bool,
}

impl Drop for ValidatorGroupImpl {
    fn drop(&mut self) {
        // Does not stop the session to avoid database deletion on validator-manager crash.
        log::info!(target: "validator",
            "SESSION_LIFECYCLE: dropped shard={} cc_seqno={} session_id={:x} final_status={} \
             has_engine={}",
            self.shard, self.cc_seqno, self.session_id, self.status, self.session.is_some());
        // Lifecycle safety net: a member/future group can be dropped without a
        // clean stop() (e.g. a pre-created future removed from the map, or live
        // sessions at process shutdown). Emit the terminal record exactly once.
        // never_ran if it never validated, otherwise aborted (trace incomplete).
        if !self.stopped_emitted {
            if let Some(ctx) = self.lifecycle.as_ref() {
                let status = if self.ever_started {
                    simplex::LifecycleFinalStatus::Aborted
                } else {
                    simplex::LifecycleFinalStatus::NeverRan
                };
                ctx.emit_stopped(status);
            }
            self.stopped_emitted = true;
        }
    }
}

impl ValidatorGroupImpl {
    /// Create the consensus engine (session) without starting the validation queue.
    ///
    /// Two-phase activation (C++ parity): `create_engine()` materializes the consensus
    /// session so future groups have a pre-initialized engine. `start()` then spawns
    /// the validation queue processor and calls `Session::start(initial_block_seqno)`
    /// to begin consensus. If `create_engine()` was not called (e.g. the group was
    /// promoted directly), `start()` creates the session inline as a fallback.
    fn create_engine(
        &mut self,
        g: Arc<ValidatorGroup>,
        session_listener: SessionListenerPtr,
    ) -> Result<()> {
        if self.session.is_some() {
            log::debug!(target: "validator",
                "create_engine: session already exists for shard={} cc_seqno={}, skipping",
                self.shard, self.cc_seqno);
            return Ok(());
        }
        if self.status >= ValidatorGroupStatus::Stopping {
            fail!("Inactive session cannot have engine created! {}", self.info())
        }

        log::info!(target: "validator",
            "SESSION_LIFECYCLE: create_engine shard={} cc_seqno={} session_id={:x} \
             consensus={} status={} -> engine_created",
            self.shard, self.cc_seqno, self.session_id,
            self.consensus_type, self.status);
        let session = self.create_consensus_session(g, session_listener)?;
        self.session = Some(session);
        self.status = ValidatorGroupStatus::EngineCreated;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        &mut self,
        session_listener: SessionListenerPtr,
        prev: Vec<BlockIdExt>,
        min_masterchain_block_id: BlockIdExt,
        min_ts: SystemTime,
        g: Arc<ValidatorGroup>,
        rt: tokio::runtime::Handle,
    ) -> Result<()> {
        if self.status >= ValidatorGroupStatus::Stopping {
            fail!("Inactive session cannot be started! {}", self.info())
        }

        let initial_accepted_mc_block_id = initial_accepted_mc_head_from_start_inputs(
            &self.shard,
            &prev,
            &min_masterchain_block_id,
        );

        self.prev_block_ids.update_prev(prev);
        self.min_masterchain_block_id = Some(min_masterchain_block_id.clone());
        self.min_ts = min_ts;
        if self.shard.is_masterchain() {
            self.last_accepted_mc_seqno = Some(min_masterchain_block_id.seq_no);
            self.last_accepted_mc_block_id = initial_accepted_mc_block_id;
        }

        if self.session.is_none() {
            log::info!(target: "validator",
                "SESSION_LIFECYCLE: create_session_at_start shard={} cc_seqno={} consensus={}",
                self.shard, self.cc_seqno, self.consensus_type);
            let session = self.create_consensus_session(g.clone(), session_listener)?;
            self.session = Some(session);
        }

        if let Some(session) = &self.session {
            log::info!(target: "validator",
                "SESSION_LIFECYCLE: session.start(prevs={}, min_mc={}) shard={} cc_seqno={}",
                self.prev_block_ids.display_prevs(),
                min_masterchain_block_id,
                self.shard,
                self.cc_seqno
            );
            let (session_prevs, session_mc) =
                g.recovered_session_start.clone().unwrap_or_else(|| {
                    (self.prev_block_ids.get_prevs().to_vec(), min_masterchain_block_id.clone())
                });
            session.start(session_prevs, session_mc);
        }

        log::info!(target: "validator",
            "SESSION_LIFECYCLE: start shard={} cc_seqno={} session_id={:x} consensus={} \
             mc_init_seqno={} status={} -> sync",
            self.shard, self.cc_seqno, self.session_id, self.consensus_type,
            self.min_masterchain_block_id.as_ref().map_or(0, |id| id.seq_no),
            self.status);

        let g_clone = g.clone();
        let receiver = g.receiver.lock().unwrap().take().ok_or_else(|| {
            error!("Receiver already taken - session cannot be started multiple times")
        })?;
        g.spawn_task(&rt.clone(), async move {
            process_validation_queue(receiver, g_clone.clone(), rt).await;
        });

        log::debug!(target: "validator",
            "Validation queue spawned for shard={} cc_seqno={}, options={:?}",
            self.shard, self.cc_seqno, g.consensus_options);

        // Lifecycle: emit sessionStarted at the -> Sync transition (the member
        // session begins validating). Build the full validator set from the
        // session's ValidatorSet. Idempotent per process via started_emitted.
        if self.lifecycle.is_some() && !self.started_emitted {
            if let Some(ctx) = self.lifecycle.as_ref() {
                let validators = g
                    .validator_set
                    .list()
                    .iter()
                    .enumerate()
                    .map(|(i, d)| simplex::LifecycleValidator {
                        idx: i as u32,
                        pubkey: hex::encode(d.consensus_public_key_bytes()),
                        adnl: get_adnl_id(d).ok().map(|id| hex::encode(id.data())),
                        weight: d.weight.to_string(),
                    })
                    .collect();
                ctx.tc.record_lifecycle_started(simplex::LifecycleStarted {
                    ts: 0.0,
                    workchain: ctx.workchain,
                    shard_hex: ctx.shard_hex.clone(),
                    cc_seqno: ctx.cc_seqno,
                    session_id: ctx.session_id_hex.clone(),
                    our_idx: ctx.our_idx,
                    our_pubkey: ctx.our_pubkey.clone(),
                    epoch_utime_since: ctx.epoch_utime_since,
                    validators,
                });
            }
            self.started_emitted = true;
        }
        if self.lifecycle.is_some() {
            self.ever_started = true;
        }

        self.status = ValidatorGroupStatus::Sync;
        Ok(())
    }

    fn prepare_start(&mut self) -> bool {
        if self.start_pending {
            return false;
        }
        match self.status {
            ValidatorGroupStatus::Created | ValidatorGroupStatus::EngineCreated => {}
            _ => return false,
        }
        if !self.start_backoff.admits(tokio::time::Instant::now()) {
            return false;
        }
        self.start_pending = true;
        true
    }

    // Admission failed before touching the consensus engine. Release only the
    // start reservation: a pre-created session is still owned and must be kept.
    fn release_start_reservation(&mut self) {
        self.start_pending = false;
    }

    /// The consensus engine refused to start. The next attempt waits out the
    /// backoff, so a start that keeps failing neither retries at every
    /// masterchain block nor commits a retained history anchor (one per start
    /// masterchain block) for each of them.
    fn reset_after_start_failure(&mut self) {
        let delay = self.start_backoff.record_failure(tokio::time::Instant::now());
        log::warn!(target: "validator",
            "SESSION_LIFECYCLE: reset_after_failure shard={} cc_seqno={} session_id={:x} \
             status={} failures={} -> retry in {}s (existing session ownership retained)",
            self.shard, self.cc_seqno, self.session_id, self.status,
            self.start_backoff.failures(), delay.as_secs());
        self.start_pending = false;
        self.status = if self.session.is_some() {
            ValidatorGroupStatus::EngineCreated
        } else {
            ValidatorGroupStatus::Created
        };
    }

    /// Get the consensus type for this validator group
    #[allow(dead_code)]
    pub fn get_consensus_type(&self) -> ConsensusType {
        self.consensus_type
    }

    /// Check if session is active
    #[allow(dead_code)]
    pub fn has_session(&self) -> bool {
        self.session.is_some()
    }

    /// Get simplex session pointer for simplex-specific operations (e.g., MC finalization)
    /// Returns None if this is not a simplex session
    #[allow(dead_code)]
    pub fn get_simplex_session(&self) -> Option<super::consensus::SimplexSessionPtr> {
        self.session.as_ref().and_then(|s| s.get_simplex_session())
    }

    /// Create a consensus session based on the group's consensus type
    ///
    /// This method encapsulates all consensus-specific session creation logic,
    /// making it easy to switch between catchain and simplex implementations.
    /// Returns a `SessionHolderPtr` for direct access to `SessionHolder` methods.
    fn create_consensus_session(
        &self,
        g: Arc<ValidatorGroup>,
        listener: SessionListenerPtr,
    ) -> Result<SessionHolderPtr> {
        use super::consensus::ConsensusFactory;
        #[cfg(test)]
        use super::{consensus::SessionNode, validator_utils::validatordescr_to_session_node};

        let block_sync_params_with_identity = g
            .block_sync_overlay_params
            .clone()
            .map(|p| p.with_identity(g.shard.clone(), g.session_id.clone()));
        let block_sync_attached = block_sync_params_with_identity.is_some();

        let db_root = format!("{}/catchains", g.engine.db_root_dir()?);
        match &g.consensus_options {
            #[cfg(test)]
            ConsensusOptions::Catchain(catchain_options) => {
                let is_masterchain = g.shard.is_masterchain();
                let nodes: Vec<SessionNode> = g
                    .validator_set
                    .list()
                    .iter()
                    .map(validatordescr_to_session_node)
                    .collect::<Result<_>>()?;

                let overlay_manager: ConsensusOverlayManagerPtr =
                    Arc::new(ConsensusOverlayManagerImpl::new(
                        g.engine.validator_network(),
                        g.validator_list_id.clone(),
                        block_sync_params_with_identity,
                    ));
                ConsensusFactory::create_catchain_based_session(
                    catchain_options,
                    &g.session_id,
                    nodes,
                    &g.local_key,
                    db_root,
                    g.general_session_info.catchain_seqno,
                    g.allow_unsafe_self_blocks_resync,
                    overlay_manager,
                    listener,
                    is_masterchain,
                )
            }
            ConsensusOptions::Simplex(simplex_options) => {
                if let Some(runtime) = &g.authenticated_runtime {
                    let overlay_manager: ConsensusOverlayManagerPtr =
                        Arc::new(ConsensusOverlayManagerImpl::new(
                            g.engine.validator_network(),
                            g.validator_list_id.clone(),
                            block_sync_params_with_identity,
                        ));
                    let mut admission = g.namespace_admission.lock().unwrap();
                    if let Some(failure) = admission.failed.as_mut() {
                        if !failure.retry_cleanup() {
                            fail!("Prior normal constructor is not drained: {failure}");
                        }
                        admission.failed = None;
                        if let Some(token) = admission.reservation.take() {
                            token.release();
                        }
                    }
                    if admission.reservation.is_none() {
                        admission.reservation = Some(g.engine.reserve_normal_session_namespace(runtime)?
                            .ok_or_else(|| error!("Session namespace is occupied; retry after generation change"))?);
                    }
                    let created = ConsensusFactory::create_simplex_authenticated_session(
                        simplex_options,
                        runtime.clone(),
                        &g.local_key,
                        db_root,
                        overlay_manager,
                        listener,
                        g.engine.trace_collector(),
                        g.durable_finality_sink.get().cloned(),
                        g.delivered_finality_sink.get().cloned().flatten(),
                        g.consensus_signer.clone(),
                    );
                    return match created {
                        Ok(session) => {
                            let entry = session_protocol_entry_line(
                                &g.shard,
                                g.general_session_info.catchain_seqno,
                                &g.session_id,
                                simplex_options.protocol,
                                block_sync_attached,
                            );
                            log::info!(target: "validator", "{entry}");
                            Ok(session)
                        }
                        Err(failure) if failure.cleanup_drained() => {
                            if let Some(token) = admission.reservation.take() {
                                token.release();
                            }
                            Err(failure.into_error())
                        }
                        Err(failure) => {
                            let error = error!("Normal session construction retains undrained ownership: {failure}");
                            admission.failed = Some(failure);
                            Err(error)
                        }
                    };
                }
                // There is no signer-less Simplex session: a session of either
                // role is created only from the manager's authenticated runtime,
                // and a validator session only with its custody signer.
                fail!("A Simplex session requires the authenticated runtime of its admission")
            }
            #[cfg(test)]
            ConsensusOptions::Emulator(emulator_options) => {
                let nodes: Vec<SessionNode> = g
                    .validator_set
                    .list()
                    .iter()
                    .map(validatordescr_to_session_node)
                    .collect::<Result<_>>()?;

                ConsensusFactory::create_emulator_based_session(
                    emulator_options,
                    &g.session_id,
                    &g.shard,
                    nodes,
                    &g.local_key,
                    listener,
                )
            }
        }
    }

    pub fn info_round(&self, round: u32) -> String {
        let next_seqno = self
            .prev_block_ids
            .get_next_seqno()
            .map_or("".to_owned(), |seqno| format!(", {} next seqno", seqno));
        format!(
            "session_status: id {:x}, shard {}{}, {}, cc_seqno {}, mc_initial_seqno {}, round {}, prevs {}",
            self.session_id,
            self.shard,
            next_seqno,
            self.status,
            self.cc_seqno,
            self.min_masterchain_block_id.as_ref().map_or(0, |id| id.seq_no),
            round,
            self.prev_block_ids
        )
    }

    pub fn info(&self) -> String {
        self.info_round(self.expected_current_round)
    }

    // Initializes structure
    pub(crate) fn new(
        local_id: &PublicKeyHash,
        shard: ShardIdent,
        cc_seqno: u32,
        session_id: SessionId,
        is_accelerated_consensus_enabled: bool,
        is_pipeline_context_enabled: bool,
        consensus_type: ConsensusType,
        lifecycle: Option<LifecycleStopCtx>,
    ) -> ValidatorGroupImpl {
        log::info!(target: "validator",
            "SESSION_LIFECYCLE: created shard={} cc_seqno={} session_id={:x} consensus={} local_id={}",
            shard, cc_seqno, session_id, consensus_type, local_id);

        let prev_block_ids = PrevBlockHistory::with_shard(&shard);
        ValidatorGroupImpl {
            local_id: local_id.clone(),
            is_accelerated_consensus_enabled,
            is_pipeline_context_enabled,
            min_masterchain_block_id: None,
            cc_seqno,
            min_ts: SystemTime::now(),
            status: ValidatorGroupStatus::Created,
            start_pending: false,
            start_backoff: StartBackoff::default(),
            expected_current_round: 0,
            expected_collation_round: 0,
            is_collator: false,

            shard,
            session_id,
            session: None,
            consensus_type,
            prev_block_ids,
            pipeline_context: PipelineContext::new(),

            replay_finished: false,
            last_accepted_mc_seqno: None,
            last_accepted_mc_block_id: None,
            last_notified_mc_finalized_seqno: None,
            lifecycle,
            ever_started: false,
            started_emitted: false,
            stopped_emitted: false,
        }
    }

    /*
       pub fn update_next_validator_set(&mut self, catchain_seqno: u32, curr_set: &[ValidatorDescr], next_set: &[ValidatorDescr]) {
           self.reliable_queue.switch_queue(catchain_seqno, curr_set, next_set);
       }
    */

    fn finish_round(&mut self, round: u32, is_block_ours: bool, is_block_skipped: bool) {
        // SIMPLEX_ROUNDLESS: bypass round-based invariants for Simplex
        // When round == SIMPLEX_ROUNDLESS, skip expected_current_round tracking entirely.
        // Simplex uses seqno-based tracking instead of round-based tracking.
        if is_simplex_roundless(round) {
            // In Simplex roundless mode:
            // - Don't validate or advance expected_current_round
            // - Don't validate or advance expected_collation_round
            // - Still handle pipeline_context clearing for non-ours blocks
            // - Still track is_collator for logging purposes

            if !is_block_ours {
                if self.is_collator && !is_block_skipped {
                    if self.is_accelerated_consensus_enabled {
                        log::info!(
                            target: "validator",
                            "COLLATOR STATUS: Node {} lost collator status for session {} in shard ({}) [SIMPLEX_ROUNDLESS]",
                            self.local_id,
                            self.session_id.to_hex_string(),
                            self.shard
                        );
                    }
                    self.is_collator = false;
                }

                // Clear pipeline context when another validator's block is committed.
                // With notarized-parent collation, our precollated blocks may be built on
                // a parent that is now stale (another branch was committed). Conservative
                // but correct: the next collation will re-derive from the current FSM parent.
                if !self.pipeline_context.is_empty() {
                    log::trace!(
                        target: "validator",
                        "Flushing collation pipeline [SIMPLEX_ROUNDLESS]"
                    );
                    self.pipeline_context.clear();
                }
            }
            return;
        }

        // Standard round-based tracking (validator-session / catchain mode)
        if round != self.expected_current_round {
            log::error!(
                target: "validator",
                "round {round} != expected_current_round {}, expected_current_round sequence violation",
                self.expected_current_round
            );
        }

        self.expected_current_round = round + 1;

        if is_block_ours {
            if self.expected_current_round > self.expected_collation_round {
                if !self.pipeline_context.is_empty() {
                    log::error!(
                        target: "validator",
                        "INTERNAL ERROR: Commit vs collation sequence violation on round {round} \
                        (expected_current_round = {}, expected_collation_round = {}). Flushing pipeline",
                        self.expected_current_round,
                        self.expected_collation_round
                    );
                    self.pipeline_context.clear();
                }

                self.expected_collation_round = self.expected_current_round;
            }
        } else {
            if self.is_collator && !is_block_skipped && self.is_accelerated_consensus_enabled {
                log::info!(
                    target: "validator",
                    "COLLATOR STATUS: Node {} lost collator status for session {} in shard ({}) on round {round}",
                    self.local_id,
                    self.session_id.to_hex_string(),
                    self.shard
                );
                self.is_collator = false;
            }

            if !self.pipeline_context.is_empty() {
                log::info!(target: "validator", "Flushing collation pipeline on round {}", round);
                self.pipeline_context.clear();
            }

            self.expected_collation_round = self.expected_current_round;
        }
    }
}

/// Fixed by the first stop request; a later request with another policy fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StopPolicy {
    Preserve,
    Destroy,
    /// Preserve the database, keep the namespace lease after teardown and
    /// prepare the drained namespace for retirement.
    PrepareRetirement,
}

/// Retirement preparation relies on the scan's own hard item and byte caps.
pub(crate) struct RetirementBudget;
impl simplex::finality_recovery::SourceHistoryDebtBudget for RetirementBudget {
    fn step(&self) -> Result<()> {
        Ok(())
    }
    fn workspace(&self, _: usize) -> Result<()> {
        Ok(())
    }
    fn read_bytes(&self, _: usize) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct NormalNamespaceAdmission {
    reservation: Option<super::finality_recovery_owner::RecoveryReservation>,
    failed: Option<simplex::SessionCreationFailure>,
}

pub struct ValidatorGroup {
    general_session_info: Arc<GeneralSessionInfo>,
    local_key: PrivateKey,
    local_identity: Option<consensus_common::ValidatorIdentity>,
    consensus_options: ConsensusOptions,
    is_accelerated_consensus_enabled: bool,
    session_id: SessionId,
    shard: ShardIdent,
    validator_list_id: ValidatorListHash,

    engine: Arc<dyn EngineOperations>,
    validator_set: ValidatorSet,
    // Constructed once from the manager's governing session identity and subset.
    // An invalid PQ snapshot remains an error, never a classical fallback.
    pq_session: std::result::Result<Option<rtos_api::pq_finality::PqSessionContext>, String>,
    authenticated_runtime:
        Option<Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>>,
    /// The custody store that matches exactly the descriptor the committee
    /// records for this node, selected once by the manager. A validator session
    /// signs only with it; an observer group has none.
    consensus_signer: Option<simplex::SessionSigner>,
    recovered_session_start: Option<(Vec<BlockIdExt>, BlockIdExt)>,
    namespace_admission: Mutex<NormalNamespaceAdmission>,
    durable_finality_sink:
        tokio::sync::OnceCell<consensus_common::finality_delivery::DurableFinalitySinkPtr>,
    delivered_finality_sink:
        tokio::sync::OnceCell<Option<simplex::finality_delivery::DeliveredCompletionSink>>,
    #[allow(dead_code)]
    allow_unsafe_self_blocks_resync: bool,

    group_impl: Arc<MutexWrapper<ValidatorGroupImpl>>,
    tasks: TaskTracker,
    task_admission_closed: Mutex<bool>,
    task_panicked: Arc<AtomicBool>,
    teardown_drained: AtomicBool,
    /// The checked stop drained and the session's own storage instance was
    /// verified torn down (or the group never ran a session).
    storage_close_verified: AtomicBool,
    pub(super) stop_requested: CancellationToken,
    #[cfg(test)]
    session_exit_observed: CancellationToken,
    stop_completion: Mutex<
        Option<(StopPolicy, tokio::sync::watch::Receiver<Option<std::result::Result<(), String>>>)>,
    >,
    retirement_outcome: Mutex<Option<super::retirement_preparation::RetirementOutcome>>,
    /// Stable owner of the namespace lease while retirement is prepared, so an
    /// unwinding preparation can never drop the token.
    retirement_lease: Mutex<Option<super::finality_recovery_owner::RecoveryReservation>>,
    #[cfg(test)]
    retirement_scans_started: AtomicUsize,
    #[cfg(test)]
    panic_in_retirement_for_test: AtomicBool,
    /// Validator-side cache/resolver for speculative shard states.
    ///
    /// Simplex delivers candidate observations through `SessionListener`.
    /// We persist those observations here and resolve parent states before
    /// falling back to `engine.wait_state()`.
    candidate_relays: Mutex<super::propagation::CandidateRelayDeduplicator>,
    state_resolver_cache: Arc<tokio::sync::Mutex<StateResolverCache>>,
    action_queue: tokio::sync::mpsc::UnboundedSender<ValidationAction>,
    callback: Arc<dyn SessionListener + Send + Sync>,
    receiver: Arc<Mutex<Option<tokio::sync::mpsc::UnboundedReceiver<ValidationAction>>>>,

    last_validation_time: Arc<AtomicU64>,
    last_collation_time: Arc<AtomicU64>,
    is_collating: Arc<AtomicBool>,
    accepted_mc_seqno_tx: tokio::sync::watch::Sender<Option<u32>>,
    accepted_mc_block_tx: tokio::sync::watch::Sender<Option<BlockIdExt>>,
    /// Set by the validation queue on prolonged inactivity, cleared on any action.
    pub stalled: Arc<AtomicBool>,
    /// Block-sync overlay membership and authorization; `Some` only when this shard has
    /// `simplex_config_v2.protocol_version=1`
    block_sync_overlay_params: Option<consensus_common::BlockSyncOverlayParams>,
    /// Set once the refusal of an unsupported Simplex protocol has been
    /// reported, so a refused group logs one error for its whole lifetime.
    pub(super) protocol_refusal_reported: AtomicBool,
}

impl ResolverBackend for ValidatorGroup {
    fn request_candidate_availability(
        &self,
        block_id: BlockIdExt,
        opts: EnsureCandidateAvailabilityOptions,
    ) {
        // Reverse bridge:
        // StateResolverCache -> ValidatorGroup (ResolverBackend) -> SimplexSession.
        // This keeps cache/resolver logic independent from simplex internals.
        let group_impl = self.group_impl.clone();
        let session_id = self.session_id.clone();
        let shard = self.shard.clone();
        self.spawn_root_task(&tokio::runtime::Handle::current(), async move {
            let simplex_session = group_impl.execute_sync(|gi| gi.get_simplex_session()).await;
            match simplex_session {
                Some(session) => {
                    log::info!(
                        target: "simplex_resolver",
                        "ResolverBackend::request_candidate_availability session_id={:x} shard={} block_id={} purpose={:?}",
                        session_id,
                        shard,
                        block_id,
                        opts.purpose,
                    );
                    session.ensure_candidate_available(block_id, opts);
                }
                None => {
                    log::warn!(
                        target: "simplex_resolver",
                        "ResolverBackend::request_candidate_availability: no simplex session for shard={} block_id={}",
                        shard,
                        block_id,
                    );
                }
            }
        });
    }
}

impl ValidatorGroup {
    /// Reauthenticate persisted session floors before publishing a restarted group.
    /// Current admission must still match; disk metadata grants no signing rights.
    pub async fn with_recovered_authenticated_runtime(
        mut self,
        current: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
    ) -> Result<Self> {
        let root = std::path::PathBuf::from(self.engine.db_root_dir()?).join("catchains");
        let namespace = current
            .runtime_directory(root.to_str().ok_or_else(|| error!("Invalid consensus DB root"))?)?;
        let record =
            simplex::finality_recovery::locate_session_start(std::path::Path::new(&namespace))?;
        let Some(record) = record else {
            return self.with_authenticated_runtime(current);
        };
        let authenticated = super::retired_session_auth::authenticate_retired_session(
            self.engine.as_ref(),
            &record,
        )
        .await?;
        if let Some(field) = current.admission_mismatch(authenticated.runtime()) {
            fail!(
                "Recovered session admission differs from current authenticated admission: {field}"
            );
        }
        self.recovered_session_start = Some((
            authenticated.record().prev_blocks.clone(),
            authenticated.record().start_masterchain.clone(),
        ));
        self.with_authenticated_runtime(authenticated.runtime().clone())
    }

    /// Frozen membership and role used to decide whether a live group can be reused.
    pub fn authenticated_runtime(
        &self,
    ) -> Option<&Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>> {
        self.authenticated_runtime.as_ref()
    }

    /// Attach the manager's frozen governing snapshot before publishing the group.
    /// Authentication of the governing state belongs to the caller; this boundary
    /// rejects mismatched options, committee, session and local transport identity.
    pub fn with_authenticated_runtime(
        mut self,
        runtime: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
    ) -> Result<Self> {
        use consensus_common::session_runtime::LocalRole;
        if self.authenticated_runtime.is_some() {
            fail!("A published runtime binding cannot be replaced");
        }
        if &runtime.pin().zerostate != self.engine.zerostate_id()? {
            fail!("Authenticated runtime differs from the engine network anchor");
        }
        // Only test builds have a non-Simplex group.
        #[cfg_attr(not(test), allow(irrefutable_let_patterns))]
        let ConsensusOptions::Simplex(options) = &self.consensus_options
        else {
            fail!("Authenticated Simplex runtime requires Simplex options");
        };
        if runtime.session_id() != &self.session_id
            || runtime.shard() != &self.shard
            || runtime.catchain_seqno() != self.general_session_info.catchain_seqno
            || runtime.committee() != self.validator_set.list()
            || runtime.local_adnl().data() != self.local_key.id().data()
            || runtime.protocol() != options.protocol
            || runtime.carrier_version() != options.proto_version
            || runtime.slots_per_leader_window() != options.slots_per_leader_window
            || runtime.wire_profile() != options.wire_profile
        {
            fail!("Authenticated runtime differs from group identity or options");
        }
        self.local_identity = match runtime.local_role() {
            LocalRole::Observer => None,
            LocalRole::Validator(index) => {
                Some(consensus_common::ValidatorIdentity::from_descriptor(
                    runtime.committee().get(index as usize).ok_or_else(|| {
                        error!("Authenticated local validator index out of range")
                    })?,
                )?)
            }
        };
        self.pq_session = Ok(runtime.pq_context().cloned());
        self.authenticated_runtime = Some(runtime);
        Ok(self)
    }

    /// Attach the consensus signer the manager selected from custody. The group
    /// must already carry its runtime, admitted as the validator the signer was
    /// selected for, at the committee member whose descriptor records exactly
    /// the signer's key.
    pub fn with_consensus_signer(mut self, signer: simplex::SessionSigner) -> Result<Self> {
        use consensus_common::session_runtime::LocalRole;
        if self.consensus_signer.is_some() {
            fail!("A selected consensus signer cannot be replaced");
        }
        let runtime = self.authenticated_runtime.as_ref().ok_or_else(|| {
            error!("A consensus signer requires the group's authenticated runtime")
        })?;
        let LocalRole::Validator(index) = runtime.local_role() else {
            fail!("An observer group takes no consensus signer");
        };
        let member = runtime
            .committee()
            .get(index as usize)
            .ok_or_else(|| error!("Authenticated local validator index out of range"))?;
        if &member.validator_id()? != signer.validator()
            || member.pq_key().is_none()
            || member.pq_key() != signer.descriptor().pq_key()
        {
            fail!("The consensus signer was selected for a different committee member");
        }
        self.consensus_signer = Some(signer);
        Ok(self)
    }

    /// The consensus signer this group's validator session signs with, if any.
    pub fn consensus_signer(&self) -> Option<&simplex::SessionSigner> {
        self.consensus_signer.as_ref()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        general_session_info: Arc<GeneralSessionInfo>,
        local_key: PrivateKey,
        session_id: SessionId,
        validator_list_id: ValidatorListHash,
        validator_set: ValidatorSet,
        epoch_utime_since: u32,
        consensus_options: ConsensusOptions,
        engine: Arc<dyn EngineOperations>,
        allow_unsafe_self_blocks_resync: bool,
        block_sync_overlay_params: Option<consensus_common::BlockSyncOverlayParams>,
    ) -> Self {
        let consensus_type = consensus_options.consensus_type();
        let is_accelerated = consensus_options.is_accelerated_consensus_enabled();
        let is_pipeline_context_enabled = consensus_options.is_pipeline_context_enabled();

        // Capture the lifecycle stop-context now (validator set, local key, and
        // trace collector are all in scope). Carried into the impl so stop() /
        // Drop can emit terminal records without the outer ValidatorGroup.
        let lifecycle = engine.trace_collector().and_then(|tc| {
            build_lifecycle_ctx(
                tc,
                &general_session_info.shard,
                general_session_info.catchain_seqno,
                &session_id,
                &local_key,
                &validator_set,
                epoch_utime_since,
            )
        });
        let group_impl = ValidatorGroupImpl::new(
            local_key.id(),
            general_session_info.shard.clone(),
            general_session_info.catchain_seqno,
            session_id.clone(),
            is_accelerated,
            is_pipeline_context_enabled,
            consensus_type,
            lifecycle,
        );
        let id = format!("Val. group {} {:x}", general_session_info.shard, session_id);
        let (listener, receiver) = ValidatorSessionListener::create(
            session_id.clone(),
            general_session_info.shard.clone(),
        );
        let action_queue = listener.queue_sender();
        let (accepted_mc_seqno_tx, _accepted_mc_seqno_rx) = tokio::sync::watch::channel(None);
        let (accepted_mc_block_tx, _accepted_mc_block_rx) = tokio::sync::watch::channel(None);

        log::trace!(target: "validator", "Creating validator group: {}, consensus_type: {}", id, consensus_type);
        let pq_session = if validator_set
            .list()
            .iter()
            .any(|v| matches!(v.key, rtos_block::ValidatorKey::Pq(_)))
        {
            rtos_api::pq_finality::PqSessionContext::from_authenticated_session_members(
                session_id.clone(),
                general_session_info.shard.clone(),
                general_session_info.catchain_seqno,
                validator_set.list().to_vec(),
            )
            .map(Some)
            .map_err(|e| e.to_string())
        } else {
            Ok(None)
        };
        // A post-quantum group learns its local identity only from the runtime
        // the manager admitted it with, never from a transport key it holds.
        let local_identity =
            if matches!(&pq_session, Ok(None)) { Some(local_key.clone().into()) } else { None };
        ValidatorGroup {
            shard: general_session_info.shard.clone(),
            general_session_info,
            local_key,
            local_identity,
            validator_list_id,
            session_id,
            validator_set,
            pq_session,
            authenticated_runtime: None,
            consensus_signer: None,
            recovered_session_start: None,
            durable_finality_sink: tokio::sync::OnceCell::new(),
            delivered_finality_sink: tokio::sync::OnceCell::new(),
            namespace_admission: Mutex::new(NormalNamespaceAdmission::default()),
            candidate_relays: Mutex::new(Default::default()),
            consensus_options,
            is_accelerated_consensus_enabled: is_accelerated,
            engine,
            allow_unsafe_self_blocks_resync,
            group_impl: Arc::new(MutexWrapper::new(group_impl, id)),
            tasks: TaskTracker::new(),
            task_admission_closed: Mutex::new(false),
            task_panicked: Arc::new(AtomicBool::new(false)),
            teardown_drained: AtomicBool::new(false),
            storage_close_verified: AtomicBool::new(false),
            stop_requested: CancellationToken::new(),
            #[cfg(test)]
            session_exit_observed: CancellationToken::new(),
            stop_completion: Mutex::new(None),
            retirement_outcome: Mutex::new(None),
            retirement_lease: Mutex::new(None),
            #[cfg(test)]
            retirement_scans_started: AtomicUsize::new(0),
            #[cfg(test)]
            panic_in_retirement_for_test: AtomicBool::new(false),
            state_resolver_cache: Arc::new(tokio::sync::Mutex::new(StateResolverCache::new())),
            action_queue,
            callback: Arc::new(listener),
            receiver: Arc::new(Mutex::new(Some(receiver))),
            last_validation_time: Arc::new(AtomicU64::new(0)),
            last_collation_time: Arc::new(AtomicU64::new(0)),
            is_collating: Arc::new(AtomicBool::new(false)),
            accepted_mc_seqno_tx,
            accepted_mc_block_tx,
            stalled: Arc::new(AtomicBool::new(false)),
            block_sync_overlay_params,
            protocol_refusal_reported: AtomicBool::new(false),
        }
    }

    /// The Simplex protocol of this group's admission when this build cannot
    /// run it. Every authenticated layer of this build (durable finality
    /// sink, private overlay binding, finality records, retired history)
    /// exists only for protocol 2, so a group admitted under protocol 0 or 1
    /// never constructs a session: it joins no consensus overlay and never
    /// signs. It is not served by the protocol 2 observer path either.
    pub fn unsupported_protocol(
        &self,
    ) -> Option<consensus_common::simplex_protocol::SimplexProtocol> {
        use consensus_common::simplex_protocol::SimplexProtocol;
        let protocol = self.authenticated_runtime.as_ref()?.protocol();
        match protocol {
            SimplexProtocol::PrivateObserversPlumtree => None,
            SimplexProtocol::Private | SimplexProtocol::BlockSync => Some(protocol),
        }
    }

    /// True when this group is refused for an unsupported protocol. The first
    /// call reports the refusal once; it is permanent for the group, so the
    /// manager neither retries its start nor wakes up for it.
    fn refuse_unsupported_protocol(&self) -> bool {
        let Some(protocol) = self.unsupported_protocol() else {
            return false;
        };
        if !self.protocol_refusal_reported.swap(true, Ordering::AcqRel) {
            log::error!(target: "validator",
                "SESSION_PROTOCOL_REFUSED: shard={} cc_seqno={} session_id={:x} \
                 protocol_version={}: this build runs Simplex consensus only under \
                 ConfigParam 30 protocol 2; the group stays idle, joins no consensus \
                 overlay and never signs, and its start is not retried",
                self.shard, self.general_session_info.catchain_seqno, self.session_id,
                protocol.version());
            metrics::counter!(
                "rtos_node_validator_session_protocol_refused_total",
                "protocol" => protocol.version().to_string()
            )
            .increment(1);
        }
        true
    }

    /// Mutex used inside. Needs to cache the result
    pub async fn get_next_block_descr(&self, root_hash: Option<&BlockHash>) -> String {
        self.group_impl
            .execute_sync(|group_impl| group_impl.prev_block_ids.get_next_block_descr(root_hash))
            .await
    }

    pub fn shard(&self) -> &ShardIdent {
        &self.general_session_info.shard
    }

    pub fn cc_seqno(&self) -> u32 {
        self.general_session_info.catchain_seqno
    }

    /// Whether this group carries the block-sync overlay of its session.
    #[cfg(test)]
    pub(crate) fn block_sync_attached(&self) -> bool {
        self.block_sync_overlay_params.is_some()
    }

    #[cfg(test)]
    pub(crate) fn simplex_options(&self) -> Option<&simplex::SessionOptions> {
        match &self.consensus_options {
            ConsensusOptions::Simplex(options) => Some(options),
            ConsensusOptions::Catchain(_) | ConsensusOptions::Emulator(_) => None,
        }
    }

    pub fn is_simplex(&self) -> bool {
        match &self.consensus_options {
            ConsensusOptions::Simplex(_) => true,
            #[cfg(test)]
            ConsensusOptions::Emulator(_) => true,
            #[cfg(test)]
            ConsensusOptions::Catchain(_) => false,
        }
    }

    pub async fn snapshot(&self) -> SessionSnapshot {
        let key_seqno = self.general_session_info.key_seqno;
        self.group_impl
            .execute_sync(|g| SessionSnapshot {
                session_id: g.session_id.clone(),
                shard: g.shard.clone(),
                cc_seqno: g.cc_seqno,
                status: g.status,
                consensus_type: g.consensus_type,
                round: g.expected_current_round,
                mc_initial_seqno: g.min_masterchain_block_id.as_ref().map_or(0, |id| id.seq_no),
                has_engine: g.session.is_some(),
                is_collator: g.is_collator,
                created_at: g.min_ts,
                key_seqno,
                last_accepted_mc_seqno: g.last_accepted_mc_seqno,
            })
            .await
    }

    /// Enqueue an applied-top update into this group's ordered action queue.
    ///
    /// For simplex sessions, the queued action eventually updates the session processor:
    /// - shard sessions use it for empty-block recovery against MC-registered tops
    /// - masterchain sessions use it to mirror the applied MC head
    ///
    /// The manager should not await this on the hot path; queue processing preserves
    /// per-group sequencing with other validator-group actions.
    ///
    /// # Arguments
    /// * `applied_top` - Current applied top for this group shard
    pub fn notify_mc_finalized(&self, applied_top: BlockIdExt) {
        if let Err(error) = self.action_queue.send(ValidationAction::OnAppliedTop { applied_top }) {
            log::warn!(
                target: "validator",
                "Failed to enqueue applied-top notification for {}: {}",
                self.shard,
                error
            );
        }
    }

    fn publish_accepted_mc_seqno(&self, seqno: Option<u32>) {
        if self.shard.is_masterchain() {
            self.accepted_mc_seqno_tx.send_replace(seqno);
        }
    }

    fn publish_accepted_mc_head(&self, block_id: Option<BlockIdExt>) {
        if self.shard.is_masterchain() {
            self.accepted_mc_block_tx.send_replace(block_id);
        }
    }

    pub async fn on_applied_top(&self, applied_top: BlockIdExt) {
        let (accepted_mc_seqno, accepted_mc_block_id) = self
            .group_impl
            .execute_sync(|group_impl| {
                sync_last_notified_mc_finalized_seqno(group_impl, &applied_top);
                // C++ parity (block-validator.cpp):
                // BlockFinalizedInMasterchain ignores seqno 0 for accepted-head progression.
                if !(group_impl.shard.is_masterchain() && applied_top.seq_no == 0) {
                    sync_last_accepted_mc_head_from_block(group_impl, &applied_top);
                }
                if let Some(ref session) = group_impl.session {
                    session.notify_mc_finalized(applied_top);
                }
                (group_impl.last_accepted_mc_seqno, group_impl.last_accepted_mc_block_id.clone())
            })
            .await;
        self.publish_accepted_mc_seqno(accepted_mc_seqno);
        self.publish_accepted_mc_head(accepted_mc_block_id);
    }

    pub fn is_collating(&self) -> bool {
        self.is_collating.load(Ordering::Relaxed)
    }

    pub fn last_validation_time(&self) -> u64 {
        self.last_validation_time.load(Ordering::Relaxed)
    }

    pub fn last_collation_time(&self) -> u64 {
        self.last_collation_time.load(Ordering::Relaxed)
    }

    pub fn make_validator_session_callback(&self) -> SessionListenerPtr {
        Arc::downgrade(&self.callback)
    }

    async fn prepare_retired_history(&self, start_mc: Option<&BlockIdExt>) -> Result<()> {
        let Some(runtime) = self.authenticated_runtime.as_ref().filter(|runtime| {
            runtime.protocol()
                == consensus_common::simplex_protocol::SimplexProtocol::PrivateObserversPlumtree
        }) else {
            return Ok(());
        };
        if self.stop_requested.is_cancelled() {
            fail!("Retired history preparation rejected after group stop");
        }
        let governing = &runtime
            .recovery_binding()
            .ok_or_else(|| error!("Authenticated session has no historical anchor"))?
            .governing_masterchain;
        // Future groups must protect governing history before their actual
        // start MC is known. Starting later additionally commits that exact MC.
        self.engine
            .clone()
            .prepare_retired_history(runtime.clone(), start_mc.unwrap_or(governing).clone())
            .await?;
        if self.stop_requested.is_cancelled() {
            fail!("Group stopped during retired history preparation");
        }
        Ok(())
    }

    async fn prepare_durable_finality_sink(&self) -> Result<()> {
        let Some(runtime) = self.authenticated_runtime.as_ref().filter(|runtime| {
            runtime.protocol()
                == consensus_common::simplex_protocol::SimplexProtocol::PrivateObserversPlumtree
        }) else {
            return Ok(());
        };
        if self.stop_requested.is_cancelled() {
            fail!("Durable finality sink rejected after group stop");
        }
        self.durable_finality_sink
            .get_or_try_init(|| self.engine.clone().durable_finality_sink(runtime.clone()))
            .await?;
        self.delivered_finality_sink
            .get_or_try_init(|| {
                self.engine.clone().durable_finality_delivered_sink(runtime.clone())
            })
            .await?;
        Ok(())
    }

    /// Pre-create the consensus engine without starting the validation queue.
    /// Called for future-validator groups to warm up the session ahead of time.
    pub async fn needs_materialization_retry(&self) -> bool {
        if self.stop_requested.is_cancelled() || self.refuse_unsupported_protocol() {
            return false;
        }
        self.group_impl
            .execute_sync(|g| {
                g.session.is_none() && g.status < ValidatorGroupStatus::Stopping && !g.start_pending
            })
            .await
    }

    pub async fn pre_create_engine(self: Arc<ValidatorGroup>) -> Result<()> {
        // This is only a cheap early exit; create_engine still checks ownership
        // and lifecycle under the group lock after preparation.
        if !self.needs_materialization_retry().await {
            return Ok(());
        }
        self.prepare_retired_history(None).await?;
        self.prepare_durable_finality_sink().await?;
        let callback = self.make_validator_session_callback();
        self.group_impl
            .execute_sync(|group_impl| {
                if let Err(e) = group_impl.create_engine(self.clone(), callback) {
                    log::error!(target: "validator",
                        "SESSION_LIFECYCLE: pre_create_engine failed shard={} cc_seqno={} \
                         session_id={:x}: {}",
                        group_impl.shard, group_impl.cc_seqno, group_impl.session_id, e);
                }
            })
            .await;
        Ok(())
    }

    /// Reserve before posting the asynchronous constructor. The manager's
    /// current-group classification must not finish with an unclaimed start
    /// that historical replay can overtake. This is only namespace ownership;
    /// the checked constructor still validates every runtime and DB invariant.
    fn reserve_namespace_before_worker(&self) -> Result<bool> {
        let Some(runtime) = self.authenticated_runtime.as_ref().filter(|_| self.is_simplex())
        else {
            return Ok(true);
        };
        let mut admission =
            self.namespace_admission.lock().map_err(|_| error!("namespace admission poisoned"))?;
        if admission.reservation.is_some() {
            return Ok(true);
        }
        if admission.failed.is_some() {
            fail!("Prior normal constructor lacks its retained namespace reservation");
        }
        match self.engine.reserve_normal_session_namespace(runtime)? {
            Some(reservation) => {
                admission.reservation = Some(reservation);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn start_session(
        self: Arc<ValidatorGroup>,
        prev: Vec<BlockIdExt>,
        min_masterchain_block_id: BlockIdExt,
        min_ts: SystemTime,
        rt: tokio::runtime::Handle,
    ) -> Result<()> {
        if self.refuse_unsupported_protocol() {
            self.group_impl.execute_sync(|group| group.release_start_reservation()).await;
            return Ok(());
        }
        let prepared = async {
            self.prepare_retired_history(Some(&min_masterchain_block_id)).await?;
            self.prepare_durable_finality_sink().await
        }
        .await;
        if let Err(error) = prepared {
            self.group_impl.execute_sync(|group| group.release_start_reservation()).await;
            return Err(error);
        }
        if !self.reserve_namespace_before_worker()? {
            self.group_impl.execute_sync(|group| group.release_start_reservation()).await;
            log::trace!(target: "validator", "Normal namespace occupied before worker admission; retry after generation change");
            return Ok(());
        }
        self.clone().spawn_root_task(&rt.clone(), async move {
            let callback = self.make_validator_session_callback();
            self.group_impl
                .execute_sync(|group_impl| {
                    if group_impl.status <= ValidatorGroupStatus::Active {
                        if let Err(e) = group_impl.start(
                            callback,
                            prev,
                            min_masterchain_block_id,
                            min_ts,
                            self.clone(),
                            rt,
                        ) {
                            group_impl.reset_after_start_failure();
                            log::error!(
                                target: "validator",
                                "Cannot start group: {}; resetting session to Created for retry",
                                e
                            );
                        } else {
                            group_impl.start_pending = false;
                            group_impl.start_backoff.record_success();
                        }
                    } else {
                        group_impl.start_pending = false;
                        log::trace!(target: "validator", "Session deleted before start: {}", group_impl.info());
                    }
                })
                .await;
            self.publish_accepted_mc_seqno(
                self.group_impl.execute_sync(|group_impl| group_impl.last_accepted_mc_seqno).await,
            );
            self.publish_accepted_mc_head(
                self.group_impl
                    .execute_sync(|group_impl| group_impl.last_accepted_mc_block_id.clone())
                    .await,
            );

            if self.is_simplex() {
                // Bind cache backend only for simplex sessions.
                // Catchain mode must not request non-finalized parents via simplex.
                self.state_resolver_cache.lock().await.set_backend(
                    Arc::downgrade(&self) as Weak<dyn ResolverBackend>,
                );
            }
        });
        Ok(())
    }

    /// Track descendants of an already admitted group operation. The parent
    /// keeps its token until all child tasks have been registered.
    #[track_caller]
    pub(super) fn spawn_task<F>(
        &self,
        rt: &tokio::runtime::Handle,
        future: F,
    ) -> tokio::task::JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let panicked = self.task_panicked.clone();
        let caller = std::panic::Location::caller();
        let trace = log::log_enabled!(target: "validator", log::Level::Debug)
            .then(|| (self.session_id.clone(), caller));
        self.tasks.spawn_on(
            async move {
                struct TaskTrace {
                    session: UInt256,
                    id: tokio::task::Id,
                    started: Instant,
                }
                impl Drop for TaskTrace {
                    fn drop(&mut self) {
                        log::debug!(target: "validator",
                            "GROUP_TASK_END: session={:x} task={:?} elapsed_ms={}",
                            self.session, self.id, self.started.elapsed().as_millis());
                    }
                }
                // Drop also records panic/cancellation. Pair begin/end by the
                // runtime task ID to locate unfinished tasks, without adding
                // a registry or cancelling any state writes.
                let _trace = trace.map(|(session, caller)| {
                    let id = tokio::task::id();
                    log::debug!(target: "validator",
                        "GROUP_TASK_BEGIN: session={session:x} task={id:?} caller={caller} future={}",
                        std::any::type_name::<F>());
                    TaskTrace { session, id, started: Instant::now() }
                });
                match std::panic::AssertUnwindSafe(future).catch_unwind().await {
                    Ok(value) => value,
                    Err(payload) => {
                        panicked.store(true, Ordering::Release);
                        std::panic::resume_unwind(payload)
                    }
                }
            },
            rt,
        )
    }

    #[track_caller]
    pub(super) fn spawn_root_task<F>(&self, rt: &tokio::runtime::Handle, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let closed = self.task_admission_closed.lock().expect("task admission poisoned");
        if !*closed {
            self.spawn_task(rt, future);
        }
    }

    /// Completion is shared by all callers and survives cancellation of one waiter.
    /// The first request fixes the teardown policy; later callers cannot turn
    /// a preserving shutdown into deletion of a recovery journal.
    pub async fn stop(
        self: Arc<Self>,
        rt: tokio::runtime::Handle,
        destroy_database: bool,
    ) -> Result<()> {
        let policy = if destroy_database { StopPolicy::Destroy } else { StopPolicy::Preserve };
        self.stop_with_policy(rt, policy).await
    }

    /// Preserving stop that keeps the namespace lease and prepares the drained
    /// namespace for retirement. The outcome, including any refusal, is taken
    /// with `take_retirement_outcome`; this result reports teardown only. It
    /// conflicts with an ordinary stop already requested, in either order.
    pub async fn stop_for_retirement_preparation(
        self: Arc<Self>,
        rt: tokio::runtime::Handle,
    ) -> Result<()> {
        self.stop_with_policy(rt, StopPolicy::PrepareRetirement).await
    }

    /// The prepared or refused retirement outcome, once teardown completed.
    pub fn take_retirement_outcome(
        &self,
    ) -> Result<Option<super::retirement_preparation::RetirementOutcome>> {
        Ok(self
            .retirement_outcome
            .lock()
            .map_err(|_| error!("retirement outcome poisoned"))?
            .take())
    }

    async fn stop_with_policy(
        self: Arc<Self>,
        rt: tokio::runtime::Handle,
        policy: StopPolicy,
    ) -> Result<()> {
        let mut completion = {
            let mut slot = self.stop_completion.lock().expect("stop completion poisoned");
            if slot.as_ref().is_some_and(|(existing, _)| *existing != policy) {
                fail!("conflicting validator teardown preserve/destroy/retirement policy");
            }
            slot.get_or_insert_with(|| {
                let (tx, rx) = tokio::sync::watch::channel(None);
                let group = self.clone();
                rt.clone().spawn(async move {
                    let result =
                        match std::panic::AssertUnwindSafe(group.clone().stop_inner(rt, policy))
                            .catch_unwind()
                            .await
                        {
                            Ok(result) => result.map_err(|e| e.to_string()),
                            Err(_) => Err("validator group teardown panicked".to_owned()),
                        };
                    if policy == StopPolicy::PrepareRetirement {
                        group.finish_retirement_outcome(&result);
                    }
                    tx.send_replace(Some(result));
                });
                (policy, rx)
            })
            .1
            .clone()
        };
        loop {
            if let Some(result) = completion.borrow().clone() {
                return result.map_err(|e| error!("{}", e));
            }
            completion.changed().await.map_err(|_| error!("group teardown completion lost"))?;
        }
    }

    /// Takes the lease from its stable retirement slot, else from admission.
    fn take_retirement_lease(&self) -> Option<super::finality_recovery_owner::RecoveryReservation> {
        let from_slot = match self.retirement_lease.lock() {
            Ok(mut slot) => slot.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        from_slot.or_else(|| match self.namespace_admission.lock() {
            Ok(mut admission) => admission.reservation.take(),
            Err(poisoned) => poisoned.into_inner().reservation.take(),
        })
    }

    /// Records a refusal when teardown ended before it produced an outcome
    /// (an early error or a panic). The lease moves into the refusal, which is
    /// marked undrained and so can never release it.
    fn finish_retirement_outcome(&self, result: &std::result::Result<(), String>) {
        let mut slot = match self.retirement_outcome.lock() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        if slot.is_none() {
            let reason = match result {
                Ok(()) => "teardown produced no retirement outcome".to_owned(),
                Err(error) => format!("teardown failed: {error}"),
            };
            *slot = Some(super::retirement_preparation::RetirementOutcome::refused(
                simplex::finality_delivery::source_retirement::RetirementRefusal::Failed(reason),
                None,
                self.take_retirement_lease(),
                false,
            ));
        }
    }

    /// The single drain proof: the stopped session's own storage receipt,
    /// bound to this runtime's namespace and verified torn down. Nothing else
    /// may certify that the namespace is drained.
    fn retirement_drain_proof(
        &self,
        teardown: Option<consensus_common::StorageTeardownReceipt>,
    ) -> std::result::Result<
        (
            Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
            std::path::PathBuf,
            consensus_common::StorageTeardownReceipt,
        ),
        simplex::finality_delivery::source_retirement::RetirementRefusal,
    > {
        use simplex::finality_delivery::source_retirement::RetirementRefusal;
        let runtime = self
            .authenticated_runtime
            .clone()
            .ok_or(RetirementRefusal::Unsupported("session without authenticated runtime"))?;
        let teardown = teardown.ok_or_else(|| {
            RetirementRefusal::DatabaseTeardown("session opened no certifiable storage".into())
        })?;
        let namespace = self
            .engine
            .db_root_dir()
            .and_then(|root| runtime.runtime_directory(&format!("{root}/catchains")))
            .map(std::path::PathBuf::from)
            .map_err(|error| RetirementRefusal::Failed(format!("namespace path: {error:#}")))?;
        if teardown.storage_id() != runtime.session_id().to_hex_string()
            || teardown.path() != namespace
        {
            return Err(RetirementRefusal::DatabaseTeardown(
                "receipt observes another storage instance".into(),
            ));
        }
        teardown
            .check()
            .map_err(|error| RetirementRefusal::DatabaseTeardown(format!("{error:#}")))?;
        Ok((runtime, namespace, teardown))
    }

    /// Scans the drained namespace in a blocking job, then reconciles it with
    /// the node asynchronously. It never owns the lease; a node refusal hands
    /// back the scan with its locks.
    async fn prepare_retirement(
        &self,
        rt: &tokio::runtime::Handle,
        runtime: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
        namespace: std::path::PathBuf,
        teardown: consensus_common::StorageTeardownReceipt,
    ) -> std::result::Result<
        simplex::finality_delivery::source_retirement::SourceRetirementPreparation,
        (
            simplex::finality_delivery::source_retirement::RetirementRefusal,
            Option<simplex::finality_delivery::source_retirement::PendingRetirementScan>,
        ),
    > {
        use simplex::finality_delivery::source_retirement::{
            scan_source_retirement, RetirementRefusal,
        };
        const BUSY_RETRIES: u32 = 100;
        let sink = self.durable_finality_sink.get().cloned().ok_or((
            RetirementRefusal::Unsupported("session without durable finality sink"),
            None,
        ))?;
        #[cfg(test)]
        if self.panic_in_retirement_for_test.load(Ordering::Acquire) {
            panic!("injected retirement preparation panic");
        }
        let mut attempt = 0u32;
        let scan = loop {
            #[cfg(test)]
            self.retirement_scans_started.fetch_add(1, Ordering::AcqRel);
            let (runtime, namespace, teardown) =
                (runtime.clone(), namespace.clone(), teardown.clone());
            let job = rt.spawn_blocking(move || {
                scan_source_retirement(runtime, &namespace, &teardown, &RetirementBudget)
            });
            match job.await {
                Ok(Ok(scan)) => break scan,
                // Closure scanners hold the store lock only briefly.
                Ok(Err(RetirementRefusal::Busy)) if attempt < BUSY_RETRIES => {
                    attempt = attempt.saturating_add(1);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok(Err(refusal)) => return Err((refusal, None)),
                Err(error) => {
                    return Err((
                        RetirementRefusal::Failed(format!("preparation job failed: {error}")),
                        None,
                    ))
                }
            }
        };
        scan.reconcile(sink.as_ref(), &RetirementBudget).await.map_err(|failure| {
            let failure = *failure;
            (failure.refusal, Some(failure.scan))
        })
    }

    #[cfg(test)]
    pub(crate) fn install_durable_finality_sink_for_test(
        &self,
        sink: consensus_common::finality_delivery::DurableFinalitySinkPtr,
    ) -> bool {
        self.durable_finality_sink.set(sink).is_ok()
    }

    #[cfg(test)]
    pub(crate) fn retirement_scans_started_for_test(&self) -> usize {
        self.retirement_scans_started.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn inject_retirement_panic_for_test(&self) {
        self.panic_in_retirement_for_test.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) async fn has_session_for_test(&self) -> bool {
        self.group_impl.execute_sync(|group| group.session.is_some()).await
    }

    /// Whether the group is configured for the authenticated Simplex
    /// protocol, whose namespaces are authenticated (v2) directories.
    pub(super) fn configured_authenticated_protocol(&self) -> bool {
        matches!(
            &self.consensus_options,
            ConsensusOptions::Simplex(options)
                if options.protocol
                    == consensus_common::simplex_protocol::SimplexProtocol::PrivateObserversPlumtree
        )
    }

    /// True once a checked stop verified the session's storage teardown.
    pub(super) fn storage_close_verified(&self) -> bool {
        self.storage_close_verified.load(Ordering::Acquire)
    }

    pub(super) fn teardown_drained(&self) -> bool {
        self.teardown_drained.load(Ordering::Acquire)
    }

    async fn stop_inner(
        self: Arc<Self>,
        rt: tokio::runtime::Handle,
        policy: StopPolicy,
    ) -> Result<()> {
        let destroy_database = policy == StopPolicy::Destroy;
        self.set_status(ValidatorGroupStatus::Stopping).await?;
        *self.task_admission_closed.lock().expect("task admission poisoned") = true;
        self.stop_requested.cancel();
        self.tasks.close();
        let consensus_label = if self.is_simplex() { "simplex" } else { "catchain" };
        metrics::counter!("rtos_node_validator_session_stopped_total", "consensus" => consensus_label).increment(1);
        let session = self.group_impl.execute_sync(|gi| gi.session.clone()).await;
        // Session::stop joins OS threads. It must not block a Tokio worker which
        // those threads may still need in order to finish their callbacks.
        let namespace_session = session.clone();
        let session_exit = rt.spawn_blocking(move || {
            if let Some(session) = session {
                let result = if destroy_database {
                    session.destroy_checked()
                } else {
                    session.stop_checked()
                };
                (session.threads_drained(), result)
            } else {
                (true, Ok(()))
            }
        });
        // Never abort a state apply. Idle queue waits wake on stop_requested;
        // in-flight validation and collation abandon their read-only work
        // (dependency-state waits included) on it and report a failure, so
        // nothing is accepted or signed for them. Accepted actions and all
        // their descendants finish before DB cleanup.
        let session_result = session_exit.await;
        #[cfg(test)]
        self.session_exit_observed.cancel();
        while tokio::time::timeout(Duration::from_secs(5), self.tasks.wait()).await.is_err() {
            log::warn!(target: "validator", "Waiting for {} group tasks to drain for session {:x}", self.tasks.len(), self.session_id);
        }
        // A panic/cancellation of the blocking join itself does not prove the
        // consensus workers exited. Only its returned result certifies the join.
        let (drained, result) =
            session_result.map_err(|e| error!("consensus session teardown failed: {e}"))?;
        // Read after the checked join: startup can no longer open storage.
        let storage_teardown =
            namespace_session.as_ref().and_then(|session| session.storage_teardown_receipt());
        // Cleanup condition D: a session that ran must show its own storage
        // instance torn down cleanly; a missing receipt never confirms.
        let close_verified = drained
            && result.is_ok()
            && match (&namespace_session, &storage_teardown) {
                (None, _) => true,
                (Some(_), Some(receipt)) => {
                    receipt.storage_id() == self.session_id.to_hex_string()
                        && receipt.check().is_ok()
                }
                (Some(_), None) => false,
            };
        self.storage_close_verified.store(close_verified, Ordering::Release);
        if drained {
            if let Some(session) = namespace_session {
                // Node WAL tasks may need the blocking pool themselves. Wait
                // asynchronously for their independent source lock receipt.
                while !session.namespace_drained() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
        loop {
            let group_for_cleanup = self.clone();
            let construction_drained = rt
                .spawn_blocking(move || {
                    let mut admission = group_for_cleanup.namespace_admission.lock().unwrap();
                    let complete =
                        admission.failed.as_mut().map_or(true, |failure| failure.retry_cleanup());
                    if complete {
                        admission.failed = None;
                    }
                    complete
                })
                .await
                .map_err(|error| error!("Normal constructor cleanup join failed: {error}"))?;
            if construction_drained {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Candidate cleanup can still touch this namespace after workers have
        // joined. Keep admission closed until that last operation has finished.
        let database_result =
            if drained && destroy_database { self.destroy_db().await } else { Ok(()) };
        // A retirement stop keeps the lease in admission here. Every early
        // return below hands it to an undrained refusal; only a fully checked
        // teardown passes it to preparation.
        if drained && database_result.is_ok() && policy != StopPolicy::PrepareRetirement {
            let mut admission = self.namespace_admission.lock().unwrap();
            if let Some(token) = admission.reservation.take() {
                token.release();
            }
        }
        self.teardown_drained.store(drained && database_result.is_ok(), Ordering::Release);
        database_result?;
        result?;
        if !drained {
            fail!("consensus session did not prove resource drain");
        }
        if self.task_panicked.load(Ordering::Acquire) {
            fail!("validator group task panicked during its lifetime");
        }
        if policy == StopPolicy::PrepareRetirement {
            use super::retirement_preparation::RetirementOutcome;
            use simplex::finality_delivery::source_retirement::RetirementRefusal;
            let reservation = self
                .namespace_admission
                .lock()
                .map_err(|_| error!("namespace admission poisoned"))?
                .reservation
                .take();
            *self.retirement_lease.lock().map_err(|_| error!("retirement lease poisoned"))? =
                reservation;
            let outcome = match self.retirement_drain_proof(storage_teardown) {
                // Without the proof no scan starts and the lease is never releasable.
                Err(refusal) => {
                    RetirementOutcome::refused(refusal, None, self.take_retirement_lease(), false)
                }
                Ok((runtime, namespace, teardown)) => {
                    let prepared = std::panic::AssertUnwindSafe(
                        self.prepare_retirement(&rt, runtime, namespace, teardown),
                    )
                    .catch_unwind()
                    .await;
                    let lease = self.take_retirement_lease();
                    match (prepared, lease) {
                        (Ok(Ok(preparation)), Some(lease)) => {
                            RetirementOutcome::prepared(preparation, lease)
                        }
                        (Ok(Ok(_)), None) => RetirementOutcome::refused(
                            RetirementRefusal::Unsupported("group held no namespace reservation"),
                            None,
                            None,
                            true,
                        ),
                        (Ok(Err((refusal, scan))), lease) => {
                            RetirementOutcome::refused(refusal, scan, lease, true)
                        }
                        (Err(_), lease) => RetirementOutcome::refused(
                            RetirementRefusal::Failed("retirement preparation panicked".into()),
                            None,
                            lease,
                            true,
                        ),
                    }
                }
            };
            *self.retirement_outcome.lock().map_err(|_| error!("retirement outcome poisoned"))? =
                Some(outcome);
        }
        self.group_impl
            .execute_sync(|gi| {
                gi.session = None;
                gi.status = ValidatorGroupStatus::Stopped;
                if !gi.stopped_emitted {
                    if let Some(ctx) = &gi.lifecycle {
                        ctx.emit_stopped(if gi.ever_started {
                            simplex::LifecycleFinalStatus::Stopped
                        } else {
                            simplex::LifecycleFinalStatus::NeverRan
                        });
                    }
                    gi.stopped_emitted = true;
                }
            })
            .await;
        log::info!(target: "validator", "SESSION_LIFECYCLE: stopped shard={} session_id={:x} destroy_db={}", self.shard, self.session_id, destroy_database);
        Ok(())
    }

    async fn load_block_candidate(
        &self,
        root_hash: &UInt256,
    ) -> Result<Arc<ValidatorBlockCandidate>> {
        self.engine.load_block_candidate(&self.session_id, root_hash)
    }

    pub async fn destroy_db(&self) -> Result<()> {
        while !self.engine.destroy_block_candidates(&self.session_id)? {
            tokio::task::yield_now().await
        }
        Ok(())
    }

    pub async fn get_status(&self) -> ValidatorGroupStatus {
        self.group_impl.execute_sync(|group_impl| group_impl.status).await
    }

    pub async fn is_start_pending(&self) -> bool {
        self.group_impl.execute_sync(|group_impl| group_impl.start_pending).await
    }

    /// A start failed earlier and its backoff has passed: the manager should
    /// run another pass even if no new masterchain block arrives.
    pub async fn start_retry_due(&self) -> bool {
        if self.stop_requested.is_cancelled() || self.refuse_unsupported_protocol() {
            return false;
        }
        self.group_impl
            .execute_sync(|g| {
                matches!(
                    g.status,
                    ValidatorGroupStatus::Created | ValidatorGroupStatus::EngineCreated
                ) && !g.start_pending
                    && g.start_backoff.retry_due(tokio::time::Instant::now())
            })
            .await
    }

    pub async fn try_prepare_start(&self) -> Result<bool> {
        if self.refuse_unsupported_protocol() {
            return Ok(false);
        }
        self.group_impl.execute_sync(|group_impl| Ok(group_impl.prepare_start())).await
    }

    pub async fn set_status(&self, status: ValidatorGroupStatus) -> Result<()> {
        self.group_impl
            .execute_sync(|group_impl| {
                if group_impl.status.before(&status) {
                    let from = group_impl.status;
                    group_impl.status = status;
                    log::info!(target: "validator",
                        "SESSION_LIFECYCLE: transition shard={} cc_seqno={} session_id={:x} {} -> {}",
                        group_impl.shard, group_impl.cc_seqno, group_impl.session_id, from, status);
                    Ok(())
                } else {
                    log::error!(target: "validator",
                        "SESSION_LIFECYCLE: invalid transition shard={} cc_seqno={} session_id={:x} \
                         {} -> {} (monotonic violation)",
                        group_impl.shard, group_impl.cc_seqno, group_impl.session_id,
                        group_impl.status, status);
                    fail!("Status cannot retreat, from {} to {}", group_impl.status, status)
                }
            })
            .await
    }

    pub fn get_validator_list_id(&self) -> ValidatorListHash {
        self.validator_list_id.clone()
    }

    pub async fn info_round(&self, round: u32) -> String {
        self.group_impl.execute_sync(|group_impl| group_impl.info_round(round)).await
    }

    pub async fn info(&self) -> String {
        self.group_impl.execute_sync(|group_impl| group_impl.info()).await
    }

    /// Only this independently verified callback authorizes candidate relay,
    /// for every Simplex session version.
    /// Store-only observations never acquire that authority.
    pub async fn on_authenticated_candidate(
        &self,
        evidence: consensus_common::CandidateAuthenticationEvidence,
    ) -> Result<()> {
        use super::propagation::{PropagationEvent, PropagationPlan, ValidatedCandidateRelay};
        let Some(runtime) = &self.authenticated_runtime else {
            return Ok(()); // A catchain session keeps its own candidate broadcast.
        };
        if self.stop_requested.is_cancelled() {
            fail!("Candidate relay rejected after group stop");
        }
        // Only test builds have a non-Simplex group.
        #[cfg_attr(not(test), allow(irrefutable_let_patterns))]
        let ConsensusOptions::Simplex(options) = &self.consensus_options
        else {
            fail!("Authenticated candidate requires a Simplex group");
        };
        let block = super::candidate_authentication::verify_candidate_for_relay(
            runtime,
            &evidence,
            options.max_block_size,
            options.max_collated_data_size,
        )?;
        if self.candidate_relays.lock().unwrap().contains(block.id()) {
            return Ok(());
        }
        let cc_seqno = runtime.catchain_seqno();
        let subset_hash = ValidatorSet::calc_subset_hash_short(runtime.committee(), cc_seqno)?;
        let last_mc =
            self.group_impl.execute_sync(|group| group.last_accepted_mc_seqno.unwrap_or(0)).await;
        let is_creator = matches!(
            runtime.local_role(),
            consensus_common::session_runtime::LocalRole::Validator(index)
                if index == evidence.creator_index
        );
        let plan = PropagationPlan::for_event(
            runtime.protocol(),
            PropagationEvent::CandidateReceived,
            block.id(),
            true,
            is_creator,
            last_mc,
            false,
        );
        let id = block.id().clone();
        let candidate = ValidatedCandidateRelay::from_validated_group_candidate(
            block,
            cc_seqno,
            subset_hash,
            runtime.session_id().clone(),
        );
        // No group/cache lock is held over network operations. Queue ownership
        // keeps this callback in the group's shutdown barrier.
        let outcome = tokio::select! {
            biased;
            _ = self.stop_requested.cancelled() => fail!("Candidate relay stopped before network receipt"),
            outcome = self.engine.relay_validated_candidate(&candidate, &plan) => outcome,
        };
        if outcome.settles_candidate() {
            self.candidate_relays.lock().unwrap().record_sent(id);
        }
        if outcome.needs_retry() {
            let pending: Vec<String> = outcome
                .receipts
                .iter()
                .filter(|receipt| {
                    matches!(
                        receipt.status,
                        super::propagation::PropagationStatus::Failed(_)
                            | super::propagation::PropagationStatus::Deferred(_)
                    )
                })
                .map(|receipt| format!("{:?}: {:?}", receipt.target, receipt.status))
                .collect();
            fail!(
                "Candidate relay deferred or failed; candidate remains eligible for retry: {}",
                pending.join("; ")
            );
        }
        Ok(())
    }

    pub async fn on_candidate_observed(
        &self,
        block_id: BlockIdExt,
        data: BlockPayloadPtr,
        collated_data: BlockPayloadPtr,
        flags: CandidateObservedFlags,
    ) {
        log::info!(
            target: "simplex_resolver",
            "ValidatorGroup::on_candidate_observed session_id={:x} shard={} block_id={} parent_ready={} local_collated={} body_present={}",
            self.session_id,
            self.shard,
            block_id,
            flags.parent_ready,
            flags.local_collated,
            flags.body_present,
        );

        // Pre-BlockSync the handle was written implicitly by
        // `run_validate_query_any_candidate` -> `store_validated_block`, but only
        // when this node actually validated the candidate. With the block-sync
        // overlay carrying candidate bodies, simplex may receive a body it does
        // not validate (consensus quorum already reached)
        let block = if flags.body_present {
            let block_bytes = data.data().to_vec();
            match crate::block::BlockStuff::deserialize_block(
                block_id.clone(),
                std::sync::Arc::new(block_bytes),
            ) {
                Ok(block_stuff) => {
                    if let Err(e) = self.engine.store_block(&block_stuff).await {
                        log::debug!(
                            target: "simplex_resolver",
                            "on_candidate_observed: store_block failed (non-fatal) for {}: {}",
                            block_id, e
                        );
                    } else {
                        log::trace!(
                            target: "simplex_resolver",
                            "on_candidate_observed: stored block handle eagerly for {}",
                            block_id
                        );
                    }
                    block_stuff.block().cloned().ok()
                }
                Err(e) => {
                    log::warn!(
                        target: "simplex_resolver",
                        "on_candidate_observed: deserialize_block failed for {}: {}",
                        block_id, e
                    );
                    // Still record the observation (flags only, no body) so
                    // later flag updates can OR-merge and a subsequent valid
                    // body can overwrite the entry, rather than stranding
                    // resolver waiters on a dropped observation.
                    None
                }
            }
        } else {
            None
        };

        self.state_resolver_cache.lock().await.upsert_observed_candidate(
            block_id,
            data,
            collated_data,
            flags,
            block,
        );
    }

    pub async fn on_generate_slot(
        &self,
        source_info: validator_session::BlockSourceInfo,
        request: validator_session::AsyncCollationRequestPtr,
        parent: CollationParentHint,
        callback: ValidatorBlockCandidateCallback,
    ) {
        let round = source_info.priority.round;
        let request_id = request.get_request_id();
        // Absolute collation deadlines + budget anchor for this slot, taken from the
        // consensus engine's `AsyncCollationRequest`. Simplex sets a per-slot soft cutoff,
        // a window-end hard cap, and the budget anchor (the dispatch instant the collator
        // measures its soft sub-budgets from, distinct from `get_creation_time()`).
        // Catchain/tests inherit the trait defaults (`None`) and the collator keeps its
        // static cutoff/stop timeouts. Copied out here so the spawned collation task can
        // forward them into `run_collate_query`. `get_creation_time()` (the slot start /
        // `min_gen_time`) is still used for `min_ts` below.
        let collation_budget_anchor = request.get_collation_budget_anchor();
        let soft_deadline = request.get_collation_soft_deadline();
        let hard_deadline = request.get_collation_hard_deadline();

        // Check if request is already cancelled
        if request.is_cancelled() {
            log::debug!(
                target: "validator",
                "Collation request {} for round {} was cancelled before processing",
                request_id,
                round
            );
            return;
        }

        let (
            expected_collation_round,
            prev_block_ids,
            pipeline_context,
            mm_block_id,
            min_ts,
            shard,
            status,
            is_collator,
        ) = self
            .group_impl
            .execute_sync(|group_impl| {
                let was_collator = group_impl.is_collator;

                group_impl.is_collator = true;

                (
                    group_impl.expected_collation_round,
                    group_impl.prev_block_ids.clone(),
                    group_impl.pipeline_context.clone(), //TODO: optimize
                    group_impl.min_masterchain_block_id.clone(),
                    group_impl.min_ts,
                    group_impl.shard.clone(),
                    group_impl.status,
                    was_collator,
                )
            })
            .await;
        let min_ts = min_ts.max(request.get_creation_time());

        let is_simplex = self.is_simplex();
        // V2 candidate propagation requires the separately authenticated PQ
        // callback; collation/validation success alone cannot authorize relay.
        // Every Simplex session version relays candidates through the
        // authenticated CandidateReceived/Finalize relay, as the reference
        // consensus does; only the catchain session keeps its own broadcast.
        let legacy_candidate_broadcast =
            !matches!(&self.consensus_options, ConsensusOptions::Simplex(_));
        if is_simplex {
            match &parent {
                CollationParentHint::Implicit => {
                    panic!(
                        "ValidatorGroup::on_generate_slot: Simplex must not use implicit collation parents"
                    );
                }
                CollationParentHint::Explicit(parent_block_ids) => {
                    assert!(
                        !parent_block_ids.is_empty() && parent_block_ids.len() <= 2,
                        "ValidatorGroup::on_generate_slot: Simplex explicit parents must contain one or two block ids"
                    );
                    for parent_block_id in parent_block_ids {
                        self.state_resolver_cache.lock().await.request_availability(
                            parent_block_id,
                            ResolverPurpose::SimplexCollationParent,
                        );
                        log::info!(
                            target: "simplex_resolver",
                            "ValidatorGroup::on_generate_slot session_id={:x} shard={} explicit_parent={} requested_availability=true",
                            self.session_id,
                            self.shard,
                            parent_block_id,
                        );
                    }
                }
            }
        }

        if !is_collator && self.is_accelerated_consensus_enabled {
            log::info!(
                target: "validator",
                "COLLATOR STATUS: Node {} became a collator for session {} in shard ({}) on round {round}",
                self.local_key.id(),
                self.session_id.to_hex_string(),
                self.shard
            );
        }

        // Atomically check and set is_collating flag
        if self
            .is_collating
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            log::warn!(target: "validator", "Collation pipeline is already running. Skipping collation request.");
            // Report the failure through the callback rather than dropping the request
            // silently: under simplex the callback is the only signal back to the
            // CollationController, and without it the controller's single-in-flight
            // `block_generation_active` marker would never clear, wedging the pipeline.
            callback(Err(error!("collation_pipeline_already_running")));
            return;
        }

        let prev_block_ids = match &parent {
            CollationParentHint::Implicit => {
                assert!(
                    !is_simplex,
                    "ValidatorGroup::on_generate_slot: Simplex must not use implicit collation parents"
                );
                if let Some(prev_id) = pipeline_context.last_id() {
                    // Construct prev_block_ids for precollations (accelerated consensus).
                    PrevBlockHistory::with_id(prev_id.clone())
                } else {
                    log::info!(
                        target: "validator",
                        "Collation priority assignment was detected on round {round}. \
                        Enable precollation pipeline (collation request ID: {request_id})"
                    );
                    prev_block_ids
                }
            }
            CollationParentHint::Explicit(parent_ids) => {
                if parent_ids.is_empty() || parent_ids.len() > 2 {
                    self.is_collating.store(false, Ordering::Release);
                    callback(Err(error!("Explicit parents must contain one or two block ids")));
                    return;
                }
                log::trace!(
                    target: "validator",
                    "ValidatorGroup::on_generate_slot: using explicit parents \
                    (round={}, request_id={}, parents={})",
                    round,
                    request_id,
                    prevs_to_string(parent_ids)
                );

                if is_simplex {
                    PrevBlockHistory::with_prevs(&shard, parent_ids.clone())
                } else {
                    let last_committed_seqno =
                        prev_block_ids.get_next_seqno().and_then(|n| n.checked_sub(1)).unwrap_or(0);
                    let last_collated_seqno = pipeline_context
                        .last_id()
                        .map(|id| id.seq_no)
                        .unwrap_or(last_committed_seqno);
                    let min_allowed_parent_seqno =
                        std::cmp::max(last_committed_seqno, last_collated_seqno);
                    let explicit_parent_seqno =
                        parent_ids.iter().map(|id| id.seq_no).max().unwrap_or(last_committed_seqno);

                    if explicit_parent_seqno < min_allowed_parent_seqno {
                        log::error!(
                            target: "validator",
                            "ValidatorGroup::on_generate_slot: explicit parents are too old \
                            (round={}, request_id={}, parent_seqno={}, min_allowed_seqno={}, committed_seqno={}, collated_seqno={}, parents={})",
                            round,
                            request_id,
                            explicit_parent_seqno,
                            min_allowed_parent_seqno,
                            last_committed_seqno,
                            last_collated_seqno,
                            prevs_to_string(parent_ids)
                        );
                        self.is_collating.store(false, Ordering::Release);
                        callback(Err(error!("Explicit parents are too old")));
                        return;
                    }

                    PrevBlockHistory::with_prevs(&shard, parent_ids.clone())
                }
            }
        };

        let (next_block_descr, round_info) = {
            let root_hash = None;
            let next_block_descr = prev_block_ids.get_next_block_descr(root_hash);
            let next_seqno = prev_block_ids
                .get_next_seqno()
                .map_or("".to_owned(), |seqno| format!(", {} next seqno", seqno));
            let round_info = format!(
                "session_status: id {:x}, shard {}{}, {}, round {}, request_id {}, prevs {}",
                self.session_id, shard, next_seqno, status, round, request_id, prev_block_ids
            );

            (next_block_descr, round_info)
        };

        let shard = self.shard().clone();
        let engine = self.engine.clone();
        let collator_transport = self.local_key.clone();
        let collator_identity = match self.local_identity.clone() {
            Some(identity) => identity,
            None => {
                self.is_collating.store(false, Ordering::Release);
                callback(Err(error!("Observer cannot generate a validator block")));
                return;
            }
        };
        let validator_set = self.validator_set.clone(); //TODO: optimize
        let group_impl = self.group_impl.clone();
        let state_resolver_cache = self.state_resolver_cache.clone();
        let last_collation_time = self.last_collation_time.clone();
        let is_collating = self.is_collating.clone();
        let max_precollated_blocks = match &self.consensus_options {
            #[cfg(test)]
            ConsensusOptions::Catchain(opts) => {
                opts.accelerated_consensus_max_precollated_blocks as usize
            }
            ConsensusOptions::Simplex(opts) => {
                opts.slots_per_leader_window.saturating_sub(1) as usize
            }
            #[cfg(test)]
            ConsensusOptions::Emulator(opts) => {
                opts.simplex_options.slots_per_leader_window.saturating_sub(1) as usize
            }
        };
        let request_clone = request.clone();
        let collation_stop = self.stop_requested.clone();
        let cc_seqno = self.general_session_info.catchain_seqno;
        let is_masterchain = self.shard.is_masterchain();
        // Whether the collator must compute a real (full) `MerkleUpdate`
        // when finalizing the candidate. In production this is consulted
        // under `#[cfg(not(test))]` in `Collator::create_merkle_update`
        // and is hard-coded to `true`, so the value passed here is
        // effectively only meaningful in test builds. In tests we only
        // need a real `MerkleUpdate` on the emulator-backed real-engine
        // path (`ConsensusOptions::Emulator`); pure Catchain / pure
        // Simplex unit tests keep the historical empty-default fast
        // path. Without this gating, every cfg(test) collation pays the
        // full Merkle-update cost — the original review feedback noted
        // it slowed the whole node test suite when the flag was
        // unconditionally `true`.
        #[cfg(test)]
        let requires_real_state_update =
            matches!(self.consensus_options, ConsensusOptions::Emulator(_));
        #[cfg(not(test))]
        let requires_real_state_update = true;

        let collation_task = self.spawn_task(&tokio::runtime::Handle::current(), async move {
            log::info!(
                target: "validator",
                "({next_block_descr}): ValidatorGroup::on_generate_slot: collator request, {round_info}"
            );

            // Check if request was cancelled before starting collation
            if request_clone.is_cancelled() {
                log::debug!(
                    target: "validator",
                    "({next_block_descr}): Collation request {} for round {} was cancelled before collation started",
                    request_id,
                    round
                );
                is_collating.store(false, Ordering::Release);
                return;
            }

            // SIMPLEX_ROUNDLESS: bypass collation round check for Simplex
            // When round == SIMPLEX_ROUNDLESS, skip the expected_collation_round validation
            let is_roundless = is_simplex_roundless(round);

            // C++ parity: bounded collation deadline (10s from validator-group.cpp /
            // collation-manager.cpp). On timeout, report failure and clear is_collating
            // so the next request can proceed.
            let collation_future = async {
                if is_roundless || round == expected_collation_round {
                    let (result, new_state_n_block, result_message) = match mm_block_id {
                        Some(mc) => {
                            // A group stop cancels collation, as the reference
                            // block producer does on StopRequested. Collation
                            // only reads state; its result is dropped unused.
                            match until_group_stop(
                                &collation_stop,
                                "collation",
                                run_collate_query(
                                    shard.clone(),
                                    min_ts,
                                    mc.seq_no,
                                    &prev_block_ids,
                                    state_resolver_cache.clone(),
                                    collator_identity,
                                    collator_transport,
                                    validator_set.clone(),
                                    engine.clone(),
                                    is_simplex,
                                    requires_real_state_update,
                                    collation_budget_anchor,
                                    soft_deadline,
                                    hard_deadline,
                                ),
                            )
                            .await
                            {
                                Ok((candidate, new_state, new_block, block_root)) => {
                                    let now = UnixTime::now();
                                    last_collation_time.fetch_max(now, Ordering::Relaxed);

                                    if legacy_candidate_broadcast && need_send_candidate_broadcast(&source_info, is_masterchain) {
                                        let validator_set_hash =
                                            ValidatorSet::calc_subset_hash_short(
                                                validator_set.list(),
                                                cc_seqno,
                                            )
                                            .unwrap_or(0);

                                        if let Err(e) = engine
                                            .send_block_candidate_broadcast(
                                                &candidate.id,
                                                cc_seqno,
                                                validator_set_hash,
                                                &block_root,
                                            )
                                            .await
                                        {
                                            log::warn!(
                                                target: "validator",
                                                "({next_block_descr}): Failed to send block candidate broadcast after collation: {}",
                                                e
                                            );
                                        } else {
                                            log::debug!(
                                                target: "validator",
                                                "({next_block_descr}): Sent block candidate broadcast after collation"
                                            );
                                        }
                                    }

                                    let new_state_n_block = Some((new_state, new_block));

                                    (
                                        Ok(candidate),
                                        new_state_n_block,
                                        "Collation successful".to_string(),
                                    )
                                }
                                Err(err) => {
                                    let err_msg = format!("Collation failed: `{}`", err);
                                    (Err(err), None, err_msg)
                                }
                            }
                        }
                        None => (
                            Err(error!("Min masterchain block id missing")),
                            None,
                            "Collation failed: Min masterchain block id missing".to_string(),
                        ),
                    };

                    if let Some((new_state, new_block)) = new_state_n_block {
                        group_impl
                            .execute_sync(|group_impl| {
                                if !is_roundless {
                                    group_impl.expected_collation_round = round + 1;
                                }

                                if group_impl.is_pipeline_context_enabled {
                                    group_impl.pipeline_context.add(
                                        new_state.clone(),
                                        new_block.clone(),
                                        max_precollated_blocks,
                                    );
                                }
                            })
                            .await;

                        if is_simplex {
                            let candidate_for_cache =
                                result.as_ref().ok().cloned().expect(
                                    "Simplex successful collation must produce a candidate",
                                );
                            let mut cache = state_resolver_cache.lock().await;
                            cache.upsert_observed_candidate(
                                candidate_for_cache.id.clone(),
                                candidate_for_cache.data.clone(),
                                candidate_for_cache.collated_data.clone(),
                                CandidateObservedFlags {
                                    body_present: true,
                                    parent_ready: true,
                                    local_collated: true,
                                },
                                Some(new_block.clone()),
                            );
                            cache.store_validated_state(&candidate_for_cache.id, new_state);
                        }
                    }

                    (result, result_message)
                } else {
                    let result_message = format!(
                        "round {} != expected_collation_round {}. Collation sequence violation",
                        round, expected_collation_round
                    );

                    (Err(anyhow::anyhow!(result_message.clone())), result_message)
                }
            };

            // Outer wall-clock backstop. When Simplex supplies a window-end hard
            // deadline the collator arms its own stop_flag at it; size the outer guard
            // just above so the internal deadline fires first and keeps the empty /
            // late-publish path in control. Catchain/tests keep the static
            // COLLATION_TIMEOUT.
            let outer_collation_timeout = match hard_deadline {
                Some(hard) => COLLATION_TIMEOUT.max(
                    hard.duration_since(SystemTime::now()).unwrap_or_default()
                        + COLLATION_TIMEOUT_BACKSTOP,
                ),
                None => COLLATION_TIMEOUT,
            };
            let (result, result_message) = match tokio::time::timeout(
                outer_collation_timeout,
                collation_future,
            )
            .await
            {
                Ok(inner) => inner,
                Err(_elapsed) => {
                    metrics::counter!("simplex_collation_timeout").increment(1);
                    let msg = format!("Collation timed out after {:?}", outer_collation_timeout);
                    log::warn!(
                        target: "validator",
                        "({next_block_descr}): ValidatorGroup::on_generate_slot: {round_info}, {msg}"
                    );
                    (Err(error!("{}", msg)), msg)
                }
            };

            log::info!(
                target: "validator",
                "({next_block_descr}): ValidatorGroup::on_generate_slot: {round_info}, {result_message}"
            );

            callback(result);

            is_collating.store(false, Ordering::Release);
        });

        if WAIT_FOR_COLLATION {
            let _ = collation_task.await;
        }
    }

    // Validate_query
    pub async fn on_candidate(
        &self,
        source_info: validator_session::BlockSourceInfo,
        root_hash: BlockHash,
        data: BlockPayloadPtr,
        collated_data: BlockPayloadPtr,
        callback: ValidatorBlockCandidateDecisionCallback,
    ) {
        let round = source_info.priority.round;
        let source = source_info.source.clone();
        let next_block_descr = self.get_next_block_descr(Some(&root_hash)).await;

        let candidate_id = format!("source {}, rh {:x}", source.id(), root_hash);

        log::trace!(target: "validator", "({}): ValidatorGroup::on_candidate: {}, {}",
            next_block_descr,
            candidate_id, self.info_round(round).await);

        let use_candidate_native = is_simplex_roundless(round);

        let candidate_block_id = if use_candidate_native {
            // Simplex: derive block_id from the block header itself,
            // independent of committed prev_block_ids.
            BlockIdExt::with_params(
                self.shard().clone(),
                0, // placeholder seqno — overwritten below after parsing
                root_hash.clone(),
                get_hash(data.data()),
            )
        } else {
            self.group_impl
                .execute_sync(|group_impl| {
                    group_impl.prev_block_ids.get_next_block_id(&root_hash, &get_hash(data.data()))
                })
                .await
        };

        let candidate = super::BlockCandidate {
            block_id: candidate_block_id,
            data: data.data().clone(),
            collated_file_hash: catchain::utils::get_hash(collated_data.data()),
            collated_data: collated_data.data().to_vec(),
            created_by: match source.block_creator() {
                Ok(id) => id,
                Err(error) => {
                    callback(Err(error));
                    return;
                }
            },
        };

        log::trace!(
            target: "validator",
            "({next_block_descr}): ValidatorGroup::on_candidate: {candidate_id}, {}, spawning validation task",
            self.info_round(round).await
        );

        let group_impl = self.group_impl.clone();
        let engine = self.engine.clone();
        let validator_set = self.validator_set.clone();
        let shard = self.shard().clone();
        let state_resolver_cache = self.state_resolver_cache.clone();
        let general_session_info = self.general_session_info.clone();
        let session_id = self.session_id.clone();
        let last_validation_time = self.last_validation_time.clone();
        let cc_seqno = self.general_session_info.catchain_seqno;
        let is_masterchain = self.shard.is_masterchain();
        let is_simplex = self.is_simplex();
        // V2 candidate propagation requires the separately authenticated PQ
        // callback; collation/validation success alone cannot authorize relay.
        // Every Simplex session version relays candidates through the
        // authenticated CandidateReceived/Finalize relay, as the reference
        // consensus does; only the catchain session keeps its own broadcast.
        let legacy_candidate_broadcast =
            !matches!(&self.consensus_options, ConsensusOptions::Simplex(_));
        let (expected_current_round, prev_block_ids, mc_block_id_opt, min_ts) = group_impl
            .execute_sync(|group_impl| {
                (
                    group_impl.expected_current_round,
                    group_impl.prev_block_ids.clone(),
                    group_impl.min_masterchain_block_id.clone(),
                    group_impl.min_ts,
                )
            })
            .await;
        let accepted_mc_block_rx = self.accepted_mc_block_tx.subscribe();
        let validation_stop = self.stop_requested.clone();

        let validation_task = self.spawn_task(&tokio::runtime::Handle::current(), async move {
            // C++ parity: bounded validation deadline.
            // Simplex: 60s (block-validator.cpp), legacy: 15s (validator-group.cpp).
            let validation_timeout = if use_candidate_native {
                SIMPLEX_VALIDATION_TIMEOUT
            } else {
                LEGACY_VALIDATION_TIMEOUT
            };

            let deadline = tokio::time::Instant::now() + validation_timeout;
            let trace_phase = |phase: &str| {
                log::debug!(target: "validator", "VALIDATION_PHASE: task={:?} candidate={} phase={}",
                    tokio::task::id(), candidate_id, phase);
            };
            trace_phase("begin");
            let validation_result = tokio::time::timeout_at(deadline, async {
                if use_candidate_native {
                    // ---- Simplex candidate-native validation path ----
                    //
                    // Derive prev_blocks_ids and MC ref from the candidate's own block header.
                    // This allows validating candidates whose parent is notarized but not yet
                    // committed, bypassing the committed prev_block_ids assumption.
                    let real_block = Block::construct_from_bytes(&candidate.data)?;
                    let info = real_block.read_info()?;

                    if info.shard() != &shard {
                        fail!(
                            "on_candidate [simplex-native]: shard mismatch: \
                            expected {shard}, got {}",
                            info.shard()
                        );
                    }

                    let candidate_block_id = BlockIdExt::with_params(
                        info.shard().clone(),
                        info.seq_no(),
                        root_hash.clone(),
                        get_hash(&candidate.data),
                    );

                    // MC fork prevention (C++ block-validator.cpp, commit 9aac62b8):
                    // Wait until the accepted MC head reaches the candidate parent, then
                    // reject stale branches if we have already moved past that parent.
                    if is_masterchain {
                        let prev_ids = info.read_prev_ids()?;
                        if let Some(candidate_parent_block_id) = prev_ids.first() {
                            trace_phase("mc_parent_wait");
                            wait_for_mc_validation_parent_until_stop(
                                accepted_mc_block_rx.clone(),
                                &candidate_block_id,
                                candidate_parent_block_id,
                                &validation_stop,
                            )
                            .await?;
                        }
                    }

                    // Simplex validates the chain described by the candidate,
                    // including its exact MC reference (C++ block-validator).
                    // The node's newer applied head must not pre-reject recovery
                    // catch-up before the full candidate-native validator runs.
                    // MC stale-branch protection above still uses the session's
                    // accepted head; ValidateQuery still checks the full state.
                    trace_phase("reference_top");
                    let last_applied_block_opt = until_group_stop(
                        &validation_stop,
                        "validation reference state load",
                        candidate_validation_reference_top(
                            engine.as_ref(), &info, &candidate_block_id,
                        ),
                    ).await?;
                    if let Some(last_applied_block) = &last_applied_block_opt {
                        if last_applied_block.seq_no >= candidate_block_id.seq_no {
                            fail!(
                                "Attempt to validate obsolete candidate block \
                                {candidate_block_id}, actual last shard block {last_applied_block}"
                            );
                        }
                    }

                    let candidate = super::BlockCandidate {
                        block_id: candidate_block_id.clone(),
                        data: candidate.data.clone(),
                        collated_file_hash: candidate.collated_file_hash.clone(),
                        collated_data: candidate.collated_data.clone(),
                        created_by: candidate.created_by.clone(),
                    };

                    log::info!(
                        target: "validator",
                        "({next_block_descr}): on_candidate [simplex-native]: \
                         validating {} via candidate-native path",
                        candidate_block_id
                    );

                    trace_phase("query");
                    let validation_completion_time = run_validate_query_any_candidate(
                        candidate.clone(),
                        engine.clone(),
                        state_resolver_cache.clone(),
                        is_simplex,
                        deadline,
                        &validation_stop,
                    )
                    .await?;

                    // Post-validation: broadcast + save (shared with legacy path)
                    trace_phase("post_validation");
                    Self::post_validation_actions(
                        &next_block_descr,
                        &source_info,
                        is_masterchain,
                        legacy_candidate_broadcast,
                        &candidate,
                        &source,
                        cc_seqno,
                        &validator_set,
                        &engine,
                        &session_id,
                        &last_validation_time,
                        validation_completion_time,
                    )
                    .await
                } else {
                    // ---- Legacy catchain / validator-session path ----
                    if round != expected_current_round {
                        fail!(
                            "on_candidate: round {} != expected_current_round {}",
                            round,
                            expected_current_round
                        );
                    }

                    prev_block_ids.ensure_next_block_new(
                        &candidate.block_id.root_hash,
                        &candidate.block_id.file_hash,
                    )?;

                    if prev_block_ids.get_prevs().len() == 1 {
                        if let Some(prev_block_id) = prev_block_ids.get_prev(0) {
                            if prev_block_id.shard() == &shard
                                && prev_block_id.seq_no != candidate.block_id.seq_no - 1
                            {
                                fail!(
                                    "on_candidate: next seqno mismatch: {} != {}",
                                    prev_block_id.seq_no,
                                    candidate.block_id.seq_no - 1
                                );
                            }
                        }
                    }

                    let mc_block_id = mc_block_id_opt
                        .ok_or_else(|| error!("Min masterchain block id missing"))?;

                    let mc = until_group_stop(
                        &validation_stop,
                        "validation masterchain state load",
                        engine.load_last_applied_mc_state(),
                    )
                    .await?;

                    let last_applied_block_opt = if general_session_info.shard.is_masterchain() {
                        Some(mc.block_id().clone())
                    } else {
                        mc.shard_state_extra()?
                            .shards()
                            .find_shard(&general_session_info.shard)?
                            .map(|x| x.block_id().clone())
                    };

                    if let Some(last_applied_block) = last_applied_block_opt {
                        if last_applied_block.seq_no >= candidate.block_id.seq_no {
                            fail!(
                                "Attempting to validate obsolete candidate block {}, \
                                 actual last shard block {}",
                                candidate.block_id,
                                last_applied_block
                            );
                        }
                    }

                    let validation_completion_time = run_validate_query(
                        shard,
                        min_ts,
                        mc_block_id,
                        &prev_block_ids,
                        candidate.clone(),
                        validator_set.clone(),
                        engine.clone(),
                        is_simplex,
                        deadline,
                        &validation_stop,
                    )
                    .await?;

                    Self::post_validation_actions(
                        &next_block_descr,
                        &source_info,
                        is_masterchain,
                        legacy_candidate_broadcast,
                        &candidate,
                        &source,
                        cc_seqno,
                        &validator_set,
                        &engine,
                        &session_id,
                        &last_validation_time,
                        validation_completion_time,
                    )
                    .await
                }
            })
            .await;
            trace_phase("result");

            // Convert timeout to a validation failure so Simplex retry machinery
            // clears pending_approve and reschedules.
            let validation_result: Result<SystemTime> = match validation_result {
                Ok(inner) => inner,
                Err(_elapsed) => {
                    metrics::counter!("simplex_validation_timeout").increment(1);
                    log::warn!(
                        target: "validator",
                        "({next_block_descr}): ValidatorGroup::on_candidate: {candidate_id}, \
                         validation timed out after {validation_timeout:?}"
                    );
                    Err(error!("validation timed out after {:?}", validation_timeout))
                }
            };

            let validation_result_message = match &validation_result {
                Ok(completion_time) => {
                    format!("Validation successful: finished at {:?}", completion_time)
                }
                Err(e) => format!("Validation failed with verdict `{}`", e),
            };

            log::info!(
                target: "validator",
                "({next_block_descr}): ValidatorGroup::on_candidate: {candidate_id}, {validation_result_message}"
            );

            callback(validation_result);
            trace_phase("callback_done");

            log::trace!(
                target: "validator",
                "({next_block_descr}): ValidatorGroup::on_candidate: {candidate_id}, callback called"
            );
        });

        if WAIT_FOR_VALIDATION {
            let _ = validation_task.await;
        }
    }

    /// Shared post-validation actions: broadcast, save candidate, update timing.
    #[allow(clippy::too_many_arguments)]
    async fn post_validation_actions(
        next_block_descr: &str,
        source_info: &validator_session::BlockSourceInfo,
        is_masterchain: bool,
        legacy_candidate_broadcast: bool,
        candidate: &super::BlockCandidate,
        source: &consensus_common::ValidatorIdentity,
        cc_seqno: u32,
        validator_set: &ValidatorSet,
        engine: &Arc<dyn EngineOperations>,
        session_id: &SessionId,
        last_validation_time: &AtomicU64,
        validation_completion_time: SystemTime,
    ) -> Result<SystemTime> {
        if legacy_candidate_broadcast && need_send_candidate_broadcast(source_info, is_masterchain)
        {
            match read_single_root_boc(&candidate.data) {
                Ok(block_root) => {
                    let validator_set_hash =
                        ValidatorSet::calc_subset_hash_short(validator_set.list(), cc_seqno)
                            .unwrap_or(0);

                    if let Err(e) = engine
                        .send_block_candidate_broadcast(
                            &candidate.block_id,
                            cc_seqno,
                            validator_set_hash,
                            &block_root,
                        )
                        .await
                    {
                        log::warn!(
                            target: "validator",
                            "({next_block_descr}): Failed to send block candidate broadcast \
                             after validation: {}",
                            e
                        );
                    } else {
                        log::debug!(
                            target: "validator",
                            "({next_block_descr}): Sent block candidate broadcast after validation"
                        );
                    }
                }
                Err(e) => {
                    log::warn!(
                        target: "validator",
                        "({next_block_descr}): Failed to parse block root for broadcast: {}",
                        e
                    );
                }
            }
        }

        // This Ed25519 cache serves validator-session::get_approved_candidate.
        // Simplex stores the original signed candidate in its own DB and serves
        // it through the candidate resolver, retaining the PQ identity/bytes.
        if let consensus_common::ValidatorIdentity::Classical(key) = source {
            let vb_candidate = validator_query_candidate_to_validator_block_candidate(
                key.clone(),
                candidate.clone(),
            );
            engine.save_block_candidate(session_id, vb_candidate)?;
        }

        last_validation_time.fetch_max(
            validation_completion_time
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::Relaxed,
        );

        Ok(validation_completion_time)
    }

    // Accept_block
    //self.accept_block_candidate (round, source, root_hash, file_hash, data, signatures, approve_signatures);
    //signatures: Vec<(PublicKeyHash, BlockPayloadPtr)>,
    //approve_signatures: Vec<(PublicKeyHash, BlockPayloadPtr)>)
    #[allow(clippy::too_many_arguments)]
    // Accept_block
    //self.accept_block_candidate (round, source, root_hash, file_hash, data, signatures, approve_signatures);
    #[allow(clippy::too_many_arguments)]
    pub async fn on_block_committed(
        &self,
        round: u32,
        source: consensus_common::ValidatorIdentity,
        root_hash: BlockHash,
        file_hash: BlockHash,
        data: BlockPayloadPtr,
        signatures: BlockSignaturesVariant,
        approve_sig_set: Vec<(PublicKeyHash, BlockPayloadPtr)>,
    ) {
        let is_simplex_group = self
            .group_impl
            .execute_sync(|group_impl| group_impl.consensus_type == ConsensusType::Simplex)
            .await;
        assert!(
            !is_simplex_group,
            "ValidatorGroup::on_block_committed must not be called for simplex sessions"
        );

        let next_block_descr = self.get_next_block_descr(Some(&root_hash)).await;

        let data_vec = data.data().to_vec();
        let we_generated =
            self.local_identity.as_ref().is_some_and(|local| source.id() == local.id());

        log::info!(
            target: "validator",
            "({next_block_descr}): ValidatorGroup::on_block_committed: source {}, data size = {}, {}" ,
            source.id(),
            data_vec.len(),
            self.info_round(round).await
        );

        let prev_block_history = self
            .group_impl
            .execute_sync(|group_impl| {
                let is_block_ours = source.id() == &group_impl.local_id;
                const IS_BLOCK_SKIPPED: bool = false;
                group_impl.finish_round(round, is_block_ours, IS_BLOCK_SKIPPED);

                group_impl.prev_block_ids.clone()
            })
            .await;

        if let Err(e) = prev_block_history.ensure_next_block_new(&root_hash, &file_hash) {
            log::error!(
                target: "validator",
                "({next_block_descr}): ValidatorGroup::on_block_committed: source {}, `{e}`, {}",
                source.id(),
                self.info_round(round).await
            );
            return;
        }
        let next_block_id = prev_block_history.get_next_block_id(&root_hash, &file_hash);

        log::info!(
            target: "validator",
            "({next_block_descr}): ValidatorGroup::on_block_committed: source {}, id {}, data size = {}, {}",
            source.id(),
            next_block_id,
            data_vec.len(),
            self.info_round(round).await
        );

        let result = run_accept_block_query(
            next_block_id.clone(),
            if !data_vec.is_empty() { Some(data_vec) } else { None },
            prev_block_history.get_prevs().to_vec(),
            self.validator_set.clone(),
            signatures,
            approve_sig_set,
            we_generated,
            self.engine.clone(),
        )
        .await;

        let (full_result, new_prevs, accepted_mc_seqno, accepted_mc_block_id) = self
            .group_impl
            .execute_sync(|group_impl| {
                let full_result = match result {
                    Ok(()) => {
                        if !group_impl.prev_block_ids.same_prevs(&prev_block_history) {
                            Err(error!("Sync error: two requests at a time, prevs have changed!!!"))
                        } else {
                            // Block verified and accepted: transition Sync -> Active.
                            // Deferred to this point (after ensure_next_block_new +
                            // run_accept_block_query) so stale/duplicate commits don't
                            // produce false-positive activation.
                            if group_impl.status == ValidatorGroupStatus::Sync {
                                group_impl.status = ValidatorGroupStatus::Active;
                                let cl = if group_impl.consensus_type == ConsensusType::Simplex {
                                    "simplex"
                                } else {
                                    "catchain"
                                };
                                metrics::counter!(
                                    "rtos_node_validator_session_activated_total",
                                    "consensus" => cl
                                )
                                .increment(1);
                                log::info!(target: "validator",
                                    "SESSION_LIFECYCLE: transition shard={} cc_seqno={} \
                                     session_id={:x} sync -> active \
                                     (first committed block accepted)",
                                    group_impl.shard,
                                    group_impl.cc_seqno,
                                    group_impl.session_id);
                            }
                            Ok(())
                        }
                    }
                    err => err, // TODO: retry block commit
                };

                if full_result.is_ok() {
                    sync_last_accepted_mc_head_from_block(group_impl, &next_block_id);
                    group_impl.prev_block_ids.update_prev(vec![next_block_id]);
                }

                (
                    full_result,
                    group_impl.prev_block_ids.display_prevs(),
                    group_impl.last_accepted_mc_seqno,
                    group_impl.last_accepted_mc_block_id.clone(),
                )
            })
            .await;
        self.publish_accepted_mc_seqno(accepted_mc_seqno);
        self.publish_accepted_mc_head(accepted_mc_block_id);

        match full_result {
            Ok(()) => log::info!(
                target: "validator",
                "({}): ValidatorGroup::on_block_committed: success!, source {}, {}, new prevs {}",
                next_block_descr,
                source.id(),
                self.info_round(round).await,
                new_prevs
            ),
            Err(err) => log::error!(
                target: "validator",
                "({}): ValidatorGroup::on_block_committed: error!, source {}, \
                error message: `{}`, {}, new prevs {}",
                next_block_descr,
                source.id(),
                err,
                self.info_round(round).await,
                new_prevs
            ),
        }
    }

    /// Out-of-order finalized block delivery.
    ///
    /// Called immediately when a finalization certificate is observed,
    /// regardless of whether predecessors have been committed.
    /// `block_id` carries the full identity (shard, seqno, root_hash, file_hash)
    /// so we don't rely on sequential `prev_block_ids` tracking.
    ///
    /// The engine's `apply_block` is dependency-driven and will recursively
    /// fetch predecessors, so out-of-order acceptance is safe at that layer.
    #[allow(clippy::too_many_arguments)]
    /// Observe a node-owned durable handoff. The public ID is only a lookup key;
    /// acceptance and session identity come from the node's authenticated result.
    /// Observe the node-owned acceptance completion, independently of broadcast.
    pub async fn on_accepted_block_finalized(
        &self,
        draft: consensus_common::finality_delivery::FinalizedDeliveryDraft,
    ) {
        let verify = || -> Result<bool> {
            let runtime = self
                .authenticated_runtime
                .as_ref()
                .ok_or_else(|| error!("Acceptance notification without runtime"))?;
            if draft.block_id.shard() != runtime.shard() {
                fail!("Acceptance notification belongs to another shard");
            }
            let verifier = runtime
                .pq_context()
                .ok_or_else(|| error!("Acceptance notification without PQ context"))?
                .for_block(draft.block_id.clone())?;
            match &draft.finality {
                consensus_common::SessionFinality::Carrier(BlockSignaturesVariant::SimplexPq(
                    carrier,
                )) => {
                    verifier.verify_final(carrier)?;
                    let handle = self
                        .engine
                        .load_block_handle(&draft.block_id)?
                        .ok_or_else(|| error!("Accepted block handle missing"))?;
                    if !handle.has_data()
                        || !handle.has_state()
                        || (draft.block_id.shard().is_masterchain()
                            && (!handle.is_applied() || !handle.has_proof()))
                        || (!draft.block_id.shard().is_masterchain() && !handle.has_proof_link())
                    {
                        fail!("Accepted block persistence prerequisites missing");
                    }
                    Ok(true)
                }
                consensus_common::SessionFinality::PqApproval(approval) => {
                    verifier.verify_approval(approval)?;
                    Ok(false)
                }
                _ => fail!("Acceptance notification requires PQ finality"),
            }
        };
        match verify() {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                log::error!("Rejected acceptance notification: {error}");
                return;
            }
        }
        self.state_resolver_cache.lock().await.prune_finalized(&draft.block_id);
        let (seqno, block) = self
            .group_impl
            .execute_sync(|group| {
                sync_last_accepted_mc_head_from_block(group, &draft.block_id);
                (group.last_accepted_mc_seqno, group.last_accepted_mc_block_id.clone())
            })
            .await;
        self.accepted_mc_seqno_tx.send_replace(seqno);
        self.accepted_mc_block_tx.send_replace(block);
    }

    pub async fn on_durable_block_finalized(
        &self,
        delivery_id: UInt256,
        draft: consensus_common::finality_delivery::FinalizedDeliveryDraft,
    ) {
        let Some(runtime) = self.authenticated_runtime.clone() else {
            log::error!("Durable finality notification without authenticated group runtime");
            return;
        };
        let engine = self.engine.clone();
        let stop = self.stop_requested.clone();
        let cache = self.state_resolver_cache.clone();
        let group = self.group_impl.clone();
        let seqno_tx = self.accepted_mc_seqno_tx.clone();
        let block_tx = self.accepted_mc_block_tx.clone();
        self.spawn_task(&tokio::runtime::Handle::current(), async move {
            let accepted = tokio::select! {
                _ = stop.cancelled() => return,
                result = engine.await_publication(delivery_id) => match result {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        log::error!("Durable finality observation failed: {error}");
                        return;
                    }
                },
            };
            let expected_final =
                matches!(draft.finality, consensus_common::SessionFinality::Carrier(_));
            let same_session = accepted
                .candidate_relay()
                .is_ok_and(|relay| relay.session_id() == runtime.session_id());
            if accepted.block().id() != &draft.block_id
                || accepted.is_final() != expected_final
                || !same_session
            {
                log::error!("Durable finality receipt differs from the receiving group");
                return;
            }
            if !accepted.is_final() {
                return;
            }
            cache.lock().await.prune_finalized(&draft.block_id);
            let (seqno, block) = group
                .execute_sync(|group| {
                    sync_last_accepted_mc_head_from_block(group, &draft.block_id);
                    (group.last_accepted_mc_seqno, group.last_accepted_mc_block_id.clone())
                })
                .await;
            seqno_tx.send_replace(seqno);
            block_tx.send_replace(block);
        });
    }

    pub async fn on_block_finalized(
        &self,
        block_id: BlockIdExt,
        round: u32,
        source: consensus_common::ValidatorIdentity,
        _root_hash: BlockHash,
        _file_hash: BlockHash,
        data: BlockPayloadPtr,
        signatures: consensus_common::SessionFinality,
        _approve_sig_set: Vec<(PublicKeyHash, BlockPayloadPtr)>,
    ) {
        if self.authenticated_runtime.as_ref().is_some_and(|runtime| {
            runtime.protocol()
                == consensus_common::simplex_protocol::SimplexProtocol::PrivateObserversPlumtree
        }) {
            log::error!("Private finality callback requires a durable handoff ID");
            return;
        }
        let is_simplex_group = self
            .group_impl
            .execute_sync(|group_impl| group_impl.consensus_type == ConsensusType::Simplex)
            .await;
        if !is_simplex_group {
            log::error!(
                target: "validator",
                "ValidatorGroup::on_block_finalized: unexpected callback for non-simplex session; \
                ignoring (block_id={block_id}, source={}, round={round})",
                source.id()
            );
            return;
        }

        let pq_context = match &self.pq_session {
            Ok(context) => context.clone(),
            Err(error) => {
                log::error!("invalid PQ session context: {error}");
                return;
            }
        };
        let authenticated = match (&signatures, &pq_context) {
            (
                consensus_common::SessionFinality::Carrier(BlockSignaturesVariant::SimplexPq(
                    carrier,
                )),
                Some(context),
            ) => context
                .for_block(block_id.clone())
                .and_then(|v| v.verify_final(carrier))
                .map(|_| ()),
            (consensus_common::SessionFinality::PqApproval(approval), Some(context)) => context
                .for_block(block_id.clone())
                .and_then(|v| v.verify_approval(approval))
                .map(|_| ()),
            (
                consensus_common::SessionFinality::Carrier(
                    BlockSignaturesVariant::Ordinary(_) | BlockSignaturesVariant::Simplex(_),
                ),
                None,
            ) => Ok(()),
            _ => Err(rtos_block::error!(
                "session finality algorithm does not match authenticated committee"
            )),
        };
        if let Err(error) = authenticated {
            log::error!("rejected live finality for {block_id}: {error}");
            return;
        }
        let is_approval = matches!(&signatures, consensus_common::SessionFinality::PqApproval(_));
        // Important: do not block ValidationAction queue on out-of-order acceptance.
        // This path can involve downloads/apply and must run in detached task.
        let engine = self.engine.clone();
        let state_resolver_cache = self.state_resolver_cache.clone();
        let validator_set = self.validator_set.clone();
        let group_impl = self.group_impl.clone();
        let accepted_mc_seqno_tx = self.accepted_mc_seqno_tx.clone();
        let accepted_mc_block_tx = self.accepted_mc_block_tx.clone();
        let source_id = source.id().clone();
        let data_vec = data.data().to_vec();
        let data_opt = if data_vec.is_empty() { None } else { Some(data_vec) };
        let we_generated =
            self.local_identity.as_ref().is_some_and(|local| source.id() == local.id());
        let block_seqno = block_id.seq_no;
        let (send_block_broadcast, last_notified_mc_finalized_seqno) = self
            .group_impl
            .execute_sync(|group_impl| {
                let suppress = should_suppress_stale_finalized_rebroadcast(
                    group_impl.last_notified_mc_finalized_seqno,
                    block_seqno,
                );
                (we_generated && !suppress, group_impl.last_notified_mc_finalized_seqno)
            })
            .await;
        if we_generated
            && !send_block_broadcast
            && should_suppress_stale_finalized_rebroadcast(
                last_notified_mc_finalized_seqno,
                block_seqno,
            )
        {
            log::debug!(
                target: "validator",
                "ValidatorGroup::on_block_finalized: suppressed stale rebroadcast for {} \
                 (block_seqno={}, last_notified_mc_finalized_seqno={})",
                block_id,
                block_seqno,
                last_notified_mc_finalized_seqno.unwrap_or(0),
            );
        }
        metrics::counter!("rtos_node_validator_finalized_received_total", "consensus" => "simplex")
            .increment(1);

        // Activate session on first finalized-block receipt because simplex is
        // finalized-driven and does not use on_block_committed callbacks.
        self.group_impl
            .execute_sync(|group_impl| {
                if group_impl.status == ValidatorGroupStatus::Sync {
                    group_impl.status = ValidatorGroupStatus::Active;
                    let cl = if group_impl.consensus_type == ConsensusType::Simplex {
                        "simplex"
                    } else {
                        "catchain"
                    };
                    metrics::counter!(
                        "rtos_node_validator_session_activated_total",
                        "consensus" => cl
                    )
                    .increment(1);
                    log::info!(
                        target: "validator",
                        "SESSION_LIFECYCLE: transition shard={} cc_seqno={} \
                         session_id={:x} sync -> active \
                         (first finalized block received)",
                        group_impl.shard,
                        group_impl.cc_seqno,
                        group_impl.session_id
                    );
                }
            })
            .await;

        log::info!(
            target: "validator",
            "ValidatorGroup::on_block_finalized: scheduling async accept for \
            block_id={block_id} source={source_id} round={round}"
        );

        self.spawn_task(&tokio::runtime::Handle::current(), async move {
            let (accept_data, prevs) =
                match Self::resolve_prev_for_finalized_block(engine.clone(), &block_id, data_opt)
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        log::error!(
                            target: "validator",
                            "ValidatorGroup::on_block_finalized:
                            failed to resolve prev for {block_id}: {e}"
                        );
                        return;
                    }
                };

            let result = super::accept_block::accept_session_block(
                block_id.clone(),
                accept_data,
                prevs,
                validator_set,
                signatures,
                pq_context,
                send_block_broadcast,
                engine,
            )
            .await;

            match result {
                Ok(()) => {
                    log::info!(
                        target: "validator",
                        "ValidatorGroup::on_block_finalized: \
                        accepted block_id={block_id} source={source_id} round={round}"
                    );

                    if is_approval {
                        return;
                    }
                    // Prune only after apply, so the finalized block's state is in
                    // the DB and can serve as the engine anchor for subsequent blocks.
                    state_resolver_cache.lock().await.prune_finalized(&block_id);

                    let (accepted_mc_seqno, accepted_mc_block_id) = group_impl
                        .execute_sync(|group_impl| {
                            sync_last_accepted_mc_head_from_block(group_impl, &block_id);
                            (
                                group_impl.last_accepted_mc_seqno,
                                group_impl.last_accepted_mc_block_id.clone(),
                            )
                        })
                        .await;
                    accepted_mc_seqno_tx.send_replace(accepted_mc_seqno);
                    accepted_mc_block_tx.send_replace(accepted_mc_block_id);
                }
                Err(err) => {
                    log::error!(
                        target: "validator",
                        "ValidatorGroup::on_block_finalized: accept failed for \
                        block_id={block_id} source={source_id} round={round}: {err}"
                    );
                }
            }
        });
    }

    fn extract_prev_ids_from_block_data(
        block_id: &BlockIdExt,
        data: Vec<u8>,
    ) -> Result<Vec<BlockIdExt>> {
        let block = crate::block::BlockStuff::deserialize_block(block_id.clone(), Arc::new(data))?;
        Self::extract_prev_ids_from_block(&block)
    }

    fn extract_prev_ids_from_block(block: &crate::block::BlockStuff) -> Result<Vec<BlockIdExt>> {
        let (prev1, prev2) = block.construct_prev_id()?;
        let mut prev = Vec::with_capacity(if prev2.is_some() { 2 } else { 1 });
        prev.push(prev1);
        if let Some(prev2) = prev2 {
            prev.push(prev2);
        }
        Ok(prev)
    }

    async fn resolve_prev_for_finalized_block(
        engine: Arc<dyn EngineOperations>,
        block_id: &BlockIdExt,
        data_opt: Option<Vec<u8>>,
    ) -> Result<(Option<Vec<u8>>, Vec<BlockIdExt>)> {
        if let Some(data) = data_opt {
            match Self::extract_prev_ids_from_block_data(block_id, data.clone()) {
                Ok(prev) => return Ok((Some(data), prev)),
                Err(e) => {
                    log::warn!(
                        target: "validator",
                        "ValidatorGroup::resolve_prev_for_finalized_block: \
                        failed to parse payload for {block_id}: {e}. Falling back to download_block"
                    );
                }
            }
        }

        let (downloaded_block, _proof) = engine.download_block(block_id, Some(10)).await?;
        let prev = Self::extract_prev_ids_from_block(&downloaded_block)?;
        let downloaded_data = downloaded_block.data().to_vec();
        Ok((Some(downloaded_data), prev))
    }

    pub async fn on_block_skipped(&self, round: u32) {
        log::info!(
            target: "validator",
            "({}): ValidatorGroup::on_block_skipped, {}",
            self.get_next_block_descr(None).await,
            self.info_round(round).await
        );

        self.group_impl
            .execute_sync(|group_impl| {
                const IS_BLOCK_OURS: bool = false;
                const IS_BLOCK_SKIPPED: bool = true;
                group_impl.finish_round(round, IS_BLOCK_OURS, IS_BLOCK_SKIPPED);
            })
            .await;
    }

    pub async fn on_get_approved_candidate(
        &self,
        _source: PublicKey,
        root_hash: BlockHash,
        file_hash: BlockHash,
        _collated_data_hash: BlockHash,
        callback: ValidatorBlockCandidateCallback,
    ) {
        let next_block_descr = self.get_next_block_descr(Some(&root_hash)).await;

        log::info!(
            target: "validator",
            "({}): ValidatorGroup::on_get_approved_candidate rh {:x}, fh {:x}, {}",
            next_block_descr,
            root_hash, file_hash, self.info().await
        );

        let result = self.load_block_candidate(&root_hash).await;
        let result_txt = match &result {
            Ok(_) => "Ok".to_string(),
            Err(err) => format!("Candidate not found: {}", err),
        };
        log::info!(
            target: "validator",
            "({}): ValidatorGroup::on_get_approved_candidate {}, {}",
            next_block_descr,
            result_txt, self.info().await
        );
        callback(result);
    }
}

impl Drop for ValidatorGroup {
    fn drop(&mut self) {
        // Important: does not stop the session -- to avoid database deletion,
        // which otherwise would happen each time the validator-manager crashes.
        log::info!(target: "validator", "ValidatorGroup: dropping session {:x}", self.session_id);
    }
}

#[cfg(test)]
#[path = "tests/test_validator_group.rs"]
pub(super) mod tests;
