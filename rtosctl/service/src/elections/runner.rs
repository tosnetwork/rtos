/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::{
    adaptive_strategy,
    election_emulator::ParticipantStake,
    providers::{ElectionsProvider, ValidatorConfig, ValidatorEntry},
    stakes_in_flight::StakesInFlight,
};
use crate::audit::{
    AuditEvent, ElectionsStakeSubmittedParams, StakeSkipReason, log::AuditLog,
    participant::AuditActor,
};
use anyhow::Context as _;
use common::{
    app_config::{BindingStatus, ElectionsConfig, NodeBinding, StakePolicy},
    clock::{Clock, SystemClock},
    snapshot::{
        ElectionsParticipantSnapshot, ElectionsSnapshot, ElectionsStatus, OurElectionParticipant,
        ParticipationStatus, SnapshotStore, StakeSubmission, TimeRange, ValidatorNodeSnapshot,
        ValidatorsSnapshot,
    },
    task_cancellation::CancellationCtx,
    time_format,
    ton_utils::{
        MAX_STAKE_FACTOR_SCALE, display_tons, max_stake_factor_raw_to_multiplier,
        nanotons_to_dec_string, nanotons_to_tons_f64,
    },
};
use contracts::{
    ElectionsInfo, ElectorWrapper, NominatorWrapper, Participant, PoolKind, TonWallet,
    elector::{ElectorSnapshot, PastElections},
    nominator,
};
use rtos_block::{
    Cell, ConfigParam15, MsgAddressInt, UnixTime, ValidatorDescr, ValidatorSet,
    config_params::{ConfigParam16, ConfigParam17},
    write_boc,
};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

#[cfg(test)]
#[path = "runner_tests.rs"]
pub(super) mod runner_tests;

const EXPIRED_LAG: u64 = 300; // 5 minutes
/// Value in nanotons required by elector to execute stake or recover operations.
const ELECTOR_STAKE_FEE: u64 = 1_000_000_000;
/// Value in nanotons to send from the wallet to elector to recover stake.
const RECOVER_FEE: u64 = 200_000_000;
/// Gas fee consumed by nominator pool
const NPOOL_COMPUTE_FEE: u64 = 200_000_000;
/// Gas fee consumed by validator wallet
const WALLET_COMPUTE_FEE: u64 = 200_000_000;
/// Storage reserve kept in the validator wallet when staking directly (no nominator pool).
const WALLET_STORAGE_RESERVE: u64 = 1_000_000_000;
/// Extra storage fees reservation to correctly calculate free pool balance:
/// it's a storage fees accumulated between two stake operations.
/// It's an approximation to avoid error when staking all available funds.
/// The line from single-nominator contract:
/// ```ignore
/// throw_unless(ERROR::INSUFFICIENT_BALANCE, stake_amount <= my_balance - msg_value - MIN_TOS_FOR_STORAGE);
/// ```
/// where `my_balance` is already decreased by storage fees which we want to cover.
const EXTRA_STORAGE_FEES: u64 = 5_000_000;
/// Per-request gas budget attached to `process_withdraw_requests` (TOSCore op = 2).
/// Mainnet empirics: ~0.18 TOS/request on masterchain pools with many nominators;
/// 0.22 TOS/request leaves margin against exit -14 (Out of gas).
const WITHDRAW_PROCESS_GAS_PER_REQUEST: u64 = 220_000_000;
/// Withdraw requests processed per `process_withdraw_requests` call. Batched to stay within
/// the per-request gas budget from [`WITHDRAW_PROCESS_GAS_PER_REQUEST`].
const WITHDRAW_PROCESS_LIMIT: u8 = 10;

/// Returns `(batch_limit, message_value)` for one `process_withdraw_requests` call.
fn withdraw_process_batch_and_gas(queue_len: u32) -> (u8, u64) {
    let batch = queue_len.min(WITHDRAW_PROCESS_LIMIT as u32).max(1) as u8;
    let gas = batch as u64 * WITHDRAW_PROCESS_GAS_PER_REQUEST;
    (batch, gas)
}

pub(crate) type OnStatusChange =
    Arc<dyn Fn(&HashMap<String, BindingStatus>) -> anyhow::Result<()> + Send + Sync>;

/// Stake balance guard failed: `available` nanotons are below `required`.
/// Carried as a typed [`anyhow::Error`] root cause so audit producers read structured
/// amounts instead of parsing free-form error strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "insufficient balance: required={} TOS, available={} TOS",
    *required as f64 / 1_000_000_000.0,
    *available as f64 / 1_000_000_000.0
)]
struct InsufficientBalance {
    required: u64,
    available: u64,
}

/// Persists a batch of freshly generated static ADNL addresses (node_id → base64) into the
/// runtime config under `elections.static_adnls`. Called at most once per tick.
pub(crate) type PersistStaticAdnls =
    Arc<dyn Fn(HashMap<String, String>) -> anyhow::Result<()> + Send + Sync>;

/// Record of a single stake submission (internal).
#[derive(Clone, Debug)]
struct StakeSubmissionRecord {
    stake: u64,
    max_factor: u32,
    submission_time: u64,
}

/// Where a stake goes, and the election it is sent to.
struct StakeRoute<'a> {
    to_addr: MsgAddressInt,
    elections: &'a ElectionsInfo,
    in_flight: &'a StakesInFlight,
    now: u64,
}

/// Maximum number of stake submissions to keep per election cycle.
const MAX_STAKE_SUBMISSIONS: usize = 10;

struct Node {
    api: Box<dyn ElectionsProvider>,
    /// Current validator key id.
    /// Changed every time when new elections started.
    key_id: Vec<u8>,
    /// Current participant info.
    /// Set when new election bid is generated. Reset after new elections started.
    participant: Option<Participant>,
    /// Last successful stake submission timestamp.
    submission_time: Option<u64>,
    /// True if stake was accepted by the elector. Reset after new elections started.
    stake_accepted: bool,
    /// Stake amount accepted by the elector (nanotons).
    accepted_stake_amount: Option<u64>,
    /// History of stake submissions for current election cycle (capped to MAX_STAKE_SUBMISSIONS).
    stake_submissions: Vec<StakeSubmissionRecord>,
    /// True if node is in current validator set (p34).
    /// Computed in build_validators_snapshot, used by build_our_participants_snapshot.
    is_validator: bool,
    /// True if node is elected in next validator set (p36).
    /// Computed in build_validators_snapshot, used by build_our_participants_snapshot.
    is_next_validator: bool,
    wallet: Arc<dyn TonWallet>,
    /// Nominator pool for this node (`TonCoreNominatorRouter` when TOSCore nominator, two pools). `None` = direct staking.
    pool: Option<Arc<dyn NominatorWrapper>>,
    /// Cached address of the pool contract (`pool.address()`), refreshed when election ID changes.
    /// `None` when there is no pool (direct staking).
    pool_addr_cache: Option<MsgAddressInt>,
    /// Last error observed for this node during the current/previous tick (stringified).
    last_error: Option<String>,
    /// Last `has_withdraw_requests` probe result this tick (`true` = pool still reports a non-empty
    /// `withdraw_requests` queue). Cleared at the start of each tick; set in
    /// [`ElectionRunner::process_pending_withdraw_requests`]. Drives `ProcessingWithdrawRequests` in
    /// snapshots — matches on-chain state without a separate "already sent op = 2" flag.
    withdraw_requests_pending: bool,
    /// Pre-generated static ADNL address (32-byte key hash).
    /// When set, this address is re-registered each election instead of generating a fresh one.
    static_adnl_addr: Option<Vec<u8>>,
    /// A static ADNL address that was created on the node but not saved yet.
    unsaved_static_adnl: Option<Vec<u8>>,
    /// Opt-out: when true, the runner generates a fresh ephemeral ADNL address every cycle
    /// for this node instead of using a static one.
    static_adnl_disabled: bool,
    /// Excluded from elections (enable = false).
    excluded: bool,
    /// Effective stake policy for this node.
    stake_policy: StakePolicy,
    /// Last validator config.
    validator_config: ValidatorConfig,
    /// The last read of `validator_config` failed, so its keys are unknown.
    validator_config_read_failed: bool,
    /// Current binding lifecycle status, computed each tick.
    binding_status: BindingStatus,
    /// What the elector held for this node at the last successful read,
    /// refreshed on every tick, including closed elections.
    obligations: StakeObligations,
    /// `obligations` is not confirmed by the last read.
    obligations_unknown: bool,
}

impl Node {
    /// Resolved pool target for this node.
    /// - `Ok(None)` — direct staking (no pool configured).
    /// - `Ok(Some(addr))` — staking via pool at `addr`.
    /// - `Err` — pool is configured but its address is not cached yet. This is transient:
    ///   the next tick's resolve loop will retry. Callers should propagate the error so
    ///   the node is not silently downgraded to wallet-based staking.
    fn pool_target(&self) -> anyhow::Result<Option<&MsgAddressInt>> {
        match (&self.pool, &self.pool_addr_cache) {
            (None, _) => Ok(None),
            (Some(_), Some(addr)) => Ok(Some(addr)),
            (Some(_), None) => {
                Err(anyhow::anyhow!("pool address not resolved; will retry next tick"))
            }
        }
    }

    /// Get the address from which the stake will be sent to elector: pool or wallet.
    /// Errors if pool is configured but its address has not been resolved yet — preventing
    /// a misroute to wallet-based staking when the pool address cache is transiently empty.
    /// Note: only raw address bytes are returned (without workchain ID).
    async fn stake_addr(&self) -> anyhow::Result<Vec<u8>> {
        Ok(match self.pool_target()? {
            Some(addr) => addr.address().storage().to_vec(),
            None => self.wallet.address().await?.address().storage().to_vec(),
        })
    }

    /// Every account this node stakes from: the pool contracts (both of a
    /// two-pool setup, which take turns between terms) or the wallet.
    async fn staking_accounts(&self) -> anyhow::Result<Vec<[u8; 32]>> {
        staking_accounts(&self.wallet, self.pool.as_ref()).await
    }

    /// Resolve the ADNL address for this election cycle.
    /// Precedence:
    /// 1. Opt-out (`static_adnl_disabled = true`) → fresh ephemeral ADNL.
    /// 2. Static ADNL is set (either pre-configured or auto-generated by the
    ///    runner's ensure-step earlier this tick) → re-register it.
    /// 3. Neither — the ensure-step failed to generate one this tick. Abort:
    ///    the next tick will retry generation.
    async fn resolve_adnl_addr(
        &mut self,
        perm_key_id: Vec<u8>,
        until: u64,
    ) -> anyhow::Result<Vec<u8>> {
        if self.static_adnl_disabled {
            return self.api.new_adnl_addr(perm_key_id, until).await;
        }
        match &self.static_adnl_addr {
            Some(key_id) => {
                self.api.register_adnl_addr(key_id.clone(), perm_key_id, until).await?;
                Ok(key_id.clone())
            }
            None => Err(Self::adnl_not_ready()),
        }
    }

    fn adnl_not_ready() -> anyhow::Error {
        anyhow::anyhow!("static ADNL address not yet saved; will retry next tick")
    }

    fn report_unknown_obligations(&mut self, node_id: &str, error: &anyhow::Error) {
        let message = format!("stake held by the elector is unknown: {error:#}");
        tracing::warn!("node [{node_id}] {message}");
        self.last_error.get_or_insert(message);
    }

    fn reset_participation(&mut self) {
        self.participant = None;
        self.submission_time = None;
        self.stake_accepted = false;
        self.accepted_stake_amount = None;
        self.stake_submissions.clear();
        self.withdraw_requests_pending = false;
    }

    /// Minimum balance left on the staking target (pool contract or wallet) when computing
    /// spendable stake liquidity.
    async fn stake_balance(&mut self, gas_fee: u64) -> anyhow::Result<u64> {
        if let Some(pool) = self.pool.as_ref() {
            let addr = self
                .pool_addr_cache
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("pool address not found"))?;
            let reserve = pool.storage_reserve() + EXTRA_STORAGE_FEES;
            return self
                .api
                .account(&addr.to_string())
                .await
                .map(|x| x.balance().saturating_sub(reserve));
        }
        self.api
            .account(&self.wallet.address().await?.to_string())
            .await
            .map(|x| x.balance().saturating_sub(gas_fee).saturating_sub(WALLET_STORAGE_RESERVE))
    }

    async fn wallet_balance(&mut self) -> anyhow::Result<u64> {
        self.api.account(&self.wallet.address().await?.to_string()).await.map(|x| x.balance())
    }

    async fn find_election_key(&mut self, election_id: u64) -> Option<ValidatorEntry> {
        let mut validator_entry = self.validator_config.find(election_id);
        if let Some(entry) = validator_entry.as_mut() {
            let pubkey = self
                .api
                .export_public_key(entry.key_id.as_slice())
                .await
                .map_err(|e| tracing::error!("export public key error: {}", e))
                .ok()?;
            entry.public_key = pubkey;
        }
        validator_entry
    }
}

pub(crate) struct ElectionRunner {
    nodes: HashMap<String, Node>,
    elector: Arc<dyn ElectorWrapper>,
    default_max_factor: f32,
    default_stake_policy: StakePolicy,
    past_elections: Vec<PastElections>,
    /// Election ID the cache (past_elections + pool addresses) is keyed on.
    past_elections_cache_id: u64,
    /// Unix timestamp of the last cache refresh.
    cache_refreshed_at: u64,
    /// Cache TTL; `0` disables the time-based refresh (only election_id changes invalidate).
    cache_refresh_secs: u64,
    /// Cached prev_min_eff_stake computed from past_elections.
    cached_prev_min_eff: Option<u64>,
    // Snapshot cache updated during tick execution and published to SnapshotStore in run_loop().
    snapshot_cache: SnapshotCache,
    /// AdaptiveSplit50: minimum wait fraction of election duration.
    sleep_pct: f64,
    /// AdaptiveSplit50: maximum wait fraction of election duration.
    waiting_pct: f64,
    /// Callback to persist freshly generated static ADNL addresses into runtime config.
    /// `None` in tests that don't care about persistence.
    persist_static_adnls: Option<PersistStaticAdnls>,
    audit: Arc<dyn AuditLog>,
    clock: Arc<dyn Clock>,
    /// Shared with the removal of bindings, and kept over a restart of the task.
    stakes_in_flight: Arc<StakesInFlight>,
}

/// The next validator set (configuration parameter 36) as the nodes last
/// answered. Only a proven configuration without the parameter is `Absent`;
/// when no node gave a proven answer the set is `Unknown`, never "absent".
#[derive(Default)]
enum NextValidatorSet {
    #[default]
    Unknown,
    Absent,
    Present(ValidatorSet),
}

#[derive(Default)]
struct SnapshotCache {
    last_elections: Option<ElectionsSnapshot>,
    last_elections_status: ElectionsStatus,
    last_max_factor: Option<f32>,
    next_elections_range: Option<TimeRange>,
    // Current validator set (config param 34), cached for is_validator/index calculation.
    last_validator_set: Option<ValidatorSet>,
    // Next validator set (config param 36) as last read from the nodes.
    next_validator_set: NextValidatorSet,
    /// Last binding statuses, cached for comparison in run_loop().
    last_binding_statuses: HashMap<String, BindingStatus>,
}

impl SnapshotCache {
    fn update_next_elections_range(&mut self, cfg15: &ConfigParam15) {
        if let Some(vset) = &self.last_validator_set {
            let now = time_format::now();
            let elections_start_before = cfg15.elections_start_before as u64;
            let elections_end_before = cfg15.elections_end_before as u64;
            let validators_elected_for = cfg15.validators_elected_for as u64;
            // utime_until of the current validator set == election_id of the next cycle.
            let current_cycle_end = vset.utime_until() as u64;
            let upcoming_elections_end = current_cycle_end.saturating_sub(elections_end_before);
            // If the upcoming cycle's elections window has already closed, advance to the
            // cycle after that.
            let next_cycle_election_id = if now >= upcoming_elections_end {
                current_cycle_end.saturating_add(validators_elected_for)
            } else {
                current_cycle_end
            };
            let start = next_cycle_election_id.saturating_sub(elections_start_before);
            let end = next_cycle_election_id.saturating_sub(elections_end_before);
            self.next_elections_range = Some(TimeRange {
                start,
                start_utc: time_format::format_ts(start),
                end,
                end_utc: time_format::format_ts(end),
            });
        }
    }
}

struct ConfigParams<'a> {
    elections_info: &'a ElectionsInfo,
    cfg15: &'a ConfigParam15,
    cfg16: &'a ConfigParam16,
    cfg17: &'a ConfigParam17,
}

/// Context needed by [`ElectionRunner::calc_stake`].
/// Built from individual `ElectionRunner` fields to avoid borrow conflicts.
struct StakeContext<'a> {
    past_elections: &'a [PastElections],
    our_max_factor: u32,
    sleep_pct: f64,
    waiting_pct: f64,
    prev_min_eff_stake: Option<u64>,
}

impl ElectionRunner {
    /// Fill `node.pool_addr_cache` if the node has a pool but no cached address.
    /// On failure the node is appended to `skip_tick_nodes` so participation is deferred
    /// to the next tick; the next tick's resolve pass will retry.
    async fn resolve_pool_addr(node_id: &str, node: &mut Node, skip_tick_nodes: &mut Vec<String>) {
        let Some(pool) = &node.pool else {
            node.pool_addr_cache = None;
            return;
        };
        if node.pool_addr_cache.is_some() {
            return;
        }
        match pool.address().await {
            Ok(addr) => {
                tracing::info!("node [{}] pool address cached: {}", node_id, addr);
                node.pool_addr_cache = Some(addr);
            }
            Err(e) => {
                tracing::error!("node [{}] pool address error: {}", node_id, e);
                skip_tick_nodes.push(node_id.to_string());
            }
        }
    }

    fn adaptive_result_to_skip(
        result: adaptive_strategy::AdaptiveStakeResult,
    ) -> Option<(StakeSkipReason, Option<u64>, Option<u64>)> {
        use adaptive_strategy::{AdaptiveDeferReason, AdaptiveStakeResult::*};
        match result {
            Defer(AdaptiveDeferReason::SleepPeriod) => {
                Some((StakeSkipReason::AdaptiveSleepingPeriod, None, None))
            }
            Defer(AdaptiveDeferReason::WaitingForParticipants) => {
                Some((StakeSkipReason::AdaptiveWaitingPeriod, None, None))
            }
            NoTopUpNeeded => None,
            InsufficientFree { required, available } => {
                Some((StakeSkipReason::InsufficientStakeFunds, Some(required), Some(available)))
            }
            Stake(_) => unreachable!("caller must not pass Stake variant"),
        }
    }

    pub(crate) fn new(
        elections_config: &ElectionsConfig,
        bindings: &HashMap<String, NodeBinding>,
        elector: Arc<dyn ElectorWrapper>,
        providers: HashMap<String, Box<dyn ElectionsProvider>>,
        wallets: Arc<HashMap<String, Arc<dyn TonWallet>>>,
        pools: Arc<HashMap<String, Arc<dyn NominatorWrapper>>>,
        persist_static_adnls: Option<PersistStaticAdnls>,
        audit: Arc<dyn AuditLog>,
    ) -> Self {
        let mut nodes = HashMap::new();
        for (node_id, provider) in providers {
            let wallet = match wallets.get(&node_id) {
                Some(wallet) => wallet.clone(),
                None => {
                    tracing::error!("node [{}] skipped: wallet not found", node_id);
                    continue;
                }
            };
            let node_pools = pools.get(&node_id).cloned();
            let binding = bindings.get(&node_id);
            let excluded = !binding.map(|b| b.enable).unwrap_or(false);
            let binding_status = binding.map(|b| b.status).unwrap_or(BindingStatus::Idle);
            let stake_policy = elections_config.stake_policy(&node_id).clone();
            let static_adnl_disabled = elections_config.static_adnl_disabled.contains(&node_id);
            let static_adnl = elections_config.static_adnls.get(&node_id).and_then(|b64| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
                    .map_err(|e| {
                        tracing::error!("node [{}] invalid static_adnl base64: {}", node_id, e);
                    })
                    .ok()
            });
            nodes.insert(
                node_id,
                Node {
                    api: provider,
                    wallet,
                    pool: node_pools,
                    pool_addr_cache: None,
                    static_adnl_addr: static_adnl,
                    unsaved_static_adnl: None,
                    static_adnl_disabled,
                    excluded,
                    stake_policy,
                    key_id: vec![],
                    participant: None,
                    submission_time: None,
                    stake_accepted: false,
                    accepted_stake_amount: None,
                    stake_submissions: Vec::new(),
                    is_validator: false,
                    is_next_validator: false,
                    last_error: None,
                    validator_config: ValidatorConfig::new(),
                    binding_status,
                    validator_config_read_failed: false,
                    obligations: StakeObligations::default(),
                    obligations_unknown: true,
                    withdraw_requests_pending: false,
                },
            );
        }
        Self {
            default_max_factor: elections_config.max_factor,
            default_stake_policy: elections_config.policy.clone(),
            nodes,
            elector,
            // Compare with the saved statuses, so that the first status after
            // a restart is reported even when it is idle.
            snapshot_cache: SnapshotCache {
                last_binding_statuses: bindings
                    .iter()
                    .map(|(node_id, binding)| (node_id.clone(), binding.status))
                    .collect(),
                ..Default::default()
            },
            past_elections: vec![],
            past_elections_cache_id: 0,
            cache_refreshed_at: 0,
            cache_refresh_secs: elections_config.cache_refresh_secs,
            cached_prev_min_eff: None,
            sleep_pct: elections_config.sleep_period_pct,
            waiting_pct: elections_config.waiting_period_pct,
            persist_static_adnls,
            audit,
            clock: Arc::new(SystemClock),
            stakes_in_flight: Arc::new(StakesInFlight::from_saved(bindings)),
        }
    }

    /// Uses the records of the whole service instead of its own.
    pub(crate) fn share_stakes_in_flight(&mut self, stakes: Arc<StakesInFlight>) {
        self.stakes_in_flight = stakes;
    }

    #[cfg(test)]
    pub(crate) fn set_clock(&mut self, clock: Arc<dyn Clock>) {
        self.clock = clock;
    }

    pub async fn run_loop(
        &mut self,
        tick_interval: Duration,
        cancellation_ctx: CancellationCtx,
        store: Arc<SnapshotStore>,
        on_status_change: Option<OnStatusChange>,
    ) -> anyhow::Result<()> {
        let mut cancellation_rx = cancellation_ctx.subscribe();
        tracing::info!("tick interval: {} seconds", tick_interval.as_secs());
        let mut interval = tokio::time::interval(tick_interval);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    tracing::info!("TICK");

                    // Clear per-node last_error at the start of the tick (best-effort).
                    for node in self.nodes.values_mut() {
                        node.last_error = None;
                        node.withdraw_requests_pending = false;
                    }
                    self.refresh_validator_set().await;
                    self.refresh_next_validator_set().await;
                    self.refresh_validator_configs().await;

                    if let Err(e) = self.run().await {
                        tracing::error!("runner tick error: {:#}", e);
                    }
                    // Read-only and after the tick, so that it does not delay stakes.
                    self.refresh_obligations().await;

                    // Publish snapshot after each tick (also computes binding statuses).
                    self.publish_snapshot(&store).await;

                    self.report_binding_statuses(on_status_change.as_ref());

                    tracing::info!("SLEEP");
                }
                _ = cancellation_rx.changed() => {
                    tracing::info!("cancel received");
                    if let Err(e) = self.shutdown().await {
                        tracing::error!("runner failed to shutdown: {}", e);
                    }
                    return Ok(());
                }
            }
        }
    }

    pub(crate) async fn run(&mut self) -> anyhow::Result<()> {
        self.ensure_static_adnls().await;
        let cfg15 = self.election_parameters().await?;
        self.snapshot_cache.update_next_elections_range(&cfg15);

        let election_id = self.elector.get_active_election_id().await?;
        if election_id == 0 {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Closed;
            tracing::info!("no active elections");
            // Release the cycle pin on all pool routers — non-election callers that share the
            // router via `Arc` should fall back to legacy state-based selection between cycles.
            for node in self.nodes.values() {
                if let Some(pool) = &node.pool {
                    pool.set_election_id(0);
                }
            }
            return Ok(());
        }
        tracing::info!(
            "elections parameters: validators_elected_for={}, elections_start_before={}, elections_end_before={}, stake_held_for={}",
            cfg15.validators_elected_for,
            cfg15.elections_start_before,
            cfg15.elections_end_before,
            cfg15.stake_held_for
        );
        tracing::info!(
            "elections are open: id={} time={}",
            election_id,
            time_format::format_ts(election_id)
        );

        Self::print_election_cycle(&cfg15, election_id);

        let elections_info = self.elector.elections_info().await.context("elections_info")?;
        tracing::info!(
            "elections: close={}({}), min_stake={} TOS, total_stake={} TOS, failed={}, finished={}, participants={}",
            time_format::format_ts(elections_info.elect_close),
            elections_info.elect_close,
            elections_info.min_stake as f64 / 1_000_000_000.0,
            elections_info.total_stake as f64 / 1_000_000_000.0,
            elections_info.failed,
            elections_info.finished,
            elections_info.participants.len()
        );

        // Config param 17: effective `max_factor` in snapshot; 16/17: participation (e.g. AdaptiveSplit50).
        let cfg16 = self.fetch_config_param_16().await?;
        let cfg17 = self.fetch_config_param_17().await?;

        self.build_elections_snapshot(election_id, &cfg15, &elections_info, &cfg17).await;

        let mut skip_tick_nodes = vec![];

        // Pin Nominator Pool to the current election cycle BEFORE any operation.
        for node in self.nodes.values() {
            if let Some(pool) = &node.pool {
                pool.set_election_id(election_id);
            }
        }

        let now_ts = self.clock.now();
        let cache_expired = self.cache_refresh_secs > 0
            && now_ts.saturating_sub(self.cache_refreshed_at) >= self.cache_refresh_secs;
        let should_refresh_cache = self.past_elections_cache_id != election_id || cache_expired;
        if should_refresh_cache {
            for node in self.nodes.values_mut() {
                if node.pool.is_some() {
                    node.pool_addr_cache = None;
                }
            }
        }
        // Resolve pool address for any node where it isn't cached yet. On cache invalidation
        // the cache was just cleared above; on other ticks this recovers from a transient
        // `pool.address()` failure (e.g. a `get_pool_data` parse error on TOSCore).
        for (node_id, node) in self.nodes.iter_mut() {
            Self::resolve_pool_addr(node_id, node, &mut skip_tick_nodes).await;
        }

        if elections_info.finished {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Finished;
            tracing::warn!("elections are finished");
            // check if node stakes are accepted by the elector
            for (node_id, node) in self.nodes.iter_mut() {
                // Reset previous state; only mark as accepted if present in current participants
                node.stake_accepted = false;
                node.accepted_stake_amount = None;
                // Skip nodes whose pool address didn't resolve this tick: we cannot determine
                // the correct staking address, and the next tick will retry.
                if skip_tick_nodes.contains(node_id) {
                    continue;
                }

                let staking_addr = node.stake_addr().await?;
                if let Some(p) =
                    elections_info.participants.iter().find(|p| p.wallet_addr == staking_addr)
                {
                    node.stake_accepted = true;
                    node.accepted_stake_amount = Some(p.stake);
                }
            }
            return Ok(());
        }
        if elections_info.failed {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Failed;
            tracing::warn!("elections marked as failed");
        }

        if time_format::now() < elections_info.elect_close {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Active;
        } else {
            self.snapshot_cache.last_elections_status = ElectionsStatus::Postponed;
        }

        if should_refresh_cache {
            let reason =
                if self.past_elections_cache_id != election_id { "election_id" } else { "ttl" };
            self.past_elections = self.elector.past_elections().await.context("past_elections")?;
            self.cached_prev_min_eff = self
                .past_elections
                .first()
                .and_then(|pe| pe.frozen_map.values().min_by_key(|f| f.stake).map(|f| f.stake));
            tracing::info!(
                "past_elections cache refreshed: reason={}, entries={}, election_id={}",
                reason,
                self.past_elections.len(),
                election_id
            );
            if let Some(prev) = self.cached_prev_min_eff {
                tracing::info!(
                    "prev_min_eff_stake from past elections: {} TOS",
                    nanotons_to_tons_f64(prev)
                );
            }
            self.past_elections_cache_id = election_id;
            self.cache_refreshed_at = now_ts;
        }

        // walk through the nodes and try to participate in the elections
        let mut nodes = self
            .nodes
            .keys()
            .cloned()
            .filter(|id| !skip_tick_nodes.contains(id))
            .collect::<Vec<String>>();
        nodes.sort();
        for node_id in &skip_tick_nodes {
            elections_audit_stake_skipped(
                &self.audit,
                election_id,
                node_id,
                StakeSkipReason::PoolNotReady,
                None,
                None,
            )
            .await;
        }
        for node_id in nodes {
            tracing::info!("node [{}] recover stake", node_id);
            let excluded = self.nodes.get(&node_id).map(|node| node.excluded).unwrap_or(true);
            let recover_amount = match self.recover_stake(&node_id, election_id).await {
                Ok(amount) => amount,
                Err(e) => {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        node.last_error = Some(e.to_string());
                    }
                    tracing::error!("node [{}] recover stake error: {}", node_id, e);
                    continue;
                }
            };
            if excluded || recover_amount > 0 {
                // skip elections for this node in two cases:
                // 1) the node is excluded from elections by config
                // 2) there is some amount to recover so wait until recovered amount will be returned
                tracing::info!(
                    "node [{}] skip elections: excluded={}, recover_amount={} TOS",
                    node_id,
                    excluded,
                    recover_amount as f64 / 1_000_000_000.0
                );
                if excluded {
                    elections_audit_stake_skipped(
                        &self.audit,
                        election_id,
                        &node_id,
                        StakeSkipReason::ElectionsDisabled,
                        None,
                        None,
                    )
                    .await;
                } else {
                    elections_audit_stake_skipped(
                        &self.audit,
                        election_id,
                        &node_id,
                        StakeSkipReason::RecoverPending,
                        Some(recover_amount),
                        None,
                    )
                    .await;
                }
                continue;
            }

            // TOSCore-only: probe `has_withdraw_requests` each tick before staking; send op = 2 when
            // the queue is non-empty and skip `participate` this tick. Next tick probes again (new
            // withdraws can appear after op = 2). RPC/build failures log `last_error` but do not
            // skip participation unless `Ok(true)` (opcode-2 actually sent this tick).
            match self.process_pending_withdraw_requests(&node_id, election_id).await {
                Ok(true) => {
                    tracing::info!(
                        "node [{}] skip participate this tick: withdraw requests sent, awaiting pool drain",
                        node_id
                    );
                    elections_audit_stake_skipped(
                        &self.audit,
                        election_id,
                        &node_id,
                        StakeSkipReason::WithdrawRequestsPending,
                        None,
                        None,
                    )
                    .await;
                    continue;
                }
                Ok(false) => {}
                Err(e) => {
                    if let Some(node) = self.nodes.get_mut(&node_id) {
                        node.last_error = Some(format!("{:#}", e));
                    }
                    tracing::warn!("node [{}] withdraw requests error: {:#}", node_id, e);
                }
            }

            tracing::info!("node [{}] participate in elections: id={}", node_id, election_id);
            let config_params = ConfigParams {
                elections_info: &elections_info,
                cfg15: &cfg15,
                cfg16: &cfg16,
                cfg17: &cfg17,
            };
            if let Err(e) = self.participate(&node_id, election_id, &config_params).await {
                elections_audit_stake_failed(&self.audit, election_id, &node_id, &e).await;
                if let Some(node) = self.nodes.get_mut(&node_id) {
                    node.last_error = Some(format!("{:#}", e));
                }
                tracing::error!("node [{}] participate error: {:#}", node_id, e);
            }
        }
        Ok(())
    }

    async fn build_elections_snapshot(
        &mut self,
        election_id: u64,
        cfg15: &ConfigParam15,
        elections_info: &ElectionsInfo,
        cfg17: &ConfigParam17,
    ) {
        self.snapshot_cache.last_max_factor = Some(self.calc_max_factor(cfg17.max_stake_factor).1);

        // Include the selected staking target (pool_addr_cache) or wallet fallback.
        let mut wallet_addrs: HashSet<Vec<u8>> = HashSet::new();
        for node in self.nodes.values() {
            match node.stake_addr().await {
                Ok(addr) => {
                    let _ = wallet_addrs.insert(addr);
                }
                Err(e) => {
                    tracing::error!("stake addr error: {:#}", e);
                }
            }
        }

        let participants = Self::build_participants_snapshot(elections_info, &wallet_addrs);
        let participant_min_stake =
            elections_info.participants.iter().map(|p| p.stake).min().map(nanotons_to_dec_string);
        let participant_max_stake =
            elections_info.participants.iter().map(|p| p.stake).max().map(nanotons_to_dec_string);

        let validation_start = election_id;
        let validation_end = election_id + cfg15.validators_elected_for as u64;
        let elections_start = election_id.saturating_sub(cfg15.elections_start_before as u64);
        let elections_end = election_id.saturating_sub(cfg15.elections_end_before as u64);
        let validation_start_utc = time_format::format_ts(validation_start);
        let validation_end_utc = time_format::format_ts(validation_end);
        let elections_start_utc = time_format::format_ts(elections_start);
        let elections_end_utc = time_format::format_ts(elections_end);
        let next_validation_range = TimeRange {
            start: validation_start,
            start_utc: validation_start_utc,
            end: validation_end,
            end_utc: validation_end_utc,
        };
        let elections_range = TimeRange {
            start: elections_start,
            start_utc: elections_start_utc,
            end: elections_end,
            end_utc: elections_end_utc,
        };

        let snapshot = ElectionsSnapshot {
            election_id,
            elect_close: elections_info.elect_close,
            elect_close_utc: time_format::format_ts(elections_info.elect_close),
            finished: elections_info.finished,
            failed: elections_info.failed,
            participants_count: elections_info.participants.len() as u32,
            min_stake: nanotons_to_dec_string(elections_info.min_stake),
            participant_min_stake,
            participant_max_stake,
            total_stake: nanotons_to_dec_string(elections_info.total_stake),
            next_validation_range,
            elections_range,
            participants,
        };
        self.snapshot_cache.last_elections = Some(snapshot);
    }

    async fn participate(
        &mut self,
        node_id: &str,
        election_id: u64,
        params: &ConfigParams<'_>,
    ) -> anyhow::Result<()> {
        let audit = self.audit.clone();
        let configured_raw = self.configured_max_factor_raw();
        let (max_factor, _) = self.calc_max_factor(params.cfg17.max_stake_factor);
        if max_factor != configured_raw {
            tracing::warn!(
                "max_factor clamped: configured={}, used={} (network limit from cfg17)",
                max_stake_factor_raw_to_multiplier(configured_raw),
                max_stake_factor_raw_to_multiplier(max_factor),
            );
        }
        let stake_ctx = StakeContext {
            past_elections: &self.past_elections,
            our_max_factor: max_factor,
            sleep_pct: self.sleep_pct,
            waiting_pct: self.waiting_pct,
            prev_min_eff_stake: self.cached_prev_min_eff,
        };
        let node = self.nodes.get_mut(node_id).expect("node not found");

        // Resolve target once per tick:
        // if pool address is cached use it, otherwise fallback to elector.
        let elector_addr = self.elector.address().await?;
        // address to which the wallet will send stake request: pool or elector.
        // `pool_target()?` errors if pool is configured but its address is not yet cached —
        // this prevents the request from being misrouted directly to the elector.
        let to_addr = node.pool_target()?.cloned().unwrap_or(elector_addr);
        // address from which the stake will be sent to elector: wallet or pool
        let from_addr = node.stake_addr().await?;
        // Find validator key for current elections in the validator config
        let validator_key = node.find_election_key(election_id).await;
        // Find participant in the elections info by validator public key
        let participant = validator_key.as_ref().and_then(|entry| {
            params
                .elections_info
                .participants
                .iter()
                .find(|p| p.pub_key == entry.public_key)
                .cloned()
        });

        // Refresh participant if missing or stale (different election cycle)
        let needs_refresh = match node.participant.as_ref() {
            Some(existing) => existing.election_id != election_id,
            None => true,
        };
        if needs_refresh {
            node.stake_accepted = false;
            node.accepted_stake_amount = None;
            node.submission_time = None;
            node.stake_submissions.clear();
            node.participant = match (participant.as_ref(), validator_key.as_ref()) {
                (Some(p), _) => Some(p.clone()),
                (None, Some(v)) => {
                    if v.public_key.is_empty() {
                        anyhow::bail!("validator public key is empty");
                    }
                    let adnl_addr = match v.adnl_addr().filter(|addr| !addr.is_empty()) {
                        Some(adnl_addr) => adnl_addr,
                        // An earlier tick made the key and failed before it could
                        // attach an address. Finish that instead of losing the
                        // election.
                        None => node
                            .resolve_adnl_addr(v.key_id.clone(), v.expired_at)
                            .await
                            .context("validator key has no adnl address")?,
                    };
                    Some(Participant {
                        stake_message_boc: None,
                        pub_key: v.public_key.clone(),
                        adnl_addr,
                        election_id,
                        wallet_addr: from_addr.clone(),
                        stake: 0,
                        max_factor,
                    })
                }
                (None, None) => None,
            };
            node.key_id =
                validator_key.as_ref().map(|entry| entry.key_id.clone()).unwrap_or_default();
        }
        // If the elector already has our stake, mark it accepted early
        // so that `calc_stake` uses the correct current_stake (not 0).
        if let Some(participant) = participant.as_ref() {
            if !node.stake_accepted {
                tracing::info!(
                    "node [{}] stake found in elector: stake={} TOS, sender_addr=-1:{}, pubkey={}, adnl={}, election_id={}",
                    node_id,
                    display_tons(participant.stake),
                    hex::encode(&participant.wallet_addr),
                    hex::encode(participant.pub_key.as_slice()),
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        participant.adnl_addr.as_slice(),
                    ),
                    participant.election_id
                );
            }
            node.stake_accepted = true;
            node.accepted_stake_amount = Some(participant.stake);
        }
        let elections_stake = participant.as_ref().map(|p| p.stake).unwrap_or(0);
        let (stake, adaptive_zero) =
            match Self::calc_stake(node, node_id, elections_stake, params, &stake_ctx).await {
                Ok(v) => v,
                Err(e) => return Err(e).context("stake calculation error"),
            };

        if stake == 0 {
            tracing::info!("node [{}] skipping elections this tick (stake=0)", node_id);
            let skip = adaptive_zero.and_then(Self::adaptive_result_to_skip);
            if let Some((reason, required, available)) = skip {
                elections_audit_stake_skipped(
                    &audit,
                    election_id,
                    node_id,
                    reason,
                    required,
                    available,
                )
                .await;
            }
            return Ok(());
        }

        tracing::info!(
            "node [{}] max_factor={}, stake={} TOS, strategy={}",
            node_id,
            max_factor,
            stake as f64 / 1_000_000_000.0,
            serde_json::to_string(&node.stake_policy).unwrap_or_default()
        );

        let route = StakeRoute {
            to_addr,
            elections: params.elections_info,
            in_flight: &self.stakes_in_flight,
            now: self.clock.now(),
        };
        match validator_key {
            None => {
                // A key made now would stay without an address, so wait for it.
                if !node.static_adnl_disabled && node.static_adnl_addr.is_none() {
                    return Err(Node::adnl_not_ready());
                }
                tracing::warn!(
                    "node [{}] validator key not found: election_id={}",
                    node_id,
                    election_id
                );
                let key_expired_at =
                    election_id + params.cfg15.validators_elected_for as u64 + EXPIRED_LAG;
                let (key_id, pub_key) = node
                    .api
                    .new_validator_key(election_id, key_expired_at)
                    .await
                    .map_err(|e| anyhow::anyhow!("new validator key error: {}", e))?;
                tracing::info!(
                    "node [{}] generate new validator key: id={}, expired_at={}",
                    node_id,
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        key_id.as_slice()
                    ),
                    key_expired_at
                );
                let adnl_addr = node
                    .resolve_adnl_addr(key_id.clone(), key_expired_at)
                    .await
                    .map_err(|e| anyhow::anyhow!("adnl address error: {}", e))?;
                tracing::info!(
                    "node [{}] {} adnl address: {}",
                    node_id,
                    if node.static_adnl_disabled { "generated new" } else { "registered static" },
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        adnl_addr.as_slice()
                    )
                );
                let pubkey_hex = hex::encode(pub_key.as_slice());
                node.participant = Some(Participant {
                    stake_message_boc: None,
                    pub_key,
                    adnl_addr,
                    election_id,
                    wallet_addr: from_addr.clone(),
                    stake,
                    max_factor,
                });
                node.key_id = key_id;
                audit
                    .record(AuditEvent::elections_key_generated(
                        elections_audit_actor(),
                        node_id,
                        election_id,
                        Some(pubkey_hex),
                    ))
                    .await;
                if let Err(e) = Self::send_stake(node_id, node, stake, route).await {
                    return Err(e);
                }
                elections_audit_stake_submitted(&audit, node_id, node, stake).await;
                Ok(())
            }
            Some(entry) => {
                node.key_id = entry.key_id.clone();
                tracing::info!(
                    "node [{}] validator key found: election_id={} key_id={}, pubkey={}",
                    node_id,
                    election_id,
                    base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        entry.key_id.as_slice()
                    ),
                    hex::encode(entry.public_key.as_slice())
                );
                match participant {
                    Some(_) => {
                        if matches!(node.stake_policy, StakePolicy::AdaptiveSplit50) && stake > 0 {
                            let old_stake = node.participant.as_ref().map(|p| p.stake).unwrap_or(0);
                            tracing::info!(
                                "node [{}] adaptive_split50: top-up {} TOS → {} TOS (delta={} TOS)",
                                node_id,
                                nanotons_to_tons_f64(old_stake),
                                nanotons_to_tons_f64(old_stake + stake),
                                nanotons_to_tons_f64(stake),
                            );
                            if let Err(e) = Self::send_stake(node_id, node, stake, route).await {
                                return Err(e);
                            }
                            node.participant.as_mut().map(|p| p.stake += stake);
                            elections_audit_stake_submitted(&audit, node_id, node, stake).await;
                        }
                    }
                    None => {
                        tracing::warn!("node [{}] stake not found in elector", node_id);
                        if let Some(p) = node.participant.as_mut() {
                            p.stake = stake;
                        }
                        if let Err(e) = Self::send_stake(node_id, node, stake, route).await {
                            return Err(e);
                        }
                        elections_audit_stake_submitted(&audit, node_id, node, stake).await;
                    }
                }
                Ok(())
            }
        }
    }

    async fn send_stake(
        node_id: &str,
        node: &mut Node,
        stake: u64,
        route: StakeRoute<'_>,
    ) -> anyhow::Result<()> {
        tracing::info!("node [{}] build stake message", node_id);
        let payload = Self::build_new_stake_payload(node_id, node, stake).await?;
        let fee = ELECTOR_STAKE_FEE + NPOOL_COMPUTE_FEE;
        let stake_balance = node.stake_balance(fee).await?;
        if stake_balance < stake {
            return Err(InsufficientBalance { required: stake, available: stake_balance }.into());
        }
        let wallet_balance = node.wallet_balance().await?;
        let wallet_required = fee + WALLET_COMPUTE_FEE;
        if wallet_balance < wallet_required {
            return Err(InsufficientBalance {
                required: wallet_required,
                available: wallet_balance,
            }
            .into());
        }

        let send_value = node.pool.as_ref().map(|_| fee).unwrap_or(stake + fee);
        let msg_boc = write_boc(&node.wallet.message(route.to_addr, send_value, payload).await?)?;
        tracing::debug!("wallet external message: boc={}", hex::encode(&msg_boc));
        tracing::info!("node [{}] send stake", node_id);
        // Before the send, because a failed send may still have delivered it.
        route.in_flight.sent(node_id, route.elections, route.now);
        node.api.send_boc(&msg_boc).await?;
        let submission_time = time_format::now();
        let max_factor = node.participant.as_ref().map(|p| p.max_factor).unwrap_or(0);
        if let Some(participant) = &mut node.participant {
            participant.stake_message_boc = Some(msg_boc);
        }
        node.submission_time = Some(submission_time);
        node.stake_submissions.push(StakeSubmissionRecord { stake, max_factor, submission_time });
        // Cap submissions to avoid unbounded growth
        if node.stake_submissions.len() > MAX_STAKE_SUBMISSIONS {
            node.stake_submissions.remove(0);
        }
        Ok(())
    }

    async fn build_new_stake_payload(
        node_id: &str,
        node: &mut Node,
        stake: u64,
    ) -> anyhow::Result<Cell> {
        let Some(participant) = &mut node.participant else {
            anyhow::bail!("node [{}] no participant info", node_id);
        };
        tracing::info!(
            "node [{}] build stake: election_id={}, max_factor={}, stake={} TOS, pubkey={}, adnl={}",
            node_id,
            participant.election_id,
            participant.max_factor,
            stake as f64 / 1_000_000_000.0,
            hex::encode(participant.pub_key.as_slice()),
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                participant.adnl_addr.as_slice()
            )
        );
        // todo: move to ElectorWrapper
        // validator-elect-req.fif
        let mut data = 0x654C5074u32.to_be_bytes().to_vec();
        data.extend_from_slice(&(participant.election_id as u32).to_be_bytes());
        data.extend_from_slice(&participant.max_factor.to_be_bytes());
        data.extend_from_slice(&participant.wallet_addr);
        data.extend_from_slice(&participant.adnl_addr);
        tracing::debug!("data to sign {}", hex::encode_upper(&data));
        let signature = node.api.sign(node.key_id.clone(), data).await?;
        let body = nominator::new_stake(&nominator::NewStakeParams {
            query_id: UnixTime::now(),
            stake_amount: stake,
            validator_pubkey: participant.pub_key.as_slice(),
            stake_at: participant.election_id as u32,
            max_factor: participant.max_factor,
            adnl_addr: participant.adnl_addr.as_slice(),
            signature: signature.as_slice(),
        })?;

        tracing::debug!("message body {}", body);
        Ok(body)
    }

    async fn build_recover_stake_payload() -> anyhow::Result<Cell> {
        let body = nominator::recover_stake(UnixTime::now())?;
        tracing::trace!("message body {}", body);
        Ok(body)
    }

    /// Send `process_withdraw_requests` (TOSCore op = 2) when the pool's `withdraw_requests` queue
    /// is non-empty (per `has_withdraw_requests` on each tick). Returns `Ok(true)` only when the
    /// message was actually broadcast (caller should skip `participate` for this tick to give the
    /// pool time to drain before computing the new stake amount).
    ///
    /// Non-fatal cases — `has_withdraw_requests` is false (including non-TOSCore pools where the trait
    /// default returns without an on-chain probe), the probe failed transiently, or the validator wallet
    /// balance is below the opcode-2 fee — return `Ok(false)`.
    async fn process_pending_withdraw_requests(
        &mut self,
        node_id: &str,
        election_id: u64,
    ) -> anyhow::Result<bool> {
        let node = self.nodes.get_mut(node_id).expect("node not found");
        let Some(pool) = node.pool.clone() else {
            return Ok(false);
        };

        // RPC failures here are transient — log and skip without blocking participation.
        let has_withdraw_requests = match pool.has_withdraw_requests().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    "node [{}] withdraw requests probe failed (will retry next tick): {:#}",
                    node_id,
                    e
                );
                return Ok(false);
            }
        };

        // Same-tick snapshot + next probe: queue state comes from the contract, not a "sent op" flag.
        node.withdraw_requests_pending = has_withdraw_requests;

        if !has_withdraw_requests {
            return Ok(false);
        }

        let queue_len = match pool.get_pool_data().await {
            Ok(data) => nominator::withdraw_requests_queue_len(data.withdraw_requests.as_ref())
                .unwrap_or_else(|e| {
                    tracing::warn!(
                        "node [{}] withdraw requests count parse failed (using limit={} for gas estimate): {:#}",
                        node_id,
                        WITHDRAW_PROCESS_LIMIT,
                        e
                    );
                    WITHDRAW_PROCESS_LIMIT as u32
                }),
            Err(e) => {
                tracing::warn!(
                    "node [{}] withdraw requests count failed (using limit={} for gas estimate): {:#}",
                    node_id,
                    WITHDRAW_PROCESS_LIMIT,
                    e
                );
                WITHDRAW_PROCESS_LIMIT as u32
            }
        };
        let (batch_limit, withdraw_gas) = withdraw_process_batch_and_gas(queue_len);
        let fee = withdraw_gas + WALLET_COMPUTE_FEE;
        let wallet_balance = node.wallet_balance().await?;
        if wallet_balance < fee {
            tracing::warn!(
                "node [{}] skip process_withdraw_requests: low wallet balance (required={} TOS, available={} TOS)",
                node_id,
                fee as f64 / 1_000_000_000.0,
                wallet_balance as f64 / 1_000_000_000.0
            );
            return Ok(false);
        }

        let wallet = node.wallet.clone();
        let msg = pool
            .send_process_withdraw_requests(wallet, UnixTime::now(), batch_limit, withdraw_gas)
            .await
            .context("build process_withdraw_requests message")?;
        let msg_boc = write_boc(&msg).context("encode process_withdraw_requests boc")?;
        let msg_hash = format!("{:x}", msg.repr_hash());
        let send_result = {
            let node = self.nodes.get_mut(node_id).expect("node not found");
            node.api.send_boc(&msg_boc).await.context("send process_withdraw_requests boc")
        };

        if let Err(e) = send_result {
            self.audit
                .record(AuditEvent::elections_withdraw_failed(
                    elections_audit_actor(),
                    node_id,
                    election_id,
                    format!("{e:#}"),
                ))
                .await;
            return Err(e);
        }

        tracing::info!(
            "node [{}] process_withdraw_requests sent (queue={}, limit={}, gas={} TOS, election_id={})",
            node_id,
            queue_len,
            batch_limit,
            withdraw_gas as f64 / 1_000_000_000.0,
            election_id
        );
        self.audit
            .record(AuditEvent::elections_withdraw_processed(
                elections_audit_actor(),
                node_id,
                election_id,
                msg_hash,
            ))
            .await;
        Ok(true)
    }

    async fn recover_stake(&mut self, node_id: &str, election_id: u64) -> anyhow::Result<u64> {
        let node = self.nodes.get_mut(node_id).expect("node not found");

        let amount = self.elector.compute_returned_stake(&node.stake_addr().await?).await?;
        if amount > 0 {
            tracing::info!(
                "node [{}] send recover stake: amount={} TOS",
                node_id,
                amount as f64 / 1_000_000_000.0
            );
            let fee = RECOVER_FEE + WALLET_COMPUTE_FEE;
            let wallet_balance = node.wallet_balance().await?;
            if wallet_balance < fee {
                anyhow::bail!(
                    "node [{}] low wallet balance: required={} TOS, available={} TOS",
                    node_id,
                    fee as f64 / 1_000_000_000.0,
                    wallet_balance as f64 / 1_000_000_000.0
                );
            }
            let elector_addr = self.elector.address().await?;
            // pool_target() errors if pool is set but its address is not cached yet — avoids
            // routing recover stake to the elector when the pool is actually configured.
            let to_addr = node.pool_target()?.cloned().unwrap_or(elector_addr);
            let msg = node
                .wallet
                .message(to_addr, RECOVER_FEE, Self::build_recover_stake_payload().await?)
                .await?;
            let msg_hash = format!("{:x}", msg.repr_hash());
            let msg_boc = write_boc(&msg)?;
            let send_result = {
                let node = self.nodes.get_mut(node_id).expect("node not found");
                node.api.send_boc(&msg_boc).await.context("send recover stake boc")
            };
            if let Err(e) = send_result {
                self.audit
                    .record(AuditEvent::elections_stake_recover_failed(
                        elections_audit_actor(),
                        node_id,
                        election_id,
                        format!("{e:#}"),
                    ))
                    .await;
                return Err(e);
            }
            self.audit
                .record(AuditEvent::elections_stake_recovered(
                    elections_audit_actor(),
                    node_id,
                    election_id,
                    nanotons_to_dec_string(amount),
                    Some(msg_hash),
                ))
                .await;
        }
        Ok(amount)
    }

    pub(crate) async fn shutdown(&mut self) -> anyhow::Result<()> {
        for (node_id, node) in self.nodes.iter_mut() {
            tracing::info!("node [{}] shutdown provider", node_id);
            node.reset_participation();
            if let Err(e) = node.api.shutdown().await {
                tracing::error!("node [{}] shutdown error: {}", node_id, e);
            }
        }
        Ok(())
    }

    async fn election_parameters(&mut self) -> anyhow::Result<ConfigParam15> {
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.election_parameters().await {
                Ok(cfg) => return Ok(cfg),
                Err(e) => {
                    tracing::warn!("node [{}] get election parameters error: {}", node_id, e)
                }
            }
        }
        anyhow::bail!("get election parameters: all nodes failed");
    }

    async fn fetch_config_param_16(&mut self) -> anyhow::Result<ConfigParam16> {
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.config_param_16().await {
                Ok(cfg) => return Ok(cfg),
                Err(e) => {
                    tracing::warn!("node [{}] get config param 16 error: {:#}", node_id, e)
                }
            }
        }
        anyhow::bail!("get config param 16: all nodes failed");
    }

    async fn fetch_config_param_17(&mut self) -> anyhow::Result<ConfigParam17> {
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.config_param_17().await {
                Ok(cfg) => return Ok(cfg),
                Err(e) => {
                    tracing::warn!("node [{}] get config param 17 error: {:#}", node_id, e)
                }
            }
        }
        anyhow::bail!("get config param 17: all nodes failed");
    }

    fn print_election_cycle(cfg15: &ConfigParam15, election_id: u64) {
        let validation_start =
            time_format::format_ts(election_id - cfg15.validators_elected_for as u64);
        let validation_end = time_format::format_ts(election_id);
        tracing::info!("validation: start={}, end={}", validation_start, validation_end);
        let elections_start =
            time_format::format_ts(election_id - cfg15.elections_start_before as u64);
        let elections_end = time_format::format_ts(election_id - cfg15.elections_end_before as u64);
        tracing::info!("elections: start={}, end={}", elections_start, elections_end);
    }

    #[inline]
    fn configured_max_factor_raw(&self) -> u32 {
        (self.default_max_factor * MAX_STAKE_FACTOR_SCALE) as u32
    }

    /// Resolves elector `max_factor`: fixed-point `raw` for the Elector and `multiplier` for logs/UI.
    ///
    /// Applies configured `default_max_factor` and clamps to the chain cap
    /// (`network_max_stake_factor_raw` from masterchain config param 17), in fixed-point
    /// `[65536, network_max_stake_factor_raw]` (see [`MAX_STAKE_FACTOR_SCALE`]).
    fn calc_max_factor(&self, network_max_stake_factor_raw: u32) -> (u32, f32) {
        let configured_raw = self.configured_max_factor_raw();
        let raw = configured_raw.clamp(MAX_STAKE_FACTOR_SCALE as u32, network_max_stake_factor_raw);
        (raw, max_stake_factor_raw_to_multiplier(raw))
    }

    /// Calculate stake for a node according to the stake policy.
    ///
    /// Returns `(amount, adaptive_zero)` where `adaptive_zero` is set when
    /// AdaptiveSplit50 chose zero with a reason other than defer (sleep/waiting).
    async fn calc_stake(
        node: &mut Node,
        node_id: &str,
        elections_stake: u64,
        configs: &ConfigParams<'_>,
        ctx: &StakeContext<'_>,
    ) -> anyhow::Result<(u64, Option<adaptive_strategy::AdaptiveStakeResult>)> {
        let min_stake = configs.elections_info.min_stake;
        tracing::info!("node [{}] calc stake", node_id);
        let fee = ELECTOR_STAKE_FEE + NPOOL_COMPUTE_FEE;
        let stake_addr = node.stake_addr().await?;
        let mut frozen_stake = 0;
        // Calculate frozen stake from past elections
        for election in ctx.past_elections {
            let validator_entry = node.find_election_key(election.election_id).await;
            if let Some(entry) = validator_entry {
                let mut pubkey_array = [0u8; 32];
                pubkey_array.copy_from_slice(&entry.public_key);
                frozen_stake += election
                    .frozen_map
                    .get(&pubkey_array)
                    .map(|frozen| {
                        if frozen.wallet_addr.as_slice() == stake_addr.as_slice() {
                            frozen.stake
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0);
            }
        }

        // Get pool free balance
        let pool_free_balance = node.stake_balance(fee).await?;
        let total_balance =
            frozen_stake.saturating_add(pool_free_balance).saturating_add(elections_stake);
        tracing::info!(
            "node [{}] frozen_stake={} TOS, pool_balance={} TOS, elections_stake={} TOS, total_balance={} TOS",
            node_id,
            frozen_stake as f64 / 1_000_000_000.0,
            pool_free_balance as f64 / 1_000_000_000.0,
            elections_stake as f64 / 1_000_000_000.0,
            total_balance as f64 / 1_000_000_000.0
        );
        if total_balance < min_stake {
            return Err(
                InsufficientBalance { required: min_stake, available: total_balance }.into()
            );
        }

        // IMPORTANT: split50/AdaptiveSplit50 policy is supported only for SNP nominator pools.
        // Details: TOSCore nominator has two different pools, each pool stakes in its own round,
        // they cannot stake in same round, so split50/AdaptiveSplit50 cannot be used; instead stake the full
        // liquid balance of the selected pool (still >= min_stake).
        if matches!(&node.stake_policy, StakePolicy::Split50 | StakePolicy::AdaptiveSplit50)
            && node.pool.as_ref().is_some_and(|p| p.pool_kind() == PoolKind::TOSCore)
        {
            tracing::info!(
                "node [{}] {}: TOSCore nominator - ignore, stake all",
                node_id,
                node.stake_policy.to_string()
            );
            return Ok((total_balance, None));
        }

        match &node.stake_policy {
            StakePolicy::AdaptiveSplit50 => {
                if let Some(defer) = adaptive_strategy::adaptive_split50_status(
                    node_id,
                    configs.elections_info,
                    configs.cfg15.elections_start_before,
                    configs.cfg15.elections_end_before,
                    configs.cfg16,
                    ctx.sleep_pct,
                    ctx.waiting_pct,
                ) {
                    return Ok((0, Some(adaptive_strategy::AdaptiveStakeResult::Defer(defer))));
                }
                let current_stake = if node.stake_accepted { elections_stake } else { 0 };
                let stakes: Vec<_> = configs
                    .elections_info
                    .participants
                    .iter()
                    .filter(|p| {
                        p.pub_key.as_slice()
                            != node
                                .participant
                                .as_ref()
                                .map(|p| p.pub_key.as_slice())
                                .unwrap_or_default()
                    })
                    .map(|p| ParticipantStake { stake: p.stake, max_factor: p.max_factor })
                    .collect();
                let outcome = adaptive_strategy::calc_adaptive_stake(
                    node_id,
                    total_balance,
                    pool_free_balance,
                    current_stake,
                    ctx.our_max_factor,
                    stakes,
                    configs.cfg16,
                    configs.cfg17,
                    ctx.prev_min_eff_stake,
                )?;
                Ok(match outcome {
                    adaptive_strategy::AdaptiveStakeResult::Stake(s) => (s, None),
                    other => (0, Some(other)),
                })
            }
            other => Ok((other.calculate_stake(min_stake, total_balance)?, None)),
        }
    }

    fn build_participants_snapshot(
        elections_info: &ElectionsInfo,
        wallet_addrs: &HashSet<Vec<u8>>,
    ) -> Vec<ElectionsParticipantSnapshot> {
        elections_info
            .participants
            .iter()
            .map(|p| ElectionsParticipantSnapshot {
                pubkey: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.pub_key.as_slice(),
                ),
                adnl: base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.adnl_addr.as_slice(),
                ),
                sender_addr: format!("-1:{}", hex::encode(&p.wallet_addr)),
                is_controlled: wallet_addrs.contains(&p.wallet_addr),
                stake: nanotons_to_dec_string(p.stake),
                max_factor: p.max_factor as f32 / 65536.0,
                election_id: p.election_id,
            })
            .collect()
    }

    async fn refresh_validator_set(&mut self) {
        tracing::trace!("fetch validator set");
        let mut last_err: Option<anyhow::Error> = None;
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.get_current_vset().await {
                Ok(vset) => {
                    self.snapshot_cache.last_validator_set = Some(vset);
                    return;
                }
                Err(e) => {
                    tracing::warn!("node [{}] get vset error: {}", node_id, e);
                    last_err = Some(e);
                }
            }
        }

        if self.nodes.is_empty() {
            tracing::warn!("get vset: no nodes configured");
            self.snapshot_cache.last_validator_set = None;
            return;
        }
        if let Some(e) = last_err {
            tracing::warn!("get vset: all nodes failed (last error: {})", e);
        }
        // Parameter 34 is mandatory, so a failed read never proves "no
        // validator set". Keep the last proven set while its term lasts; a
        // failed read must not turn an elected node into a non-validator.
        // Once the term has ended the cached set no longer describes the
        // chain and is dropped.
        let still_current = self
            .snapshot_cache
            .last_validator_set
            .as_ref()
            .is_some_and(|vset| u64::from(vset.utime_until()) > time_format::now());
        if !still_current {
            self.snapshot_cache.last_validator_set = None;
        }
    }

    async fn refresh_next_validator_set(&mut self) {
        tracing::trace!("fetch next validator set (p36)");
        let mut proven_absent = false;
        for (node_id, node) in self.nodes.iter_mut() {
            match node.api.get_next_vset().await {
                Ok(Some(vset)) => {
                    self.snapshot_cache.next_validator_set = NextValidatorSet::Present(vset);
                    return;
                }
                Ok(None) => {
                    // A proven configuration without parameter 36; another
                    // node may already have a newer one that holds it.
                    tracing::trace!(
                        "get next vset: node [{}] proves no next validator set",
                        node_id
                    );
                    proven_absent = true;
                }
                Err(e) => {
                    tracing::warn!("node [{}] get next vset error: {:#}", node_id, e);
                }
            }
        }
        self.snapshot_cache.next_validator_set =
            if proven_absent { NextValidatorSet::Absent } else { NextValidatorSet::Unknown };
    }

    async fn refresh_validator_configs(&mut self) {
        tracing::trace!("fetch validator configs");
        for (node_id, node) in self.nodes.iter_mut() {
            let config = node.api.validator_config().await;
            node.validator_config_read_failed = config.is_err();
            node.validator_config = match config {
                Ok(cfg) => cfg,
                Err(e) => {
                    tracing::error!("node [{}] get validator config error: {}", node_id, e);
                    ValidatorConfig::new()
                }
            };
        }
    }

    /// Reads what the elector holds for every node, whether or not an election
    /// is open. A failed read keeps the last values and marks them unknown.
    async fn refresh_obligations(&mut self) {
        let mut accounts = HashMap::new();
        for (node_id, node) in self.nodes.iter_mut() {
            node.obligations_unknown = true;
            match node.staking_accounts().await {
                Ok(node_accounts) => {
                    accounts.insert(node_id.clone(), node_accounts);
                }
                Err(e) => node.report_unknown_obligations(node_id, &e),
            }
        }
        if accounts.is_empty() {
            return;
        }
        let requested = accounts.values().flatten().copied().collect::<Vec<_>>();
        let snapshot = self.elector.snapshot(&requested).await;
        let now = self.clock.now();
        for (node_id, node_accounts) in &accounts {
            let Some(node) = self.nodes.get_mut(node_id) else { continue };
            let obligations = match &snapshot {
                Ok(snapshot) => stake_obligations(snapshot, node_accounts),
                Err(e) => Err(anyhow::anyhow!("{e:#}")),
            };
            match obligations {
                Ok(obligations) => {
                    if let Ok(snapshot) = &snapshot {
                        self.stakes_in_flight.observe(
                            node_id,
                            &snapshot.elections,
                            obligations.submitted,
                            now,
                        );
                    }
                    node.obligations = obligations;
                    node.obligations_unknown = false;
                }
                Err(e) => node.report_unknown_obligations(node_id, &e),
            }
        }
    }

    /// Generate and persist static ADNL addresses for any node that is missing one
    /// and not explicitly opted out. After the first successful tick this is a no-op.
    ///
    /// Per-node generation failures are logged and retried on the next tick. The
    /// in-memory `Node.static_adnl_addr` is only committed once `persist` succeeds,
    /// so a failed persist leaves the node looking "missing" on the next tick and it
    /// retries cleanly.
    async fn ensure_static_adnls(&mut self) {
        let mut generated: HashMap<String, Vec<u8>> = HashMap::new();
        for (node_id, node) in self.nodes.iter_mut() {
            if node.static_adnl_disabled || node.static_adnl_addr.is_some() {
                continue;
            }
            // The save failed on an earlier tick; the address is still good.
            if let Some(key_id) = &node.unsaved_static_adnl {
                generated.insert(node_id.clone(), key_id.clone());
                continue;
            }
            match node.api.generate_adnl_addr().await {
                Ok(key_id) => {
                    tracing::info!(
                        "node [{}] static adnl address generated: {}",
                        node_id,
                        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &key_id,)
                    );
                    node.unsaved_static_adnl = Some(key_id.clone());
                    generated.insert(node_id.clone(), key_id);
                }
                Err(e) => {
                    tracing::error!(
                        "node [{}] failed to generate static adnl address (will retry next tick): {:#}",
                        node_id,
                        e
                    );
                }
            }
        }
        if generated.is_empty() {
            return;
        }
        // Persist first; only commit in-memory state if the disk write succeeded.
        if let Some(persist) = &self.persist_static_adnls {
            let payload = generated
                .iter()
                .map(|(id, key)| {
                    (
                        id.clone(),
                        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, key),
                    )
                })
                .collect();
            if let Err(e) = persist(payload) {
                tracing::error!(
                    "static-adnl: persist failed, no stake is sent without it (will retry next tick): {:#}",
                    e
                );
                return;
            }
        }
        for (node_id, key_id) in generated {
            if let Some(node) = self.nodes.get_mut(&node_id) {
                node.static_adnl_addr = Some(key_id);
                node.unsaved_static_adnl = None;
            }
        }
    }

    async fn build_validators_snapshot(&mut self) -> ValidatorsSnapshot {
        let mut node_ids = self.nodes.keys().cloned().collect::<Vec<String>>();
        node_ids.sort();

        let mut controlled_nodes = Vec::new();
        for node_id in node_ids {
            let node = self.nodes.get_mut(&node_id).expect("node not found");

            let next_vset = match &self.snapshot_cache.next_validator_set {
                NextValidatorSet::Present(vset) => Some(vset),
                NextValidatorSet::Absent | NextValidatorSet::Unknown => None,
            };
            let membership = match node.staking_accounts().await {
                Ok(accounts) => {
                    find_validator_entries(
                        node.api.as_mut(),
                        &node.validator_config,
                        &accounts,
                        self.snapshot_cache.last_validator_set.as_ref(),
                        next_vset,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            // Without every answer "not a member" is not established, and the
            // binding must not become idle.
            let membership_unknown = membership.is_err()
                || self.snapshot_cache.last_validator_set.is_none()
                || matches!(self.snapshot_cache.next_validator_set, NextValidatorSet::Unknown)
                || (node.validator_config_read_failed
                    && has_ed25519_member(
                        self.snapshot_cache.last_validator_set.as_ref(),
                        next_vset,
                    ));
            let (validator_entry, is_next_validator) = match membership {
                Ok(membership) => membership,
                Err(e) => {
                    let error = format!("node [{node_id}] find validator entry error: {e:#}");
                    tracing::error!("{error}");
                    node.last_error = Some(error);
                    (None, false)
                }
            };

            let is_validator = validator_entry.is_some();
            node.is_validator = is_validator;
            // Without a proven answer the node keeps what the last proven
            // next set showed; a failed read is not "not elected".
            if matches!(self.snapshot_cache.next_validator_set, NextValidatorSet::Unknown) {
                if node.last_error.is_none() {
                    node.last_error = Some(
                        "next validator set unknown: no node gave a proven answer".to_string(),
                    );
                }
            } else {
                node.is_next_validator = is_next_validator;
            }

            let wallet_addr = node.wallet.address().await.ok().map(|a| a.to_string());
            let pool_addr = node.pool_addr_cache.as_ref().map(|a| a.to_string());
            let pubkey = validator_entry.as_ref().map(|(_, entry, ..)| {
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    entry.consensus_public_key_bytes(),
                )
            });
            let adnl = validator_entry
                .as_ref()
                .and_then(|(_, entry, ..)| {
                    entry.adnl_addr.as_ref().map(|x| x.as_slice().as_slice())
                })
                .map(|x| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, x));
            // The election key registered on the node; a post-quantum member
            // is matched by its account and has none here.
            let election_key = validator_entry.as_ref().and_then(|(.., key)| key.as_ref());
            let key_id = election_key.map(|(_, matched_entry)| {
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    &matched_entry.key_id,
                )
            });
            let (key_election_id, key_expires_at, key_expires_at_utc, is_key_active) = election_key
                .map(|(matched_election_id, matched_entry)| {
                    let expires = matched_entry.expired_at;
                    let now = time_format::now();
                    (
                        Some(*matched_election_id),
                        Some(expires),
                        Some(time_format::format_ts(expires)),
                        Some(expires > now),
                    )
                })
                .unwrap_or((None, None, None, None));
            let term = self.snapshot_cache.last_validator_set.as_ref().map(|v| v.utime_since());
            let stake = validator_entry.as_ref().and_then(|(_, vd, ..)| {
                // An account keys its frozen stake in every term, so a
                // post-quantum member is looked up in the current term only.
                let (key, term) = match vd.pq_key() {
                    Some(_) => (vd.validator_id().ok()?.inner(), Some(u64::from(term?))),
                    None => (*vd.public_key().ok()?.as_slice(), None),
                };
                self.past_elections
                    .iter()
                    .filter(|pe| term.is_none_or(|term| pe.election_id == term))
                    .find_map(|pe| pe.frozen_map.get(&key))
                    .map(|frozen| nanotons_to_dec_string(frozen.stake))
            });

            let validator_index = validator_entry.as_ref().map(|(idx, ..)| *idx);
            let weight = validator_entry.as_ref().map(|(_, entry, ..)| entry.weight);

            // Compute and update binding status
            // The local participant exists before its stake is sent, so it is no
            // evidence of participation; a stake that was sent is.
            let in_flight = self.stakes_in_flight.is_pending(&node_id, self.clock.now());
            let is_participating = node.obligations.submitted
                || node.is_next_validator
                || (in_flight && !node.obligations_unknown);
            let pending = node.obligations.pending()
                || node.obligations_unknown
                || membership_unknown
                || in_flight;
            let new_status = Self::compute_node_status(
                node.excluded,
                is_validator,
                pending || node.is_next_validator,
                is_participating,
            );
            if new_status != node.binding_status {
                tracing::info!(
                    "node [{}] binding status: {} → {}",
                    node_id,
                    node.binding_status,
                    new_status
                );
                node.binding_status = new_status;
            }

            controlled_nodes.push(ValidatorNodeSnapshot {
                node_id,
                is_validator,
                validator_index,
                weight,
                wallet_addr,
                pool_addr,
                pubkey,
                adnl,
                key_id,
                key_election_id,
                key_expires_at,
                key_expires_at_utc,
                is_key_active,
                stake,
                stake_accepted: node.stake_accepted,
                last_error: node.last_error.clone(),
                binding_status: node.binding_status,
            });
        }

        let validation_range =
            self.snapshot_cache.last_validator_set.as_ref().map(|vset| TimeRange {
                start: vset.utime_since() as u64,
                start_utc: time_format::format_ts(vset.utime_since() as u64),
                end: vset.utime_until() as u64,
                end_utc: time_format::format_ts(vset.utime_until() as u64),
            });

        ValidatorsSnapshot {
            controlled_nodes,
            default_stake_policy: self.default_stake_policy.clone(),
            validation_range,
        }
    }

    async fn build_our_participants_snapshot(&self) -> Vec<OurElectionParticipant> {
        let elections_snapshot = self.snapshot_cache.last_elections.as_ref();

        // Build ranked list of participants by stake (descending) for position calculation
        let ranked_participants: Vec<&ElectionsParticipantSnapshot> =
            if let Some(snapshot) = elections_snapshot {
                let mut sorted: Vec<_> = snapshot.participants.iter().collect();
                sorted.sort_by(|a, b| {
                    let stake_a: u128 = a.stake.parse().unwrap_or(0);
                    let stake_b: u128 = b.stake.parse().unwrap_or(0);
                    stake_b.cmp(&stake_a)
                });
                sorted
            } else {
                Vec::new()
            };

        let mut node_ids = self.nodes.keys().cloned().collect::<Vec<String>>();
        node_ids.sort();

        let mut our_participants = Vec::new();
        for node_id in node_ids {
            let node = self.nodes.get(&node_id).expect("node not found");
            let participant = node.participant.as_ref();
            let wallet_addr = node.wallet.address().await.ok().map(|a| a.to_string());
            let pool_addr = node.pool_addr_cache.as_ref().map(|a| a.to_string());

            let pubkey = participant.map(|p| {
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.pub_key.as_slice(),
                )
            });
            let adnl = participant.map(|p| {
                base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    p.adnl_addr.as_slice(),
                )
            });
            let key_id = if node.key_id.is_empty() {
                None
            } else {
                Some(base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    node.key_id.as_slice(),
                ))
            };

            let stake_submissions: Vec<StakeSubmission> = node
                .stake_submissions
                .iter()
                .map(|s| StakeSubmission {
                    stake: nanotons_to_dec_string(s.stake),
                    max_factor: s.max_factor as f32 / 65536.0,
                    submission_time: s.submission_time,
                    submission_time_utc: time_format::format_ts(s.submission_time),
                })
                .collect();

            let staking_addrs: Vec<String> = match node.stake_addr().await {
                Ok(addr) => vec![format!("-1:{}", hex::encode(addr))],
                Err(e) => {
                    tracing::debug!("stake addr error: {:#}", e);
                    vec![]
                }
            };
            let accepted_stake = if node.stake_accepted {
                node.accepted_stake_amount.map(nanotons_to_dec_string).or_else(|| {
                    node.stake_submissions.last().map(|s| nanotons_to_dec_string(s.stake))
                })
            } else {
                None
            };

            // Find position in ranked list (1-based); for TOSCore nominator pair check both addresses.
            let position = ranked_participants
                .iter()
                .position(|p| staking_addrs.contains(&p.sender_addr))
                .map(|pos| (pos + 1) as u32);

            let elections_running = matches!(
                self.snapshot_cache.last_elections_status,
                ElectionsStatus::Active | ElectionsStatus::Finished | ElectionsStatus::Postponed
            );
            // `ProcessingWithdrawRequests`: elections active, stake not yet submitted, and the last
            // on-chain probe still reports a non-empty `withdraw_requests` queue for this tick.
            let processing_withdraw_requests = elections_running
                && node.stake_submissions.is_empty()
                && node.withdraw_requests_pending;
            let status = if node.is_next_validator {
                ParticipationStatus::Elected
            } else if elections_running && node.stake_accepted {
                ParticipationStatus::Accepted
            } else if elections_running && !node.stake_submissions.is_empty() {
                ParticipationStatus::Submitted
            } else if processing_withdraw_requests {
                ParticipationStatus::ProcessingWithdrawRequests
            } else if elections_running && node.participant.is_some() {
                ParticipationStatus::Participating
            } else if node.is_validator {
                ParticipationStatus::Validating
            } else {
                ParticipationStatus::Idle
            };

            our_participants.push(OurElectionParticipant {
                node_id,
                status,
                pubkey,
                key_id,
                adnl,
                stake_submissions,
                accepted_stake,
                stake_accepted: node.stake_accepted,
                elected: node.is_validator || node.is_next_validator,
                position,
                wallet_addr,
                pool_addr,
                last_error: node.last_error.clone(),
            });
        }

        our_participants
    }

    async fn publish_snapshot(&mut self, store: &SnapshotStore) {
        tracing::trace!("update snapshot");
        let elections = self.snapshot_cache.last_elections.clone();
        let elections_status = self.snapshot_cache.last_elections_status.clone();
        let next_elections_range = self.snapshot_cache.next_elections_range.clone();
        let validators = self.build_validators_snapshot().await;
        let our_participants = self.build_our_participants_snapshot().await;
        store.update_with(|s| {
            s.elections = elections;
            s.elections_status = elections_status;
            s.next_elections_range = next_elections_range;
            s.our_participants = our_participants;
            s.validators = validators;
        });
    }

    pub(crate) fn compute_node_status(
        excluded: bool,
        is_validator: bool,
        pending: bool,
        is_participating: bool,
    ) -> BindingStatus {
        if is_validator {
            return BindingStatus::Validating;
        }

        if excluded {
            if pending { BindingStatus::Draining } else { BindingStatus::Idle }
        } else if is_participating {
            BindingStatus::Participating
        } else if pending {
            BindingStatus::Draining
        } else {
            BindingStatus::Idle
        }
    }

    /// Hands the statuses that differ from the last saved ones to `callback`.
    /// A status counts as saved only after the callback succeeded, so that a
    /// failed write is repeated on the next tick.
    fn report_binding_statuses(&mut self, callback: Option<&OnStatusChange>) {
        let Some(callback) = callback else { return };
        let last = &mut self.snapshot_cache.last_binding_statuses;
        let changes = self
            .nodes
            .iter()
            .filter(|(node_id, node)| last.get(*node_id) != Some(&node.binding_status))
            .map(|(node_id, node)| (node_id.clone(), node.binding_status))
            .collect::<HashMap<_, _>>();
        if changes.is_empty() {
            return;
        }
        match callback(&changes) {
            Ok(()) => last.extend(changes),
            Err(e) => {
                // The write may have happened in part, so nothing is known to
                // be saved for these nodes.
                for node_id in changes.keys() {
                    last.remove(node_id);
                }
                tracing::error!("cannot save binding statuses, retry on the next tick: {e:#}");
            }
        }
    }
}

fn elections_audit_actor() -> AuditActor {
    AuditActor::service("elections-task")
}

async fn elections_audit_stake_skipped(
    audit: &Arc<dyn AuditLog>,
    election_id: u64,
    node_id: &str,
    reason: StakeSkipReason,
    required: Option<u64>,
    available: Option<u64>,
) {
    audit
        .record(AuditEvent::elections_stake_skipped(
            elections_audit_actor(),
            node_id,
            election_id,
            reason,
            required.map(nanotons_to_dec_string),
            available.map(nanotons_to_dec_string),
        ))
        .await;
}

async fn elections_audit_stake_failed(
    audit: &Arc<dyn AuditLog>,
    election_id: u64,
    node_id: &str,
    err: &anyhow::Error,
) {
    audit
        .record(AuditEvent::elections_stake_failed(
            elections_audit_actor(),
            node_id,
            election_id,
            format!("{err:#}"),
        ))
        .await;
}

async fn elections_audit_stake_submitted(
    audit: &Arc<dyn AuditLog>,
    node_id: &str,
    node: &Node,
    stake: u64,
) {
    let Some(participant) = node.participant.as_ref() else {
        return;
    };
    let submission_time = node.submission_time.unwrap_or_else(time_format::now);
    audit
        .record(AuditEvent::elections_stake_submitted(
            elections_audit_actor(),
            node_id,
            participant.election_id,
            ElectionsStakeSubmittedParams {
                stake: nanotons_to_dec_string(stake),
                max_factor: participant.max_factor,
                policy: node.stake_policy.to_string(),
                submission_time,
            },
        ))
        .await;
}

/// What the elector holds for the staking accounts of one binding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StakeObligations {
    /// Stake returned by the elector and not collected yet, in nanotons.
    credit: u64,
    /// Stake frozen in any past election.
    frozen: bool,
    /// Stake accepted in the current election.
    submitted: bool,
}

impl StakeObligations {
    pub(crate) fn pending(&self) -> bool {
        self.credit > 0 || self.frozen || self.submitted
    }
}

/// The accounts a binding stakes from. A router names its pool contracts; a
/// pool without inner contracts, and a wallet without a pool, is the account.
pub(crate) async fn staking_accounts(
    wallet: &Arc<dyn TonWallet>,
    pool: Option<&Arc<dyn NominatorWrapper>>,
) -> anyhow::Result<Vec<[u8; 32]>> {
    let mut addresses = Vec::new();
    match pool {
        None => addresses.push(wallet.address().await?),
        Some(pool) => {
            for inner in pool.inner_pools() {
                addresses.push(inner.address().await?);
            }
            if addresses.is_empty() {
                addresses.push(pool.address().await?);
            }
        }
    }
    addresses
        .iter()
        .map(|address| {
            <[u8; 32]>::try_from(address.address().get_bytestring(0).as_slice())
                .map_err(|_| anyhow::anyhow!("staking account {address} is not 256 bits"))
        })
        .collect()
}

pub(crate) fn stake_obligations(
    snapshot: &ElectorSnapshot,
    accounts: &[[u8; 32]],
) -> anyhow::Result<StakeObligations> {
    anyhow::ensure!(!accounts.is_empty(), "the binding has no staking account");
    let mut obligations = StakeObligations::default();
    for account in accounts {
        let (_, credit) = snapshot
            .returned
            .iter()
            .find(|(id, _)| id == account)
            .context("the elector snapshot has no returned stake for the binding")?;
        obligations.credit =
            obligations.credit.checked_add(*credit).context("returned stake overflow")?;
        // A member is named either by its election key, with the account in the
        // address field, or by the account itself, with the consensus key
        // identity in the address field. Accept the account in both places.
        obligations.submitted |= snapshot
            .elections
            .participants
            .iter()
            .any(|p| p.wallet_addr == account || p.pub_key == account);
        obligations.frozen |= snapshot.past_elections.iter().any(|term| {
            term.frozen_map
                .iter()
                .any(|(id, f)| (id == account || f.wallet_addr == *account) && f.stake > 0)
        });
    }
    Ok(obligations)
}

/// A member of a validator set: its index, its descriptor and, for an Ed25519
/// member, the election key of the node that matched it.
pub(crate) type ValidatorMember = (u16, ValidatorDescr, Option<(u64, ValidatorEntry)>);

/// Whether either set has a member that is named by an Ed25519 key. Only such a
/// member can be told apart by nothing but the keys on the node.
pub(crate) fn has_ed25519_member(
    current_vset: Option<&ValidatorSet>,
    next_vset: Option<&ValidatorSet>,
) -> bool {
    current_vset
        .into_iter()
        .chain(next_vset)
        .any(|vset| vset.list().iter().any(|item| item.pq_key().is_none()))
}

/// The member of `current_vset` that belongs to the binding, and whether
/// `next_vset` has one.
///
/// A post-quantum member carries its staking account, which stays the same
/// when its consensus key changes, so it is matched against `accounts` and
/// needs no key on the node. An Ed25519 member is matched by the election keys
/// registered on the node.
pub(crate) async fn find_validator_entries(
    api: &mut dyn ElectionsProvider,
    config: &ValidatorConfig,
    accounts: &[[u8; 32]],
    current_vset: Option<&ValidatorSet>,
    next_vset: Option<&ValidatorSet>,
) -> anyhow::Result<(Option<ValidatorMember>, bool)> {
    let is_ours = |item: &ValidatorDescr| {
        item.pq_key().is_some()
            && item.validator_id().is_ok_and(|id| accounts.iter().any(|a| a == id.as_slice()))
    };
    let mut current_entry: Option<ValidatorMember> = None;
    if let Some(vset) = current_vset
        && let Some(idx) = vset.list().iter().position(is_ours)
    {
        current_entry = Some((u16::try_from(idx)?, vset.list()[idx].clone(), None));
    }
    let mut is_in_next = next_vset.is_some_and(|vset| vset.list().iter().any(is_ours));

    if !has_ed25519_member(current_vset, next_vset) {
        return Ok((current_entry, is_in_next));
    }

    let mut election_keys = config.keys.iter().collect::<Vec<_>>();
    election_keys.sort_unstable_by_key(|(election_id, _)| **election_id);
    for (election_id, entry) in &election_keys[election_keys.len().saturating_sub(3)..] {
        if current_entry.is_some() && is_in_next {
            break;
        }
        let key = api.export_public_key(&entry.key_id).await?;
        anyhow::ensure!(key.len() == 32, "invalid election public key");
        let has_key =
            |item: &ValidatorDescr| item.public_key().is_ok_and(|pk| pk.as_slice() == &key[..]);

        if current_entry.is_none()
            && let Some(vset) = current_vset
            && let Some(idx) = vset.list().iter().position(has_key)
        {
            let election_key = Some((**election_id, (*entry).clone()));
            current_entry = Some((u16::try_from(idx)?, vset.list()[idx].clone(), election_key));
        }
        is_in_next |= next_vset.is_some_and(|vset| vset.list().iter().any(has_key));
    }

    Ok((current_entry, is_in_next))
}
