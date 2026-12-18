/*
 * RTOS project modifications (2026-10-10): project and crate naming; owned consumer readiness and authenticated finality recovery.
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    block::{BlockIdExtExtention, BlockStuff},
    block_proof::BlockProofStuff,
    boot,
    config::{
        CollatorConfig, CollatorTestBundlesGeneralConfig, TonNodeConfig, ValidatorManagerConfig,
    },
    confirmed_blocks::{ConfirmedBlockEvent, ConfirmedBlockEvents, ConfirmedBlockSource},
    engine_traits::{EngineAlloc, EngineOperations, PrivateOverlayOperations},
    ext_messages::MessagesPool,
    full_node::{
        apply_block::{self, apply_block},
        counters::TpsCounter,
        shard_client::{start_masterchain_client, start_shards_client, SHARD_BROADCAST_WINDOW},
    },
    internal_db::{
        InternalDb, InternalDbConfig, ARCHIVES_GC_BLOCK, LAST_APPLIED_MC_BLOCK, PSS_KEEPER_MC_BLOCK,
    },
    network::{
        control::{ControlServer, DataSource, StatusReporter},
        full_node_overlay_client::FullNodeOverlayClient,
        full_node_overlays::FullNodeOverlaysRouter,
        liteserver::LiteServer,
        node_network::NodeNetwork,
    },
    rpc_server::RpcServer,
    shard_blocks::{
        resend_top_shard_blocks_worker, save_top_shard_blocks_worker, ShardBlockProcessingResult,
        ShardBlocksPool,
    },
    shard_state::ShardStateStuff,
    shard_states_keeper::ShardStatesKeeper,
    startup_sync,
    types::awaiters_pool::AwaitersPool,
    validator::{
        accept_block::create_new_proof_link,
        candidate_db::{CandidateDb, CandidateDbPool},
        out_msg_queue_manager::OutMsgQueueManager,
        validator_manager::{start_validator_manager_with_startup_gate, ValidationStatus},
    },
};
#[cfg(feature = "telemetry")]
use crate::{
    engine_traits::{EngineTelemetry, Stoppable},
    full_node::telemetry::FullNodeTelemetry,
    network::telemetry::FullNodeNetworkTelemetry,
    validator::telemetry::CollatorValidatorTelemetry,
};
#[cfg(feature = "telemetry")]
use adnl::telemetry::{Metric, MetricBuilder, TelemetryItem, TelemetryPrinter};
use adnl::DhtSearchPolicy;
use catchain::SessionId;
use rtos_api::ton::ton_node::broadcast::NewShardBlockBroadcast;
use rtos_block::{
    error, fail, time_checker, BlockIdExt, Cell, ConfigParams, OutMsgQueue, Result, ShardIdent,
    UInt256, UnixTime, SHARD_FULL,
};
#[cfg(feature = "telemetry")]
use std::fmt::Write;
use std::{
    collections::HashMap,
    ops::Deref,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};
#[cfg(feature = "telemetry")]
use storage::StorageTelemetry;
use storage::{block_handle_db::BlockHandle, StorageAlloc};

#[cfg(test)]
#[path = "tests/test_engine.rs"]
mod tests;

struct StorageDictInfo {
    dict: Cell,
    size: u64,
}

/// A peek anchor, the client and peer that offered key IDs after it, the IDs
/// and the local authority for the anchor.
type KeyPeekSetup = (
    BlockIdExt,
    Arc<FullNodeOverlayClient>,
    Vec<BlockIdExt>,
    Arc<crate::network::neighbours::Neighbour>,
    crate::block_proof::BootstrapAuthority,
);

/// Authenticates one key ID of a native peek reply after the previous one.
pub(crate) trait KeyPeekStep {
    async fn verify(&mut self, id: &BlockIdExt) -> Result<()>;
}

/// Downloads each key proof from the peer that offered the IDs, verifies it
/// from the previous key and stores it, as the native validate_block_proof_rel.
struct PeerKeyPeekStep<'a> {
    engine: &'a Engine,
    client: &'a FullNodeOverlayClient,
    peer: &'a Arc<crate::network::neighbours::Neighbour>,
    authority: crate::block_proof::BootstrapAuthority,
}

impl KeyPeekStep for PeerKeyPeekStep<'_> {
    async fn verify(&mut self, id: &BlockIdExt) -> Result<()> {
        if !id.shard().is_masterchain_ext() || id.seq_no() <= self.authority.id().seq_no() {
            fail!("Native key peek does not extend {}", self.authority.id());
        }
        let proof = self.client.native_key_peek_proof(id, self.peer).await?;
        let authority = self.authority.advance_key_block(id, proof.clone())?;
        self.engine.store_block_proof(id, None, &proof).await?;
        self.authority = authority;
        log::debug!(
            target: "native_key_peek",
            "Verified full key proof {id} from {} sha256 {}",
            self.peer.id(),
            UInt256::calc_file_hash(proof.data()).to_hex_string(),
        );
        Ok(())
    }
}

pub type SplitQueues = Option<(OutMsgQueue, OutMsgQueue, ahash::AHashSet<UInt256>)>;
// Cancellation of startup starts retained cleanup instead of dropping resources.
struct EngineShutdownGuard(Option<Arc<Engine>>);
impl Drop for EngineShutdownGuard {
    fn drop(&mut self) {
        if let Some(engine) = self.0.take() {
            if let Err(error) = engine.start_shutdown() {
                engine.stopper.report_service_failure(0, format!("start shutdown: {error}"));
            }
        }
    }
}

struct StopOnDrop(Option<Arc<Stopper>>);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        if let Some(stopper) = self.0.take() {
            stopper.set_stop();
        }
    }
}

#[derive(Default)]
struct EngineOwners {
    stopping: bool,
    router_ready: bool,
    router: Option<Arc<FullNodeOverlaysRouter>>,
    queue: Option<Arc<OutMsgQueueManager>>,
}

pub struct Engine {
    pub(crate) served_masterchain: crate::served_masterchain::ServedMasterchain,
    pub(crate) admission_limits: crate::engine_traits::AdmissionLimits,
    #[cfg(test)]
    state_db_stop_started: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    pub(crate) overlay_init_test_gate:
        std::sync::Mutex<Option<Arc<crate::network::overlay_client::OverlayInitGate>>>,
    #[cfg(test)]
    pub(crate) test_chain_time: AtomicU64,
    #[cfg(test)]
    pub(crate) test_finality_notifications: AtomicU64,
    #[cfg(test)]
    pub(crate) test_finality_received_ids: std::sync::Mutex<std::collections::HashSet<BlockIdExt>>,
    #[cfg(test)]
    pub(crate) parent_apply_test_gate: std::sync::Mutex<Option<Arc<parent_apply_tests::ApplyGate>>>,
    #[cfg(test)]
    pub(crate) mc_publication_test_gate:
        std::sync::Mutex<Option<Arc<auth_admission_tests::PublicationGate>>>,
    // Serializes masterchain adoption: AUTH admission, applied marking, head
    // advancement and post-apply publication of one block complete before the
    // next block is admitted, so the published head is the admitted predecessor
    // and never moves backwards.
    // The last applied key block, as served to getNextKeyBlockIds, shares the
    // applied MC publication lock. Keys found by discovery are not served until
    // they are applied. None means boot has not admitted a state to serve.
    mc_head_publication: tokio::sync::Mutex<Option<BlockIdExt>>,
    // The last known key block, as the native manager's: an applied key that
    // is newer always replaces it, and a verified peek batch advances it only
    // when the batch extends it. It decides where the next peek starts and is
    // never served. Writers hold mc_head_publication, so a peek commit and an
    // applied key are ordered; outbound peeks clone it without that lock.
    known_key_frontier: std::sync::RwLock<Option<BlockIdExt>>,
    /// The consensus-key custody loaded before anything else started. Shared,
    /// as one instance, with the validator manager and every group.
    pq_custody: Option<Arc<crate::pq_consensus_config::PqCustodyShared>>,
    archive_workspace: std::sync::Mutex<Option<Arc<crate::archive_workspace::ArchiveWorkspace>>>,
    db: Arc<InternalDb>,
    candidate_db: CandidateDbPool,
    network: Arc<NodeNetwork>,
    owned_services: std::sync::Mutex<EngineOwners>,
    service_tasks: crate::types::service_tasks::ServiceTasks,
    server_constructors: crate::types::owned_tasks::OwnedTasks,
    shutdown_started: std::sync::Mutex<bool>,
    shutdown_tasks: Arc<crate::types::owned_tasks::OwnedTasks>,
    background_tasks: Arc<crate::types::owned_tasks::OwnedTasks>,
    ingress_tasks: Arc<crate::types::owned_tasks::OwnedTasks>,
    persistence_tasks: crate::types::owned_tasks::OwnedTasks,
    publication_worker: std::sync::Mutex<Option<Arc<crate::publication_worker::PublicationWorker>>>,
    finality_recovery: Arc<crate::validator::finality_recovery_owner::RecoveryRegistry>,
    retired_recovery: std::sync::Mutex<
        Option<Arc<crate::validator::retired_session_service::RetiredSessionService>>,
    >,

    block_applying_awaiters: AwaitersPool<BlockIdExt, ()>,
    next_block_applying_awaiters: AwaitersPool<BlockIdExt, BlockIdExt>,
    download_block_awaiters: AwaitersPool<BlockDownloadKey, (BlockStuff, BlockProofStuff)>,
    external_messages: Arc<MessagesPool>,
    confirmed_block_events: ConfirmedBlockEvents,

    servers: lockfree::queue::Queue<Box<dyn Stoppable>>,

    zerostate_id: BlockIdExt,
    init_mc_block_id: BlockIdExt,
    pub(crate) masterchain_proof_verifier: crate::block_proof::MasterchainProofVerifier,
    hardforks: Vec<BlockIdExt>,
    flags: EngineFlags,
    archives_life_time_hours: Option<u32>,
    shard_blocks: ShardBlocksPool,
    pub(crate) pending_finality: crate::full_node::finality::SharedPendingFinality,
    candidates_cache: parking_lot::Mutex<lru::LruCache<BlockIdExt, Arc<Vec<u8>>>>,
    last_applied_mc_block_seqno: AtomicU32,
    last_applied_mc_block_utime: AtomicU32,
    last_known_mc_block_seqno: AtomicU32,
    last_known_keyblock_seqno: AtomicU32,
    startup_catchup_ended: AtomicBool,
    startup_archive_validator_hold: AtomicBool,
    startup_archive_lite_hold: AtomicBool,
    will_validate: AtomicBool,
    sync_status: AtomicU32,
    monitor_min_split: Arc<AtomicU8>,
    // Each bit represents a corresponding shard. For monitor_min_split 2:
    //     bit:  64 | ... | 3          | 2          | 1          | 0
    // monitor:             0b111(0xe0)  0b101(0xa0)  0b011(0x60)  0b001(0x20)
    // So that the maximum supported monitor_min_split is MAX_MONITOR_MIN_SPLIT=6 (64 shards).
    monitored_shards: AtomicU64,

    test_bundles_config: CollatorTestBundlesGeneralConfig,
    collator_config: CollatorConfig,
    collator_config_mc: CollatorConfig,

    shard_states_keeper: Arc<ShardStatesKeeper>,

    // None - queue calculating is in progress
    split_queues_cache: lockfree::map::Map<BlockIdExt, SplitQueues>,
    validation_status: AtomicU8,
    last_validation_time: lockfree::map::Map<ShardIdent, u64>,
    last_collation_time: lockfree::map::Map<ShardIdent, u64>,

    storage_dicts_cache: parking_lot::Mutex<(u64, lru::LruCache<UInt256, StorageDictInfo>)>,

    #[cfg(feature = "telemetry")]
    full_node_telemetry: FullNodeTelemetry,
    #[cfg(feature = "telemetry")]
    collator_telemetry: CollatorValidatorTelemetry,
    #[cfg(feature = "telemetry")]
    validator_telemetry: CollatorValidatorTelemetry,
    #[cfg(feature = "telemetry")]
    full_node_service_telemetry: FullNodeNetworkTelemetry,
    #[cfg(feature = "telemetry")]
    engine_telemetry: Arc<EngineTelemetry>,
    engine_allocated: Arc<EngineAlloc>,
    #[cfg(feature = "telemetry")]
    telemetry_printer: TelemetryPrinter,

    tps_counter: TpsCounter,
    /// `None` when `session_logs_file` is not set in config. Avoids spawning
    /// the collector worker thread in deployments that don't need consensus
    /// stats
    trace_collector: Option<simplex::TraceCollector>,
    // Drop after the engine-owned database/network fields.
    _network_binding: crate::network_db::DbNetworkBinding,
    // The final destruction signal follows all owned resources and the binding
    // lock. Waiting for the last Stopper owner must also wait for those drops.
    stopper: Arc<Stopper>,
}

/// Only requests with identical retry policy may share a network operation.
/// A one-attempt finality lookup must not determine an ordinary apply's result.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) struct BlockDownloadKey {
    id: BlockIdExt,
    attempts: Option<u32>,
    timeout: Option<(u64, u64, u64)>,
}

impl std::fmt::Display for BlockDownloadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} attempts={:?} timeout={:?}", self.id, self.attempts, self.timeout)
    }
}

async fn download_with_policy<R: Clone>(
    pool: &AwaitersPool<BlockDownloadKey, R>,
    id: &BlockIdExt,
    attempts: Option<u32>,
    timeout: Option<(u64, u64, u64)>,
    worker: impl std::future::Future<Output = Result<R>>,
) -> Result<Option<R>> {
    let key = BlockDownloadKey { id: id.clone(), attempts, timeout };
    pool.do_or_wait(&key, None, worker).await
}

/// Completes pending downloads of `id` from a cached candidate.
///
/// A candidate only yields a proof link built from its own bytes. Masterchain
/// downloads need a signed full proof, so a masterchain candidate stays cached
/// but never completes a download; otherwise its link would end a legitimate
/// download that apply must then reject. Returns whether a shunt was attempted.
fn shunt_candidate_downloads<R: Clone>(
    pool: &AwaitersPool<BlockDownloadKey, R>,
    id: &BlockIdExt,
    build: impl FnOnce() -> Result<R>,
) -> Result<bool> {
    if id.shard().is_masterchain() {
        return Ok(false);
    }
    pool.shunt_matching(|key| &key.id == id, build)?;
    Ok(true)
}

struct DownloadContext<'a, T> {
    engine: &'a Engine,
    client: Arc<FullNodeOverlayClient>,
    downloader: Arc<dyn Downloader<Item = T>>,
    id: &'a BlockIdExt,
    limit: Option<u32>,
    log_error_limit: u32,
    name: &'a str,
    timeout: Option<(u64, u64, u64)>, // (current, multiplier*10, max)
}

impl<T> DownloadContext<'_, T> {
    async fn download(&mut self) -> Result<T> {
        let mut attempt = 1;
        loop {
            if self.engine.check_stop() {
                fail!("{} id: {}, stop flag was set", self.name, self.id);
            }
            match self.downloader.try_download(self, attempt).await {
                Err(e) => self.log(e.to_string().as_str(), attempt),
                Ok(ret) => break Ok(ret),
            }
            attempt += 1;
            if let Some(limit) = &self.limit {
                if &attempt > limit {
                    fail!("Downloader: out of attempts");
                }
            }
            if let Some((current, mult, max)) = &mut self.timeout {
                *current = (*max).min(*current * *mult / 10);
                futures_timer::Delay::new(Duration::from_millis(*current)).await;
            } else {
                tokio::task::yield_now().await;
            }
        }
    }

    fn log(&self, msg: &str, attempt: u32) {
        log::log!(
            if attempt > self.log_error_limit { log::Level::Warn } else { log::Level::Debug },
            "{} (attempt {}): id: {}, {}",
            self.name,
            attempt,
            self.id,
            msg
        )
    }
}

// Switch to fan-out prepare after the first unsuccessful attempt for both
// download_block_full and the "stale" branch of download_next_block_full.
const FAN_OUT_AFTER_ATTEMPT: u32 = 1;
// For download_next_block_full when our last applied MC block is fresh
// (network is healthy), avoid fan-out until we've already failed 10 times.
const FAN_OUT_AFTER_ATTEMPT_FRESH: u32 = 10;
// MC block is considered "stale" if gen_utime is older than this many seconds.
const MC_BLOCK_STALE_THRESHOLD_SECS: u32 = 10;

#[async_trait::async_trait]
trait Downloader: Send + Sync {
    type Item;
    async fn try_download(
        &self,
        context: &DownloadContext<'_, Self::Item>,
        attempt: u32,
    ) -> Result<Self::Item>;
}

struct BlockDownloader;

#[async_trait::async_trait]
impl Downloader for BlockDownloader {
    type Item = (BlockStuff, BlockProofStuff);
    async fn try_download(
        &self,
        context: &DownloadContext<'_, Self::Item>,
        attempt: u32,
    ) -> Result<Self::Item> {
        if let Some(handle) = context.engine.db.load_block_handle(context.id)? {
            let mut is_link = false;
            if handle.has_data() && handle.has_proof_or_link(&mut is_link) {
                let block = match context.engine.db.load_block_data(&handle).await {
                    Err(e) => {
                        if !handle.has_data() {
                            None
                        } else {
                            return Err(e);
                        }
                    }
                    Ok(block) => Some(block),
                };
                let proof = if block.is_none() {
                    None
                } else {
                    match context.engine.db.load_block_proof(&handle, is_link).await {
                        #[allow(clippy::if_same_then_else)]
                        Err(e) => {
                            if is_link && !handle.has_proof_link() {
                                None
                            } else if !is_link && !handle.has_proof() {
                                None
                            } else {
                                return Err(e);
                            }
                        }
                        Ok(proof) => Some(proof),
                    }
                };
                if let Some(block) = block {
                    if let Some(proof) = proof {
                        return Ok((block, proof));
                    }
                }
            }
        }
        #[cfg(feature = "telemetry")]
        context.engine.full_node_telemetry.new_downloading_block_attempt(context.id);
        let fan_out_prepare = attempt > FAN_OUT_AFTER_ATTEMPT;
        let ret = context.client.download_block_full(context.id, fan_out_prepare).await;
        #[cfg(feature = "telemetry")]
        if ret.is_ok() {
            context.engine.full_node_telemetry.new_downloaded_block(context.id);
        }
        ret
    }
}

struct BlockProofDownloader {
    is_link: bool,
    key_block: bool,
}

#[async_trait::async_trait]
impl Downloader for BlockProofDownloader {
    type Item = BlockProofStuff;
    async fn try_download(
        &self,
        context: &DownloadContext<'_, Self::Item>,
        _attempt: u32,
    ) -> Result<Self::Item> {
        if let Some(handle) = context.engine.db.load_block_handle(context.id)? {
            let mut is_link = false;
            if handle.has_proof_or_link(&mut is_link) {
                return context.engine.db.load_block_proof(&handle, is_link).await;
            }
        }
        context.client.download_block_proof(context.id, self.is_link, self.key_block).await
    }
}

struct NextBlockDownloader;

#[async_trait::async_trait]
impl Downloader for NextBlockDownloader {
    type Item = (BlockStuff, BlockProofStuff);
    async fn try_download(
        &self,
        context: &DownloadContext<'_, Self::Item>,
        attempt: u32,
    ) -> Result<Self::Item> {
        if let Some(prev_handle) = context.engine.db.load_block_handle(context.id)? {
            if prev_handle.has_next1() {
                let next_id = context.engine.db.load_block_next1(context.id)?;
                if let Some(next_handle) = context.engine.db.load_block_handle(&next_id)? {
                    let mut is_link = false;
                    if next_handle.has_data() && next_handle.has_proof_or_link(&mut is_link) {
                        return Ok((
                            context.engine.db.load_block_data(&next_handle).await?,
                            context.engine.db.load_block_proof(&next_handle, is_link).await?,
                        ));
                    }
                }
            }
        }
        // If we're trailing the network, peers are likely behind us too and the
        // single-peer probe often hits a node that doesn't have the next block
        // yet. Switch to fan-out earlier (after attempt 1) in that case.
        let last_mc_utime = context.engine.get_last_applied_mc_utime();
        let mc_age = (UnixTime::now() as u32).saturating_sub(last_mc_utime);
        let threshold = if mc_age > MC_BLOCK_STALE_THRESHOLD_SECS {
            FAN_OUT_AFTER_ATTEMPT
        } else {
            FAN_OUT_AFTER_ATTEMPT_FRESH
        };
        let fan_out_prepare = attempt > threshold;
        context.client.download_next_block_full(context.id, fan_out_prepare).await
    }
}

struct ZeroStateDownloader;

#[async_trait::async_trait]
impl Downloader for ZeroStateDownloader {
    type Item = (Arc<ShardStateStuff>, Vec<u8>);
    async fn try_download(
        &self,
        context: &DownloadContext<'_, Self::Item>,
        _attempt: u32,
    ) -> Result<Self::Item> {
        if let Some(handle) = context.engine.db.load_block_handle(context.id)? {
            if handle.has_state() {
                let zs = context.engine.db.load_shard_state_dynamic(context.id)?;
                let mut data = vec![];
                zs.write_to(&mut data)?;
                return Ok((zs, data));
            }
        }
        context.client.download_zero_state(context.id).await
    }
}

#[derive(Default)]
pub struct Stopper {
    #[cfg(test)]
    construction_network: std::sync::Mutex<Option<std::sync::Weak<NodeNetwork>>>,
    #[cfg(test)]
    construction_control_address: std::sync::Mutex<Option<std::net::SocketAddr>>,
    #[cfg(test)]
    construction_gate: std::sync::Mutex<
        Option<(&'static str, Arc<crate::network::overlay_client::OverlayInitGate>)>,
    >,
    stop: Arc<AtomicU32>,
    token: tokio_util::sync::CancellationToken,
    // A failed owner keeps its service bit. Failure is not a successful release.
    failures: std::sync::Mutex<std::collections::BTreeMap<u32, Vec<String>>>,
}

impl Stopper {
    pub fn new() -> Self {
        Stopper {
            stop: Arc::new(AtomicU32::new(0)),
            token: tokio_util::sync::CancellationToken::new(),
            failures: Default::default(),
            #[cfg(test)]
            construction_gate: Default::default(),
            #[cfg(test)]
            construction_network: Default::default(),
            #[cfg(test)]
            construction_control_address: Default::default(),
        }
    }

    #[cfg(test)]
    async fn wait_construction_gate(&self, stage: &'static str) -> Result<()> {
        let gate = self
            .construction_gate
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(at, _)| *at == stage)
            .map(|(_, gate)| gate.clone());
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.acquire().await.unwrap().forget();
            if gate.fail {
                fail!("controlled {stage} construction failure");
            }
        }
        Ok(())
    }

    pub fn set_stop(&self) {
        let stop = self.stop.fetch_or(Engine::MASK_STOP, Ordering::Relaxed);
        Self::log_stop_status(stop);
        self.token.cancel();
    }

    /// Report a terminal owner failure only after its owned work has drained.
    /// mask=0 records an unclassified failure without exempting any live service.
    pub fn report_service_failure(&self, mask: u32, error: String) {
        let mut failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let errors = failures.entry(mask).or_default();
        if !errors.contains(&error) {
            errors.push(error);
        }
        drop(failures);
        self.set_stop();
    }

    pub async fn wait_stop(self: Arc<Self>) -> Result<()> {
        self.wait_stop_except(0).await
    }

    async fn wait_stop_except(self: Arc<Self>, except: u32) -> Result<()> {
        loop {
            {
                let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let stop = self.stop.load(Ordering::Acquire) & !Engine::MASK_STOP;
                let failed = failures.keys().fold(0, |masks, mask| masks | mask);
                Self::log_stop_status(stop);
                // Terminal failed owners cannot release successfully, but every
                // other service must finish before shutdown returns its error.
                if stop & !failed & !except == 0 {
                    if failures.is_empty() {
                        return Ok(());
                    }
                    let sources: Vec<_> = failures
                        .iter()
                        .map(|(mask, errors)| format!("service {mask:#06x}: {}", errors.join("; ")))
                        .collect();
                    fail!(
                        "node shutdown failed; unreleased service mask {stop:#06x}: {}",
                        sources.join("; ")
                    );
                }
            }
            tokio::time::sleep(Duration::from_millis(Engine::TIMEOUT_STOP_MS)).await;
        }
    }

    pub fn log_stop_status(bitmap: u32) {
        let mut ss = String::new();
        if bitmap & Engine::MASK_SERVICE_BOOT != 0 {
            ss.push_str("boot, ");
        }
        if bitmap & Engine::MASK_SERVICE_DB_RESTORE != 0 {
            ss.push_str("DB restore, ");
        }
        if bitmap & Engine::MASK_SERVICE_MASTERCHAIN_BROADCAST_LISTENER != 0 {
            ss.push_str("masterchain broadcasts listener, ");
        }
        if bitmap & Engine::MASK_SERVICE_MASTERCHAIN_CLIENT != 0 {
            ss.push_str("masterchain client, ");
        }
        if bitmap & Engine::MASK_SERVICE_PSS_KEEPER != 0 {
            ss.push_str("persistent states storer, ");
        }
        if bitmap & Engine::MASK_SERVICE_SS_CACHE_KEEPER != 0 {
            ss.push_str("states cache cleaner, ");
        }
        if bitmap & Engine::MASK_SERVICE_SHARDCHAIN_BROADCAST_LISTENER != 0 {
            ss.push_str("shardchains broadcasts listener, ");
        }
        if bitmap & Engine::MASK_SERVICE_SHARDCHAIN_CLIENT != 0 {
            ss.push_str("shardchains client, ");
        }
        if bitmap & Engine::MASK_SERVICE_SHARDSTATE_GC != 0 {
            ss.push_str("shard states GC, ");
        }
        if bitmap & Engine::MASK_SERVICE_TOP_SHARDBLOCKS_SENDER != 0 {
            ss.push_str("top shard blocks sender, ");
        }
        if bitmap & Engine::MASK_SERVICE_VALIDATOR_MANAGER != 0 {
            ss.push_str("validator manager, ");
        }
        if bitmap & Engine::MASK_SERVICE_RETIRED_RECOVERY != 0 {
            ss.push_str("retired consensus recovery, ");
        }
        if bitmap & Engine::MASK_SERVICE_ARCHIVES_GC != 0 {
            ss.push_str("archives gc, ");
        }
        log::warn!("These services are still stopping ({:04x}): {}", bitmap, ss);
    }

    pub fn acquire_stop(&self, mask: u32) {
        self.stop.fetch_or(mask, Ordering::Relaxed);
    }

    pub fn check_stop(&self) -> bool {
        (self.stop.load(Ordering::Relaxed) & Engine::MASK_STOP) != 0
    }

    pub fn release_stop(&self, mask: u32) {
        let failures = self.failures.lock().unwrap_or_else(|e| e.into_inner());
        let failed = failures.keys().fold(0, |all, mask| all | mask);
        self.stop.fetch_and(!(mask & !failed), Ordering::Relaxed);
    }

    pub fn _token(&self) -> tokio_util::sync::CancellationToken {
        self.token.clone()
    }
}

impl Engine {
    // Masks for services
    pub const MASK_SERVICE_MASTERCHAIN_BROADCAST_LISTENER: u32 = 0x0002;
    pub const MASK_SERVICE_MASTERCHAIN_CLIENT: u32 = 0x0004;
    pub const MASK_SERVICE_PSS_KEEPER: u32 = 0x0008;
    pub const MASK_SERVICE_SHARDCHAIN_BROADCAST_LISTENER: u32 = 0x0010;
    pub const MASK_SERVICE_SHARDCHAIN_CLIENT: u32 = 0x0020;
    pub const MASK_SERVICE_SHARDSTATE_GC: u32 = 0x0040;
    pub const MASK_SERVICE_TOP_SHARDBLOCKS_SENDER: u32 = 0x0080;
    pub const MASK_SERVICE_VALIDATOR_MANAGER: u32 = 0x0100;
    pub const MASK_SERVICE_BOOT: u32 = 0x0200;
    pub const MASK_SERVICE_DB_RESTORE: u32 = 0x0400;
    pub const MASK_SERVICE_ARCHIVES_GC: u32 = 0x0800;
    pub const MASK_SERVICE_SS_CACHE_KEEPER: u32 = 0x1000;
    pub const MASK_SERVICE_RETIRED_RECOVERY: u32 = 0x2000;

    // Sync status (ordered by normal flow: boot → states → finish boot → archives → blocks → synced)
    pub const SYNC_STATUS_START_BOOT: u32 = 1;
    pub const SYNC_STATUS_LOAD_STATES: u32 = 2;
    pub const SYNC_STATUS_FINISH_BOOT: u32 = 3;
    pub const SYNC_STATUS_SYNC_ARCHIVES: u32 = 4;
    pub const SYNC_STATUS_SYNC_BLOCKS: u32 = 5;
    pub const SYNC_STATUS_FINISH_SYNC: u32 = 6;
    pub const SYNC_STATUS_CHECKING_DB: u32 = 7;
    pub const SYNC_STATUS_DB_BROKEN: u32 = 8;

    const MASK_STOP: u32 = 0x80000000;
    const TIMEOUT_STOP_MS: u64 = 1000;
    const CANDIDATES_CACHE_SIZE: usize = 128;
    #[cfg(feature = "telemetry")]
    const TIMEOUT_TELEMETRY_SEC: u64 = 30;
    pub(crate) const MAX_MONITOR_MIN_SPLIT: u8 = 6;
    const STORAGE_DICTS_CACHE_SIZE: u64 = 1 << 24;
    const MIN_CACHED_STORAGE_DICT_CELLS: u64 = 4000;

    pub async fn new(
        general_config: TonNodeConfig,
        flags: EngineFlags,
        stopper: Arc<Stopper>,
    ) -> Result<Arc<Self>> {
        struct DbStatusReporter {
            is_broken: AtomicBool,
        }

        impl StatusReporter for DbStatusReporter {
            fn get_report(&self) -> u32 {
                if self.is_broken.load(Ordering::Relaxed) {
                    Engine::SYNC_STATUS_DB_BROKEN
                } else {
                    Engine::SYNC_STATUS_CHECKING_DB
                }
            }
        }

        async fn open_db(
            db_config: InternalDbConfig,
            restore_db_enabled: bool,
            force_check_db: bool,
            is_broken: Option<&AtomicBool>,
            stopper: &Arc<Stopper>,
            monitor_min_split: Arc<AtomicU8>,
            truncate_db: Option<u32>,
            #[cfg(feature = "telemetry")] telemetry: Arc<EngineTelemetry>,
            allocated: Arc<EngineAlloc>,
        ) -> Result<Arc<InternalDb>> {
            let check_stop = || {
                if stopper.check_stop() {
                    fail!("DB restore was stopped")
                }
                Ok(())
            };
            let db = InternalDb::with_update(
                db_config,
                restore_db_enabled,
                force_check_db,
                true,
                truncate_db,
                &check_stop,
                is_broken,
                monitor_min_split,
                None,
                #[cfg(feature = "telemetry")]
                telemetry,
                allocated,
            )
            .await?;
            Ok(Arc::new(db))
        }

        log::info!("Creating engine...");

        // The consensus keys this host holds are loaded before the database, the
        // network or any service starts: a key that cannot be loaded, an
        // ambiguous schedule, or a binding that names no validator stops the
        // node here instead of letting it come up as an observer.
        let pq_custody = crate::pq_consensus_config::load_pq_consensus_from_dir(
            &general_config.build_config_path(""),
            crate::pq_consensus_config::pq_custody_now(),
        )?
        .map(|loaded| loaded.custody);

        #[cfg(feature = "telemetry")]
        let (metrics, engine_telemetry) = Self::create_telemetry();
        let storage_allocated = Arc::new(StorageAlloc::default());
        let engine_allocated = Arc::new(EngineAlloc {
            storage: storage_allocated,
            awaiters: Arc::new(AtomicU64::new(0)),
            catchain_clients: Arc::new(AtomicU64::new(0)),
            shard_states: Arc::new(AtomicU64::new(0)),
            top_blocks: Arc::new(AtomicU64::new(0)),
            validator_adnl_keys: Arc::new(AtomicU64::new(0)),
            validator_peers: Arc::new(AtomicU64::new(0)),
            validator_sets: Arc::new(AtomicU64::new(0)),
            account_state_cache_bytes: Arc::new(AtomicU64::new(0)),
        });

        let archive_prefetch = general_config.archive_prefetch()?;
        let archives_life_time_hours = general_config.gc_archives_life_time_hours();
        let state_ttl = general_config.state_ttl();
        let enable_shard_state_persistent_gc = general_config.enable_shard_state_persistent_gc();
        let skip_saving_persistent_states = general_config.skip_saving_persistent_states();
        let pss_cells_cache_max_count = general_config.pss_cells_cache_max_count();
        let pss_prev_part_max_size = general_config.pss_prev_part_max_size();
        let states_cache_mode = general_config.states_cache_mode();
        let restore_db = general_config.restore_db();

        let cells_db_config = general_config.cells_db_config().clone();
        let db_config = InternalDbConfig {
            db_directory: general_config.internal_db_path().to_string(),
            // The reference collector retries a kept state every second.
            cells_gc_interval_sec: 1,
            cells_db_config: cells_db_config.clone(),
            archival_mode: general_config.archival_mode().cloned(),
        };
        let control_config = general_config.control_server()?;
        let collator_config = general_config.collator_config().clone();
        let collator_config_mc = general_config.collator_config_mc().clone();
        let boot_from_zerostate = general_config.boot_from_zerostate();
        let global_config = general_config.load_global_config()?;
        let zero_state_id = global_config.zero_state()?;
        let init_mc_block_id = match global_config.init_block()? {
            Some(init_mc_block_id) if !boot_from_zerostate => {
                log::info!("zero state substitued by init block {}", init_mc_block_id);
                init_mc_block_id
            }
            _ => zero_state_id.clone(),
        };
        let network_binding = crate::network_db::DbNetworkBinding::acquire(
            std::path::Path::new(&db_config.db_directory),
            &zero_state_id,
        )?;
        let test_bundles_config = general_config.test_bundles_config().clone();
        let session_logs_file = general_config.session_logs_file();
        let external_messages_maximum_queue_length =
            collator_config.external_messages_maximum_queue_length;

        let network = NodeNetwork::new(
            general_config,
            stopper.token.clone(),
            #[cfg(feature = "telemetry")]
            engine_telemetry.clone(),
            engine_allocated.clone(),
        )
        .await?;
        #[cfg(test)]
        {
            *stopper.construction_network.lock().unwrap() = Some(Arc::downgrade(&network));
        }
        // Once the network exists, construction owns writes and services until
        // their actual completion. Dropping this caller only requests stop.
        let mut caller = StopOnDrop(Some(stopper.clone()));
        let owner = Arc::new(crate::types::owned_tasks::OwnedTasks::default());
        let (sent, received) = tokio::sync::oneshot::channel();
        owner.spawn("Engine construction", async move {
            use futures::FutureExt;
            let rollback_network = network.clone();
            let rollback_stopper = stopper.clone();
            let mut opened_db: Option<Arc<InternalDb>> = None;
            let mut status_server: Option<ControlServer> = None;
            let mut network_binding = Some(network_binding);
            let mut trace_collector = None;
            let mut transferred = false;
            let mut transferred_engine: Option<Arc<Engine>> = None;
            let result = std::panic::AssertUnwindSafe(async {
                if session_logs_file.is_some() {
                    trace_collector = Some(simplex::TraceCollector::new(session_logs_file));
                }
                network.start().await?;
                #[cfg(test)]
                stopper.wait_construction_gate("network").await?;

                let status_reporter = if let Some(control_config) = control_config {
                    log::info!("Invoking DB status control server");
                    let status_reporter =
                        Arc::new(DbStatusReporter { is_broken: AtomicBool::new(false) });
                    let server = ControlServer::with_params(
                        control_config,
                        DataSource::Status(status_reporter.clone()),
                        network.config_handler(),
                        network.config_handler(),
                        Some(&network),
                    )
                    .await?;
                    #[cfg(test)]
                    {
                        *stopper.construction_control_address.lock().unwrap() =
                            Some(server.local_addr());
                    }
                    status_server = Some(server);
                    #[cfg(test)]
                    stopper.wait_construction_gate("control").await?;
                    Some(status_reporter)
                } else {
                    None
                };

                stopper.acquire_stop(Self::MASK_SERVICE_DB_RESTORE);
                let monitor_min_split = Arc::new(AtomicU8::new(0));
                let db = open_db(
                    db_config,
                    restore_db,
                    flags.force_check_db,
                    if let Some(status_reporter) = status_reporter.as_ref() {
                        Some(&status_reporter.is_broken)
                    } else {
                        None
                    },
                    &stopper,
                    monitor_min_split.clone(),
                    flags.truncate_db,
                    #[cfg(feature = "telemetry")]
                    engine_telemetry.clone(),
                    engine_allocated.clone(),
                )
                .await;
                if let Ok(db) = &db {
                    opened_db = Some(db.clone());
                }
                #[cfg(test)]
                stopper.wait_construction_gate("database").await?;
                if let Some(status_server) = status_server.take() {
                    log::info!("Stopping DB status control server...");
                    status_server.shutdown().await;
                    log::info!("Stopped DB status control server");
                }
                stopper.release_stop(Self::MASK_SERVICE_DB_RESTORE);
                let db = db?;
                db.repair_leases().verify_domain(&zero_state_id, &init_mc_block_id)?;

                let mut hardforks = global_config.hardforks()?;
                hardforks.sort_by(|a, b| a.seq_no.cmp(&b.seq_no));
                if !boot_from_zerostate {
                    if let Some(block_id) = hardforks.last() {
                        if block_id.seq_no > init_mc_block_id.seq_no {
                            fail!(
                        "global config contains init_block and hardforks sections so int_block {} \
                        must be after last hard_fork {}",
                        init_mc_block_id.seq_no,
                        block_id.seq_no
                    )
                        }
                    }
                    // A persisted resume cursor cannot replace an explicitly configured
                    // trust anchor. Cold boot reauthenticates forward from that anchor.
                }

                log::info!("load_all_top_shard_blocks");
                let shard_blocks = match db.load_all_top_shard_blocks() {
                    Ok(tsbs) => tsbs,
                    Err(e) => {
                        log::error!(
                            "Can't load top shard blocks from db (continue without ones): {:?}",
                            e
                        );
                        HashMap::default()
                    }
                };
                log::info!("load_node_state");
                let last_mc_seqno =
                    db.load_full_node_state(LAST_APPLIED_MC_BLOCK)?.map_or(0, |id| id.seq_no);
                let (shard_blocks_pool, shard_blocks_receiver) = ShardBlocksPool::new(
                    shard_blocks,
                    last_mc_seqno,
                    false,
                    #[cfg(feature = "telemetry")]
                    &engine_telemetry,
                    &engine_allocated,
                )?;

                let shard_states_keeper = ShardStatesKeeper::new(
                    db.clone(),
                    enable_shard_state_persistent_gc,
                    skip_saving_persistent_states,
                    pss_cells_cache_max_count,
                    pss_prev_part_max_size,
                    states_cache_mode,
                    state_ttl,
                    stopper.clone(),
                    cells_db_config.states_db_queue_len + 10,
                    #[cfg(feature = "telemetry")]
                    engine_telemetry.clone(),
                    engine_allocated.clone(),
                )?;

                log::info!("Engine is created.");

                let now = UnixTime::now() as u32;
                let (ext_messages_pool, applied_blocks_rx) =
                    MessagesPool::new(now, external_messages_maximum_queue_length);
                let archive_workspace = crate::archive_workspace::ArchiveWorkspace::start(
                    std::path::Path::new(db.db_root_dir()?),
                    archive_prefetch != 0,
                )
                .unwrap_or_else(|err| {
                    log::warn!("Private archive workspace unavailable: {err}");
                    None
                });
                let candidate_db = CandidateDbPool::with_path(db.db_root_dir()?);
                let engine = Arc::new(Engine {
                    served_masterchain: Default::default(),
                    admission_limits: Default::default(),
                    #[cfg(test)]
                    parent_apply_test_gate: std::sync::Mutex::new(None),
                    #[cfg(test)]
                    mc_publication_test_gate: std::sync::Mutex::new(None),
                    mc_head_publication: tokio::sync::Mutex::new(None),
                    known_key_frontier: std::sync::RwLock::new(None),
                    #[cfg(test)]
                    overlay_init_test_gate: std::sync::Mutex::new(None),
                    pq_custody,
                    archive_workspace: std::sync::Mutex::new(archive_workspace),
                    db,
                    candidate_db,
                    block_applying_awaiters: AwaitersPool::new(
                        "block_applying_awaiters",
                        #[cfg(feature = "telemetry")]
                        engine_telemetry.clone(),
                        engine_allocated.clone(),
                    ),
                    next_block_applying_awaiters: AwaitersPool::new(
                        "next_block_applying_awaiters",
                        #[cfg(feature = "telemetry")]
                        engine_telemetry.clone(),
                        engine_allocated.clone(),
                    ),
                    download_block_awaiters: AwaitersPool::new(
                        "download_block_awaiters",
                        #[cfg(feature = "telemetry")]
                        engine_telemetry.clone(),
                        engine_allocated.clone(),
                    ),
                    external_messages: Arc::new(ext_messages_pool),
                    confirmed_block_events: ConfirmedBlockEvents::new(),

                    #[cfg(test)]
                    state_db_stop_started: std::sync::atomic::AtomicBool::new(false),
                    servers: lockfree::queue::Queue::new(),
                    stopper: stopper.clone(),
                    _network_binding: network_binding.take().unwrap(),
                    zerostate_id: zero_state_id,
                    init_mc_block_id,
                    masterchain_proof_verifier: Default::default(),
                    hardforks,
                    flags,
                    archives_life_time_hours,
                    network,
                    owned_services: std::sync::Mutex::new(EngineOwners::default()),
                    service_tasks: crate::types::service_tasks::ServiceTasks::new(stopper.clone()),
                    server_constructors: Default::default(),
                    shutdown_started: std::sync::Mutex::new(false),
                    shutdown_tasks: Arc::new(crate::types::owned_tasks::OwnedTasks::default()),
                    background_tasks: Arc::new(Default::default()),
                    publication_worker: std::sync::Mutex::new(None),
                    finality_recovery: Arc::new(Default::default()),
                    retired_recovery: std::sync::Mutex::new(None),
                    ingress_tasks: Arc::new(crate::types::owned_tasks::OwnedTasks::new(
                        tokio_util::sync::CancellationToken::new(),
                    )),
                    persistence_tasks: crate::types::owned_tasks::OwnedTasks::new(
                        tokio_util::sync::CancellationToken::new(),
                    ),
                    shard_blocks: shard_blocks_pool,
                    pending_finality: Default::default(),
                    candidates_cache: parking_lot::Mutex::new(lru::LruCache::new(
                        Self::CANDIDATES_CACHE_SIZE.try_into()?,
                    )),
                    last_applied_mc_block_seqno: AtomicU32::new(0),
                    #[cfg(test)]
                    test_chain_time: AtomicU64::new(u64::MAX),
                    #[cfg(test)]
                    test_finality_notifications: AtomicU64::new(0),
                    #[cfg(test)]
                    test_finality_received_ids: Default::default(),
                    last_applied_mc_block_utime: AtomicU32::new(0),
                    last_known_mc_block_seqno: AtomicU32::new(0),
                    last_known_keyblock_seqno: AtomicU32::new(0),
                    startup_catchup_ended: AtomicBool::new(false),
                    startup_archive_validator_hold: AtomicBool::new(false),
                    startup_archive_lite_hold: AtomicBool::new(false),
                    will_validate: AtomicBool::new(false),
                    sync_status: AtomicU32::new(0),
                    monitor_min_split,
                    monitored_shards: AtomicU64::new(u64::MAX), // all shards are monitored by default
                    test_bundles_config,
                    collator_config,
                    collator_config_mc,
                    shard_states_keeper: shard_states_keeper.clone(),
                    split_queues_cache: lockfree::map::Map::new(),
                    validation_status: AtomicU8::new(0),
                    last_validation_time: lockfree::map::Map::new(),
                    last_collation_time: lockfree::map::Map::new(),
                    #[cfg(feature = "telemetry")]
                    full_node_telemetry: FullNodeTelemetry::default(),
                    #[cfg(feature = "telemetry")]
                    collator_telemetry: CollatorValidatorTelemetry::default(),
                    #[cfg(feature = "telemetry")]
                    validator_telemetry: CollatorValidatorTelemetry::default(),
                    #[cfg(feature = "telemetry")]
                    full_node_service_telemetry: FullNodeNetworkTelemetry::new_service(),
                    #[cfg(feature = "telemetry")]
                    engine_telemetry,
                    engine_allocated,
                    #[cfg(feature = "telemetry")]
                    telemetry_printer: TelemetryPrinter::with_params(
                        "RTOS node",
                        Self::TIMEOUT_TELEMETRY_SEC,
                        metrics,
                    ),
                    tps_counter: TpsCounter::default(),
                    trace_collector: trace_collector.take(),
                    storage_dicts_cache: parking_lot::Mutex::new((0, lru::LruCache::unbounded())),
                });

                transferred = true;
                transferred_engine = Some(engine.clone());
                opened_db.take();
                let guard = EngineShutdownGuard(Some(engine.clone()));
                engine.acquire_stop(Self::MASK_SERVICE_SHARDSTATE_GC);
                engine.persistence_tasks.spawn_handle("top shard persistence", || {
                    save_top_shard_blocks_worker(
                        engine.clone(),
                        shard_blocks_receiver,
                        engine.persistence_tasks.cancellation().clone(),
                    )
                })?;
                engine.persistence_tasks.spawn_handle("applied message cleanup", || {
                    engine.external_messages().clone().start_applied_blocks_worker(
                        applied_blocks_rx,
                        engine.persistence_tasks.cancellation().clone(),
                    )
                })?;
                #[cfg(test)]
                stopper.wait_construction_gate("complete").await?;
                Ok::<_, anyhow::Error>(guard)
            })
            .catch_unwind()
            .await;
            let result = match result {
                Ok(result) => result,
                Err(_) => {
                    rollback_stopper
                        .report_service_failure(0, "Engine construction panicked".into());
                    Err(error!("Engine construction panicked"))
                }
            };
            if result.is_err() {
                if let Some(engine) = transferred_engine.take() {
                    if let Err(error) = engine.wait_stop().await {
                        rollback_stopper.report_service_failure(
                            0,
                            format!("constructed Engine rollback: {error}"),
                        );
                    }
                }
            }
            if !transferred {
                if let Some(server) = status_server.take() {
                    if std::panic::AssertUnwindSafe(server.shutdown()).catch_unwind().await.is_err()
                    {
                        rollback_stopper
                            .report_service_failure(0, "DB status server shutdown panicked".into());
                    }
                }
                if let Some(db) = opened_db.take() {
                    if let Err(error) = db.stop_storage().await {
                        rollback_stopper
                            .report_service_failure(0, format!("DB rollback drain: {error}"));
                    }
                }
                if let Err(error) = rollback_network.stop_adnl().await {
                    rollback_stopper.report_service_failure(
                        0,
                        format!("partial Engine network shutdown: {error}"),
                    );
                }
                if let Some(trace) = trace_collector.take() {
                    trace.stop();
                }
                rollback_stopper.release_stop(Self::MASK_SERVICE_DB_RESTORE);
            }
            // The payload also owns shutdown: cancellation after a successful
            // send but before receive cannot abandon a complete Engine.
            let _ = sent.send(result);
        })?;
        let result = received.await;
        owner.wait().await?;
        let mut result = result.map_err(|_| error!("Engine construction completion lost"))??;
        if caller.0.as_ref().unwrap().check_stop() {
            fail!("Engine construction stopped");
        }
        caller.0.take();
        Ok(result.0.take().unwrap())
    }

    pub fn set_last_applied_mc_seqno(&self, seqno: u32) {
        self.last_applied_mc_block_seqno.store(seqno, Ordering::Relaxed);
        metrics::gauge!("rtos_node_engine_last_mc_block_seqno").set(seqno as f64);
    }

    pub(crate) fn update_masterchain_head_metrics(&self, id: &BlockIdExt) {
        self.set_last_applied_mc_seqno(id.seq_no());
        if let Ok(Some(handle)) = self.load_block_handle(id) {
            let diff = self.now() as i64 - handle.gen_utime() as i64;
            metrics::gauge!("rtos_node_engine_timediff_seconds").set(diff as f64);
            metrics::gauge!("rtos_node_engine_last_mc_block_utime").set(handle.gen_utime() as f64);
        }
    }

    pub(crate) fn update_shard_client_head_metrics(&self, id: &BlockIdExt) {
        metrics::gauge!("rtos_node_engine_shards_mc_seqno").set(id.seq_no() as f64);
        if let Ok(Some(handle)) = self.load_block_handle(id) {
            let diff = self.now() as i64 - handle.gen_utime() as i64;
            metrics::gauge!("rtos_node_engine_shards_timediff_seconds").set(diff as f64);
        }
    }

    pub fn get_last_applied_mc_seqno(&self) -> u32 {
        self.last_applied_mc_block_seqno.load(Ordering::Relaxed)
    }

    pub fn get_last_applied_mc_utime(&self) -> u32 {
        self.last_applied_mc_block_utime.load(Ordering::Relaxed)
    }

    pub fn confirmed_block_events(&self) -> ConfirmedBlockEvents {
        self.confirmed_block_events.clone()
    }

    pub fn set_sync_status(&self, status: u32) {
        log::info!("sync status now is: {status}");
        self.sync_status.store(status, Ordering::Relaxed);
        metrics::gauge!("rtos_node_engine_sync_status").set(status as f64);
    }

    pub fn get_sync_status(&self) -> u32 {
        self.sync_status.load(Ordering::Relaxed)
    }

    pub fn get_monitor_min_split(&self) -> u8 {
        self.monitor_min_split.load(Ordering::Relaxed)
    }

    pub(crate) fn register_owned_service(
        &self,
        name: &'static str,
        mask: u32,
        start: Box<dyn FnOnce() -> tokio::task::JoinHandle<()> + Send>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        self.service_tasks.register(name, mask, start)
    }

    fn start_shutdown(self: &Arc<Self>) -> Result<Arc<crate::types::owned_tasks::OwnedTasks>> {
        let tasks = self.shutdown_tasks.clone();
        {
            let mut started = self.shutdown_started.lock().unwrap();
            if !*started {
                self.stopper.set_stop();
                self.server_constructors.stop();
                self.service_tasks.stop();
                let engine = self.clone();
                let result_owner = tasks.clone();
                tasks.spawn("Engine shutdown", async move {
                    if let Err(error) = engine.wait_stop_inner().await {
                        result_owner.record_error(format!("Engine shutdown: {error}"));
                    }
                })?;
                *started = true;
            }
        }
        Ok(tasks)
    }

    pub async fn wait_stop(self: Arc<Self>) -> Result<()> {
        self.start_shutdown()?.wait().await
    }

    async fn start_owned_server(
        self: &Arc<Self>,
        name: &'static str,
        constructor: impl std::future::Future<Output = Result<Box<dyn Stoppable>>> + Send + 'static,
    ) -> Result<()> {
        let mut guard = EngineShutdownGuard(Some(self.clone()));
        let engine = self.clone();
        let (sent, received) = tokio::sync::oneshot::channel();
        self.server_constructors.spawn(name, async move {
            let result = match constructor.await {
                Ok(server) => {
                    engine.servers.push(server);
                    Ok(())
                }
                Err(error) => {
                    let message = format!("{name} construction: {error}");
                    engine.stopper.report_service_failure(0, message.clone());
                    Err(message)
                }
            };
            let _ = sent.send(result);
        })?;
        received
            .await
            .map_err(|error| error!("{name} constructor completion: {error}"))?
            .map_err(|error| error!("{error}"))?;
        if self.stopper.check_stop() {
            fail!("Engine stopped during {name} construction");
        }
        guard.0.take();
        Ok(())
    }

    pub(crate) fn finality_recovery_registry(
        &self,
    ) -> &Arc<crate::validator::finality_recovery_owner::RecoveryRegistry> {
        &self.finality_recovery
    }

    pub(crate) async fn ensure_retired_session_recovery(
        self: &Arc<Self>,
    ) -> Result<Arc<crate::validator::retired_session_service::RetiredSessionService>> {
        let service = {
            let mut slot = self.retired_recovery.lock().unwrap();
            if self.check_stop() {
                fail!("Retired recovery admission stopped");
            }
            if let Some(service) = slot.as_ref() {
                service.clone()
            } else {
                let service =
                    crate::validator::retired_session_service::RetiredSessionService::start(
                        self.clone(),
                    )?;
                *slot = Some(service.clone());
                service
            }
        };
        service.wait_initial_scan().await?;
        Ok(service)
    }

    pub(crate) async fn ensure_publication_worker(
        self: &Arc<Self>,
    ) -> Result<Arc<crate::publication_worker::PublicationWorker>> {
        if self.stopper.check_stop() {
            fail!("Engine publication admission stopped");
        }
        let existing = self.publication_worker.lock().unwrap().clone();
        if let Some(worker) = existing {
            worker.ready().await?;
            return Ok(worker);
        }
        // Boot authenticated the applied state. A nonzero checkpoint need not
        // retain zerostate data; use actual state global ID, never submitted data.
        let state = self.load_last_applied_mc_state().await?;
        let domain = crate::propagation_outbox::OutboxDomain {
            zerostate: self.zerostate_id.clone(),
            global_id: state.state()?.global_id(),
            wire_profile: self.network.wire_profile(),
        };
        let worker = {
            let mut slot = self.publication_worker.lock().unwrap();
            if self.stopper.check_stop() {
                fail!("Engine publication admission stopped");
            }
            match slot.as_ref() {
                Some(worker) => worker.clone(),
                None => {
                    let worker = crate::publication_worker::PublicationWorker::start(self, domain)?;
                    *slot = Some(worker.clone());
                    worker
                }
            }
        };
        worker.ready().await?;
        Ok(worker)
    }

    pub(crate) async fn enable_publication_worker(self: &Arc<Self>) -> Result<()> {
        self.ensure_publication_worker().await?.enable();
        Ok(())
    }

    async fn wait_stop_inner(self: Arc<Self>) -> Result<()> {
        // set stop flag
        self.stopper.set_stop();
        self.finality_recovery.stop();
        let publication_worker = self.publication_worker.lock().unwrap().clone();
        if let Some(worker) = &publication_worker {
            worker.stop();
        }
        self.background_tasks.stop();
        self.ingress_tasks.stop();
        let finality_tasks = self.pending_finality.lock().tasks.clone();
        finality_tasks.stop();
        let (router, queue) = {
            let mut owners = self.owned_services.lock().unwrap();
            owners.stopping = true;
            owners.router_ready = false;
            (owners.router.clone(), owners.queue.clone())
        };
        if let Some(router) = &router {
            router.stop();
        }
        if let Some(queue) = &queue {
            queue.stop();
        }

        // Constructors admitted before close finish and register their server
        // even when the original startup waiter was cancelled. None can register
        // after this join, so taking the shutdown owners is race-free.
        if let Err(error) = self.server_constructors.wait().await {
            self.stopper.report_service_failure(0, format!("server constructors: {error}"));
        }
        // stop servers
        let mut tasks = Vec::new();
        while let Some(server) = self.servers.pop() {
            let stopper = self.stopper.clone();
            tasks.push(async move {
                use futures::FutureExt;
                let name = server.name();
                log::info!("Stopping {name} server...");
                if std::panic::AssertUnwindSafe(server.shutdown()).catch_unwind().await.is_err() {
                    stopper.report_service_failure(0, format!("{name} shutdown panicked"));
                }
                log::info!("Stopped {name} server");
            });
        }
        futures::future::join_all(tasks).await;

        log::info!(target: "engine_shutdown", "Joining full-node overlays and out-message queues");
        let (router_result, queue_result) = tokio::join!(
            async {
                if let Some(router) = &router {
                    router.stop_and_wait().await
                } else {
                    Ok(())
                }
            },
            async {
                if let Some(queue) = &queue {
                    queue.stop_and_wait().await
                } else {
                    Ok(())
                }
            },
        );
        for (name, result) in
            [("full-node overlays", router_result), ("out-message queue", queue_result)]
        {
            if let Err(error) = result {
                self.stopper.report_service_failure(0, format!("{name}: {error}"));
            }
        }
        {
            let mut owners = self.owned_services.lock().unwrap();
            owners.router.take();
            owners.queue.take();
        }
        drop(router);
        drop(queue);
        log::info!(target: "engine_shutdown", "Full-node overlays and out-message queues joined");

        log::info!(target: "engine_shutdown", "Joining background sampling and broadcast ingress");
        if let Err(error) = self.background_tasks.wait().await {
            self.stopper.report_service_failure(0, format!("background sampling: {error}"));
        }
        if let Err(error) = self.ingress_tasks.wait().await {
            self.stopper.report_service_failure(0, format!("broadcast ingress: {error}"));
        }

        log::info!(target: "engine_shutdown", "Joining pending finality recovery");
        if let Err(error) = finality_tasks.wait().await {
            self.stopper.report_service_failure(0, format!("finality recovery: {error}"));
        }

        log::info!(target: "engine_shutdown", "Joining node services");
        if let Err(error) = self.service_tasks.wait().await {
            self.stopper.report_service_failure(0, format!("service ownership: {error}"));
        }
        // Archive transfers have joined. Any remaining package or blocking
        // writer retains the directory lock until its own cleanup finishes.
        let archive_workspace = self.archive_workspace.lock().unwrap().take();
        drop(archive_workspace);
        // Publication acceptance may write shard state. Its actor and every
        // admitted blocking WAL operation must finish before state DB shutdown.
        log::info!(target: "engine_shutdown", "Joining publication worker");
        if let Some(worker) = publication_worker {
            if let Err(error) = worker.wait().await {
                self.stopper.report_service_failure(0, format!("publication worker: {error}"));
            }
        }
        self.publication_worker.lock().unwrap().take();
        // An unknown validator teardown retains its bit and blocks DB shutdown.
        self.served_masterchain.state.lock().await.take();
        log::info!(target: "engine_shutdown", "Waiting for service flags before state database drain");
        let _ = self.stopper.clone().wait_stop_except(Self::MASK_SERVICE_SHARDSTATE_GC).await;
        #[cfg(test)]
        self.state_db_stop_started.store(true, Ordering::Release);
        if let Err(error) = self.db.stop_states_db().await {
            self.stopper.report_service_failure(0, format!("DB archive/state drain: {error}"));
        }
        self.stopper.release_stop(Self::MASK_SERVICE_SHARDSTATE_GC);
        // Producers have stopped. Close the queue and flush accepted metadata
        // writes before releasing the Engine/database owner.
        if let Err(error) = self.persistence_tasks.wait().await {
            self.stopper.report_service_failure(0, format!("top shard persistence: {error}"));
        }
        if let Err(error) = self.db.stop_handle_writer().await {
            self.stopper.report_service_failure(0, format!("DB handle writer drain: {error}"));
        }
        if let Err(error) = self.network.stop_adnl().await {
            self.stopper.report_service_failure(0, format!("node network shutdown: {error}"));
        }
        if let Some(tc) = &self.trace_collector {
            tc.stop();
        }
        self.stopper.clone().wait_stop().await
    }

    pub(crate) fn ingress_tasks(&self) -> &Arc<crate::types::owned_tasks::OwnedTasks> {
        &self.ingress_tasks
    }

    pub fn stopper(&self) -> &Stopper {
        &self.stopper
    }

    pub(crate) fn archive_workspace(
        &self,
    ) -> Option<Arc<crate::archive_workspace::ArchiveWorkspace>> {
        self.archive_workspace.lock().unwrap().clone()
    }

    pub fn db(&self) -> &Arc<InternalDb> {
        &self.db
    }

    pub fn validator_network(&self) -> Arc<dyn PrivateOverlayOperations> {
        self.network.clone()
    }

    pub fn network(&self) -> &NodeNetwork {
        &self.network
    }

    pub fn pq_consensus_custody(&self) -> Option<Arc<crate::pq_consensus_config::PqCustodyShared>> {
        self.pq_custody.clone()
    }

    pub fn zerostate_id(&self) -> &BlockIdExt {
        &self.zerostate_id
    }

    pub fn init_mc_block_id(&self) -> &BlockIdExt {
        &self.init_mc_block_id
    }

    pub fn flags(&self) -> &EngineFlags {
        &self.flags
    }

    pub fn hardforks(&self) -> &[BlockIdExt] {
        &self.hardforks
    }

    pub fn shard_states_keeper(&self) -> Arc<ShardStatesKeeper> {
        self.shard_states_keeper.clone()
    }

    pub async fn overlay_client(&self, shard: &ShardIdent) -> Result<Arc<FullNodeOverlayClient>> {
        self.overlays_router()?.overlay_client(shard).await
    }

    #[cfg(test)]
    pub(crate) async fn initialize_test_full_node_overlays(self: &Arc<Self>) -> Result<()> {
        self.initialize_full_node_overlays(DhtSearchPolicy::default()).await?;
        Ok(())
    }

    pub fn overlays_router(&self) -> Result<Arc<FullNodeOverlaysRouter>> {
        let owners = self.owned_services.lock().unwrap();
        if owners.stopping || !owners.router_ready {
            fail!("Overlays router is not ready or is stopping");
        }
        owners.router.clone().ok_or_else(|| error!("Overlays router is absent"))
    }

    pub(crate) async fn initialize_full_node_overlays(
        self: &Arc<Self>,
        policy: DhtSearchPolicy,
    ) -> Result<Arc<FullNodeOverlaysRouter>> {
        let router = FullNodeOverlaysRouter::create(self.clone(), self.network.clone(), policy)?;
        #[cfg(test)]
        {
            *router.init_gate.lock().unwrap() = self.overlay_init_test_gate.lock().unwrap().clone();
        }
        {
            let mut owners = self.owned_services.lock().unwrap();
            if owners.stopping || self.stopper.check_stop() {
                fail!("Engine is stopping");
            }
            if owners.router.is_some() {
                fail!("Overlays router already registered");
            }
            owners.router = Some(router.clone());
        }
        router.initialize().await?;
        {
            let mut owners = self.owned_services.lock().unwrap();
            if owners.stopping || self.stopper.check_stop() {
                fail!("Engine stopped during overlay initialization");
            }
            owners.router_ready = true;
        }
        Ok(router)
    }

    async fn initialize_queue_manager(self: &Arc<Self>) -> Result<()> {
        let manager = OutMsgQueueManager::create(self.clone());
        {
            let mut owners = self.owned_services.lock().unwrap();
            if owners.stopping || self.stopper.check_stop() {
                fail!("Engine is stopping");
            }
            if owners.queue.is_some() {
                fail!("Queue manager already registered");
            }
            owners.queue = Some(manager.clone());
        }
        manager.initialize().await
    }

    pub fn shard_states_awaiters(&self) -> &AwaitersPool<BlockIdExt, Arc<ShardStateStuff>> {
        self.shard_states_keeper.state_awaiters()
    }

    pub fn block_applying_awaiters(&self) -> &AwaitersPool<BlockIdExt, ()> {
        &self.block_applying_awaiters
    }

    pub fn next_block_applying_awaiters(&self) -> &AwaitersPool<BlockIdExt, BlockIdExt> {
        &self.next_block_applying_awaiters
    }

    pub(crate) fn download_block_awaiters(
        &self,
    ) -> &AwaitersPool<BlockDownloadKey, (BlockStuff, BlockProofStuff)> {
        &self.download_block_awaiters
    }

    pub(crate) async fn download_block_with_policy(
        &self,
        id: &BlockIdExt,
        attempts: Option<u32>,
        timeout: Option<(u64, u64, u64)>,
    ) -> Result<Option<(BlockStuff, BlockProofStuff)>> {
        download_with_policy(
            self.download_block_awaiters(),
            id,
            attempts,
            timeout,
            self.download_block_worker(id, attempts, timeout),
        )
        .await
    }

    pub fn external_messages(&self) -> &Arc<MessagesPool> {
        &self.external_messages
    }

    pub fn shard_blocks(&self) -> &ShardBlocksPool {
        &self.shard_blocks
    }

    pub fn cache_block_candidate(&self, id: &BlockIdExt, block_data: Vec<u8>) -> Result<()> {
        let block_data = Arc::new(block_data);
        {
            let mut contains = true;
            let mut cache = self.candidates_cache.lock();
            cache.try_get_or_insert(id.clone(), || {
                if *id.file_hash() != UInt256::calc_file_hash(&block_data) {
                    fail!("file hash mismatch");
                }
                contains = false;
                Ok(block_data.clone())
            })?;
            if contains {
                log::trace!("Block candidate {} is already cached", id);
                return Ok(());
            }
            log::trace!("Cached block candidate {}", id);
        }

        shunt_candidate_downloads(self.download_block_awaiters(), id, || {
            let block = BlockStuff::deserialize_block(id.clone(), block_data.clone())?;
            let proof = create_new_proof_link(&block)?;
            Ok((block, proof))
        })?;

        Ok(())
    }

    pub fn try_get_cached_block_candidate(&self, id: &BlockIdExt) -> Option<Arc<Vec<u8>>> {
        self.candidates_cache.lock().get(id).cloned()
    }

    pub fn set_will_validate(&self, will_validate: bool) {
        self.will_validate.store(will_validate, Ordering::SeqCst);
        metrics::gauge!("rtos_node_engine_will_validate").set(if will_validate {
            1.0f64
        } else {
            0.0f64
        });
    }

    pub fn will_validate(&self) -> bool {
        self.will_validate.load(Ordering::SeqCst)
    }

    pub fn update_last_known_mc_block_seqno(&self, seqno: u32) -> bool {
        self.last_known_mc_block_seqno.fetch_max(seqno, Ordering::SeqCst) < seqno
    }

    pub fn update_last_known_keyblock_seqno(&self, seqno: u32) -> bool {
        self.last_known_keyblock_seqno.fetch_max(seqno, Ordering::SeqCst) < seqno
    }

    pub(crate) fn startup_validator_groups_permitted(&self, masterchain: &BlockIdExt) -> bool {
        if !self.startup_archive_validator_hold.load(Ordering::Acquire) {
            return true;
        }
        if masterchain.seq_no() < self.last_known_keyblock_seqno.load(Ordering::Acquire) {
            return false;
        }
        if self.startup_archive_validator_hold.swap(false, Ordering::AcqRel) {
            log::warn!(
                "validator groups not held after the archive stall: masterchain {masterchain} \
                 is not behind the last known key block"
            );
        }
        true
    }

    pub(crate) fn startup_lite_queries_permitted(&self) -> Result<bool> {
        if !self.startup_archive_lite_hold.load(Ordering::Acquire) {
            return Ok(true);
        }
        if self.startup_sync_reason()? != startup_sync::SyncReason::Fresh {
            return Ok(false);
        }
        self.startup_archive_lite_hold.store(false, Ordering::Release);
        Ok(true)
    }

    pub(crate) fn recheck_lite_queries_after_archive_stall(&self) {
        if let Err(error) = self.startup_lite_queries_permitted() {
            log::warn!(
                "Cannot refresh LiteServer readiness after startup archive stall: {error:#}"
            );
        }
    }

    fn record_startup_archive_stall(
        &self,
        stall: startup_sync::legacy_archive::ArchiveStall,
        masterchain: &BlockIdExt,
        shard_client: &BlockIdExt,
    ) {
        self.startup_archive_lite_hold.store(true, Ordering::Release);
        let known_keyblock = self.last_known_keyblock_seqno.load(Ordering::Acquire);
        if masterchain.seq_no() < known_keyblock {
            self.startup_archive_validator_hold.store(true, Ordering::Release);
        }
        log::warn!(
            "startup archive import stopped: {} consecutive attempts in {}s made no progress; \
             masterchain {masterchain}, shard client {}. Continuing on the next-block path",
            stall.attempts,
            stall.duration.as_secs(),
            shard_client.seq_no(),
        );
        if masterchain.seq_no() < known_keyblock {
            log::warn!(
                "validator groups held until the masterchain reaches the last known key block {known_keyblock}"
            );
        }
    }

    pub fn test_bundles_config(&self) -> &CollatorTestBundlesGeneralConfig {
        &self.test_bundles_config
    }

    pub fn collator_config(&self) -> &CollatorConfig {
        &self.collator_config
    }

    pub fn collator_config_mc(&self) -> &CollatorConfig {
        &self.collator_config_mc
    }

    #[cfg(feature = "telemetry")]
    pub fn full_node_telemetry(&self) -> &FullNodeTelemetry {
        &self.full_node_telemetry
    }

    #[cfg(feature = "telemetry")]
    pub fn collator_telemetry(&self) -> &CollatorValidatorTelemetry {
        &self.collator_telemetry
    }

    #[cfg(feature = "telemetry")]
    pub fn validator_telemetry(&self) -> &CollatorValidatorTelemetry {
        &self.validator_telemetry
    }

    #[cfg(feature = "telemetry")]
    pub fn full_node_service_telemetry(&self) -> &FullNodeNetworkTelemetry {
        &self.full_node_service_telemetry
    }

    #[cfg(feature = "telemetry")]
    pub fn engine_telemetry(&self) -> &Arc<EngineTelemetry> {
        &self.engine_telemetry
    }

    pub fn engine_allocated(&self) -> &Arc<EngineAlloc> {
        &self.engine_allocated
    }

    pub fn validation_status(&self) -> ValidationStatus {
        ValidationStatus::from_u8(self.validation_status.load(Ordering::Relaxed))
    }

    pub fn set_validation_status(&self, status: ValidationStatus) {
        self.validation_status.store(status as u8, Ordering::Relaxed);
        metrics::gauge!("rtos_node_validator_status").set(status as u8 as f64);
    }

    pub fn last_validation_time(&self) -> &lockfree::map::Map<ShardIdent, u64> {
        &self.last_validation_time
    }

    pub fn set_last_validation_time(&self, shard: ShardIdent, time: u64) {
        self.last_validation_time.insert(shard, time);
    }

    pub fn remove_last_validation_time(&self, shard: &ShardIdent) {
        self.last_validation_time.remove(shard);
    }

    pub fn last_collation_time(&self) -> &lockfree::map::Map<ShardIdent, u64> {
        &self.last_collation_time
    }

    pub fn set_last_collation_time(&self, shard: ShardIdent, time: u64) {
        self.last_collation_time.insert(shard, time);
    }

    pub fn remove_last_collation_time(&self, shard: &ShardIdent) {
        self.last_collation_time.remove(shard);
    }

    pub fn tps_counter(&self) -> &TpsCounter {
        &self.tps_counter
    }

    pub fn get_trace_collector(&self) -> Option<&simplex::TraceCollector> {
        self.trace_collector.as_ref()
    }

    pub fn get_candidate_table(&self, session_id: &SessionId) -> Result<Arc<CandidateDb>> {
        self.candidate_db.get_db(session_id)
    }

    pub fn destroy_candidate_table(&self, session_id: &SessionId) -> Result<bool> {
        self.candidate_db.destroy_db(session_id)
    }

    pub fn admit_candidate_session(&self, session_id: &SessionId) -> Result<()> {
        self.candidate_db.admit(session_id)
    }

    pub fn revoke_and_destroy_candidate_table(&self, session_id: &SessionId) -> Result<bool> {
        self.candidate_db.revoke_and_destroy(session_id)
    }

    pub fn split_queues_cache(&self) -> &lockfree::map::Map<BlockIdExt, SplitQueues> {
        &self.split_queues_cache
    }

    #[cfg(test)]
    pub(crate) fn set_test_chain_time(&self, now: Option<u32>) {
        self.test_chain_time.store(now.map(u64::from).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn set_test_monitoring(&self, depth: u8, mask: u64) {
        assert!(depth <= Self::MAX_MONITOR_MIN_SPLIT);
        self.monitor_min_split.store(depth, Ordering::Relaxed);
        self.monitored_shards.store(mask, Ordering::Relaxed);
    }

    pub fn need_monitor(&self, shard: &ShardIdent) -> Result<bool> {
        if shard.is_masterchain() {
            return Ok(true);
        }
        if shard.is_base_workchain() {
            let monitor_min_split = self.monitor_min_split.load(Ordering::Relaxed);
            let monitored_shards = self.monitored_shards.load(Ordering::Relaxed);
            for i in 0..(1 << monitor_min_split) as u64 {
                if (1 << i) & monitored_shards != 0 {
                    let shard_prefix =
                        if monitor_min_split == 0 { 0 } else { i << (64 - monitor_min_split) };
                    let monitored_shard = ShardIdent::with_prefix_len(
                        monitor_min_split,
                        shard.workchain_id(),
                        shard_prefix,
                    )?;
                    if monitored_shard.intersect_with(shard) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    pub async fn download_and_apply_block_worker(
        self: Arc<Self>,
        id: &BlockIdExt,
        mc_seq_no: u32,
        pre_apply: bool,
        recursion_depth: u32,
    ) -> Result<()> {
        if recursion_depth > apply_block::MAX_RECURSION_DEPTH {
            fail!(
                "Download and apply block {} - too deep recursion ({} >= {})",
                id,
                recursion_depth,
                apply_block::MAX_RECURSION_DEPTH
            );
        }

        loop {
            if let Some(handle) = self.load_block_handle(id)? {
                if handle.id() != id {
                    fail!("Cached apply handle identity mismatch");
                }
                if handle.is_applied() || pre_apply && handle.has_state() {
                    if id.shard().is_masterchain() {
                        crate::block_proof::check_applied_masterchain(self.as_ref(), id).await?;
                    }
                    log::trace!(
                        "download_and_apply_block_worker(pre_apply: {}): block is already applied {}",
                        pre_apply,
                        handle.id()
                    );
                    return Ok(());
                }
                let mut is_link = false;
                if handle.has_data() && handle.has_proof_or_link(&mut is_link) {
                    log::debug!(
                        "download_and_apply_block_worker: block {} has data+proof, entering \
                        apply awaiter loop (pre_apply: {}, applied: {}, has_state: {})",
                        id,
                        pre_apply,
                        handle.is_applied(),
                        handle.has_state()
                    );
                    while !((pre_apply && handle.has_state()) || handle.is_applied()) {
                        let s = self.clone();
                        let res = self
                            .block_applying_awaiters()
                            .do_or_wait(handle.id(), Some(10_000), async {
                                let block = s.load_block(&handle).await?;
                                let proof = s.load_block_proof(&handle, is_link).await?;
                                crate::block_proof::check_block_proof_pair(
                                    s.as_ref(),
                                    id,
                                    &block,
                                    &proof,
                                )
                                .await?;
                                s.apply_block_worker(
                                    &handle,
                                    &block,
                                    mc_seq_no,
                                    pre_apply,
                                    recursion_depth,
                                )
                                .await?;
                                Ok(())
                            })
                            .await;
                        if res.is_err() {
                            if !handle.has_data() {
                                break;
                            }
                            res?;
                        }
                    }
                    if handle.has_data() {
                        return Ok(());
                    }
                }
            }

            let now = std::time::Instant::now();
            log::trace!(
                "Start downloading block for {}apply... {}",
                if pre_apply { "pre-" } else { "" },
                id
            );

            // MC blocks require full proof verification (signatures + key-block chain).
            // A proof link from raw candidate data provides only shallow verification.
            let cached = if id.shard().is_masterchain() {
                None
            } else {
                self.try_get_cached_block_candidate(id)
            };
            let block_n_proof = if let Some(block_data) = cached {
                let block = BlockStuff::deserialize_block(id.clone(), block_data.clone())?;
                let proof = create_new_proof_link(&block)?;
                log::trace!("download_and_apply_block_worker {} loaded from candidates cache", id);
                Some((block, proof))
            } else {
                // for pre-apply only 10 attempts, for apply - infinity
                let (attempts, timeout) =
                    if pre_apply { (Some(10), Some((50, 15, 500))) } else { (None, None) };

                if let Some(deadline) = crate::sync::startup_apply_deadline() {
                    if tokio::time::Instant::now() >= deadline {
                        fail!("Startup archive parent download deadline passed");
                    }
                    // Bound the network operation separately from its later stores.
                    Some(
                        tokio::time::timeout_at(
                            deadline,
                            self.download_block_worker(id, attempts, timeout),
                        )
                        .await??,
                    )
                } else {
                    self.download_block_with_policy(id, attempts, timeout).await?
                }
            };

            if let Some((block, proof)) = block_n_proof {
                let downloading_time = now.elapsed().as_millis();

                let now = std::time::Instant::now();
                crate::block_proof::check_block_proof_pair(self.as_ref(), id, &block, &proof)
                    .await?;
                if crate::sync::startup_apply_deadline()
                    .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
                {
                    fail!("Startup archive parent admission deadline passed");
                }
                let handle = self.store_block(&block).await?;
                let handle =
                    if let Some(handle) = handle.to_non_created() { handle } else { continue };
                let handle = self.store_block_proof(id, Some(handle), &proof).await?;
                let handle = handle.to_non_created().ok_or_else(|| {
                    error!("INTERNAL ERROR: bad result for store block {} proof", id)
                })?;
                log::debug!(
                    "Downloaded block for {}apply {} TIME download: {}ms, check & save: {}",
                    if pre_apply { "pre-" } else { "" },
                    block.id(),
                    downloading_time,
                    now.elapsed().as_millis(),
                );
                self.apply_block(&handle, &block, mc_seq_no, pre_apply).await?;
                return Ok(());
            }
        }
    }

    fn advance_key_block_tip(current: &mut BlockIdExt, next: &BlockIdExt) -> Result<()> {
        if !next.shard().is_masterchain_ext() {
            fail!("Known key block must have a full masterchain ID");
        }
        if next.seq_no() == current.seq_no() && next != current {
            fail!("Conflicting verified key blocks: {current} and {next}");
        }
        if next.seq_no() > current.seq_no() {
            *current = next.clone();
        }
        Ok(())
    }

    fn read_known_key_frontier(&self) -> Result<Option<BlockIdExt>> {
        Ok(self
            .known_key_frontier
            .read()
            .map_err(|_| error!("Known key frontier poisoned"))?
            .clone())
    }

    /// The caller holds `mc_head_publication`.
    fn write_known_key_frontier(&self, id: Option<BlockIdExt>) -> Result<()> {
        *self.known_key_frontier.write().map_err(|_| error!("Known key frontier poisoned"))? = id;
        Ok(())
    }

    /// An applied key advances the served key and, as the native manager's
    /// new masterchain block, replaces the last known key when it is newer.
    pub(crate) fn record_applied_key(
        publication: &mut Option<BlockIdExt>,
        frontier: &mut Option<BlockIdExt>,
        key: &BlockIdExt,
    ) -> Result<()> {
        if let Some(known) = frontier {
            Self::replace_older_known_key(known, key)?;
        }
        if let Some(applied) = publication {
            Self::advance_key_block_tip(applied, key)?;
        }
        Ok(())
    }

    /// A newer applied key replaces the known key even when a peek found the
    /// known key on another chain: the applied chain is authoritative. As in
    /// the native manager, an applied key at or below it leaves it in place.
    fn replace_older_known_key(known: &mut BlockIdExt, applied: &BlockIdExt) -> Result<()> {
        if !applied.shard().is_masterchain_ext() {
            fail!("Known key block must have a full masterchain ID");
        }
        if applied.seq_no() > known.seq_no() {
            *known = applied.clone();
        }
        Ok(())
    }

    /// The caller holds `mc_head_publication` and passes its value.
    fn record_applied_key_block(&self, publication: &mut Option<BlockIdExt>, block: &BlockStuff) {
        let result = (|| {
            if block.is_key_block()? {
                let mut frontier = self.read_known_key_frontier()?;
                let recorded = Self::record_applied_key(publication, &mut frontier, block.id());
                self.write_known_key_frontier(frontier)?;
                recorded?;
            }
            Ok::<_, anyhow::Error>(())
        })();
        if let Err(error) = result {
            log::error!("Can't publish applied key block {}: {error}", block.id());
        }
    }

    /// Raise the known key to the applied state's key. Archive startup can
    /// move the applied cursor without the ordinary publication path.
    async fn refresh_known_key_frontier(&self) -> Result<()> {
        let applied_key = self.load_last_applied_mc_state().await?.last_keyblock_id()?;
        let mut publication = self.mc_head_publication.lock().await;
        let mut frontier = self.read_known_key_frontier()?;
        let recorded = Self::record_applied_key(&mut publication, &mut frontier, &applied_key);
        self.write_known_key_frontier(frontier)?;
        recorded
    }

    /// Commit the verified prefix of a peek reply to the known key. `verified`
    /// is chain-contiguous from `anchor`. As in the native manager, the batch
    /// counts only when its last key is newer than the current known key, and
    /// here also only when the current known key is the anchor or a member of
    /// the prefix, so a conflicting key applied meanwhile is never skipped.
    pub(crate) fn commit_key_peek(
        frontier: &mut Option<BlockIdExt>,
        applied_key: &BlockIdExt,
        anchor: &BlockIdExt,
        verified: &[BlockIdExt],
    ) -> Result<Option<BlockIdExt>> {
        let mut current = frontier.clone().unwrap_or_else(|| applied_key.clone());
        Self::replace_older_known_key(&mut current, applied_key)?;
        // The applied key the caller read counts even for a batch that does
        // not; it can only move the known key forward.
        *frontier = Some(current.clone());
        let Some(candidate) = verified.last() else {
            return Ok(None);
        };
        if current.seq_no() >= candidate.seq_no()
            || (current != *anchor && !verified.contains(&current))
        {
            return Ok(None);
        }
        Self::advance_key_block_tip(&mut current, candidate)?;
        *frontier = Some(current.clone());
        Ok(Some(current))
    }

    /// Verify the key IDs of a peek reply in order, as the native
    /// GetNextKeyBlocks query does. Each ID is checked against the previous
    /// verified key, so the returned prefix is chain-contiguous. The error that
    /// ended the batch, including the deadline, is returned with the prefix.
    pub(crate) async fn verify_key_peek_prefix(
        step: &mut impl KeyPeekStep,
        ids: &[BlockIdExt],
        deadline: tokio::time::Instant,
    ) -> (Vec<BlockIdExt>, Option<anyhow::Error>) {
        let mut verified = Vec::new();
        for id in ids {
            let result = match tokio::time::timeout_at(deadline, step.verify(id)).await {
                Ok(result) => result,
                Err(_) => Err(error!("Native key peek deadline before {id}")),
            };
            if let Err(error) = result {
                return (verified, Some(error));
            }
            verified.push(id.clone());
        }
        (verified, None)
    }

    /// Reads the applied key, then runs `commit` under `lock`, both before
    /// `deadline`. Nothing is awaited while the lock is held. When the
    /// deadline passes first nothing is committed and `None` is returned:
    /// the verified prefix is dropped and the next peek verifies it again.
    pub(crate) async fn commit_key_peek_within<L, T>(
        deadline: tokio::time::Instant,
        lock: &tokio::sync::Mutex<L>,
        applied_key: impl std::future::Future<Output = Result<BlockIdExt>>,
        commit: impl FnOnce(&mut L, &BlockIdExt) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let Ok(applied_key) = tokio::time::timeout_at(deadline, applied_key).await else {
            return Ok(None);
        };
        let applied_key = applied_key?;
        let Ok(mut guard) = tokio::time::timeout_at(deadline, lock.lock()).await else {
            return Ok(None);
        };
        // A free lock can be granted after the deadline: the timeout polls
        // the lock first, and a lock released after expiry can still win.
        if tokio::time::Instant::now() >= deadline {
            return Ok(None);
        }
        commit(&mut guard, &applied_key)
    }

    async fn publish_key_peek(
        &self,
        anchor: &BlockIdExt,
        verified: &[BlockIdExt],
        deadline: tokio::time::Instant,
    ) -> Result<Option<BlockIdExt>> {
        // The state is read before the lock; the applied path has already
        // moved the known key to any newer applied key, and an older read
        // cannot lower it.
        let applied_key = async { self.load_last_applied_mc_state().await?.last_keyblock_id() };
        Self::commit_key_peek_within(
            deadline,
            &self.mc_head_publication,
            applied_key,
            |_publication, applied_key| {
                let mut frontier = self.read_known_key_frontier()?;
                if frontier.is_none() {
                    return Ok(None);
                }
                let id = Self::commit_key_peek(&mut frontier, applied_key, anchor, verified)?;
                self.write_known_key_frontier(frontier)?;
                Ok(id)
            },
        )
        .await
    }

    async fn native_key_peek_anchor(&self) -> Result<BlockIdExt> {
        let (applied_key, _) = self.key_block_provider_view().await?;
        Ok(match self.read_known_key_frontier()? {
            Some(known) if known.seq_no() > applied_key.seq_no() => known,
            _ => applied_key,
        })
    }

    const KEY_PEEK_PUBLICATION_RESERVE: std::time::Duration = std::time::Duration::from_secs(1);

    /// The anchor, the peer's key IDs after it and the local authority for it;
    /// `None` when the peer offers no key.
    async fn native_key_peek_setup(&self) -> Result<Option<KeyPeekSetup>> {
        use crate::block_proof::BootstrapAuthority;

        let started = std::time::Instant::now();
        // Peeks start from the last known key, which the applied key also
        // advances; only applied keys are served to other nodes.
        let anchor = self.native_key_peek_anchor().await?;
        let overlay_started = std::time::Instant::now();
        let client = self.overlay_client(&ShardIdent::masterchain()).await?;
        log::debug!(
            target: "native_key_peek",
            "Peek setup for {anchor}: snapshot_us={} overlay_us={}",
            overlay_started.duration_since(started).as_micros(),
            overlay_started.elapsed().as_micros(),
        );
        let (ids, peer) = client.native_key_peek_ids(&anchor).await?;
        log::debug!(target: "native_key_peek", "Peer {} returned {} key IDs after {anchor}", peer.id(), ids.len());
        if ids.is_empty() {
            return Ok(None);
        }
        // An empty metadata reply needs no governing proof. A successor is
        // authenticated only after the exact local anchor has been recovered.
        let authority_started = std::time::Instant::now();
        let authority = if anchor.seq_no() == 0 {
            BootstrapAuthority::from_zerostate(&anchor, self.load_mc_zero_state().await?)?
        } else {
            let mut proof = None;
            if let Some(handle) = self.load_block_handle(&anchor)? {
                for link in [false, true] {
                    if let Ok(local) = self.load_block_proof(&handle, link).await {
                        proof = Some(local);
                        break;
                    }
                }
            }
            let proof = match proof {
                Some(proof) => proof,
                None => crate::retired_history::load_proof(self, &anchor, true)
                    .await?
                    .ok_or_else(|| error!("No local proof for known key {anchor}"))?,
            };
            BootstrapAuthority::from_checkpoint(&anchor, proof)?
        };
        log::debug!(
            target: "native_key_peek",
            "Loaded local authority for {anchor}: authority_us={}",
            authority_started.elapsed().as_micros(),
        );
        Ok(Some((anchor, client, ids, peer, authority)))
    }

    pub(crate) async fn run_native_key_peek(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<(BlockIdExt, Option<u8>)>> {
        // The network phase leaves time to publish a verified prefix; the
        // publication itself is bounded by the overall deadline.
        let network_deadline =
            deadline.checked_sub(Self::KEY_PEEK_PUBLICATION_RESERVE).unwrap_or(deadline);
        let setup = tokio::time::timeout_at(network_deadline, self.native_key_peek_setup())
            .await
            .map_err(|_| error!("Native key peek deadline before its key IDs"))??;
        let Some((anchor, client, ids, peer, authority)) = setup else {
            return Ok(None);
        };
        let mut step = PeerKeyPeekStep { engine: self, client: &client, peer: &peer, authority };
        let (verified, failure) =
            Self::verify_key_peek_prefix(&mut step, &ids, network_deadline).await;
        if let Some(error) = failure {
            // As the native query's abort, a verified prefix is still the
            // result; only a batch with no verified key fails.
            if verified.is_empty() {
                return Err(error);
            }
            log::debug!(
                target: "native_key_peek",
                "Keeping {} of {} verified key IDs from {}: {error:#}",
                verified.len(),
                ids.len(),
                peer.id(),
            );
        }
        let Some(id) = self.publish_key_peek(&anchor, &verified, deadline).await? else {
            return Ok(None);
        };
        log::debug!(target: "native_key_peek", "Advanced known key {id} from anchor {anchor}");
        let min_split = step
            .authority
            .config()
            .and_then(|config| config.base_workchain())
            .map(|config| config.monitor_min_split())
            .map_err(|error| log::warn!("Native key peek config for {id}: {error}"))
            .ok();
        Ok(Some((id, min_split)))
    }

    pub(crate) async fn key_block_provider_view(
        &self,
    ) -> Result<(BlockIdExt, Arc<ShardStateStuff>)> {
        let (mut known_key, applied_id) = {
            let publication = self.mc_head_publication.lock().await;
            let known_key = publication.clone().ok_or_else(|| error!("Key blocks not ready"))?;
            let applied_id = self
                .load_last_applied_mc_block_id()?
                .ok_or_else(|| error!("No applied masterchain state for key blocks"))?;
            (known_key, applied_id)
        };
        let state = self.load_state(&applied_id).await?;
        // An archive replay can republish an already-applied cursor. Use that
        // state's authenticated key reference, never the MC cursor's height.
        Self::advance_key_block_tip(&mut known_key, &state.last_keyblock_id()?)?;
        Ok((known_key, state))
    }

    /// AUTH admission of a masterchain block about to be adopted; the caller holds
    /// `mc_head_publication`. Returns whether the block advances the published
    /// head. As in the reference, a block at or below the head is already
    /// processed: it is neither re-admitted nor allowed to move the head back.
    /// Otherwise its state is admitted as a transition from its predecessor's
    /// state, which is the published head whenever the block is the next one.
    async fn admit_next_mc_block(&self, block: &BlockStuff) -> Result<bool> {
        let id = block.id();
        let head = self
            .load_last_applied_mc_block_id()?
            .ok_or_else(|| error!("No published masterchain head to admit {id} after"))?;
        if id.seq_no <= head.seq_no {
            log::debug!("Masterchain block {id} is already processed (head {head})");
            return Ok(false);
        }
        let (prev_id, prev2) = block.construct_prev_id()?;
        if prev2.is_some() || prev_id.seq_no.checked_add(1) != Some(id.seq_no) {
            fail!("Masterchain block {id} does not extend a single predecessor");
        }
        if prev_id.seq_no == head.seq_no && prev_id != *head {
            fail!("Masterchain block {id} does not extend the published head {head}");
        }
        let candidate = self.load_state(id).await?;
        let previous = self.load_state(&prev_id).await?;
        crate::auth_admission::admit_auth_policy_state(
            "refusing masterchain AUTH policy of",
            &candidate,
            Some(&previous),
        )?;
        Ok(true)
    }

    pub async fn apply_hardfork_block(
        self: Arc<Self>,
        handle: &Arc<BlockHandle>,
        block: &BlockStuff,
    ) -> Result<()> {
        if !block.id().is_masterchain() {
            fail!("we apply only masterchain hardfork blocks, but {}", block.id())
        }
        if !block.is_key_block()? {
            fail!("we apply only keyblock hardfork {}", block.id())
        }

        /*let (prev_block_id, _) = block.construct_prev_id()?;  // TODO remove check?
        let prev_state = self.load_state(&prev_block_id).await?;
        let (old_set, _) = prev_state.read_cur_validator_set_and_cc_conf()?;
        let (new_set, _) = block.read_cur_validator_set_and_cc_conf()?;
        for old in old_set.list() {
            if new_set.list().iter().position(|new| new.public_key == old.public_key).is_some() {
                fail!("old and new validator sets contain at least one common node with id {}",
                    hex::encode(old.public_key.key_bytes()))
            }
        }*/

        if handle.is_applied() {
            log::trace!("apply_hardfork_block: block is already applied {}", handle.id());
            return Ok(());
        }

        log::debug!("Start applying block... {}", block.id());

        apply_block(
            handle,
            block,
            block.id().seq_no,
            &(self.clone() as Arc<dyn EngineOperations>),
            false,
            0,
        )
        .await?;

        log::debug!("After applying block... {}", block.id());
        // The crafted block is adopted like any next masterchain block: admitted
        // against the (truncated) published head before anything is marked.
        let mut publication = self.mc_head_publication.lock().await;
        if handle.is_applied() {
            return Ok(());
        }
        let advances_head = self.admit_next_mc_block(block).await?;
        let gen_utime = block.gen_utime()?;
        let ago = UnixTime::now() as i32 - gen_utime as i32;
        if advances_head {
            self.save_last_applied_mc_block_id(block.id())?;
        }
        self.last_applied_mc_block_utime.store(gen_utime, Ordering::Relaxed);
        metrics::gauge!("rtos_node_engine_last_mc_block_seqno").set(block.id().seq_no() as f64);
        metrics::gauge!("rtos_node_engine_timediff_seconds").set(ago as f64);
        metrics::gauge!("rtos_node_engine_last_mc_block_utime").set(gen_utime as f64);
        self.shard_blocks().update_shard_blocks(&self.load_state(block.id()).await?).await?;

        let first_time_applied = self.set_applied(handle, block.id().seq_no).await?;
        if advances_head {
            self.record_applied_key_block(&mut publication, block);
        }

        if let Err(e) = self.mc_block_post_apply(block, gen_utime, first_time_applied).await {
            log::error!("Error after apply block {}: {}", block.id(), e);
        }

        log::info!("Applied block {}, {}s old", block.id(), ago);

        Ok(())
    }

    pub async fn apply_block_worker(
        self: Arc<Self>,
        handle: &Arc<BlockHandle>,
        block: &BlockStuff,
        mc_seq_no: u32,
        pre_apply: bool,
        recursion_depth: u32,
    ) -> Result<()> {
        #[cfg(test)]
        self.hold_owned_parent_apply_for_test(handle.id()).await;
        block.verify_expected_id(handle.id())?;
        if handle.id().shard().is_masterchain() {
            crate::block_proof::check_applied_masterchain(self.as_ref(), handle.id()).await?;
        }
        if handle.is_applied() || pre_apply && handle.has_state() {
            log::trace!(
                "apply_block_worker(pre_apply: {}): block is already applied {}",
                pre_apply,
                handle.id()
            );
            return Ok(());
        }

        if recursion_depth > apply_block::MAX_RECURSION_DEPTH {
            fail!(
                "Apply block {} - too deep recursion ({} >= {})",
                handle.id(),
                recursion_depth,
                apply_block::MAX_RECURSION_DEPTH
            );
        }

        let op_name = if pre_apply { "pre-applying" } else { "applying" };
        let id = block.id();
        log::debug!("Start {op_name} block {id}");

        let mut is_link = false;
        if !handle.has_data() || !handle.has_proof_or_link(&mut is_link) {
            fail!("Block must have proof and data saved before applying");
        }

        apply_block(
            handle,
            block,
            mc_seq_no,
            &(self.clone() as Arc<dyn EngineOperations>),
            pre_apply,
            recursion_depth,
        )
        .await?;

        // The stored state (and its next link) may remain after a refusal, as in
        // the reference; nothing below runs for a refused masterchain block.
        let mut advances_head = false;
        let mut publication = if id.shard().is_masterchain() && !pre_apply {
            #[cfg(test)]
            self.hold_mc_admission_for_test(id).await;
            let publication = self.mc_head_publication.lock().await;
            if handle.is_applied() {
                return Ok(());
            }
            advances_head = self.admit_next_mc_block(block).await?;
            Some(publication)
        } else {
            None
        };

        if !id.shard().is_masterchain() {
            let source = if pre_apply {
                ConfirmedBlockSource::PRE_APPLIED
            } else {
                ConfirmedBlockSource::APPLIED
            };
            self.confirmed_block_events.notify(ConfirmedBlockEvent {
                id: id.clone(),
                data: block.data_arc(),
                source,
            });
        }

        if !pre_apply {
            self.external_messages().push_applied_block(Arc::new(block.clone()));
        }

        let gen_utime = block.gen_utime()?;
        let ago = UnixTime::now() as i32 - gen_utime as i32;
        let mut transactions = 0;
        let mut message;
        if block.id().shard().is_masterchain() {
            if !pre_apply {
                self.shard_blocks()
                    .update_shard_blocks(&self.load_state(block.id()).await?)
                    .await?;

                let first_time_applied = self.set_applied(handle, block.id().seq_no()).await?;

                #[cfg(test)]
                self.hold_mc_publication_for_test(block.id()).await;
                if advances_head {
                    if let Err(e) = self.save_last_applied_mc_block_id(block.id()) {
                        log::error!("Can't save last applied mc block {}: {}", block.id(), e);
                    } else if let Some(publication) = publication.as_deref_mut() {
                        self.record_applied_key_block(publication, block);
                    }
                    #[cfg(test)]
                    self.record_mc_head_for_test(block.id());
                }
                self.last_applied_mc_block_utime.store(gen_utime, Ordering::Relaxed);
                metrics::gauge!("rtos_node_engine_last_mc_block_seqno")
                    .set(block.id().seq_no() as f64);
                metrics::gauge!("rtos_node_engine_timediff_seconds").set(ago as f64);
                metrics::gauge!("rtos_node_engine_last_mc_block_utime").set(gen_utime as f64);

                match self.mc_block_post_apply(block, gen_utime, first_time_applied).await {
                    Err(e) => log::error!("Error after apply block {}: {}", block.id(), e),
                    Ok(t) => transactions = t,
                }
            }

            let op_name = if pre_apply { "Pre-applied" } else { "Applied" };
            message =
                format!("{op_name} master block {id}, {ago}s old, {}bytes", block.data().len());
        } else {
            if !pre_apply {
                let first_time_applied = self.set_applied(handle, mc_seq_no).await?;
                if first_time_applied {
                    transactions = block.calculate_tr_count()?;
                    self.tps_counter.submit_transactions(gen_utime as u64, transactions);
                    metrics::counter!("rtos_node_engine_applied_transactions_total")
                        .increment(transactions as u64);
                }
            }

            let op_name = if pre_apply { "Pre-applied" } else { "Applied" };
            message = format!(
                "{op_name} block {id} ref_mc_block: {mc_seq_no}, {ago}s old, {}bytes",
                block.data().len()
            );
        }
        if transactions > 0 {
            message.push_str(&format!(", {}tr", transactions));
        }
        log::info!("{}", message);
        Ok(())
    }

    async fn mc_block_post_apply(
        &self,
        block: &BlockStuff,
        gen_utime: u32,
        first_time_applied: bool,
    ) -> Result<usize> {
        let mut transactions = 0;
        if first_time_applied {
            transactions = block.calculate_tr_count()?;
            self.tps_counter.submit_transactions(gen_utime as u64, transactions);
            metrics::counter!("rtos_node_engine_applied_transactions_total")
                .increment(transactions as u64);
            if block.is_key_block()? {
                self.update_public_overlays(block.id(), &block.read_config_params()?).await?;
            }
        }

        let (prev_id, prev2_id_opt) = block.construct_prev_id()?;
        if prev2_id_opt.is_some() {
            fail!("UNEXPECTED error: master block refers two previous blocks");
        }
        let id = block.id().clone();
        self.next_block_applying_awaiters.do_or_wait(&prev_id, None, async move { Ok(id) }).await?;

        let mut total = 0;
        let mut removed = 0;
        for guard in &self.split_queues_cache {
            total += 1;
            if self.shard_states_keeper.allow_state_gc(guard.key())? {
                self.split_queues_cache.remove(guard.key());
                removed += 1;
            }
        }
        log::debug!("Split queues cache GC: total {total}, removed {removed}");

        Ok(transactions)
    }

    pub async fn update_public_overlays(
        &self,
        keyblock_id: &BlockIdExt,
        config: &ConfigParams,
    ) -> Result<()> {
        let new_monitor_min_split = config.base_workchain()?.monitor_min_split();
        if new_monitor_min_split > Self::MAX_MONITOR_MIN_SPLIT {
            fail!(
                "CRITICAL! New monitor_min_split is too big ({new_monitor_min_split}), \
                max supported value is {}",
                Self::MAX_MONITOR_MIN_SPLIT
            )
        }
        self.monitor_min_split.store(new_monitor_min_split, Ordering::Relaxed);
        self.overlays_router()?.update_public_overlays(keyblock_id, new_monitor_min_split).await?;
        // Initial key discovery can update public overlays before cold boot
        // has any applied state. Fast-sync transport roots require that state.
        if self.load_last_applied_mc_block_id()?.is_some() {
            self.overlays_router()?.refresh_fast_sync_from_applied_state().await?;
        }
        Ok(())
    }

    #[cfg(feature = "telemetry")]
    fn log_workers_stats(&self) -> Result<()> {
        // Node workers stats:
        //                  seqno      diff    gen utime  diff    root hash                                        file hash
        // mc client        14000000      0    1682084115    1    000000000000000000000000000000000000000000000000 000000000000000000000000000000000000000000000000
        // "{:<17} {:>10} {:>7} {:>10} {:>7} {:<64} {:<64}"

        let now = self.now();
        let mut report = String::default();
        writeln!(
            &mut report,
            "Node workers stats:\n{:<17} {:>10} {:>7} {:>10} {:>7} {:<64} {:<64}",
            "", "seqno", "diff", "gen utime", "diff", "root hash", "file hash"
        )?;
        let mut mc_seqno = None;

        let mut log_worker_stat = |result: Result<Option<Arc<BlockIdExt>>>,
                                   name: &str|
         -> Result<()> {
            write!(report, "{:<17} ", name)?;
            match result {
                Ok(Some(block_id)) => {
                    // seqno
                    write!(report, "{:>10} ", block_id.seq_no())?;
                    // seqno diff
                    if let Some(mc_seqno) = mc_seqno.as_ref() {
                        let diff = *mc_seqno - block_id.seq_no();
                        write!(report, "{:>7} ", diff)?;
                    } else {
                        write!(report, "{:>7} ", "")?;
                        mc_seqno = Some(block_id.seq_no());
                    }
                    // timestamp, timediff
                    match self.load_block_handle(&block_id) {
                        Ok(Some(handle)) => {
                            let utime = handle.gen_utime();
                            write!(report, "{:>10} {:>7} ", utime, now - utime)?
                        }
                        Ok(None) => write!(report, "handle is none     ")?,
                        Err(_) => write!(report, "can't load handle  ")?,
                    };
                    // hashes
                    write!(report, "{:<64x} {:<64x}", block_id.root_hash(), block_id.file_hash())?
                }
                Ok(None) => write!(report, "none")?,
                Err(e) => write!(report, "can't load id: {}", e)?,
            };
            report.push('\n');
            Ok(())
        };

        log_worker_stat(self.load_last_applied_mc_block_id(), "mc client")?;
        log_worker_stat(self.load_shard_client_mc_block_id(), "shard client")?;
        log_worker_stat(self.load_pss_keeper_mc_block_id(), "pss keeper")?;
        log_worker_stat(self.load_archives_gc_mc_block_id(), "archives gc")?;
        log_worker_stat(self.load_last_rotation_block_id(), "last rotation")?;
        log::info!("{}", report);
        Ok(())
    }

    #[cfg(feature = "telemetry")]
    fn create_telemetry() -> (Vec<TelemetryItem>, Arc<EngineTelemetry>) {
        fn create_metric(name: &str) -> Arc<Metric> {
            Metric::without_totals(name, Engine::TIMEOUT_TELEMETRY_SEC)
        }
        fn create_metric_with_total_average(name: &str) -> Arc<Metric> {
            Metric::with_total_average(name, Engine::TIMEOUT_TELEMETRY_SEC)
        }
        fn create_metric_per_sec(name: &str) -> Arc<MetricBuilder> {
            MetricBuilder::with_metric_and_period(
                Metric::with_total_amount(name, Engine::TIMEOUT_TELEMETRY_SEC),
                1_000_000_000, // 1 sec in nanos
            )
        }

        let storage_telemetry = Arc::new(StorageTelemetry {
            file_entries: create_metric("Alloc NODE file entries"),
            handles: create_metric("Alloc NODE block handles"),
            packages: create_metric("Alloc NODE packages"),
            storing_cells: create_metric("Alloc NODE storing cells"),
            storing_cells_bytes: create_metric("Alloc NODE storing cells, bytes"),
            shardstates_queue: create_metric("Alloc NODE shardstates queue"),

            loaded_cells_from_db: create_metric_per_sec("NODE loaded from db cells/sec"),
            load_cell_from_db_time_nanos: create_metric_with_total_average(
                "NODE cell load time from db, nanos",
            ),
            stored_new_cells: create_metric_per_sec("NODE stored new cells & counters/sec"),
            deleted_cells: create_metric_per_sec("NODE deleted cells & counters/sec"),

            loaded_counters: create_metric_per_sec("NODE loaded from db counters/sec"),
            load_counter_time_nanos: create_metric_with_total_average(
                "NODE counter load time from db, nanos",
            ),
            updated_counters: create_metric_per_sec("NODE updated counters/sec"),

            boc_db_element_write_nanos: create_metric_with_total_average(
                "NODE boc db element write, nanos",
            ),
            save_boc_total_micros: create_metric_with_total_average(
                "NODE save boc: total time, micros",
            ),
            save_boc_traverse_micros: create_metric_with_total_average(
                "NODE save boc: traverse time, micros",
            ),
            save_boc_tr_build_micros: create_metric_with_total_average(
                "NODE save boc: trans build time, micros",
            ),
            save_boc_commit_micros: create_metric_with_total_average(
                "NODE save boc: trans commit time, micros",
            ),
            save_boc_cleanup_micros: create_metric_with_total_average(
                "NODE save boc: cells cleanup time, micros",
            ),
            delete_boc_total_micros: create_metric_with_total_average(
                "NODE delete boc: total time, micros",
            ),
            delete_boc_traverse_micros: create_metric_with_total_average(
                "NODE delete boc: traverse time, micros",
            ),
            delete_boc_tr_build_micros: create_metric_with_total_average(
                "NODE delete boc: trans build time, micros",
            ),
            delete_boc_commit_micros: create_metric_with_total_average(
                "NODE delete boc: commit time, micros",
            ),
            cell_cache_hits: create_metric_per_sec("NODE cell cache hits/sec"),
            cell_cache_misses: create_metric_per_sec("NODE cell cache misses/sec"),
            cell_cache_len: create_metric("NODE cell cache len"),
            counter_cache_hits: create_metric_per_sec("NODE counter cache hits/sec"),
            counter_cache_misses: create_metric_per_sec("NODE counter cache misses/sec"),
            counter_cache_len: create_metric("NODE counter cache len"),
            rocksdb_mem_table_mb: create_metric("Alloc NODE RocksDB mem tables, MB"),
            rocksdb_block_cache_mb: create_metric("Alloc NODE RocksDB block cache, MB"),
            rocksdb_table_readers_mb: create_metric("Alloc NODE RocksDB table readers, MB"),
        });
        let engine_telemetry = Arc::new(EngineTelemetry {
            storage: storage_telemetry,
            awaiters: create_metric("Alloc NODE awaiters"),
            catchain_clients: create_metric("Alloc NODE catchains"),
            cells: create_metric("Alloc NODE cells"),
            cells_mb: create_metric("Alloc NODE cells, MB"),
            arena_cells: create_metric("Alloc NODE arena cells"),
            arena_bytes_mb: create_metric("Alloc NODE arena size, MB"),
            jemalloc_allocated_mb: create_metric("Alloc NODE jemalloc allocated, MB"),
            jemalloc_resident_mb: create_metric("Alloc NODE jemalloc resident, MB"),
            jemalloc_mapped_mb: create_metric("Alloc NODE jemalloc mapped, MB"),
            jemalloc_retained_mb: create_metric("Alloc NODE jemalloc retained, MB"),
            shard_states: create_metric("Alloc NODE shard states"),
            top_blocks: create_metric("Alloc NODE top blocks"),
            validator_adnl_keys: create_metric("Alloc NODE validator ADNL keys"),
            validator_peers: create_metric("Alloc NODE validator peers"),
            validator_sets: create_metric("Alloc NODE validator sets"),
            account_state_cache_mb: create_metric("Alloc NODE account state cache, MB"),
            storage_dicts_cache_cells: create_metric("Alloc NODE storage dicts cache cells"),
        });
        let metrics = vec![
            TelemetryItem::Metric(engine_telemetry.storage.file_entries.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.handles.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.packages.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.storing_cells.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.storing_cells_bytes.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.shardstates_queue.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.loaded_cells_from_db.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.load_cell_from_db_time_nanos.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.stored_new_cells.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.deleted_cells.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.loaded_counters.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.load_counter_time_nanos.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.updated_counters.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.boc_db_element_write_nanos.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.save_boc_total_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.save_boc_traverse_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.save_boc_tr_build_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.save_boc_commit_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.save_boc_cleanup_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.delete_boc_total_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.delete_boc_traverse_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.delete_boc_tr_build_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.delete_boc_commit_micros.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.rocksdb_mem_table_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.rocksdb_block_cache_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.rocksdb_table_readers_mb.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.cell_cache_hits.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.cell_cache_misses.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.cell_cache_len.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.counter_cache_hits.clone()),
            TelemetryItem::MetricBuilder(engine_telemetry.storage.counter_cache_misses.clone()),
            TelemetryItem::Metric(engine_telemetry.storage.counter_cache_len.clone()),
            TelemetryItem::Metric(engine_telemetry.awaiters.clone()),
            TelemetryItem::Metric(engine_telemetry.catchain_clients.clone()),
            TelemetryItem::Metric(engine_telemetry.cells.clone()),
            TelemetryItem::Metric(engine_telemetry.cells_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.arena_cells.clone()),
            TelemetryItem::Metric(engine_telemetry.arena_bytes_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.jemalloc_allocated_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.jemalloc_resident_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.jemalloc_mapped_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.jemalloc_retained_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.shard_states.clone()),
            TelemetryItem::Metric(engine_telemetry.top_blocks.clone()),
            TelemetryItem::Metric(engine_telemetry.validator_adnl_keys.clone()),
            TelemetryItem::Metric(engine_telemetry.validator_peers.clone()),
            TelemetryItem::Metric(engine_telemetry.validator_sets.clone()),
            TelemetryItem::Metric(engine_telemetry.account_state_cache_mb.clone()),
            TelemetryItem::Metric(engine_telemetry.storage_dicts_cache_cells.clone()),
        ];
        (metrics, engine_telemetry)
    }

    pub async fn process_new_shard_block(
        self: Arc<Self>,
        broadcast: NewShardBlockBroadcast,
    ) -> Result<BlockIdExt> {
        let id = broadcast.block.block;
        let cc_seqno = broadcast.block.cc_seqno as u32;
        let data = broadcast.block.data;

        // check only
        let result = self
            .shard_blocks
            .process_shard_block_raw(&id, cc_seqno, data, false, true, self.deref())
            .await?;
        let ShardBlockProcessingResult::MightBeAdded(tbd) = result else {
            log::trace!("Skipped new shard block broadcast {} because it is already known", id);
            return Ok(id);
        };

        let (mc_seqno, _created_by) = tbd.top_block_mc_seqno_and_creator()?;
        let shard_client_mc_block_id = self
            .load_shard_client_mc_block_id()?
            .ok_or_else(|| error!("INTERNAL ERROR: No shard client MC block set after boot"))?;
        if shard_client_mc_block_id.seq_no() + SHARD_BROADCAST_WINDOW < mc_seqno {
            log::debug!(
                "Skipped new shard block broadcast {} because it refers to master block {}, but shard client is on {}",
                id, mc_seqno, shard_client_mc_block_id.seq_no()
            );
            return Ok(id);
        }

        self.ingress_tasks.clone().spawn("top shard state/apply", {
            let id = id.clone();
            async move {
                // just passively waiting for 1s...
                if let Err(e) = self.clone().wait_state(&id, Some(1_000), false).await {
                    log::error!(
                        "Error in wait_state after top-block-broadcast false {}: {}",
                        id,
                        e
                    );
                    // ...and then allow to download needed blocks forced
                    if let Err(e) = self.clone().wait_state(&id, Some(10_000), true).await {
                        log::error!(
                            "Error in wait_state after top-block-broadcast true {}: {}",
                            id,
                            e
                        );
                        return;
                    }
                }

                // if we are validator and in sync, add tsbd to list for collator
                if self.is_validator() && matches!(self.check_sync().await, Ok(true)) {
                    if let Err(e) = self
                        .shard_blocks
                        .process_shard_block(&id, cc_seqno, || Ok(tbd.clone()), false, self.deref())
                        .await
                    {
                        log::error!("Error in process_shard_block after wait_state {}: {}", id, e);
                    }
                }
            }
        })?;

        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_download_context<'a, T>(
        &'a self,
        downloader: Arc<dyn Downloader<Item = T>>,
        id: &'a BlockIdExt,
        limit: Option<u32>,
        log_error_limit: u32,
        name: &'a str,
        timeout: Option<(u64, u64, u64)>,
    ) -> Result<DownloadContext<'a, T>> {
        let ret = DownloadContext {
            client: self.overlay_client(id.shard()).await?,
            engine: self,
            downloader,
            id,
            limit,
            log_error_limit,
            name,
            timeout,
        };
        Ok(ret)
    }

    pub async fn download_next_block_worker(
        &self,
        prev_id: &BlockIdExt,
        limit: Option<u32>,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        if !prev_id.is_masterchain() {
            fail!("download_next_block is allowed only for masterchain")
        }
        self.create_download_context(
            Arc::new(NextBlockDownloader),
            prev_id,
            limit,
            30,
            "download_next_block_worker",
            Some((25, 11, 500)),
        )
        .await?
        .download()
        .await
    }

    pub async fn download_block_worker(
        &self,
        id: &BlockIdExt,
        limit: Option<u32>,
        timeout: Option<(u64, u64, u64)>,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        self.create_download_context(
            Arc::new(BlockDownloader),
            id,
            limit,
            0,
            "download_block_worker",
            timeout,
        )
        .await?
        .download()
        .await
    }

    pub async fn download_block_proof_worker(
        &self,
        id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
        limit: Option<u32>,
    ) -> Result<BlockProofStuff> {
        if id.seq_no() == 0 {
            fail!("cannot download block proof for zero state")
        }
        self.create_download_context(
            Arc::new(BlockProofDownloader { is_link, key_block }),
            id,
            limit,
            0,
            "download_block_proof_worker",
            None,
        )
        .await?
        .download()
        .await
    }

    pub async fn download_zerostate_worker(
        &self,
        id: &BlockIdExt,
        limit: Option<u32>,
    ) -> Result<(Arc<ShardStateStuff>, Vec<u8>)> {
        self.create_download_context(
            Arc::new(ZeroStateDownloader),
            id,
            limit,
            0,
            "download_zerostate_worker",
            Some((10, 12, 3000)),
        )
        .await?
        .download()
        .await
    }

    pub(crate) async fn check_sync(&self) -> Result<bool> {
        Ok(self.classify_sync(false)?.is_synced())
    }

    pub(crate) fn startup_prestart_synced(&self) -> Result<bool> {
        Ok(self.startup_sync_reason()?.is_synced())
    }

    pub(crate) fn startup_sync_reason(&self) -> Result<startup_sync::SyncReason> {
        self.classify_sync(self.startup_catchup_ended.load(Ordering::Acquire))
    }

    fn classify_sync(&self, catchup_ended: bool) -> Result<startup_sync::SyncReason> {
        let last_applied_mc_id = if let Some(id) = self.load_last_applied_mc_block_id()? {
            id
        } else {
            fail!("INTERNAL ERROR: No last applied MC block set after boot");
        };
        let shard_client_mc_id = if let Some(id) = self.load_shard_client_mc_block_id()? {
            id
        } else {
            fail!("INTERNAL ERROR: No shard client MC block set after boot");
        };
        self.classify_sync_at(&last_applied_mc_id, &shard_client_mc_id, catchup_ended)
    }

    pub(crate) fn classify_sync_at(
        &self,
        last_applied_mc_id: &BlockIdExt,
        shard_client_mc_id: &BlockIdExt,
        catchup_ended: bool,
    ) -> Result<startup_sync::SyncReason> {
        let applied_time = || -> Result<(u32, u32)> {
            let handle = self.load_block_handle(last_applied_mc_id)?.ok_or_else(|| {
                error!("Cannot load handle for last masterchain block {}", last_applied_mc_id)
            })?;
            Ok((handle.gen_utime(), self.now()))
        };
        let known_key = || self.last_known_keyblock_seqno.load(Ordering::Relaxed);
        let member = || self.is_validator();
        let masterchain = last_applied_mc_id.seq_no();
        let shard_client = shard_client_mc_id.seq_no();
        if catchup_ended {
            startup_sync::classify_after_catchup(
                masterchain,
                shard_client,
                applied_time,
                known_key,
                member,
            )
        } else {
            startup_sync::classify(masterchain, shard_client, applied_time, known_key, member)
        }
    }

    pub fn load_pss_keeper_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        self.db().load_full_node_state(PSS_KEEPER_MC_BLOCK)
    }

    pub fn save_pss_keeper_mc_block_id(&self, id: &BlockIdExt) -> Result<()> {
        self.db().save_full_node_state(PSS_KEEPER_MC_BLOCK, id)
    }

    pub fn load_archives_gc_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        self.db().load_full_node_state(ARCHIVES_GC_BLOCK)
    }

    pub fn save_archives_gc_mc_block_id(&self, id: &BlockIdExt) -> Result<()> {
        self.db().save_full_node_state(ARCHIVES_GC_BLOCK, id)
    }

    pub fn start_archives_gc(
        engine: Arc<Engine>,
        archives_gc_block: BlockIdExt,
    ) -> Result<tokio::task::JoinHandle<()>> {
        log::info!("start_archives_gc");
        engine.clone().register_service_task(
            "archive GC",
            Engine::MASK_SERVICE_ARCHIVES_GC,
            Box::new(move || {
                tokio::spawn(async move {
                    if let Err(e) = Self::archives_gc_worker(&engine, archives_gc_block).await {
                        engine.report_service_failure(
                            Engine::MASK_SERVICE_ARCHIVES_GC,
                            format!("archives GC: {e}"),
                        );
                    }
                })
            }),
        )
    }

    pub async fn archives_gc_worker(
        engine: &Arc<Engine>,
        archives_gc_block: BlockIdExt,
    ) -> Result<()> {
        fn check_unapplied_block_id(
            mut id: BlockIdExt,
            engine: &Arc<Engine>,
        ) -> Result<Option<BlockIdExt>> {
            loop {
                let handle = engine
                    .load_block_handle(&id)?
                    .ok_or_else(|| error!("No handle for block {} in DB", id))?;
                if handle.is_archived() {
                    return Ok(Some(id));
                }
                if engine.load_block_prev2(&id).is_ok() {
                    // Skip drop unapplied block right after merge
                    return Ok(None);
                }
                id = engine.load_block_prev1(&id)?
            }
        }

        if !archives_gc_block.shard().is_masterchain() {
            fail!("'archives_gc_block' must belong master chain");
        }
        let mut handle = engine.load_block_handle(&archives_gc_block)?.ok_or_else(|| {
            error!("Cannot load handle for archives_gc_block {}", archives_gc_block)
        })?;
        let mut last_clean_unapplied_time = std::time::Instant::now();
        'm: loop {
            let mc_state = engine.load_state(handle.id()).await?;
            if engine.check_stop() {
                break 'm;
            }
            if handle.is_key_block()? {
                let mc_state = engine.load_state(handle.id()).await?;
                if let Err(e) = Self::check_gc_for_archives(engine, &handle, &mc_state).await {
                    log::error!("Archives GC: {}", e);
                }
            }
            // clean unapplied blocks every 15 seconds
            if last_clean_unapplied_time.elapsed().as_secs() > 15 {
                let mut ids = Vec::new();
                for id in mc_state.top_blocks_all()? {
                    match check_unapplied_block_id(id, engine) {
                        Ok(Some(id)) => ids.push(id),
                        Err(e) => log::warn!("unapplied files gc: {}", e),
                        _ => (),
                    }
                }
                engine.db().clean_unapplied_files(&ids).await;
                last_clean_unapplied_time = std::time::Instant::now();
            }
            handle = loop {
                match engine.wait_next_applied_mc_block(&handle, Some(500)).await {
                    Ok(r) => break r.0,
                    Err(_) => {
                        if engine.check_stop() {
                            break 'm;
                        }
                    }
                }
            };
            engine.save_archives_gc_mc_block_id(handle.id())?;
        }
        Ok(())
    }

    async fn check_gc_for_archives(
        engine: &Arc<Engine>,
        last_keyblock: &Arc<BlockHandle>,
        mc_state: &ShardStateStuff,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("check_gc_for_archives {}", last_keyblock.id()), 100);
        let mut gc_max_date = UnixTime::now();
        match &engine.archives_life_time_hours {
            None => return Ok(()),
            Some(life_time) => match gc_max_date.checked_sub(*life_time as u64 * 3600) {
                Some(date) => {
                    log::info!("archive gc: checked date {}.", date);
                    gc_max_date = date
                }
                None => {
                    log::info!(
                        "archive gc: life_time in config is bad, actual checked date: {}",
                        &gc_max_date
                    );
                }
            },
        }

        let mut visited_pss_blocks = 0;
        let mut keyblock = last_keyblock.clone();
        let prev_blocks = &mc_state.shard_state_extra()?.prev_blocks;
        let _walk_tc =
            time_checker!(|| format!("check_gc_for_archives walk {}", last_keyblock.id()), 50);
        loop {
            match prev_blocks.get_prev_key_block(keyblock.id().seq_no() - 1)? {
                None => return Ok(()),
                Some(prev_keyblock) => {
                    let prev_keyblock = BlockIdExt::from_ext_blk(prev_keyblock);
                    let _lh_tc = time_checker!(
                        || format!("check_gc_for_archives load_handle {prev_keyblock}"),
                        30
                    );
                    let prev_keyblock =
                        engine.load_block_handle(&prev_keyblock)?.ok_or_else(|| {
                            error!(
                                "Cannot load handle for PSS keeper prev key block {}",
                                prev_keyblock
                            )
                        })?;
                    drop(_lh_tc);
                    if engine.is_persistent_state(
                        keyblock.gen_utime(),
                        prev_keyblock.gen_utime(),
                        boot::PSS_PERIOD_BITS,
                    ) {
                        visited_pss_blocks += 1;

                        // Due to boot process specific (pss period and key_block_utime_step combinations)
                        // we shouldn't delete last 4 pss blocks
                        // ....................pss_block....pss_block....pss_block....pss_block...
                        // visited_pss_blocks:         4            3            2            1
                        //                    ↑ we may delete blocks starting at least here (before 4th pss)

                        let pss_block = engine
                            .load_pss_keeper_mc_block_id()?
                            .ok_or_else(|| error!("Cannot load pss keeper mc block id"))?;
                        if keyblock.id().seq_no() < pss_block.seq_no() && visited_pss_blocks >= 4 {
                            let gen_time = keyblock.gen_utime() as u64;
                            let gc_max_date = gc_max_date;
                            if gen_time < gc_max_date {
                                log::info!(
                                    "gc for archives: found block (gen time: {}, seq_no: {}), gc max date: {}",
                                    &gen_time, keyblock.id().seq_no(), &gc_max_date
                                );
                                log::info!("start gc for archives..");
                                engine.db.archive_gc(keyblock.id()).await?;
                                log::info!("finish gc for archives.");
                                return Ok(());
                            }
                        }
                    }
                    if prev_keyblock.id().seq_no() == 0 {
                        return Ok(());
                    }
                    keyblock = prev_keyblock;
                }
            }
        }
    }

    fn check_finish_sync(self: Arc<Self>) -> Result<tokio::task::AbortHandle> {
        let tasks = self.background_tasks.clone();
        tasks.spawn_cancelable("sync status sampler", async move {
            const SLEEP_TIME: u64 = 30;
            loop {
                if let Ok(true) = self.check_sync().await {
                    self.set_sync_status(Engine::SYNC_STATUS_FINISH_SYNC);
                    return;
                }
                tokio::time::sleep(Duration::from_secs(SLEEP_TIME)).await;
            }
        })
    }

    /// `-T/--truncate-db N`, as the reference applies it at startup: block N
    /// stays the top masterchain block. A request above the latest applied
    /// block does nothing; at the latest applied block nothing is deleted but
    /// the successor links of the top and of its shard tops are cleared;
    /// below it every newer block goes and the cursors move back to N. A GC
    /// floor above N refuses the request before anything changes.
    pub async fn truncate_database_to_top(&self, mc_seq_no: u32) -> Result<()> {
        log::warn!("Requested truncate to {mc_seq_no}");
        let mut head = self
            .load_last_applied_mc_block_id()?
            .ok_or_else(|| error!("Cannot truncate: no masterchain block was applied"))?
            .deref()
            .clone();
        // The latest applied block, walking forward as the reference does.
        loop {
            let Some(handle) = self.load_block_handle(&head)? else {
                fail!("Cannot truncate: no handle for {head}");
            };
            if !handle.has_next1() {
                break;
            }
            let Ok(next) = self.load_block_next1(&head) else {
                break;
            };
            match self.load_block_handle(&next)? {
                Some(next_handle) if next_handle.is_applied() && next_handle.has_saved_state() => {
                    head = next
                }
                _ => break,
            }
        }
        log::info!("latest applied block = {head}");
        if mc_seq_no > head.seq_no() {
            return Ok(());
        }
        // The reference asserts the GC block lies at or below N; refused
        // here before any write.
        self.db().check_truncation_above_cleanup_floor(mc_seq_no)?;
        if self.load_last_applied_mc_block_id()?.as_deref() != Some(&head) {
            self.save_last_applied_mc_block_id(&head)?;
        }
        if mc_seq_no < head.seq_no() {
            let next_seq_no = mc_seq_no
                .checked_add(1)
                .ok_or_else(|| error!("Truncation seqno {mc_seq_no} overflows"))?;
            self.truncate_database(next_seq_no).await
        } else {
            log::warn!("Clearing 'next' for mc seqno {head}");
            self.db().clear_successor_links(&head).await
        }
    }

    pub async fn truncate_database(&self, mc_seq_no: u32) -> Result<()> {
        log::warn!("Truncate database at master block seqno {}", mc_seq_no);
        let mc_state = self.load_last_applied_mc_state().await?;
        let block_id = mc_state.find_block_id(mc_seq_no)?;
        let prev_block_id = self.load_block_prev1(&block_id)?;
        log::warn!(
            "Truncate database: {} and newer will be deleted. New last mc will be {}",
            block_id,
            prev_block_id
        );
        // Before any work that can write: no floor is adopted while
        // truncating, and none may lie above the new head; the database
        // checks its durable floor as well.
        // An explicit administrative rollback starts a new served-state epoch.
        // Stop selection while truncating and release our cached read lease;
        // Existing in-flight readers retain their own GC leases.
        let mut served = self.served_masterchain.state.lock().await;
        served.take();
        let _truncation = self.shard_states_keeper().begin_truncation(prev_block_id.seq_no())?;
        // check if previous state is present
        #[cfg(test)]
        TRUNCATION_LOADED_PREVIOUS_STATE.store(true, std::sync::atomic::Ordering::SeqCst);
        self.load_state(&prev_block_id)
            .await
            .map_err(|err| error!("no previous block state present for {}", err))?;

        // The cursors move to the new top first and durably: N stays, so they
        // are valid whatever an interrupted truncation leaves above it, and a
        // restart with the same request finishes the deletion.
        self.save_last_applied_mc_block_id(&prev_block_id)?;

        if let Some(block_id) = self.load_pss_keeper_mc_block_id()? {
            if block_id.seq_no > prev_block_id.seq_no {
                self.save_pss_keeper_mc_block_id(&prev_block_id)?;
            }
        }
        if let Some(block_id) = self.load_shard_client_mc_block_id()? {
            if block_id.seq_no > prev_block_id.seq_no {
                self.save_shard_client_mc_block_id(&prev_block_id)?;
            }
        }
        if let Some(block_id) = self.load_last_rotation_block_id()? {
            if block_id.seq_no > prev_block_id.seq_no {
                self.save_last_rotation_block_id(&prev_block_id)?;
            }
        }
        if let Some(block_id) = self.load_archives_gc_mc_block_id()? {
            if block_id.seq_no > prev_block_id.seq_no {
                self.save_archives_gc_mc_block_id(&prev_block_id)?;
            }
        }
        self.db().sync_node_state().await?;
        #[cfg(test)]
        if TRUNCATION_CRASH_BEFORE_DELETE.swap(false, std::sync::atomic::Ordering::SeqCst) {
            fail!("injected crash after the truncation cursors were made durable");
        }
        self.db().truncate_database(&block_id).await?;
        #[cfg(test)]
        TRUNCATION_HELD_AFTER_HEAD_REWRITES.store(
            self.shard_states_keeper().truncation_active(),
            std::sync::atomic::Ordering::SeqCst,
        );
        log::warn!("Database successfully truncated, new last mc block is {}", prev_block_id);
        Ok(())
    }

    pub fn get_account_storage_dict(&self, dict_hash: &UInt256) -> Option<Cell> {
        self.storage_dicts_cache.lock().1.get(dict_hash).map(|d| d.dict.clone())
    }

    pub fn add_account_storage_dict(&self, dict: Cell, size: u64) {
        if size < Self::MIN_CACHED_STORAGE_DICT_CELLS {
            return;
        }
        let mut cache = self.storage_dicts_cache.lock();
        if cache.1.push(dict.repr_hash().clone(), StorageDictInfo { dict, size }).is_none() {
            cache.0 += size;
        }
        while cache.0 > Self::STORAGE_DICTS_CACHE_SIZE {
            if let Some((_, dict)) = cache.1.pop_lru() {
                cache.0 -= dict.size;
            } else {
                break;
            }
        }
    }
}

/// Whether the truncation guard was still held after the last head-key
/// rewrite of the most recent truncation (tests only).
/// Whether the most recent truncation reached the previous-state load
/// (tests only).
#[cfg(test)]
pub(crate) static TRUNCATION_LOADED_PREVIOUS_STATE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) static TRUNCATION_HELD_AFTER_HEAD_REWRITES: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Ends the next truncation as a crash would, after its cursors are durable
/// and before any block is deleted (tests only).
#[cfg(test)]
pub(crate) static TRUNCATION_CRASH_BEFORE_DELETE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The reference startup checks of its GC block, and its first value. After
/// a cold boot the floor starts at the boot block; at a warm start without a
/// persisted floor, at the init block. Either way the floor's state must be
/// present, and the floor must not lie above the masterchain head the node
/// restarts from. A failure stops the node; nothing is replaced.
fn establish_gc_floor(engine: &Arc<Engine>, head: &BlockIdExt, cold: bool) -> Result<()> {
    let floor = engine.shard_states_keeper().establish_startup_floor(
        engine.init_mc_block_id(),
        head,
        cold,
    )?;
    log::info!("gc_block_id = {floor}");
    Ok(())
}

// Older archive imports kept zero states in the cell archive without the
// original BOC. A supplied static directory can complete that missing file
// publication. Old WC zero files may also have expired with their marker set.
// Missing files can be filled; corrupt existing files are never replaced here.
async fn load_boot_zerostate(
    engine: &Arc<Engine>,
    path: &str,
    handle: &Arc<BlockHandle>,
) -> Result<Arc<ShardStateStuff>> {
    let id = handle.id();
    if handle.has_persistent_state() {
        match engine.load_state(id).await {
            Ok(state) => {
                state.verify_zerostate(id)?;
                return Ok(state);
            }
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) => {}
            Err(error) => return Err(error),
        }
    }
    {
        let file = format!("{}/{:x}.boc", path, id.file_hash());
        let bytes = tokio::fs::read(&file)
            .await
            .map_err(|error| error!("Cannot read static zero state {file}: {error}"))?;
        ShardStateStuff::deserialize_zerostate(
            id.clone(),
            &bytes,
            #[cfg(feature = "telemetry")]
            engine.engine_telemetry(),
            engine.engine_allocated(),
        )?;
        engine.db().store_shard_state_persistent_raw(handle, &bytes, None).await?;
    }
    let state = engine.load_state(id).await?;
    state.verify_zerostate(id)?;
    Ok(state)
}

pub(crate) async fn load_zero_state(engine: &Arc<Engine>, path: &str) -> Result<bool> {
    let zero_id = engine.zerostate_id();
    log::trace!("loading mc static zero state {} from path {}", zero_id, path);

    if let Some(handle) = engine.load_block_handle(zero_id)? {
        if handle.is_applied() {
            let state = load_boot_zerostate(engine, path, &handle).await?;
            for (wc_id, wc_info) in state.workchains()? {
                let id = BlockIdExt {
                    shard_id: ShardIdent::with_tagged_prefix(wc_id, SHARD_FULL)?,
                    seq_no: 0,
                    root_hash: wc_info.zerostate_root_hash,
                    file_hash: wc_info.zerostate_file_hash,
                };
                if let Some(handle) = engine.load_block_handle(&id)? {
                    if handle.is_applied() {
                        load_boot_zerostate(engine, path, &handle).await?;
                    }
                }
            }
            log::trace!("zero state already applied");
            return Ok(false);
        }
    }

    let (mc_zero_state, mc_zs_bytes) = {
        let path = format!("{}/{:x}.boc", path, zero_id.file_hash());
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|err| error!("Cannot read mc zerostate {}: {}", path, err))?;
        (
            ShardStateStuff::deserialize_zerostate(
                zero_id.clone(),
                &bytes,
                #[cfg(feature = "telemetry")]
                engine.engine_telemetry(),
                engine.engine_allocated(),
            )?,
            bytes,
        )
    };

    let workchains = mc_zero_state.workchains()?;
    for (wc_id, wc_info) in workchains {
        let id = BlockIdExt {
            shard_id: ShardIdent::with_tagged_prefix(wc_id, SHARD_FULL)?,
            seq_no: 0,
            root_hash: wc_info.zerostate_root_hash,
            file_hash: wc_info.zerostate_file_hash,
        };
        if let Some(handle) = engine.load_block_handle(&id)? {
            if handle.is_applied() {
                load_boot_zerostate(engine, path, &handle).await?;
                continue;
            }
        }
        log::trace!("loading wc static zero state {}", id);
        let path = format!("{}/{:x}.boc", path, id.file_hash());
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|err| error!("Cannot read zerostate {}: {}", path, err))?;
        let zs = ShardStateStuff::deserialize_zerostate(
            id.clone(),
            &bytes,
            #[cfg(feature = "telemetry")]
            engine.engine_telemetry(),
            engine.engine_allocated(),
        )?;
        let (_zs, handle) = engine.store_zerostate(zs, &bytes).await?;
        engine.set_applied(&handle, id.seq_no()).await?;
    }

    let (_mc_zero_state, handle) = engine.store_zerostate(mc_zero_state, &mc_zs_bytes).await?;
    engine.set_applied(&handle, zero_id.seq_no()).await?;

    log::trace!("All static zero states had been load");
    Ok(true)
}

struct BootInfo {
    startup_admission: Option<startup_sync::catchup::Admission>,
    archives_gc_block: BlockIdExt,
    last_applied_mc_block: BlockIdExt,
    shard_client_mc_block: BlockIdExt,
    ss_keeper_mc_block: BlockIdExt,
}

async fn boot(
    engine: &Arc<Engine>,
    zerostate_path: Option<&str>,
    hardfork_path: impl AsRef<Path>,
    pss_downloading_threads: usize,
    catchup_enabled: bool,
) -> Result<BootInfo> {
    log::info!("Booting...");
    engine.set_sync_status(Engine::SYNC_STATUS_START_BOOT);

    if let Some(zerostate_path) = zerostate_path {
        load_zero_state(engine, zerostate_path).await?;
    }

    let (last_applied_mc_block, cold, startup_admission) = match engine
        .load_last_applied_mc_block_id()?
    {
        Some(id) => {
            let (id, admission) =
                    crate::boot::warm_boot_with_startup_entry(
                        engine.clone(), id, hardfork_path, catchup_enabled,
                    ).await.map_err(
                        |e| error!("Warm boot failed: {e}. Preserve the database and inspect recovery proofs and the configured trust anchor"),
                    )?;
            // The state the node restarts from is admitted before any service,
            // overlay or keeper uses it; a refusal stops the node.
            crate::boot::admit_restored_state(engine.as_ref(), &id).await?;
            (id, false, admission)
        }
        None => {
            // A floor persisted by an earlier cold bootstrap that never
            // published its checkpoint must not let GC delete the states
            // this bootstrap imports. The floor is re-established below.
            engine.shard_states_keeper().suspend_floor_for_cold_bootstrap().await?;
            engine.acquire_stop(Engine::MASK_SERVICE_BOOT);
            let result = boot::cold_boot(engine.clone(), pss_downloading_threads).await;
            engine.release_stop(Engine::MASK_SERVICE_BOOT);
            let handle = result?;
            let id = handle.id().clone();
            if !handle.is_applied() {
                fail!("Cannot publish unapplied cold bootstrap checkpoint {id}");
            }
            boot::admit_initial_state(engine.load_state(&id).await?.as_ref())?;
            // Split-state imports can enqueue the final shard root in cached
            // mode. Drain state writes first, including saved-flag callbacks.
            engine.db().sync_publication_state().await?;
            engine.db().sync_node_state().await?;
            (id, true, None)
        }
    };
    establish_gc_floor(engine, &last_applied_mc_block, cold)?;

    let (shard_client_mc_block, ss_keeper_mc_block, archives_gc_block) = if cold {
        let checkpoint = &last_applied_mc_block;
        engine.observe_served_shard_progress(checkpoint).await?;
        engine.db().commit_cold_bootstrap_checkpoint(checkpoint)?;
        engine.update_masterchain_head_metrics(checkpoint);
        engine.update_shard_client_head_metrics(checkpoint);
        engine.recheck_lite_queries_after_archive_stall();
        (checkpoint.clone(), checkpoint.clone(), checkpoint.clone())
    } else {
        let shard = engine
            .load_shard_client_mc_block_id()?
            .ok_or_else(|| error!("INTERNAL ERROR: No shard client MC block in warm boot"))?;
        engine.observe_served_shard_progress(&shard).await?;
        let keeper = engine.db().load_full_node_state(PSS_KEEPER_MC_BLOCK)?.ok_or_else(|| {
            error!("INTERNAL ERROR: No shard states keeper MC block in warm boot")
        })?;
        let archives = match engine.db().load_full_node_state(ARCHIVES_GC_BLOCK) {
            Ok(Some(id)) => id.as_ref().clone(),
            _ => {
                // Older databases may not have initialized archive GC.
                engine.save_archives_gc_mc_block_id(&last_applied_mc_block)?;
                log::info!("Archives GC MC block reset to last applied MC block");
                last_applied_mc_block.clone()
            }
        };
        (shard.as_ref().clone(), keeper.as_ref().clone(), archives)
    };

    let state = engine.load_last_applied_mc_state().await?;
    let key_block = state.last_keyblock_id()?;
    {
        let mut publication = engine.mc_head_publication.lock().await;
        *publication = Some(key_block.clone());
        engine.write_known_key_frontier(Some(key_block.clone()))?;
    }
    engine.update_public_overlays(&key_block, state.config_params()?).await?;

    engine.set_sync_status(Engine::SYNC_STATUS_FINISH_BOOT);
    log::info!("Boot complete.");
    log::info!("last_applied_mc_block: {}", last_applied_mc_block);
    log::info!("shard_client_mc_block: {}", shard_client_mc_block);
    log::info!("ss_keeper_mc_block: {}", ss_keeper_mc_block);
    log::info!("archives_gc_block: {}", archives_gc_block);
    // engine.db().db().create_checkpoint("/node/after_boot")?; // For debug

    let ret = BootInfo {
        startup_admission,
        archives_gc_block,
        last_applied_mc_block,
        shard_client_mc_block,
        ss_keeper_mc_block,
    };
    Ok(ret)
}

#[derive(Default)]
pub struct EngineFlags {
    pub initial_sync_disabled: bool,
    pub force_check_db: bool,
    pub truncate_db: Option<u32>,
}

pub async fn run(
    node_config: TonNodeConfig,
    zerostate_path: Option<&str>,
    validator_runtime: tokio::runtime::Handle,
    liteserver_runtime: tokio::runtime::Handle,
    flags: EngineFlags,
    stopper: Arc<Stopper>,
    metrics: Option<(std::net::SocketAddr, metrics_exporter_prometheus::PrometheusHandle)>,
) -> Result<(Arc<Engine>, tokio::task::JoinHandle<()>)> {
    log::info!("Engine::run");

    let control_server_config = node_config.control_server()?;
    let lite_server_config = node_config.lite_server()?;
    let json_rpc_server_config = node_config.json_rpc_server()?;
    let vm_config = ValidatorManagerConfig::read_configs(
        node_config.unsafe_catchain_patches_files(),
        node_config.validation_countdown_mode(),
        node_config.is_accelerated_consensus_disabled(),
    );
    let configs_dir = node_config.build_config_path("");
    let sync_by_archives = node_config.sync_by_archives();
    let custom_overlays_config = node_config.custom_overlays_config().to_vec();
    let pss_downloading_threads = node_config.pss_downloading_threads();

    // Create engine
    let truncate_db = flags.truncate_db;
    let archive_prefetch = node_config.archive_prefetch()?;
    let engine = Engine::new(node_config, flags, stopper.clone()).await?;
    // Mirror native demand-only fallback when the private session cannot start.
    let archive_prefetch = if engine.archive_workspace().is_some() { archive_prefetch } else { 0 };
    let mut startup_guard = EngineShutdownGuard(Some(engine.clone()));
    let engine_ret = engine.clone();
    let zerostate_path = zerostate_path.map(str::to_owned);
    let result = crate::types::service_tasks::spawn_owned(
        engine_ret.as_ref(),
        "Engine startup",
        async move {
            if let Some(mc_seq_no) = truncate_db {
                engine.truncate_database_to_top(mc_seq_no).await?;
            }
            #[cfg(feature = "telemetry")]
            telemetry_logger(engine.clone())?;
            #[cfg(all(target_os = "linux", feature = "telemetry"))]
            proc_status_logger(engine.clone())?;

            // Each constructor is owned before its first poll. A cancelled startup
            // can neither abandon a live server nor race late registration with stop.
            if let Some(config) = control_server_config {
                let owner = engine.clone();
                engine
                    .start_owned_server("control", async move {
                        let server = ControlServer::with_params(
                            config,
                            DataSource::Engine(owner.clone()),
                            owner.network().config_handler(),
                            owner.network().config_handler(),
                            Some(owner.network()),
                        )
                        .await?;
                        Ok(Box::new(server) as Box<dyn Stoppable>)
                    })
                    .await?;
            }
            if let Some(config) = lite_server_config {
                let owner = engine.clone();
                engine
                    .start_owned_server("lite", async move {
                        let server =
                            LiteServer::with_params(config, liteserver_runtime, owner).await?;
                        Ok(Box::new(server) as Box<dyn Stoppable>)
                    })
                    .await?;
            }
            if let Some(config) = json_rpc_server_config {
                let owner = engine.clone();
                engine
                    .start_owned_server("JSON RPC", async move {
                        let server = RpcServer::start(config, owner).await?;
                        Ok(Box::new(server) as Box<dyn Stoppable>)
                    })
                    .await?;
            }
            if let Some((address, handle)) = metrics {
                let owner = engine.clone();
                engine
                    .start_owned_server("metrics", async move {
                        Ok(Box::new(start_metrics_server(owner, address, handle).await)
                            as Box<dyn Stoppable>)
                    })
                    .await?;
            }

            // Overlays
            let overlays_router =
                engine.initialize_full_node_overlays(DhtSearchPolicy::default()).await?;
            overlays_router.update_custom_overlays(Some(&custom_overlays_config)).await?;

            // Boot
            let mut boot_info = boot(
                &engine,
                zerostate_path.as_deref(),
                configs_dir,
                pss_downloading_threads,
                sync_by_archives,
            )
            .await?;

            engine.initialize_queue_manager().await?;

            Engine::start_archives_gc(engine.clone(), boot_info.archives_gc_block)?;

            engine
                .shard_states_keeper
                .clone()
                .start(
                    engine.clone(),
                    boot_info.last_applied_mc_block.clone(),
                    boot_info.shard_client_mc_block.clone(),
                    boot_info.ss_keeper_mc_block,
                )
                .await?;

            // Durable admission precedes validator callbacks. Network replay is
            // enabled only after fast-sync initialization below.
            engine.ensure_publication_worker().await?;
            crate::validator::recover_retained_finality(engine.clone()).await?;
            // Current authenticated groups must claim their original namespaces
            // before historical read-only replay considers those same stores.
            // Retained source authentication and durable takeover above remain
            // prerequisites; no recovery worker receives signing authority.
            let gate = engine.finality_recovery_registry().defer_recovery_admission()?;
            let catchup_exit = if sync_by_archives {
                startup_sync::catchup::run(&engine, archive_prefetch, boot_info.startup_admission)
                    .await?
            } else {
                None
            };
            let follows_blocks = if let Some(exit) = catchup_exit {
                engine.startup_catchup_ended.store(true, Ordering::Release);
                boot_info.last_applied_mc_block = engine
                    .load_last_applied_mc_block_id()?
                    .ok_or_else(|| error!("Missing masterchain cursor after startup catch-up"))?
                    .as_ref()
                    .clone();
                boot_info.shard_client_mc_block = engine
                    .load_shard_client_mc_block_id()?
                    .ok_or_else(|| error!("Missing shard-client cursor after startup catch-up"))?
                    .as_ref()
                    .clone();
                log::warn!(
                    "startup catch-up ended: {exit:?}; masterchain {}, shard client {}",
                    boot_info.last_applied_mc_block,
                    boot_info.shard_client_mc_block.seq_no(),
                );
                startup_sync::catchup::follows_blocks_after_exit(&engine).await?
            } else {
                false
            };
            start_validator_manager_with_startup_gate(
                Arc::clone(&engine) as Arc<dyn EngineOperations>,
                validator_runtime,
                vm_config,
                gate,
            )?;
            engine.ensure_retired_session_recovery().await?;

            // Sync by archives
            if sync_by_archives && !follows_blocks && !engine.startup_prestart_synced()? {
                engine.set_sync_status(Engine::SYNC_STATUS_SYNC_ARCHIVES);
                struct Checker<'a>(&'a Engine);
                #[async_trait::async_trait]
                impl crate::sync::StopSyncChecker for Checker<'_> {
                    async fn check(&self, _engine: &Arc<dyn EngineOperations>) -> bool {
                        self.0.startup_prestart_synced().unwrap_or(false)
                    }
                }
                let stall = crate::sync::start_legacy_archive_sync(
                    Arc::clone(&engine) as Arc<dyn EngineOperations>,
                    &Checker(engine.as_ref()),
                    archive_prefetch,
                )
                .await?;
                boot_info.last_applied_mc_block = engine
                    .load_last_applied_mc_block_id()?
                    .ok_or_else(|| error!("INTERNAL ERROR: No last applied MC block after sync"))?
                    .deref()
                    .clone();
                boot_info.shard_client_mc_block = engine
                    .load_shard_client_mc_block_id()?
                    .ok_or_else(|| error!("INTERNAL ERROR: No shard client MC block after sync"))?
                    .deref()
                    .clone();
                if let Some(stall) = stall {
                    engine.record_startup_archive_stall(
                        stall,
                        &boot_info.last_applied_mc_block,
                        &boot_info.shard_client_mc_block,
                    );
                }
            }

            // top shard blocks
            resend_top_shard_blocks_worker(engine.clone())?;

            overlays_router.special_update_fastsync_overlays().await?;
            engine.enable_publication_worker().await?;

            // Archive startup can advance the cursor over an already-applied
            // block without going through the ordinary publication worker.
            if let Err(error) = engine.refresh_known_key_frontier().await {
                log::warn!("Cannot refresh the known key after archive startup: {error:#}");
            }

            // blocks download clients
            let join_shards = start_shards_client(engine.clone(), boot_info.shard_client_mc_block)?;
            let join_master =
                start_masterchain_client(engine.clone(), boot_info.last_applied_mc_block)?;
            // SYNC_BLOCKS also releases the validator manager's startup readiness gate.
            engine.set_sync_status(Engine::SYNC_STATUS_SYNC_BLOCKS);
            overlays_router.enable_native_key_peek();
            Engine::check_finish_sync(Arc::clone(&engine))?;
            Ok((join_shards, join_master))
        },
    )?
    .await
    .map_err(|error| error!("Engine startup join: {error}"))?;

    let result = match result {
        Err(e) => {
            // Always wait for engine stop
            match engine_ret.wait_stop().await {
                Ok(()) => Err(e),
                Err(cleanup) => {
                    Err(error!("Engine startup failed: {e}; cleanup failed: {cleanup}"))
                }
            }
        }
        Ok((join_shards, join_master)) => {
            let stopper = engine_ret.stopper.clone();
            let join_engine = tokio::spawn(async move {
                let observe = |name: &'static str, task: tokio::task::JoinHandle<()>| {
                    let stopper = stopper.clone();
                    async move {
                        if let Err(error) = task.await {
                            // A failed client may have descendants outside this
                            // join. Record the failure without certifying drain.
                            stopper
                                .report_service_failure(0, format!("{name} join failed: {error}"));
                        }
                    }
                };
                tokio::join!(
                    observe("masterchain client", join_master),
                    observe("shardchain client", join_shards)
                );
            });
            Ok((engine_ret, join_engine))
        }
    };
    startup_guard.0.take();
    result
}

#[cfg(target_os = "linux")]
fn proc_status_logger(engine: Arc<Engine>) -> Result<tokio::task::AbortHandle> {
    engine.background_tasks.spawn_cancelable("process status sampler", async move {
        let parse_kb = |line: &str| -> u64 {
            line.split_whitespace().nth(1).and_then(|n| n.parse().ok()).unwrap_or(0)
        };
        loop {
            tokio::time::sleep(Duration::from_secs(Engine::TIMEOUT_TELEMETRY_SEC)).await;
            let Ok(content) = std::fs::read_to_string("/proc/self/status") else { continue };
            let mut vm_rss = 0u64;
            let mut anon = 0u64;
            let mut file = 0u64;
            let mut vm_size = 0u64;
            for line in content.lines() {
                if line.starts_with("VmRSS:") {
                    vm_rss = parse_kb(line);
                } else if line.starts_with("RssAnon:") {
                    anon = parse_kb(line);
                } else if line.starts_with("RssFile:") {
                    file = parse_kb(line);
                } else if line.starts_with("VmSize:") {
                    vm_size = parse_kb(line);
                }
            }
            log::info!(
                "proc: VmRSS={} MB RssAnon={} MB RssFile={} MB VmSize={} MB",
                vm_rss / 1024,
                anon / 1024,
                file / 1024,
                vm_size / 1024,
            );
        }
    })
}

#[cfg(feature = "telemetry")]
fn telemetry_logger(engine: Arc<Engine>) -> Result<tokio::task::AbortHandle> {
    let tasks = engine.background_tasks.clone();
    tasks.spawn_cancelable("telemetry sampler", async move {
        #[cfg(all(feature = "jemalloc", not(target_os = "windows")))]
        {
            let dirty: isize =
                unsafe { tikv_jemalloc_ctl::raw::read(b"opt.dirty_decay_ms\0") }.unwrap_or(-1);
            let muzzy: isize =
                unsafe { tikv_jemalloc_ctl::raw::read(b"opt.muzzy_decay_ms\0") }.unwrap_or(-1);
            let bg: bool = unsafe { tikv_jemalloc_ctl::raw::read(b"opt.background_thread\0") }
                .unwrap_or(false);
            log::info!(
                "jemalloc opts: dirty_decay_ms={dirty} muzzy_decay_ms={muzzy} background_thread={bg}"
            );
        }
        let mut elapsed = 0;
        let millis = 500;
        loop {
            tokio::time::sleep(Duration::from_millis(millis)).await;

            // update metrics

            engine
                .engine_telemetry
                .storage
                .file_entries
                .update(engine.engine_allocated.storage.file_entries.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .storage
                .handles
                .update(engine.engine_allocated.storage.handles.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .storage
                .packages
                .update(engine.engine_allocated.storage.packages.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .awaiters
                .update(engine.engine_allocated.awaiters.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .catchain_clients
                .update(engine.engine_allocated.catchain_clients.load(Ordering::Relaxed));
            engine.engine_telemetry.cells.update(Cell::cell_count());
            engine.engine_telemetry.cells_mb.update(Cell::cell_bytes() / (1024 * 1024));
            engine.engine_telemetry.arena_cells.update(Cell::arena_cell_count());
            engine
                .engine_telemetry
                .arena_bytes_mb
                .update(Cell::arena_bytes_total() / (1024 * 1024));
            #[cfg(all(feature = "jemalloc", not(target_os = "windows")))]
            {
                // jemalloc stats are snapshot-based; advance epoch before reading.
                let _ = tikv_jemalloc_ctl::epoch::advance();
                let mb = |b: usize| (b / (1024 * 1024)) as u64;
                if let Ok(v) = tikv_jemalloc_ctl::stats::allocated::read() {
                    engine.engine_telemetry.jemalloc_allocated_mb.update(mb(v));
                }
                if let Ok(v) = tikv_jemalloc_ctl::stats::resident::read() {
                    engine.engine_telemetry.jemalloc_resident_mb.update(mb(v));
                }
                if let Ok(v) = tikv_jemalloc_ctl::stats::mapped::read() {
                    engine.engine_telemetry.jemalloc_mapped_mb.update(mb(v));
                }
                if let Ok(v) = tikv_jemalloc_ctl::stats::retained::read() {
                    engine.engine_telemetry.jemalloc_retained_mb.update(mb(v));
                }
            }
            engine
                .engine_telemetry
                .shard_states
                .update(engine.engine_allocated.shard_states.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .top_blocks
                .update(engine.engine_allocated.top_blocks.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .validator_adnl_keys
                .update(engine.engine_allocated.validator_adnl_keys.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .validator_peers
                .update(engine.engine_allocated.validator_peers.load(Ordering::Relaxed));
            engine
                .engine_telemetry
                .validator_sets
                .update(engine.engine_allocated.validator_sets.load(Ordering::Relaxed));
            engine.engine_telemetry.account_state_cache_mb.update(
                engine.engine_allocated.account_state_cache_bytes.load(Ordering::Relaxed)
                    / (1024 * 1024),
            );
            engine
                .engine_telemetry
                .storage_dicts_cache_cells
                .update(engine.storage_dicts_cache.lock().0);

            // check timeout

            elapsed += millis;
            if elapsed < Engine::TIMEOUT_TELEMETRY_SEC * 1000 {
                continue;
            } else {
                elapsed = 0
            }

            // print telemetry

            {
                let usage = engine.db().rocksdb_memory_usage();
                engine
                    .engine_telemetry
                    .storage
                    .rocksdb_mem_table_mb
                    .update(usage.mem_tables / (1024 * 1024));
                engine
                    .engine_telemetry
                    .storage
                    .rocksdb_block_cache_mb
                    .update(usage.block_cache / (1024 * 1024));
                engine
                    .engine_telemetry
                    .storage
                    .rocksdb_table_readers_mb
                    .update(usage.table_readers / (1024 * 1024));
            }

            let period = crate::full_node::telemetry::TPS_PERIOD_1;
            let tps_1 = engine.tps_counter.calc_tps(period).unwrap_or_else(|e| {
                log::error!("Can't calc tps for {}sec period: {}", period, e);
                0
            });
            let period = crate::full_node::telemetry::TPS_PERIOD_2;
            let tps_2 = engine.tps_counter.calc_tps(period).unwrap_or_else(|e| {
                log::error!("Can't calc tps for {}sec period: {}", period, e);
                0
            });
            log::debug!(
                target: "telemetry",
                "Full node's telemetry:\n{}",
                engine.full_node_telemetry().report(tps_1, tps_2)
            );
            log::debug!(
                target: "telemetry",
                "Collator's telemetry:\n{}",
                engine.collator_telemetry().report()
            );
            log::debug!(
                target: "telemetry",
                "Validator's telemetry:\n{}",
                engine.validator_telemetry().report()
            );
            log::debug!(
                target: "telemetry",
                "Full node service's telemetry:\n{}",
                engine.full_node_service_telemetry().report(Engine::TIMEOUT_TELEMETRY_SEC)
            );
            log::debug!(
                target: "telemetry",
                "Full node client's telemetry:\n{}",
                engine.network.telemetry().report(Engine::TIMEOUT_TELEMETRY_SEC)
            );
            log::debug!(
                target: "telemetry",
                "Full node neighbours's telemetry:",
            );
            if let Ok(or) = engine.overlays_router() {
                or.log_stat();
            }
            if let Err(e) = engine.log_workers_stats() {
                log::warn!("Can't log workers stats: {}", e);
            }
            {
                let st = &engine.engine_telemetry.storage;
                log::info!(
                    target: "telemetry",
                    "Cell cache hit_rate: {}%, Counter cache hit_rate: {}%",
                    st.cell_cache_hit_rate(), st.counter_cache_hit_rate()
                );
            }
            engine.telemetry_printer.try_print();
        }
    })
}

pub fn init_prometheus_recorder(
    config: &crate::config::MetricsConfig,
) -> metrics_exporter_prometheus::PrometheusHandle {
    use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};

    let mut builder = PrometheusBuilder::new();

    for (suffix, buckets) in &config.histogram_buckets {
        builder = builder
            .set_buckets_for_metric(Matcher::Suffix(suffix.clone()), buckets)
            .expect("bucket values are not empty");
    }

    for (key, value) in &config.global_labels {
        builder = builder.add_global_label(key, value);
    }

    let handle = builder.install_recorder().expect("Could not create PrometheusRecorder");

    // -- build info
    metrics::describe_gauge!(
        "rtos_node_build_info",
        "Build metadata (version, commit, branch, rust version, arch, os). Always 1."
    );
    let build_labels = [
        ("version", std::option_env!("CARGO_PKG_VERSION").unwrap_or("unknown")),
        ("commit", std::option_env!("BUILD_GIT_COMMIT").unwrap_or("unknown")),
        ("branch", std::option_env!("BUILD_GIT_BRANCH").unwrap_or("unknown")),
        ("build_time", std::option_env!("BUILD_TIME").unwrap_or("unknown")),
        ("rustversion", std::option_env!("BUILD_RUST_VERSION").unwrap_or("unknown")),
        ("arch", std::env::consts::ARCH),
        ("os", std::env::consts::OS),
    ];
    metrics::gauge!("rtos_node_build_info", &build_labels).set(1.0);

    // -- engine
    metrics::describe_gauge!(
        "rtos_node_engine_sync_status",
        "Sync state (0=not_set, 1=boot, 2=load_states, 3=finish_boot, \
        4=sync_archives, 5=sync_blocks, 6=synced, 7=checking_db, 8=db_broken)"
    );
    metrics::describe_gauge!(
        "rtos_node_engine_timediff_seconds",
        "Seconds between now and last applied masterchain block"
    );
    metrics::describe_gauge!(
        "rtos_node_engine_last_mc_block_utime",
        "Unix timestamp of last applied masterchain block"
    );
    metrics::describe_gauge!(
        "rtos_node_engine_last_mc_block_seqno",
        "Seqno of last applied masterchain block"
    );
    metrics::describe_gauge!(
        "rtos_node_engine_shards_mc_seqno",
        "MC block seqno last processed by shard client"
    );
    metrics::describe_gauge!(
        "rtos_node_engine_shards_timediff_seconds",
        "Seconds between now and MC block last processed by shard client"
    );
    metrics::describe_gauge!(
        "rtos_node_engine_will_validate",
        "1 if node intends to validate, 0 otherwise"
    );
    // -- validator
    metrics::describe_gauge!(
        "rtos_node_validator_status",
        "Validation state (0=Disabled, 1=Waiting, 2=Active)"
    );
    metrics::describe_gauge!(
        "rtos_node_validator_in_current_set",
        "1 if node is in current validator set (p34)"
    );
    metrics::describe_gauge!(
        "rtos_node_validator_in_next_set",
        "1 if node is in next validator set (p36)"
    );
    metrics::describe_gauge!(
        "rtos_node_validator_active",
        "Number of validation queries currently running"
    );
    metrics::describe_counter!(
        "rtos_node_validator_successes_total",
        "Successful block validations"
    );
    metrics::describe_counter!("rtos_node_validator_failures_total", "Failed block validations");
    metrics::describe_counter!(
        "rtos_node_validator_ref_block_failures_total",
        "Failed ref shard block validations"
    );
    metrics::describe_histogram!(
        "rtos_node_validator_gas_rate_ratio",
        "Gas rate ratio from validation"
    );
    // check_refs metrics are behind #[cfg(feature = "xp25")] in validate_query.rs

    // -- collator
    metrics::describe_gauge!(
        "rtos_node_collator_active",
        "Number of collation queries currently running"
    );
    metrics::describe_counter!("rtos_node_collator_successes_total", "Successful block collations");
    metrics::describe_counter!("rtos_node_collator_failures_total", "Failed block collations");
    metrics::describe_histogram!("rtos_node_collator_duration_seconds", "Block collation duration");
    metrics::describe_histogram!(
        "rtos_node_collator_process_ext_messages_seconds",
        "Time to process inbound external messages"
    );
    metrics::describe_histogram!(
        "rtos_node_collator_process_new_messages_seconds",
        "Time to process new messages"
    );
    metrics::describe_histogram!("rtos_node_collator_gas_used", "Gas used per collated block");
    metrics::describe_histogram!(
        "rtos_node_collator_gas_rate_ratio",
        "Gas rate ratio from collation"
    );
    metrics::describe_counter!(
        "rtos_node_collator_dequeued_messages_total",
        "Messages dequeued during collation"
    );
    metrics::describe_counter!(
        "rtos_node_collator_enqueued_messages_total",
        "Messages enqueued during collation"
    );
    metrics::describe_counter!(
        "rtos_node_collator_inbound_messages_total",
        "Inbound messages processed during collation"
    );
    metrics::describe_counter!(
        "rtos_node_collator_outbound_messages_total",
        "Outbound messages produced during collation"
    );
    metrics::describe_counter!(
        "rtos_node_collator_transit_messages_total",
        "Transit messages during collation"
    );
    metrics::describe_counter!(
        "rtos_node_collator_executed_transactions_total",
        "Transactions executed during collation"
    );

    // -- outqueue
    metrics::describe_gauge!(
        "rtos_node_outqueue_clean_partial",
        "1 if last outqueue clean was partial"
    );
    metrics::describe_gauge!(
        "rtos_node_outqueue_clean_duration_seconds",
        "Duration of last outqueue clean"
    );
    metrics::describe_gauge!(
        "rtos_node_outqueue_clean_processed",
        "Messages processed in last outqueue clean"
    );
    metrics::describe_gauge!(
        "rtos_node_outqueue_clean_deleted",
        "Messages deleted in last outqueue clean"
    );

    // -- ext_messages
    metrics::describe_gauge!(
        "rtos_node_ext_messages_queue_size",
        "Current external messages queue size"
    );
    metrics::describe_counter!(
        "rtos_node_ext_messages_expired_total",
        "Expired external messages removed"
    );

    // -- network
    metrics::describe_histogram!(
        "rtos_node_network_adnl_roundtrip_seconds",
        "ADNL query roundtrip time"
    );
    metrics::describe_histogram!(
        "rtos_node_network_catchain_overlay_query_seconds",
        "Catchain overlay query time"
    );
    metrics::describe_histogram!(
        "rtos_node_network_catchain_send_seconds",
        "Catchain send message time"
    );
    metrics::describe_histogram!(
        "rtos_node_network_catchain_client_query_seconds",
        "Catchain client query time"
    );
    metrics::describe_histogram!(
        "rtos_node_network_consensus_overlay_query_seconds",
        "Consensus overlay query time"
    );
    metrics::describe_counter!(
        "rtos_node_network_neighbour_failures_total",
        "Failed queries to neighbours"
    );
    metrics::describe_gauge!(
        "rtos_node_network_neighbour_unreliability",
        "Neighbour unreliability score"
    );

    // -- db
    metrics::describe_gauge!(
        "rtos_node_db_shardstate_queue_size",
        "Shard state processing queue size"
    );
    metrics::describe_histogram!("rtos_node_db_shardstate_gc_seconds", "Shard state GC duration");
    metrics::describe_histogram!(
        "rtos_node_db_persistent_state_write_seconds",
        "Persistent state write duration"
    );
    metrics::describe_histogram!(
        "rtos_node_db_restore_merkle_update_seconds",
        "Merkle update duration during chain restore"
    );
    metrics::describe_histogram!(
        "rtos_node_db_calc_merkle_update_seconds",
        "Merkle update calculation duration"
    );

    // -- block
    metrics::describe_histogram!(
        "rtos_node_block_accounts_parsing_seconds",
        "Block accounts parsing duration"
    );
    metrics::describe_histogram!(
        "rtos_node_block_parsed_accounts",
        "Number of accounts parsed per block"
    );
    metrics::describe_histogram!("rtos_node_block_size_bytes", "Block size in bytes");

    // -- simplex (republished from per-session MetricsHandle by
    //    `simplex::prometheus_publisher`; see MONITORING-PROM-1).
    //
    // All series carry the `shard` label by default; sessions configured with
    // `PrometheusLabels::ShardAndSessionId` also carry `session_id` (first
    // 8 hex chars of the simplex session id, matching the `sid8` prefix used
    // in log dumps and consensus_session_dump.py reports).
    //
    // Counters (monotonically non-decreasing).
    metrics::describe_counter!(
        "rtos_node_simplex_votes_in_total",
        "Total simplex votes received (notarize+finalize+skip)"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_votes_in_notarize",
        "Simplex notarize votes received"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_votes_in_finalize",
        "Simplex finalize votes received"
    );
    metrics::describe_counter!("rtos_node_simplex_votes_in_skip", "Simplex skip votes received");
    metrics::describe_counter!(
        "rtos_node_simplex_votes_out_total",
        "Total simplex votes sent (notarize+finalize+skip)"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_votes_out_notarize",
        "Simplex notarize votes sent"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_votes_out_finalize",
        "Simplex finalize votes sent"
    );
    metrics::describe_counter!("rtos_node_simplex_votes_out_skip", "Simplex skip votes sent");
    metrics::describe_counter!(
        "rtos_node_simplex_certs_in",
        "Simplex certificates received from the network (skip+notarize+finalize aggregate)"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_certs_relayed",
        "Simplex certificates relayed to peers (skip+notarize+finalize aggregate)"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_collation_starts",
        "Number of simplex collation invocations started"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_collates_total",
        "Total simplex collations (success+failure)"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_collates_success",
        "Successful simplex collations"
    );
    metrics::describe_counter!("rtos_node_simplex_collates_failure", "Failed simplex collations");
    metrics::describe_counter!(
        "rtos_node_simplex_self_collates_total",
        "Total self-collation attempts (success+failure+ignore)"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_self_collates_success",
        "Self-collation attempts accepted via finalized callback emission"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_self_collates_failure",
        "Self-collation attempts that failed before finalized callback emission"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_validates_total",
        "Total simplex validations (success+failure)"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_validates_success",
        "Successful simplex validations"
    );
    metrics::describe_counter!("rtos_node_simplex_validates_failure", "Failed simplex validations");
    metrics::describe_counter!(
        "rtos_node_simplex_candidate_received_broadcast",
        "Simplex block candidates received via broadcast"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_candidate_received_query",
        "Simplex block candidates received via requestCandidate query"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_candidate_requests",
        "Simplex outgoing requestCandidate queries"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_health_warnings",
        "Total SIMPLEX_HEALTH anomaly warnings emitted"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_standstill_triggers",
        "Number of standstill triggers fired"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_errors",
        "Total simplex errors recorded by SessionProcessor"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_misbehavior",
        "Total simplex misbehavior events detected"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_receiver_in_bytes",
        "Total bytes received by the simplex receiver overlay"
    );
    metrics::describe_counter!(
        "rtos_node_simplex_receiver_out_bytes",
        "Total bytes sent by the simplex receiver overlay"
    );

    // Gauges (latest active value).
    metrics::describe_gauge!(
        "rtos_node_simplex_active_weight",
        "Current active validator weight in the session"
    );
    metrics::describe_gauge!(
        "rtos_node_simplex_total_weight",
        "Total validator weight in the session"
    );
    metrics::describe_gauge!(
        "rtos_node_simplex_last_finalized_slot",
        "Last finalized slot index in the session"
    );
    metrics::describe_gauge!(
        "rtos_node_simplex_first_non_finalized_slot",
        "First non-finalized slot index in the session"
    );
    metrics::describe_gauge!(
        "rtos_node_simplex_first_non_progressed_slot",
        "First non-progressed slot index (C++ pool.cpp `now_` parity)"
    );
    metrics::describe_gauge!(
        "rtos_node_simplex_main_loop_load",
        "Fraction of simplex main loop iterations that detected overload"
    );
    metrics::describe_gauge!(
        "rtos_node_simplex_active_nodes_percent",
        "Percentage of validator weight currently active in the session"
    );

    handle
}

pub struct MetricsServer {
    shutdown: tokio::sync::oneshot::Sender<()>,
    join: tokio::task::JoinHandle<()>,
}

#[async_trait::async_trait]
impl Stoppable for MetricsServer {
    fn name(&self) -> &'static str {
        "metrics"
    }
    async fn shutdown(self: Box<Self>) {
        self.shutdown.send(()).ok();
        self.join.await.ok();
    }
}

pub async fn start_metrics_server(
    engine: Arc<Engine>,
    address: std::net::SocketAddr,
    handle: metrics_exporter_prometheus::PrometheusHandle,
) -> MetricsServer {
    use warp::{Filter, Reply};

    let metrics_handle = handle.clone();
    let metrics_route = warp::path("metrics")
        .and(warp::get())
        .map(move || {
            metrics_handle.run_upkeep();
            warp::reply::with_header(
                metrics_handle.render(),
                "content-type",
                "text/plain; version=0.0.4; charset=utf-8",
            )
            .into_response()
        })
        .boxed();

    let probe_response = move || {
        let sync_status = engine.get_sync_status();
        let mc_seqno = engine.get_last_applied_mc_seqno();
        let validation_status = engine.validation_status() as u8;
        warp::reply::json(&serde_json::json!({
            "status": "ok",
            "sync_status": sync_status,
            "last_mc_block_seqno": mc_seqno,
            "validation_status": validation_status,
        }))
        .into_response()
    };

    let healthz_route = warp::path("healthz").and(warp::get()).map(probe_response.clone()).boxed();

    let readyz_route = warp::path("readyz").and(warp::get()).map(probe_response).boxed();

    let routes = metrics_route.or(healthz_route).unify().or(readyz_route).unify().boxed();

    let listener =
        tokio::net::TcpListener::bind(address).await.expect("Failed to bind metrics server");
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        warp::serve(routes)
            .incoming(listener)
            .graceful(async move {
                rx.await.ok();
            })
            .run()
            .await;
    });

    MetricsServer { shutdown: tx, join }
}

#[cfg(test)]
#[path = "tests/test_parent_apply.rs"]
pub(crate) mod parent_apply_tests;

#[cfg(test)]
#[path = "tests/test_auth_admission.rs"]
pub(crate) mod auth_admission_tests;

#[cfg(test)]
#[path = "tests/test_stopper.rs"]
mod stopper_tests;

#[cfg(test)]
#[path = "tests/test_engine_owned_drain.rs"]
mod owned_drain_tests;

#[cfg(test)]
#[path = "tests/engine_download_tests.rs"]
mod download_policy_tests;
