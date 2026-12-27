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
#[cfg(feature = "telemetry")]
use crate::engine_traits::EngineTelemetry;
use crate::{
    block::BlockStuff,
    block_proof::BlockProofStuff,
    engine_traits::EngineAlloc,
    error::NodeError,
    internal_db::restore::check_db,
    shard_state::ShardStateStuff,
    types::top_block_descr::{TopBlockDescrId, TopBlockDescrStuff},
};
use rtos_block::{
    error, fail, time_checker, AccountIdPrefixFull, BigBocWriter, Block, BlockIdExt, BocFlags,
    BocWriter, Cell, CellsFactory, CellsStorage, ChunkedBocWriter, Result, ShardIdent, UInt256,
    INVALID_WORKCHAIN_ID, MAX_SAFE_DEPTH,
};
use std::{
    cmp::min,
    collections::{HashMap, HashSet},
    io::{Read, Seek, Write},
    ops::Deref,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
        Arc,
    },
    time::{Duration, UNIX_EPOCH},
};
#[cfg(feature = "telemetry")]
use storage::StorageTelemetry;
use storage::{
    archive_shardstate_db::ArchiveShardStateDb,
    archives::{
        archive_manager::ArchiveManager,
        db_provider::{ArchiveDbProvider, EpochDbProvider, SingleDbProvider},
        epoch::{ArchivalModeConfig, EpochRouter},
        package_entry_id::PackageEntryId,
    },
    block_handle_db::{
        self, BlockHandle, BlockHandleDb, BlockHandleStorage, NodeStateDb, BLOCK_HANDLE_DB_NAME,
        VALIDATOR_STATE_DB_NAME,
    },
    block_info_db::{
        BlockInfoDb, NEXT1_BLOCK_DB_NAME, NEXT2_BLOCK_DB_NAME, PREV1_BLOCK_DB_NAME,
        PREV2_BLOCK_DB_NAME,
    },
    db::{
        filedb::FileDb,
        node::{open_node_db_for_bootstrap, CELLSCOUNTERS_CF_NAME, CELLS_CF_NAME},
        rocksdb::{AccessType, RocksDb, CATCHAINS_DB_NAME},
    },
    dynamic_boc_rc_db::AsyncCellsStorageAdapter,
    shard_top_blocks_db::{ShardTopBlocksDb, SHARD_TOP_BLOCKS_DB_NAME},
    shardstate_db_async::{AllowStateGcResolver, CellsDbConfig, Job, ShardStateDb},
    traits::Serializable,
    types::{BlockMeta, PersistentStatePartId, PersistentStatePartKey},
    StorageAlloc,
};

/// Full node state keys
pub const INITIAL_MC_BLOCK: &str = "InitMcBlockId";
pub const LAST_APPLIED_MC_BLOCK: &str = "LastMcBlockId";

/// Staging files of persistent state imports, relative to the DB directory.
const PSS_SPOOL_DIR: &str = "pss-spool";

fn remove_stale_persistent_state_spools(db_directory: &str) -> Result<()> {
    match std::fs::remove_dir_all(Path::new(db_directory).join(PSS_SPOOL_DIR)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}
pub const PSS_KEEPER_MC_BLOCK: &str = "PssKeeperBlockId";
pub const SHARD_CLIENT_MC_BLOCK: &str = "ShardsClientMcBlockId";
pub const ARCHIVES_GC_BLOCK: &str = "ArchivesGcMcBlockId";
pub const LAST_UNNEEDED_KEY_BLOCK: &str = storage::db::rocksdb::LAST_UNNEEDED_KEY_BLOCK;

pub const DB_VERSION: &str = "DbVersion";

pub const DB_VERSION_7: u32 = 7; // with block indexes
pub const DB_VERSION_8: u32 = 8; // with merge operator in counters CF
pub const CURRENT_DB_VERSION: u32 = DB_VERSION_8;

pub const SHARDSTATE_DB_NAME: &str = "shardstate_db";
pub(crate) const SHARD_STATE_PERSISTENT_DB_NAME: &str = "shard_state_persistent_db";
pub const ARCHIVE_STATES_DB_NAME: &str = "archive_states";
pub const ARCHIVE_CELLS_CF_NAME: &str = "archive_cells_db";
pub const ARCHIVE_SHARDSTATE_CF_NAME: &str = "archive_shardstate_db";

/// Validator state keys
pub(crate) const LAST_ROTATION_MC_BLOCK: &str = "LastRotationBlockId";
pub(crate) const DESTROYED_VALIDATOR_SESSIONS: &str = "DestroyedValidatorSessions";

#[derive(Clone, Debug)]
pub enum DataStatus {
    Created, // Just created
    Fetched, // Read from DB as is
    Updated, // Read from DB or created and then updated with new data
}

#[derive(Clone, Debug)]
pub struct BlockResult {
    handle: Arc<BlockHandle>,
    status: DataStatus,
}

impl BlockResult {
    /// Constructor
    pub fn with_status(handle: Arc<BlockHandle>, status: DataStatus) -> Self {
        Self { handle, status }
    }

    /// Any result
    pub fn to_any(&self) -> Arc<BlockHandle> {
        self.handle.clone()
    }

    /// Assert creation
    pub fn _to_created(self) -> Option<Arc<BlockHandle>> {
        match self.status {
            DataStatus::Created => Some(self.handle),
            _ => None,
        }
    }

    /// Assert non-creation
    pub fn to_non_created(&self) -> Option<Arc<BlockHandle>> {
        match self.status {
            DataStatus::Created => None,
            _ => Some(self.handle.clone()),
        }
    }

    /// Assert non-update
    pub fn to_non_updated(&self) -> Option<Arc<BlockHandle>> {
        match self.status {
            DataStatus::Updated => None,
            _ => Some(self.handle.clone()),
        }
    }

    /// Assert update
    pub fn to_updated(&self) -> Option<Arc<BlockHandle>> {
        match self.status {
            DataStatus::Updated => Some(self.handle.clone()),
            _ => None,
        }
    }

    /// Check update
    pub fn _is_updated(&self) -> bool {
        matches!(self.status, DataStatus::Updated)
    }
}

pub mod restore;
pub mod state_gc_resolver;
mod update;

struct SsCallback {
    pub handle: Arc<BlockHandle>,
    pub block_handle_storage: Arc<BlockHandleStorage>,
    pub inner: Option<Arc<dyn storage::shardstate_db_async::Callback>>,
}

impl SsCallback {
    pub fn new(
        handle: Arc<BlockHandle>,
        block_handle_storage: Arc<BlockHandleStorage>,
        inner: Option<Arc<dyn storage::shardstate_db_async::Callback>>,
    ) -> Self {
        Self { handle, block_handle_storage, inner }
    }
}

#[async_trait::async_trait]
impl storage::shardstate_db_async::Callback for SsCallback {
    async fn invoke(&self, job: storage::shardstate_db_async::Job) {
        self.handle.set_state_saved();
        let Some(inner) = &self.inner else {
            if let Err(e) = self.block_handle_storage.save_handle(&self.handle, None) {
                log::error!("SsCallback: failed to save block handle: {e}");
            }
            return;
        };
        // The inner callback tells its caller the state is saved, so the saved
        // flag (and the state written before it) must be durable first.
        match self.block_handle_storage.save_handle_durable(&self.handle).await {
            Ok(()) => inner.invoke(job).await,
            Err(e) => {
                inner.fail(format!("Saved state flag of {} is not durable: {e}", self.handle.id()))
            }
        }
    }
}

#[derive(serde::Deserialize, Default)]
pub struct InternalDbConfig {
    pub db_directory: String,
    pub cells_gc_interval_sec: u32,
    pub cells_db_config: CellsDbConfig,
    pub archival_mode: Option<ArchivalModeConfig>,
}

pub enum StateDb {
    Dynamic(Arc<ShardStateDb>),
    Archive(Arc<ArchiveShardStateDb>),
}

impl StateDb {
    pub fn get(&self, id: &BlockIdExt) -> Result<Cell> {
        match self {
            StateDb::Dynamic(db) => db.get(id),
            StateDb::Archive(db) => db.get(id),
        }
    }

    pub fn get_cell(&self, id: &UInt256) -> Result<Cell> {
        match self {
            StateDb::Dynamic(db) => db.get_cell(id),
            StateDb::Archive(db) => db.get_cell(id),
        }
    }

    pub fn cells_factory(&self) -> Result<Arc<dyn CellsFactory>> {
        match self {
            StateDb::Dynamic(db) => db.cells_factory(),
            StateDb::Archive(db) => Ok(db.cells_factory()),
        }
    }

    pub fn create_hashed_cell_storage(
        &self,
        root: Option<&Cell>,
        max_inmemory_cells: usize,
    ) -> Result<Arc<dyn CellsStorage + Send + Sync>> {
        match self {
            StateDb::Dynamic(db) => {
                Ok(Arc::new(db.create_hashed_cell_storage(root, max_inmemory_cells)?))
            }
            StateDb::Archive(db) => {
                Ok(Arc::new(db.create_hashed_cell_storage(root, max_inmemory_cells)?))
            }
        }
    }
}

impl Clone for StateDb {
    fn clone(&self) -> Self {
        match self {
            StateDb::Dynamic(db) => StateDb::Dynamic(db.clone()),
            StateDb::Archive(db) => StateDb::Archive(db.clone()),
        }
    }
}

/// An acknowledged storage operation has uncertain durability. Publication must
/// stop and reopen instead of treating this as a transient network failure.
#[derive(Debug)]
pub(crate) struct PublicationDurabilityFailure(anyhow::Error);
impl std::fmt::Display for PublicationDurabilityFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Publication storage durability failed: {}", self.0)
    }
}
impl std::error::Error for PublicationDurabilityFailure {}
fn publication_durability_failure(error: anyhow::Error) -> anyhow::Error {
    PublicationDurabilityFailure(error).into()
}

/// Test observation at the real outbox storage boundary, not a syscall fault.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboxSyncBoundary {
    BeforeWrite,
    AfterSuccessfulSync,
}
/// Observes one outbox write batch: its puts and its deletes.
#[cfg(test)]
type OutboxSyncObserver =
    dyn Fn(OutboxSyncBoundary, &[(String, Vec<u8>)], &[String]) -> Result<()> + Send + Sync;

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArchiveQueueDrainEvent {
    WaitPending,
    StateStopBoundary(usize),
}

pub struct InternalDb {
    #[cfg(test)]
    recovery_node_db: Arc<RocksDb>,
    catchain_db: Arc<RocksDb>,
    block_handle_storage: Arc<BlockHandleStorage>,
    propagation_outbox_writer: Arc<AtomicBool>,
    #[cfg(test)]
    outbox_sync_observer: std::sync::Mutex<Option<Arc<OutboxSyncObserver>>>,
    #[cfg(test)]
    publication_sync_observer: std::sync::Mutex<storage::durability::SyncObservation>,
    #[cfg(test)]
    bounded_repair_sync_observer: std::sync::Mutex<storage::durability::SyncObservation>,
    prev1_block_db: BlockInfoDb,
    prev2_block_db: BlockInfoDb,
    next1_block_db: BlockInfoDb,
    next2_block_db: BlockInfoDb,
    shard_state_persistent_db: Arc<FileDb>,
    state_db: StateDb,
    repair_leases: Arc<crate::publication_dependency_leases::DependencyLeases>,
    archive_manager: Arc<ArchiveManager>,
    #[cfg(test)]
    read_refusal_effects: [std::sync::atomic::AtomicUsize; 2],
    archive_tasks: Arc<crate::types::owned_tasks::OwnedTasks>,
    archive_admission: Arc<tokio::sync::Semaphore>,
    archive_io_owners: Arc<storage::archives::io_owners::ArchiveIoOwners>,
    #[cfg(test)]
    archive_test_gate:
        std::sync::Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    #[cfg(test)]
    archive_enqueue_test_gate:
        std::sync::Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    #[cfg(test)]
    archive_queue_drain_events:
        std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<ArchiveQueueDrainEvent>>>,
    #[cfg(test)]
    archive_queue_boundary_count: std::sync::atomic::AtomicUsize,
    shard_top_blocks_db: ShardTopBlocksDb,
    full_node_state_db: Arc<NodeStateDb>,

    config: InternalDbConfig,
    cells_gc_interval: Arc<AtomicU32>,
    #[cfg(feature = "telemetry")]
    telemetry: Arc<EngineTelemetry>,
    allocated: Arc<EngineAlloc>,
}

/// Exclusive in-process owner of the durable publication snapshot. The RocksDB
/// database lock already excludes independently opened processes; this guard
/// prevents two outbox instances sharing one InternalDb from losing updates.
pub(crate) struct PropagationOutboxWriterLease(Arc<AtomicBool>);

impl Drop for PropagationOutboxWriterLease {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl InternalDb {
    #[cfg(test)]
    pub(crate) fn test_archive_view(&self) -> storage::archives::context::ArchiveView {
        self.archive_manager.test_archive_view()
    }
    #[cfg(test)]
    pub(crate) fn test_note_read_refusal_effect(&self, index: usize) {
        self.read_refusal_effects[index].fetch_add(1, Ordering::SeqCst);
    }
    #[cfg(test)]
    pub(crate) fn test_read_refusal_effects(&self) -> [usize; 2] {
        std::array::from_fn(|i| self.read_refusal_effects[i].load(Ordering::SeqCst))
    }
    #[cfg(test)]
    pub(crate) fn test_reset_read_refusal_effects(&self) {
        for counter in &self.read_refusal_effects {
            counter.store(0, Ordering::SeqCst);
        }
    }

    pub(crate) fn repair_leases(
        &self,
    ) -> &Arc<crate::publication_dependency_leases::DependencyLeases> {
        &self.repair_leases
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn with_update(
        config: InternalDbConfig,
        restore_db_enabled: bool,
        force_check_db: bool,
        allow_update: bool,
        // A requested truncation runs once the engine is up, after the
        // startup checks, as in the reference; the database open ignores it.
        _truncate_db: Option<u32>,
        check_stop: &(dyn Fn() -> Result<()> + Sync),
        is_broken: Option<&AtomicBool>,
        monitor_min_split: Arc<AtomicU8>,
        access_type: Option<AccessType>,
        #[cfg(feature = "telemetry")] telemetry: Arc<EngineTelemetry>,
        allocated: Arc<EngineAlloc>,
    ) -> Result<Self> {
        let db = Self::construct(
            config,
            allow_update,
            monitor_min_split,
            access_type,
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        )
        .await?;
        use futures::FutureExt;
        let checked = std::panic::AssertUnwindSafe(async {
            let version = db.resolve_db_version()?;
            if version != CURRENT_DB_VERSION {
                if allow_update {
                    update::update(
                        &db,
                        version,
                        check_stop,
                        is_broken,
                        force_check_db,
                        restore_db_enabled,
                    )
                    .await?;
                } else {
                    fail!(
                        "DB version {} does not correspond to current supported one {}.",
                        version,
                        CURRENT_DB_VERSION
                    )
                }
            } else {
                log::info!("DB VERSION {}", version);
                // TODO correct workchain id needed here, but it will be known later
                check_db(&db, 0, restore_db_enabled, force_check_db, check_stop, is_broken).await?;
            }
            Ok::<(), rtos_block::Error>(())
        })
        .catch_unwind()
        .await;
        match checked {
            Ok(Ok(())) => (),
            Ok(Err(error)) => {
                if let Err(cleanup) = db.stop_storage().await {
                    return Err(error!(
                        "DB startup failed: {error:#}; storage cleanup failed: {cleanup:#}"
                    ));
                }
                return Err(error);
            }
            Err(panic) => {
                if let Err(cleanup) = db.stop_storage().await {
                    log::error!("DB startup panic cleanup failed: {cleanup:#}");
                }
                std::panic::resume_unwind(panic);
            }
        }
        Ok(db)
    }

    async fn construct(
        config: InternalDbConfig,
        _allow_update: bool,
        monitor_min_split: Arc<AtomicU8>,
        access_type: Option<AccessType>,
        #[cfg(feature = "telemetry")] telemetry: Arc<EngineTelemetry>,
        allocated: Arc<EngineAlloc>,
    ) -> Result<Self> {
        let access_type = access_type.unwrap_or(AccessType::ReadWrite);
        let can_create_db = access_type == AccessType::ReadWrite;
        // Existing dynamic counter CFs still need their merge operator when
        // this startup selects archival state storage.
        let mut bootstrap = open_node_db_for_bootstrap(
            &config.db_directory,
            &config.cells_db_config,
            access_type.clone(),
        )?;
        let db = bootstrap.database().clone();
        if can_create_db {
            // The node DB lock is held, so no import of this node owns them.
            remove_stale_persistent_state_spools(&config.db_directory)?;
        }
        let repair_leases = crate::publication_dependency_leases::DependencyLeases::open(
            db.clone(),
            can_create_db && !bootstrap.requires_recovery(),
        )?;
        if bootstrap.requires_recovery() {
            bootstrap
                .inspect_recovery_providers(
                    config.archival_mode.as_ref(),
                    repair_leases.protection(),
                )
                .await?;
            bootstrap.recover_pending().await?;
        }
        // Keep this exact ledger/protection Arc for recovery and normal startup.
        // Recovery must complete before catchain, handle, archive or state
        // construction. Unsupported recovery states continue to refuse startup.
        let db = bootstrap.finish()?;
        let db_catchain = RocksDb::new(
            config.db_directory.as_str(),
            CATCHAINS_DB_NAME,
            None,
            access_type.clone(),
        )?;
        let block_handle_db =
            Arc::new(BlockHandleDb::with_db(db.clone(), BLOCK_HANDLE_DB_NAME, can_create_db)?);
        let full_node_state_db = Arc::new(NodeStateDb::with_db(
            db.clone(),
            storage::db::rocksdb::NODE_STATE_DB_NAME,
            can_create_db,
        )?);
        let validator_state_db = Arc::new(NodeStateDb::with_db(
            db_catchain.clone(),
            VALIDATOR_STATE_DB_NAME,
            can_create_db,
        )?);
        let block_handle_storage = Arc::new(BlockHandleStorage::with_dbs(
            block_handle_db.clone(),
            full_node_state_db.clone(),
            validator_state_db,
            #[cfg(feature = "telemetry")]
            telemetry.storage.clone(),
            allocated.storage.clone(),
        ));

        // The handle writer task above owns tables of the node and catchain
        // databases. Every later constructor is fallible: on any failure join
        // that writer before returning, so the databases and their writable
        // provider reservations are released when this call reports failure.
        let constructed = async {
            let last_unneeded_key_block_id = block_handle_storage
                .load_full_node_state(LAST_UNNEEDED_KEY_BLOCK)?
                .unwrap_or_default();
            let db_root_path = Arc::new(PathBuf::from(&config.db_directory));
            let archive_domain = storage::archives::context::ArchiveDomain::new();
            let archive_binding = db.bind_archive_domain(archive_domain)?;
            let archive_startup = archive_binding.view()?.enter()?;
            let db_provider: Arc<dyn ArchiveDbProvider> = if let Some(ref archival_config) =
                config.archival_mode
            {
                let router = Arc::new(EpochRouter::new(archival_config, &archive_startup).await?);
                Arc::new(EpochDbProvider::new(router))
            } else {
                Arc::new(SingleDbProvider::new(archive_binding.clone(), db_root_path.clone()))
            };
            let archive_manager = Arc::new(
                ArchiveManager::with_node_data(
                    archive_binding,
                    &archive_startup,
                    db_root_path,
                    db_provider,
                    last_unneeded_key_block_id.seq_no(),
                    monitor_min_split,
                    #[cfg(feature = "telemetry")]
                    telemetry.storage.clone(),
                    allocated.storage.clone(),
                )
                .await?,
            );

            // Constructors have completed; recovery must be able to drain this
            // admission epoch before restore starts a real archive truncation.
            drop(archive_startup);

            // Complete every fallible passive constructor before starting the
            // self-owned dynamic state worker. A rejected archive must release the
            // node DB without leaving a worker holding its RocksDB lock.
            let prev1_block_db =
                BlockInfoDb::with_db(db.clone(), PREV1_BLOCK_DB_NAME, can_create_db)?;
            let prev2_block_db =
                BlockInfoDb::with_db(db.clone(), PREV2_BLOCK_DB_NAME, can_create_db)?;
            let next1_block_db =
                BlockInfoDb::with_db(db.clone(), NEXT1_BLOCK_DB_NAME, can_create_db)?;
            let next2_block_db =
                BlockInfoDb::with_db(db.clone(), NEXT2_BLOCK_DB_NAME, can_create_db)?;
            let shard_top_blocks_db =
                ShardTopBlocksDb::with_db(db.clone(), SHARD_TOP_BLOCKS_DB_NAME, can_create_db)?;
            let state_db = if config.archival_mode.is_some() {
                let (archive_cells_opts, archive_cells_cache) =
                    storage::cell_db::CellDb::build_cf_options(
                        config.cells_db_config.cells_cache_size_bytes,
                    );
                let states_db = RocksDb::new(
                    &config.db_directory,
                    ARCHIVE_STATES_DB_NAME,
                    std::collections::HashMap::from([(
                        ARCHIVE_CELLS_CF_NAME.to_string(),
                        archive_cells_opts,
                    )]),
                    access_type.clone(),
                )?;
                states_db.register_cache(archive_cells_cache);
                StateDb::Archive(Arc::new(ArchiveShardStateDb::new(
                    states_db,
                    ARCHIVE_SHARDSTATE_CF_NAME,
                    ARCHIVE_CELLS_CF_NAME,
                    &config.cells_db_config,
                    #[cfg(feature = "telemetry")]
                    telemetry.storage.clone(),
                    allocated.storage.clone(),
                )?))
            } else {
                StateDb::Dynamic(Self::create_shard_state_dynamic_db(
                    db.clone(),
                    &config,
                    #[cfg(feature = "telemetry")]
                    telemetry.storage.clone(),
                    allocated.storage.clone(),
                )?)
            };
            Ok::<_, rtos_block::Error>((
                archive_manager,
                prev1_block_db,
                prev2_block_db,
                next1_block_db,
                next2_block_db,
                shard_top_blocks_db,
                state_db,
            ))
        }
        .await;
        let (
            archive_manager,
            prev1_block_db,
            prev2_block_db,
            next1_block_db,
            next2_block_db,
            shard_top_blocks_db,
            state_db,
        ) = match constructed {
            Ok(constructed) => constructed,
            Err(error) => {
                if let Err(shutdown) = block_handle_storage.stop_writer_and_wait().await {
                    return Err(error!(
                        "{error:#}; handle writer shutdown after failed construction: {shutdown:#}"
                    ));
                }
                return Err(error);
            }
        };
        // No fallible operations follow successful state-worker admission.
        let result = Self {
            archive_tasks: Arc::default(),
            archive_admission: Arc::new(tokio::sync::Semaphore::new(1)),
            archive_io_owners: Arc::default(),
            #[cfg(test)]
            archive_test_gate: Default::default(),
            #[cfg(test)]
            archive_enqueue_test_gate: Default::default(),
            #[cfg(test)]
            archive_queue_drain_events: Default::default(),
            #[cfg(test)]
            archive_queue_boundary_count: std::sync::atomic::AtomicUsize::new(usize::MAX),
            repair_leases,
            #[cfg(test)]
            recovery_node_db: db.clone(),
            catchain_db: db_catchain,
            block_handle_storage,
            propagation_outbox_writer: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            outbox_sync_observer: std::sync::Mutex::new(None),
            #[cfg(test)]
            publication_sync_observer: std::sync::Mutex::new(None),
            #[cfg(test)]
            bounded_repair_sync_observer: std::sync::Mutex::new(None),
            prev1_block_db,
            prev2_block_db,
            next1_block_db,
            next2_block_db,
            shard_state_persistent_db: Arc::new(FileDb::with_path(
                Path::new(config.db_directory.as_str()).join(SHARD_STATE_PERSISTENT_DB_NAME),
            )),
            state_db,
            archive_manager,
            #[cfg(test)]
            read_refusal_effects: Default::default(),
            shard_top_blocks_db,
            full_node_state_db,
            cells_gc_interval: Arc::new(AtomicU32::new(config.cells_gc_interval_sec)),
            config,
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        };

        Ok(result)
    }

    fn resolve_db_version(&self) -> Result<u32> {
        if self.block_handle_storage.is_empty()? {
            self.store_db_version(CURRENT_DB_VERSION)?;
            Ok(CURRENT_DB_VERSION)
        } else {
            self.load_db_version()
        }
    }

    fn store_db_version(&self, v: u32) -> Result<()> {
        // Synchronized, and ordered against queued node-state writes.
        self.block_handle_storage.save_full_node_state_raw_sync(DB_VERSION, &v.serialize())
    }

    pub fn load_db_version(&self) -> Result<u32> {
        let db_slice = self.full_node_state_db.get(&DB_VERSION)?;
        u32::deserialize(db_slice.as_ref())
    }

    fn create_shard_state_dynamic_db(
        db: Arc<RocksDb>,
        config: &InternalDbConfig,
        #[cfg(feature = "telemetry")] telemetry: Arc<StorageTelemetry>,
        allocated: Arc<StorageAlloc>,
    ) -> Result<Arc<ShardStateDb>> {
        ShardStateDb::new(
            db,
            SHARDSTATE_DB_NAME,
            CELLS_CF_NAME,
            CELLSCOUNTERS_CF_NAME,
            config.cells_db_config.clone(),
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        )
    }

    /// Returns approximate RocksDB memory usage summing the main node DB,
    /// catchain DB, archive states DB (if archival), and all archive/epoch DBs.
    pub fn rocksdb_memory_usage(&self) -> storage::RocksDbMemoryUsage {
        let mut usage = self.catchain_db.memory_usage();
        usage += self.archive_manager.rocksdb_memory_usage();
        if let StateDb::Archive(db) = &self.state_db {
            usage += db.rocksdb_memory_usage();
        }
        usage
    }

    #[cfg(test)]
    pub(crate) fn test_contains_dynamic_state_record(&self, id: &BlockIdExt) -> Result<bool> {
        match &self.state_db {
            StateDb::Dynamic(db) => db.contains_state_record(id),
            _ => fail!("Dynamic state fixture required"),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_watch_state_gc_batch(&self, id: &BlockIdExt) {
        match &self.state_db {
            StateDb::Dynamic(db) => db.test_watch_gc_batch(id),
            _ => panic!("Dynamic state fixture required"),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_watched_state_gc_batch_completed(&self) -> bool {
        match &self.state_db {
            StateDb::Dynamic(db) => db.test_watched_gc_batch_completed(),
            _ => panic!("Dynamic state fixture required"),
        }
    }

    pub fn start_states_gc(&self, resolver: Arc<dyn AllowStateGcResolver>) {
        if let StateDb::Dynamic(db) = &self.state_db {
            // The resolver advances to the lowest of the shard client, last
            // rotation and archives GC pointers (and the keeper's applied
            // block). Each value is readable only after it was queued to the
            // ordered handle writer or written synchronously, so a writer
            // barrier issued after the progress is staged makes every pointer
            // that progress depends on durable before anything is deleted.
            let handles = self.block_handle_storage.clone();
            let barrier: storage::shardstate_db_async::GcProgressBarrier = Arc::new(move || {
                let handles = handles.clone();
                Box::pin(async move { handles.sync_pending().await })
            });
            db.clone().start_gc_with_progress_barrier(
                resolver,
                self.cells_gc_interval.clone(),
                Some(barrier),
            )
        }
    }

    /// Complete storage shutdown after all external producers have stopped.
    pub async fn stop_storage(&self) -> Result<()> {
        let states = self.stop_states_db().await;
        let writer = self.stop_handle_writer().await;
        match (states, writer) {
            (Err(state), Err(writer)) => {
                Err(error!("State/archive shutdown: {state:#}; handle writer shutdown: {writer:#}"))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
            _ => Ok(()),
        }
    }

    pub async fn stop_handle_writer(&self) -> Result<()> {
        self.block_handle_storage.stop_writer_and_wait().await
    }

    pub async fn stop_states_db(&self) -> Result<()> {
        // Close admission first, wake permit waiters, and join every actual IO
        // owner even if its caller has disappeared. A failed owner must not skip
        // shutdown of the state worker, nor disappear from the shutdown result.
        self.archive_admission.close();
        self.archive_io_owners.close();
        let archived = self.archive_tasks.wait().await;
        let drain = self.archive_io_owners.wait();
        #[cfg(test)]
        let drain = {
            let mut drain = Box::pin(drain);
            let mut pending_reported = false;
            std::future::poll_fn(move |cx| {
                let result = std::future::Future::poll(drain.as_mut(), cx);
                if result.is_pending() && !pending_reported {
                    pending_reported = true;
                    self.test_report_archive_drain(ArchiveQueueDrainEvent::WaitPending);
                }
                result
            })
        };
        drain.await;
        #[cfg(test)]
        {
            let remaining = self.archive_io_owners.outstanding();
            self.archive_queue_boundary_count.store(remaining, Ordering::SeqCst);
            self.test_report_archive_drain(ArchiveQueueDrainEvent::StateStopBoundary(remaining));
        }
        let states = match &self.state_db {
            StateDb::Dynamic(db) => db.stop().await,
            StateDb::Archive(_) => Ok(()),
        };
        match (archived, states) {
            (Err(a), Err(s)) => {
                Err(error!("Archive shutdown failed: {a:#}; state shutdown failed: {s:#}"))
            }
            (Err(error), _) | (_, Err(error)) => Err(error),
            _ => Ok(()),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_archive_admission_closed(&self) -> bool {
        self.archive_admission.is_closed()
    }

    #[cfg(test)]
    pub(crate) fn test_hold_archive_migration(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) {
        *self.archive_test_gate.lock().unwrap() = Some((entered, release));
    }

    #[cfg(test)]
    pub(crate) fn test_panic_archive_after_handle_enqueue(
        &self,
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    ) {
        *self.archive_enqueue_test_gate.lock().unwrap() = Some((entered, release));
    }
    #[cfg(test)]
    pub(crate) fn test_archive_io_outstanding(&self) -> usize {
        self.archive_io_owners.outstanding()
    }
    #[cfg(test)]
    pub(crate) fn test_observe_archive_queue_drain(
        &self,
    ) -> tokio::sync::mpsc::UnboundedReceiver<ArchiveQueueDrainEvent> {
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        *self.archive_queue_drain_events.lock().unwrap() = Some(sender);
        self.archive_queue_boundary_count.store(usize::MAX, Ordering::SeqCst);
        receiver
    }
    #[cfg(test)]
    fn test_report_archive_drain(&self, event: ArchiveQueueDrainEvent) {
        if let Some(sender) = self.archive_queue_drain_events.lock().unwrap().as_ref() {
            let _ = sender.send(event);
        }
    }
    #[cfg(test)]
    pub(crate) fn test_archive_queue_boundary_count(&self) -> usize {
        self.archive_queue_boundary_count.load(Ordering::SeqCst)
    }
    #[cfg(test)]
    pub(crate) async fn test_join_archive_tasks(&self) -> Result<()> {
        self.archive_tasks.wait().await
    }

    // Reconstruct version-8 import/expiry: applied metadata, missing zero BOC.
    #[cfg(test)]
    pub(crate) async fn test_forget_zero_file_commit(
        &self,
        id: &BlockIdExt,
        keep_marker: bool,
    ) -> Result<()> {
        if id.seq_no() != 0 {
            fail!("Legacy zero fixture requires sequence zero");
        }
        let handle = self.load_block_handle(id)?.ok_or_else(|| error!("Missing zero handle"))?;
        if !handle.is_applied() || !handle.has_persistent_state() {
            fail!("Legacy zero fixture requires an applied, file-backed zero state");
        }
        self.shard_state_persistent_db.delete_file(id).await?;
        if !keep_marker {
            // Persistent-state bit in the fixed version-8 stored metadata format.
            handle.meta().reset(0x0000_0020, false);
        }
        assert_eq!(handle.has_persistent_state(), keep_marker);
        self.block_handle_storage.save_handle_durable(&handle).await
    }

    fn store_block_handle(
        &self,
        handle: &Arc<BlockHandle>,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("store_block_handle {}", handle.id()), 30);
        self.block_handle_storage.save_handle(handle, callback)
    }

    fn load_block_linkage(
        &self,
        id: &BlockIdExt,
        db: &BlockInfoDb,
        msg: &str,
    ) -> Result<Option<BlockIdExt>> {
        let _tc = time_checker!(|| format!("{} {}", msg, id), 30);
        let Some(bytes) = db.try_get(id)? else { return Ok(None) };
        Ok(Some(BlockIdExt::deserialize(&bytes)?))
    }

    #[allow(clippy::too_many_arguments)]
    fn store_block_linkage(
        &self,
        handle: &Arc<BlockHandle>,
        linkage: &BlockIdExt,
        db: &BlockInfoDb,
        msg: &str,
        check_has: impl Fn(&Arc<BlockHandle>) -> bool,
        check_set: impl Fn(&Arc<BlockHandle>) -> bool,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("{} {}", msg, handle.id()), 30);
        if !check_has(handle) {
            db.put(handle.id(), &linkage.serialize())?;
            if check_set(handle) {
                self.store_block_handle(handle, callback)?;
            }
        }
        Ok(())
    }

    pub fn create_or_load_block_handle(
        &self,
        id: &BlockIdExt,
        block: Option<&Block>,
        utime: Option<u32>,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<BlockResult> {
        let _tc = time_checker!(|| format!("create_or_load_block_handle {id}"), 30);

        if let Some(handle) = self.load_block_handle(id)? {
            return Ok(BlockResult::with_status(handle, DataStatus::Fetched));
        }
        let meta = if let Some(block) = block {
            BlockMeta::from_block(block)?
        } else if id.seq_no == 0 {
            if let Some(utime) = utime {
                BlockMeta::with_data(0, utime, 0, 0, INVALID_WORKCHAIN_ID as u32)
            } else {
                fail!("Cannot create handle for zero block {id} without UNIX time")
            }
        } else {
            fail!("Cannot create handle for block {id} without data")
        };
        if let Some(handle) = self.block_handle_storage.create_handle(id.clone(), meta, callback)? {
            Ok(BlockResult::with_status(handle, DataStatus::Created))
        } else if let Some(handle) = self.load_block_handle(id)? {
            Ok(BlockResult::with_status(handle, DataStatus::Fetched))
        } else {
            fail!("Cannot create handle for block {id}")
        }
    }

    /// Creates a block handle without block data, for tests that build
    /// masterchain links over synthetic states.
    #[cfg(test)]
    pub(crate) fn create_test_block_handle(&self, id: &BlockIdExt) -> Result<Arc<BlockHandle>> {
        self.block_handle_storage
            .create_handle(id.clone(), BlockMeta::default(), None)?
            .ok_or_else(|| error!("Block handle for {id} already exists"))
    }

    pub fn load_block_handle(&self, id: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
        let _tc = time_checker!(|| format!("load_block_handle {}", id), 30);
        self.block_handle_storage.load_handle_by_id(id)
    }

    /// Wait for actual state writes. The caller must retain this future through
    /// shutdown; this is not a cancelable fire-and-forget storage operation.
    #[cfg(test)]
    pub(crate) fn set_publication_sync_observer(
        &self,
        observer: storage::durability::SyncObservation,
    ) {
        *self.publication_sync_observer.lock().unwrap() = observer;
    }
    /// Observe only the real bounded state writer, not artifact WAL on the same DB.
    #[cfg(test)]
    pub(crate) fn set_bounded_repair_sync_observer(
        &self,
        observer: storage::durability::SyncObservation,
    ) {
        *self.bounded_repair_sync_observer.lock().unwrap() = observer;
    }

    fn publication_sync_observer(&self) -> storage::durability::SyncObservation {
        #[cfg(test)]
        {
            return self.publication_sync_observer.lock().unwrap().clone();
        }
        #[cfg(not(test))]
        {
            None
        }
    }

    pub async fn sync_publication_state(&self) -> Result<()> {
        match &self.state_db {
            StateDb::Dynamic(db) => db
                .sync_pending_observed(self.publication_sync_observer())
                .await
                .map_err(publication_durability_failure)?,
            StateDb::Archive(db) => db
                .sync_wal_observed(self.publication_sync_observer().as_deref())
                .map_err(publication_durability_failure)?,
        }
        Ok(())
    }

    pub fn repair_publication_links(
        &self,
        handle: &Arc<BlockHandle>,
        previous: &[BlockIdExt],
    ) -> Result<()> {
        if previous.is_empty() || previous.len() > 2 {
            fail!("Invalid publication predecessors");
        }
        let repair = |db: &BlockInfoDb, id: &BlockIdExt, expected: &BlockIdExt| -> Result<()> {
            if let Some(existing) = self.load_block_linkage(id, db, "publication linkage check")? {
                if existing != *expected {
                    fail!("Conflicting persisted publication linkage");
                }
            }
            db.put(id, &expected.serialize())
        };
        repair(&self.prev1_block_db, handle.id(), &previous[0])?;
        handle.set_prev1();
        if let Some(second) = previous.get(1) {
            repair(&self.prev2_block_db, handle.id(), second)?;
            handle.set_prev2();
        }
        // Applied masterchain blocks have exactly one predecessor and next1.
        // Shard receipts are preapplied and cannot invent inclusion/next links.
        if handle.is_applied() && handle.id().shard().is_masterchain() {
            let parent = self
                .load_block_handle(&previous[0])?
                .ok_or_else(|| error!("Applied publication predecessor handle missing"))?;
            repair(&self.next1_block_db, parent.id(), handle.id())?;
            parent.set_next1();
            self.store_block_handle(&parent, None)?;
        }
        Ok(())
    }

    /// Repair-only linkage checks use the authenticated candidate's request budget.
    pub(crate) fn repair_candidate_links(
        &self,
        handle: &Arc<BlockHandle>,
        candidate: &crate::publication_repair::PreparedRepairCandidate,
    ) -> Result<()> {
        if handle.id() != candidate.block_id()
            || !handle.is_applied()
            || !handle.id().shard().is_masterchain()
        {
            fail!("Repair linkage handle does not match applied masterchain candidate");
        }
        let previous = candidate.previous_blocks();
        if previous.len() != 1 {
            fail!("Invalid masterchain repair predecessors");
        }
        let parent = self
            .load_block_handle(&previous[0])?
            .ok_or_else(|| error!("Applied repair predecessor handle missing"))?;
        // Validate every existing link before mutating any linkage or flags.
        let check = |db: &BlockInfoDb, id: &BlockIdExt, expected: &BlockIdExt| -> Result<()> {
            let reservation = candidate
                .budget()
                .reserve(crate::history_read_budget::ReadKind::Metadata, BlockIdExt::SIZE)?;
            if reservation.allowance() != BlockIdExt::SIZE {
                return Err(
                    crate::history_read_budget::HistoryBudgetExceeded("linkage bytes").into()
                );
            }
            if let Some(bytes) = db.try_get(id)? {
                validate_repair_linkage(&bytes, expected)?;
                reservation.finish(&bytes)?;
            } else {
                reservation.finish(&[])?;
            }
            Ok(())
        };
        check(&self.prev1_block_db, handle.id(), &previous[0])?;
        check(&self.next1_block_db, parent.id(), handle.id())?;
        self.prev1_block_db.put(handle.id(), &previous[0].serialize())?;
        self.next1_block_db.put(parent.id(), &handle.id().serialize())?;
        handle.set_prev1();
        parent.set_next1();
        self.store_block_handle(&parent, None)?;
        Ok(())
    }

    pub async fn sync_publication_metadata(&self, handle: &Arc<BlockHandle>) -> Result<()> {
        // Explicitly serialize current flags even if they were already set in
        // memory before an earlier writer failure/crash.
        self.block_handle_storage
            .save_handle(handle, None)
            .map_err(publication_durability_failure)?;
        self.block_handle_storage
            .sync_pending_observed(self.publication_sync_observer())
            .await
            .map_err(publication_durability_failure)
    }

    /// Replaces the body and the proof of a block by loose files and only then
    /// ends the archive routing of both. Another task may save the handle at any
    /// moment: until the files are durable its record must still lead to the
    /// archive, which may hold one of them intact. Readers wait for the file
    /// locks and see either the archive or both new files.
    ///
    /// The routing lock keeps a migration of the same block from deleting the
    /// new files. The repair protection gate would do so too, but some callers
    /// hold it already, and the publication worker may be awaited by a holder:
    /// a read of the gate behind a waiting migration would not end there.
    async fn replace_block_artifacts(
        &self,
        handle: &BlockHandle,
        body: &[u8],
        proof: &[u8],
        is_link: bool,
    ) -> Result<()> {
        let id = handle.id();
        let proof_id =
            if is_link { PackageEntryId::ProofLink(id) } else { PackageEntryId::Proof(id) };
        let _routing = handle.archive_routing_lock().lock().await;
        let _body = handle.block_file_lock().write().await;
        let _proof = handle.proof_file_lock().write().await;
        self.archive_manager.replace_file_durable(&PackageEntryId::Block(id), body).await?;
        self.archive_manager.replace_file_durable(&proof_id, proof).await?;
        handle.reset_archived();
        handle.set_data();
        if is_link {
            handle.set_proof_link();
        } else {
            handle.set_proof();
        }
        Ok(())
    }

    /// Read physical artifacts despite handle flags; repair a missing body/link
    /// from authenticated evidence. Preserve an existing Final proof on Approval.
    /// Repair-only exact-byte persistence. No old proof parser or ordinary apply.
    pub(crate) async fn ensure_repair_artifacts(
        &self,
        candidate: &crate::publication_repair::PreparedRepairCandidate,
    ) -> Result<Arc<BlockHandle>> {
        let budget = candidate.budget();
        let block = candidate.block();
        let proof = candidate.proof();
        let handle =
            self.load_block_handle(block.id())?.ok_or_else(|| error!("Repair handle absent"))?;
        if !handle.is_applied() || proof.is_link() || proof.id() != block.id() {
            fail!("Invalid repair artifact capability");
        }
        let body_id = PackageEntryId::Block(block.id());
        let proof_id = PackageEntryId::Proof(block.id());
        // Repeat bounded physical admission immediately before replacement.
        // Never use an unbounded parse/metadata shortcut at this entry point.
        for (entry, kind) in [
            (&body_id, crate::history_read_budget::ReadKind::State),
            (&proof_id, crate::history_read_budget::ReadKind::Proof),
        ] {
            let read = budget.reserve(kind, 16 * 1024 * 1024)?;
            let outcome = self
                .archive_manager
                .get_file_bounded(
                    &handle,
                    entry,
                    storage::archives::bounded_read::ArchiveReadLimits {
                        data_bytes: read.allowance(),
                        filename_bytes: 512,
                    },
                )
                .await;
            match outcome {
                Ok(bytes) => read.finish(&bytes)?,
                Err(error) if crate::history_read_budget::stops_fallback(&error) => {
                    return Err(error)
                }
                Err(error) => {
                    if let Some(evidence) = error
                        .downcast_ref::<storage::archives::bounded_read::ArchiveReadNotStarted>(
                    ) {
                        read.refund_not_started(evidence)?;
                    }
                    // Missing/corrupt local artifacts may be replaced only by
                    // this capability's already authenticated Final bytes.
                }
            }
        }
        #[cfg(test)]
        self.test_note_read_refusal_effect(1);
        self.replace_block_artifacts(&handle, block.data(), proof.data(), false)
            .await
            .map_err(publication_durability_failure)?;
        self.archive_manager
            .sync_file(&handle, &body_id, self.publication_sync_observer())
            .await
            .map_err(publication_durability_failure)?;
        self.archive_manager
            .sync_file(&handle, &proof_id, self.publication_sync_observer())
            .await
            .map_err(publication_durability_failure)?;
        let body =
            budget.reserve(crate::history_read_budget::ReadKind::State, block.data().len())?;
        let raw = self
            .load_block_data_raw_bounded(
                &handle,
                storage::archives::bounded_read::ArchiveReadLimits {
                    data_bytes: body.allowance(),
                    filename_bytes: 512,
                },
            )
            .await?;
        body.finish(&raw)?;
        if raw.as_slice() != block.data() {
            fail!("Durable repair body changed");
        }
        let proof_read =
            budget.reserve(crate::history_read_budget::ReadKind::Proof, proof.data().len())?;
        let raw = self
            .load_block_proof_raw_bounded(
                &handle,
                false,
                storage::archives::bounded_read::ArchiveReadLimits {
                    data_bytes: proof_read.allowance(),
                    filename_bytes: 512,
                },
            )
            .await?;
        proof_read.finish(&raw)?;
        if raw.as_slice() != proof.data() {
            fail!("Durable repair proof changed");
        }
        Ok(handle)
    }

    /// Input comes from the fresh authenticated repair closure. Preserve normal
    /// archive ownership; repair a missing proof only with authenticated bytes
    /// and an independently checked body before changing shared archive routing.
    pub(crate) async fn sync_repair_history_proof(
        &self,
        proof: &BlockProofStuff,
        budget: &Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<()> {
        self.store_block_proof(proof.id(), None, proof, None).await?;
        let handle = self
            .load_block_handle(proof.id())?
            .ok_or_else(|| error!("Repair history handle missing"))?;
        let read =
            budget.reserve(crate::history_read_budget::ReadKind::Proof, proof.data().len())?;
        let raw = self
            .load_block_proof_raw_bounded(
                &handle,
                proof.is_link(),
                storage::archives::bounded_read::ArchiveReadLimits {
                    data_bytes: read.allowance(),
                    filename_bytes: 512,
                },
            )
            .await;
        let exact = match raw {
            Ok(raw) => {
                read.finish(&raw)?;
                raw.as_slice() == proof.data()
            }
            Err(error) if crate::history_read_budget::stops_fallback(&error) => return Err(error),
            Err(error) => {
                if let Some(evidence) =
                    error.downcast_ref::<storage::archives::bounded_read::ArchiveReadNotStarted>()
                {
                    read.refund_not_started(evidence)?;
                }
                false
            }
        };
        let entry = if proof.is_link() {
            PackageEntryId::ProofLink(proof.id())
        } else {
            PackageEntryId::Proof(proof.id())
        };
        if !exact {
            // Resetting archive routing affects both roles. First retain and
            // verify the bounded real body, never sacrifice its existing route.
            let body_read =
                budget.reserve(crate::history_read_budget::ReadKind::State, 16 << 20)?;
            let body = self
                .load_block_data_raw_bounded(
                    &handle,
                    storage::archives::bounded_read::ArchiveReadLimits {
                        data_bytes: body_read.allowance(),
                        filename_bytes: 512,
                    },
                )
                .await?;
            body_read.finish(&body)?;
            let body =
                BlockStuff::deserialize_block_bounded(proof.id().clone(), Arc::new(body), budget)?;
            body.verify_expected_id(proof.id())?;
            self.replace_block_artifacts(&handle, body.data(), proof.data(), proof.is_link())
                .await?;
        }
        self.archive_manager.sync_file(&handle, &entry, self.publication_sync_observer()).await?;
        self.sync_publication_metadata(&handle).await
    }

    pub(crate) fn has_repair_state_index(&self, id: &BlockIdExt) -> Result<bool> {
        match &self.state_db {
            StateDb::Dynamic(db) => db.contains_state_record(id),
            StateDb::Archive(db) => db.contains_state_record(id),
        }
    }

    pub(crate) fn with_absent_repair_target<T>(
        &self,
        id: &BlockIdExt,
        reserve: impl FnOnce() -> Result<T>,
    ) -> Result<Option<T>> {
        match &self.state_db {
            StateDb::Dynamic(db) => db.with_absent_state(id, reserve),
            StateDb::Archive(db) => db.with_absent_state(id, reserve),
        }
    }

    pub(crate) async fn store_repair_candidate(
        &self,
        candidate: &crate::publication_repair::PreparedRepairCandidate,
    ) -> Result<()> {
        let budget = candidate.budget().clone();
        let id = candidate.block_id();
        let limits = rtos_block::merkle_apply_budget::MerkleApplyLimits {
            max_entries: budget.limits().cells,
            max_depth: budget.limits().depth,
        };
        let observer = self.publication_sync_observer();
        #[cfg(test)]
        let observer = self.bounded_repair_sync_observer.lock().unwrap().clone().or(observer);
        match &self.state_db {
            StateDb::Dynamic(db) => {
                db.put_bounded_observed(id, candidate.root().clone(), limits, budget, observer)
                    .await
            }
            StateDb::Archive(db) => {
                db.put_bounded_observed(id, candidate.root().clone(), limits, budget, observer)
                    .await
            }
        }
        .map_err(|error| {
            if error
                .downcast_ref::<storage::dynamic_boc_rc_db::BoundedStateWriteFailure>()
                .is_some()
            {
                publication_durability_failure(error)
            } else {
                error
            }
        })
    }

    pub async fn ensure_publication_artifacts(
        &self,
        block: &BlockStuff,
        proof: &BlockProofStuff,
    ) -> Result<(Arc<BlockHandle>, BlockProofStuff)> {
        self.ensure_publication_artifacts_observed(block, proof, None).await
    }

    /// An observation belongs to this acceptance, never to another DB worker.
    pub(crate) async fn ensure_publication_artifacts_observed(
        &self,
        block: &BlockStuff,
        proof: &BlockProofStuff,
        observer: storage::durability::SyncObservation,
    ) -> Result<(Arc<BlockHandle>, BlockProofStuff)> {
        let observer = observer.or_else(|| self.publication_sync_observer());
        let handle = self
            .create_or_load_block_handle(block.id(), Some(block.block()?), None, None)?
            .to_non_updated()
            .ok_or_else(|| error!("Publication handle missing"))?;
        let body_id = PackageEntryId::Block(block.id());
        let preserve_final = proof.is_link() && handle.has_proof();
        let is_link = proof.is_link() && !preserve_final;
        let proof_id = if is_link {
            PackageEntryId::ProofLink(block.id())
        } else {
            PackageEntryId::Proof(block.id())
        };
        let old_body = self.archive_manager.get_file(&handle, &body_id).await;
        let old_proof = self
            .archive_manager
            .get_file(&handle, &proof_id)
            .await
            .and_then(|bytes| BlockProofStuff::deserialize(block.id(), bytes, is_link))
            .and_then(|stored| {
                if stored.is_link() {
                    stored.check_proof_link()?;
                } else {
                    stored.check_proof_as_link()?;
                }
                Ok(stored)
            });
        // A structurally valid stored full proof can still contain corrupted
        // signatures. For a fully authenticated Final input, persist that exact
        // proof instead of preserving different, merely parsed disk evidence.
        // Approval inputs still cannot replace an existing Final proof.
        let proof_ok =
            old_proof.as_ref().is_ok_and(|stored| proof.is_link() || stored.data() == proof.data());
        let selected = match old_proof {
            Ok(stored) if proof.is_link() || stored.data() == proof.data() => stored,
            Ok(_) => proof.clone(),
            Err(error) if preserve_final => {
                fail!("Cannot reconstruct missing Final proof from Approval: {error}");
            }
            Err(_) => proof.clone(),
        };
        let body_ok = old_body.as_ref().is_ok_and(|bytes| bytes.as_slice() == block.data());
        // Rewriting both artifacts when leaving a damaged archive prevents an
        // archived flag reset from orphaning the other still-valid artifact.
        if !body_ok || !proof_ok {
            self.replace_block_artifacts(&handle, block.data(), selected.data(), is_link)
                .await
                .map_err(publication_durability_failure)?;
        }
        self.archive_manager
            .sync_block_artifacts(&handle, selected.is_link(), observer)
            .await
            .map_err(publication_durability_failure)?;
        Ok((handle, selected))
    }

    pub async fn store_block_data(
        &self,
        block: &BlockStuff,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<BlockResult> {
        let _tc = time_checker!(|| format!("store_block_data {}", block.id()), 100);
        let mut result = self.create_or_load_block_handle(
            block.id(),
            Some(block.block()?),
            None,
            callback.clone(),
        )?;
        let handle = result.clone().to_non_updated().ok_or_else(|| {
            error!(
                "INTERNAL ERROR: block {} result mismatch in store_block_data {:?}",
                block.id(),
                result
            )
        })?;
        let entry_id = PackageEntryId::Block(block.id());
        if !handle.has_data() || !self.archive_manager.check_file(&handle, &entry_id) {
            let _lock = handle.block_file_lock().write().await;
            if !handle.has_data() || !self.archive_manager.check_file(&handle, &entry_id) {
                self.archive_manager.add_file(&entry_id, block.data()).await?;
                if handle.set_data() {
                    self.store_block_handle(&handle, callback)?;
                    result = BlockResult::with_status(handle.clone(), DataStatus::Updated)
                }
            }
        }
        Ok(result)
    }

    pub async fn load_block_data(&self, handle: &Arc<BlockHandle>) -> Result<BlockStuff> {
        let _tc = time_checker!(|| format!("load_block_data {}", handle.id()), 100);
        let raw_block = self.load_block_data_raw(handle).await?;
        BlockStuff::deserialize_block(handle.id().clone(), Arc::new(raw_block))
    }

    /// Physical bounded lookup, independent of stale has-data flags. Budget
    /// rejection never mutates metadata or falls back to an unlimited loader.
    pub async fn load_block_data_raw_bounded(
        &self,
        handle: &Arc<BlockHandle>,
        limits: storage::archives::bounded_read::ArchiveReadLimits,
    ) -> Result<Vec<u8>> {
        self.archive_manager
            .get_file_bounded(handle, &PackageEntryId::Block(handle.id()), limits)
            .await
    }

    pub async fn load_block_proof_raw_bounded(
        &self,
        handle: &Arc<BlockHandle>,
        is_link: bool,
        limits: storage::archives::bounded_read::ArchiveReadLimits,
    ) -> Result<Vec<u8>> {
        let entry = if is_link {
            PackageEntryId::ProofLink(handle.id())
        } else {
            PackageEntryId::Proof(handle.id())
        };
        self.archive_manager.get_file_bounded(handle, &entry, limits).await
    }

    pub async fn load_block_data_raw(&self, handle: &Arc<BlockHandle>) -> Result<Vec<u8>> {
        let _tc = time_checker!(|| format!("load_block_data_raw {}", handle.id()), 100);
        if !handle.has_data() {
            fail!("This block is not stored yet: {handle:?}");
        }
        let entry_id = PackageEntryId::Block(handle.id());
        self.load_artifact_raw(handle, &entry_id, || handle.reset_data()).await
    }

    /// A block that the archive has lost is marked as not stored, so that it
    /// can be stored again. If its data may be intact, nothing is changed: with
    /// the cause gone, the block is read again.
    async fn load_artifact_raw(
        &self,
        handle: &Arc<BlockHandle>,
        entry_id: &PackageEntryId<&BlockIdExt>,
        reset: impl FnOnce(),
    ) -> Result<Vec<u8>> {
        use storage::archives::bounded_read::may_be_intact;
        match self.archive_manager.get_file(handle, entry_id).await {
            Err(e) if handle.is_archived() && !may_be_intact(&e) => (),
            result => return result,
        }
        // The block can have been replaced or moved during the read. The lock
        // excludes both, so what fails now is what the flags stand for.
        let _routing = handle.archive_routing_lock().lock().await;
        match self.archive_manager.get_file(handle, entry_id).await {
            Err(e) if handle.is_archived() && !may_be_intact(&e) => {
                log::error!("Archive corrupted for {entry_id}: {e}. Resetting flags for retry.");
                reset();
                handle.reset_archived();
                self.store_block_handle(handle, None)?;
                Err(e)
            }
            result => result,
        }
    }

    pub async fn lookup_block_by_seqno(
        &self,
        prefix: &AccountIdPrefixFull,
        seqno: u32,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        let _tc = time_checker!(|| format!("lookup_block_by_seqno {} {}", prefix, seqno), 20);
        self.archive_manager.lookup_block_by_seqno(prefix, seqno).await
    }

    pub async fn lookup_block_by_lt(
        &self,
        prefix: &AccountIdPrefixFull,
        lt: u64,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        let _tc = time_checker!(|| format!("lookup_block_by_lt {} {}", prefix, lt), 20);
        self.archive_manager.lookup_block_by_lt(prefix, lt).await
    }

    pub async fn lookup_blocks_by_utime<'a>(
        &self,
        prefix: &AccountIdPrefixFull,
        utime: u32,
        f: Box<dyn FnMut(BlockIdExt, Vec<u8>) -> Result<bool> + Send + 'a>,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("lookup_blocks_by_utime {} {}", prefix, utime), 20);
        self.archive_manager.lookup_blocks_by_utime(prefix, utime, f).await
    }

    pub async fn store_block_proof(
        &self,
        id: &BlockIdExt,
        handle: Option<Arc<BlockHandle>>,
        proof: &BlockProofStuff,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<BlockResult> {
        let _tc = time_checker!(|| format!("store_block_proof {}", proof.id()), 100);

        if let Some(handle) = &handle {
            if handle.id() != id {
                fail!("Block handle and id mismatch: {} vs {}", handle.id(), id)
            }
        }
        if id != proof.id() {
            fail!(NodeError::InvalidArg("`proof` and `id` mismatch".to_string()))
        }

        let mut result = if let Some(handle) = handle {
            BlockResult::with_status(handle, DataStatus::Fetched)
        } else {
            let (virt_block, _) = proof.virtualize_block()?;
            self.create_or_load_block_handle(id, Some(&virt_block), None, callback.clone())?
        };
        let handle = result.clone().to_non_updated().ok_or_else(|| {
            error!("INTERNAL ERROR: block {} result mismatch in store_block_proof", id)
        })?;
        if proof.is_link() {
            let entry_id = PackageEntryId::ProofLink(id);
            if !handle.has_proof_link() || !self.archive_manager.check_file(&handle, &entry_id) {
                let _lock = handle.proof_file_lock().write().await;
                if !handle.has_proof_link() || !self.archive_manager.check_file(&handle, &entry_id)
                {
                    let entry_id = PackageEntryId::ProofLink(id);
                    self.archive_manager.add_file(&entry_id, proof.data()).await?;
                    if handle.set_proof_link() {
                        self.store_block_handle(&handle, callback)?;
                        result = BlockResult::with_status(handle.clone(), DataStatus::Updated)
                    }
                }
            }
        } else {
            let entry_id = PackageEntryId::Proof(id);
            if !handle.has_proof() || !self.archive_manager.check_file(&handle, &entry_id) {
                let _lock = handle.proof_file_lock().write().await;
                if !handle.has_proof() || !self.archive_manager.check_file(&handle, &entry_id) {
                    let entry_id = PackageEntryId::Proof(id);
                    self.archive_manager.add_file(&entry_id, proof.data()).await?;
                    if handle.set_proof() {
                        self.store_block_handle(&handle, callback)?;
                        result = BlockResult::with_status(handle.clone(), DataStatus::Updated)
                    }
                }
            }
        }
        Ok(result)
    }

    pub async fn load_block_proof(
        &self,
        handle: &Arc<BlockHandle>,
        is_link: bool,
    ) -> Result<BlockProofStuff> {
        let _tc = time_checker!(
            || format!("load_block_proof{} {}", if is_link { " link" } else { "" }, handle.id()),
            100
        );
        let raw_proof = self.load_block_proof_raw_(handle, is_link).await?;
        BlockProofStuff::deserialize(handle.id(), raw_proof, is_link)
    }

    pub async fn load_block_proof_raw(
        &self,
        handle: &Arc<BlockHandle>,
        is_link: bool,
    ) -> Result<Vec<u8>> {
        let _tc = time_checker!(
            || format!(
                "load_block_proof_raw{} {}",
                if is_link { " link" } else { "" },
                handle.id()
            ),
            100
        );
        self.load_block_proof_raw_(handle, is_link).await
    }

    async fn load_block_proof_raw_(
        &self,
        handle: &Arc<BlockHandle>,
        is_link: bool,
    ) -> Result<Vec<u8>> {
        let (entry_id, inited) = if is_link {
            (PackageEntryId::ProofLink(handle.id()), handle.has_proof_link())
        } else {
            (PackageEntryId::Proof(handle.id()), handle.has_proof())
        };
        if !inited {
            let suffix = if is_link { "link" } else { "" };
            fail!("This proof{suffix} is not in the archive: {handle:?}");
        }
        let reset = || {
            if is_link {
                handle.reset_proof_link();
            } else {
                handle.reset_proof();
            }
        };
        self.load_artifact_raw(handle, &entry_id, reset).await
    }

    pub(crate) async fn import_verified_pss(
        &self,
        handle: &Arc<BlockHandle>,
        expected_root: &UInt256,
        produce: impl FnOnce(&mut storage::shardstate_db_async::PssCellImport<'_>) -> Result<Cell>
            + Send
            + 'static,
    ) -> Result<Cell> {
        let _lock = handle.saving_state_lock().lock().await;
        let StateDb::Dynamic(db) = &self.state_db else {
            fail!("Persistent state import requires the dynamic state database");
        };
        let root = if handle.has_saved_state() {
            let state = self.load_shard_state_dynamic(handle.id())?;
            state.verify_state_root(handle.id(), expected_root)?;
            state.root_cell().clone()
        } else {
            db.import_verified_pss(handle.id(), expected_root.clone(), produce).await?
        };
        handle.set_state();
        handle.set_state_saved();
        // A retry must synchronize the current flags even if the last handle
        // write failed after updating the in-memory handle.
        self.block_handle_storage.save_handle_durable(handle).await?;
        Ok(root)
    }

    pub async fn store_shard_state_dynamic(
        &self,
        handle: &Arc<BlockHandle>,
        state: &Arc<ShardStateStuff>,
        callback_handle: Option<Arc<dyn block_handle_db::Callback>>,
        callback_ss: Option<Arc<dyn storage::shardstate_db_async::Callback>>,
        force: bool,
    ) -> Result<(Arc<ShardStateStuff>, bool)> {
        let timeout = 30;
        let _tc =
            time_checker!(|| format!("store_shard_state_dynamic {}", state.block_id()), timeout);

        if handle.id() != state.block_id() {
            fail!(NodeError::InvalidArg("`state` and `handle` mismatch".to_string()))
        }
        let _lock = handle.saving_state_lock().lock().await;
        if force || !handle.has_saved_state() {
            match &self.state_db {
                StateDb::Archive(db) => {
                    let state = state.clone();
                    let db = db.clone();
                    let state_root = state.root_cell().clone();
                    // The archival state DB is a separate physical database:
                    // sync it before anything advertises the state as saved.
                    tokio::task::spawn_blocking(move || {
                        db.put(state.block_id(), state.root_cell().clone())?;
                        db.sync_wal()
                    })
                    .await??;
                    let flagged = handle.set_state() | handle.set_state_saved();
                    if let Some(callback) = callback_ss {
                        self.block_handle_storage.save_handle_durable(handle).await?;
                        callback.invoke(Job::PutState(state_root, handle.id().clone())).await;
                        if flagged && callback_handle.is_some() {
                            self.store_block_handle(handle, callback_handle)?;
                        }
                    } else if flagged {
                        self.store_block_handle(handle, callback_handle)?;
                    }
                }
                StateDb::Dynamic(db) => {
                    let callback = SsCallback::new(
                        handle.clone(),
                        self.block_handle_storage.clone(),
                        callback_ss,
                    );
                    let callback =
                        Some(Arc::new(callback) as Arc<dyn storage::shardstate_db_async::Callback>);
                    // The dynamic state DB shares the node DB's WAL with the
                    // handle table (see `construct`), so the synchronized
                    // handle commit in `SsCallback` also covers the state.
                    db.put(state.block_id(), state.root_cell().clone(), callback).await?;
                    if handle.set_state() {
                        self.store_block_handle(handle, callback_handle)?;
                    }
                }
            }
            Ok((state.clone(), true))
        } else {
            Ok((self.load_shard_state_dynamic(handle.id())?, false))
        }
    }

    pub async fn store_state_update(
        &self,
        handle: &Arc<BlockHandle>,
        state_update: Cell,
    ) -> Result<()> {
        let timeout = 30;
        let _tc = time_checker!(|| format!("store_state_update {}", handle.id()), timeout);

        let _lock = handle.saving_state_lock().lock().await;
        if !handle.has_saved_state() {
            match &self.state_db {
                StateDb::Archive(db) => {
                    let db = db.clone();
                    let id = handle.id().clone();
                    // Separate physical database: durable before the flags.
                    tokio::task::spawn_blocking(move || {
                        db.put_update(&id, state_update)?;
                        db.sync_wal()
                    })
                    .await??;
                    if handle.set_state() | handle.set_state_saved() {
                        self.store_block_handle(handle, None)?;
                    }
                }
                _ => {
                    fail!("store_state_update is only supported in archival mode")
                }
            }
        }

        Ok(())
    }

    pub(crate) fn load_shard_state_bounded<T>(
        &self,
        id: &BlockIdExt,
        budget: &dyn storage::bounded_cell::CellReadBudget,
        pin: impl FnOnce(u64) -> Result<T>,
    ) -> Result<(Arc<ShardStateStuff>, T)> {
        let (root, lease) = match &self.state_db {
            StateDb::Dynamic(db) => db.get_detached(id, budget, pin)?,
            StateDb::Archive(db) => db.get_detached(id, budget, pin)?,
        };
        let state = ShardStateStuff::from_root_cell(
            id.clone(),
            root,
            #[cfg(feature = "telemetry")]
            &self.telemetry,
            &self.allocated,
        )?;
        Ok((state, lease))
    }

    pub(crate) fn load_pinned_state_root<T>(
        &self,
        id: &BlockIdExt,
        pin: impl FnOnce(u64) -> Result<T>,
    ) -> Result<(Cell, T)> {
        match &self.state_db {
            StateDb::Dynamic(db) => db.get_pinned_local(id, pin),
            StateDb::Archive(db) => db.get_pinned_local(id, pin),
        }
    }

    pub(crate) fn load_shard_state_for_gc_floor<T>(
        &self,
        id: &BlockIdExt,
        pin: impl FnOnce(u64) -> Result<T>,
    ) -> Result<(Arc<ShardStateStuff>, T)> {
        let (root, lease) = match &self.state_db {
            StateDb::Dynamic(db) => db.get_pinned_local(id, pin)?,
            StateDb::Archive(db) => db.get_pinned_local(id, pin)?,
        };
        // Zerostates have their state hash in the full block ID itself. For
        // later blocks the state index was populated at authenticated apply.
        if id.seq_no() == 0 && root.repr_hash() != id.root_hash() {
            fail!("GC floor zerostate hash mismatch for {id}");
        }
        let state = ShardStateStuff::from_root_cell(
            id.clone(),
            root,
            #[cfg(feature = "telemetry")]
            &self.telemetry,
            &self.allocated,
        )?;
        Ok((state, lease))
    }

    pub fn load_shard_state_dynamic(&self, id: &BlockIdExt) -> Result<Arc<ShardStateStuff>> {
        let _tc = time_checker!(|| format!("load_shard_state_dynamic {}", id), 30);

        let handle = self
            .load_block_handle(id)?
            .ok_or_else(|| error!("Cannot load handle for block {}", id))?;

        if !handle.has_saved_state() {
            fail!("ShardState is not saved for {}", id);
        }

        let root_cell = self.state_db.get(handle.id())?;

        ShardStateStuff::from_root_cell(
            handle.id().clone(),
            root_cell,
            #[cfg(feature = "telemetry")]
            &self.telemetry,
            &self.allocated,
        )
    }

    pub fn load_cell(&self, id: &UInt256) -> Result<Cell> {
        let _tc = time_checker!(|| format!("load_cell {}", id), 30);
        self.state_db.get_cell(id)
    }

    pub fn shard_state_persistent_write_obj(
        &self,
        id: &PersistentStatePartId,
    ) -> Result<impl Write + Seek> {
        let id: PersistentStatePartKey = id.into();
        self.shard_state_persistent_db.get_write_object(&id)
    }

    pub fn finalize_shard_state_persistent(
        &self,
        id: &PersistentStatePartId,
        _obj: impl Write + Seek,
    ) -> Result<()> {
        let id: PersistentStatePartKey = id.into();
        self.shard_state_persistent_db.finalize_write_object(&id)
    }

    #[allow(dead_code)]
    pub fn shard_state_persistent_read_obj(
        &self,
        id: &PersistentStatePartId,
    ) -> Result<impl Read + Seek> {
        let id: PersistentStatePartKey = id.into();
        self.shard_state_persistent_db.get_read_object(&id)
    }

    pub async fn store_shard_state_persistent_part_fast(
        &self,
        handle: &Arc<BlockHandle>,
        id: &PersistentStatePartId,
        root: Cell,
        abort: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<()> {
        log::info!("store_shard_state_persistent_part_fast {}", id);
        let shard_state_persistent_db = self.shard_state_persistent_db.clone();
        let db_key: PersistentStatePartKey = id.into();
        let id_owned = id.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let now = std::time::Instant::now();
            let writer = ChunkedBocWriter::with_params(
                [root],
                MAX_SAFE_DEPTH,
                BocFlags::all(),
                abort.deref(),
            )?;
            let cells_count = writer.cells_count();
            let arrange_time = now.elapsed();
            let mut dest = shard_state_persistent_db.get_write_object(&db_key)?;
            writer.write(&mut dest)?;
            let write_time = now.elapsed();
            log::info!(
                "store_shard_state_persistent_part_fast {id_owned} DONE; cells {cells_count}, \
                TIME: arrange {arrange_time:#?}, write {:#?}, total {write_time:#?}",
                write_time - arrange_time
            );
            drop(dest);
            shard_state_persistent_db.finalize_write_object(&db_key)?;
            Ok(())
        })
        .await??;
        if (id.is_whole_state() || id.is_head()) && handle.set_persistent_state() {
            self.store_block_handle(handle, None)?;
        }
        Ok(())
    }

    pub async fn store_shard_state_persistent_part(
        &self,
        handle: &Arc<BlockHandle>,
        id: &PersistentStatePartId,
        part: Cell,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
        abort: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<()> {
        log::info!("store_shard_state_persistent_part {}", id);
        if handle.id() != id.block_id() {
            fail!("part id and handle id mismatch")
        }
        if handle.has_persistent_state() {
            log::info!("store_shard_state_persistent_part {}: already saved", id);
        } else {
            tokio::task::spawn_blocking({
                let state_db = self.state_db.clone();
                let shard_state_persistent_db = self.shard_state_persistent_db.clone();
                let db_key: PersistentStatePartKey = id.into();
                let id = id.clone();

                move || -> Result<()> {
                    log::debug!(
                        "store_shard_state_persistent_part {id}, root: {:x}",
                        part.repr_hash()
                    );
                    let now = std::time::Instant::now();
                    let mut dest = shard_state_persistent_db.get_write_object(&db_key)?;
                    if id.is_head() {
                        // Header's cells aren't stored in cells db, so we use simple boc writer
                        let writer = BocWriter::with_params(
                            [part],
                            MAX_SAFE_DEPTH,
                            BocFlags::all(),
                            abort.deref(),
                        )?;
                        writer.write(&mut dest)?;
                        log::info!("store_shard_state_persistent_part (head) {} DONE", id);
                    } else {
                        let max_inmemory_cells = 100;

                        // Other parts' cells are stored in cells db, so we use big boc writer
                        // which is optimized to use existing cells key-value storage

                        // In case of pss part the root cell and some number of refs
                        // may not be stored in cells db, due to hashmap split procedure.
                        // So we pass the root into the adapter.
                        // The adapter determines which cells are not stored in the DB
                        // and remembers their data in memory.
                        // The adapter does not store the cell (don't keep references), only data.
                        // The maximum number of cells to store in memory is limited
                        let cells_storage =
                            state_db.create_hashed_cell_storage(Some(&part), max_inmemory_cells)?;
                        let writer = BigBocWriter::with_params(
                            [part],
                            MAX_SAFE_DEPTH,
                            BocFlags::all(),
                            abort.deref(),
                            cells_storage,
                        )?;
                        let arrange_time = now.elapsed();
                        let cells_count = writer.cells_count();
                        writer.write(&mut dest)?;
                        let total_time = now.elapsed();
                        log::info!(
                            "store_shard_state_persistent_part {} DONE; \
                        cells {}, TIME: arrange {:#?}, write {:#?}, total {:#?}",
                            id,
                            cells_count,
                            arrange_time,
                            total_time - arrange_time,
                            total_time
                        );
                        metrics::histogram!("rtos_node_db_persistent_state_write_seconds")
                            .record(total_time);
                    }
                    drop(dest);
                    shard_state_persistent_db.finalize_write_object(&db_key)?;
                    Ok(())
                }
            })
            .await??;
            if (id.is_whole_state() || id.is_head()) && handle.set_persistent_state() {
                self.store_block_handle(handle, callback)?;
            }
        }
        Ok(())
    }

    pub async fn store_shard_state_persistent_raw(
        &self,
        handle: &Arc<BlockHandle>,
        state_data: &[u8],
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        let _tc = time_checker!(
            || format!("store_shard_state_persistent_raw {}", handle.id()),
            state_data.len() as u64 / 1000 + 10
        );
        let missing_zero_file = handle.id().seq_no() == 0
            && !self.shard_state_persistent_db.contains(handle.id()).await?;
        if !handle.has_persistent_state() || missing_zero_file {
            if handle.id().seq_no() == 0 {
                // A zero file may be missing after an older workchain PSS
                // expiry. Only its original, pinned bytes may fill that gap.
                if UInt256::calc_file_hash(state_data) != *handle.id().file_hash() {
                    fail!("Zero-state file differs from pinned file hash");
                }
                let root = rtos_block::read_single_root_boc(state_data)?;
                if root.repr_hash() != handle.id().root_hash() {
                    fail!("Zero-state file differs from pinned root");
                }
                let header = <rtos_block::ShardStateUnsplit as rtos_block::Deserializable>::construct_from_cell(root)?;
                if header.seq_no() != 0 || header.shard() != handle.id().shard() {
                    fail!("Zero-state file header differs from pinned identity");
                }
            }
            self.shard_state_persistent_db.write_whole_file(handle.id(), state_data).await?;
            if handle.set_persistent_state() {
                self.store_block_handle(handle, callback)?;
            }
        }
        Ok(())
    }

    pub(crate) async fn store_persistent_state_flag(
        &self,
        handle: &Arc<BlockHandle>,
    ) -> Result<()> {
        handle.set_persistent_state();
        self.block_handle_storage.save_handle_durable(handle).await
    }

    pub async fn load_shard_state_persistent_slice(
        &self,
        id: &PersistentStatePartId,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        let key: PersistentStatePartKey = id.into();
        let _tc = time_checker!(|| format!("load_shard_state_persistent_slice {}", id), 200);
        let full_lenth = self.load_shard_state_persistent_size(id).await?;
        if offset > full_lenth {
            fail!("offset is greater than full length");
        }
        if offset == full_lenth {
            Ok(vec![])
        } else {
            let length = min(length, full_lenth - offset);
            let data = self.shard_state_persistent_db.read_file_part(&key, offset, length).await?;
            Ok(data)
        }
    }

    pub async fn load_shard_state_persistent_to(
        &self,
        id: &PersistentStatePartId,
        dest: &mut Vec<u8>,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("load_shard_state_persistent_to {}", id), 1000);
        let id: PersistentStatePartKey = id.into();
        self.shard_state_persistent_db.read_whole_file_to(&id, dest).await
    }

    pub fn load_shard_state_persistent_obj(
        &self,
        id: &PersistentStatePartId,
    ) -> Result<impl Read + Seek> {
        let _tc = time_checker!(|| format!("load_shard_state_persistent_obj {}", id), 10);
        let key: PersistentStatePartKey = id.into();
        self.shard_state_persistent_db.get_read_object(&key)
    }

    /// Spools are named files, closed between verification and replay, in a
    /// directory that a read-write open clears of files left by a stop.
    pub(crate) fn create_persistent_state_spool(&self) -> Result<tempfile::NamedTempFile> {
        let dir = Path::new(&self.config.db_directory).join(PSS_SPOOL_DIR);
        std::fs::create_dir_all(&dir)?;
        Ok(tempfile::NamedTempFile::new_in(dir)?)
    }

    pub async fn load_shard_state_persistent_size(
        &self,
        id: &PersistentStatePartId,
    ) -> Result<u64> {
        let _tc = time_checker!(|| format!("load_shard_state_persistent_size {}", id), 50);
        let id: PersistentStatePartKey = id.into();
        self.shard_state_persistent_db.get_file_size(&id).await
    }

    pub async fn cleanup_shard_states_persistent(&self) -> Result<()> {
        let _tc = time_checker!(|| "shard_state_persistent_gc", 5000);
        self.shard_state_persistent_db.cleanup_tmp()?;
        Ok(())
    }

    pub async fn shard_state_persistent_gc(
        &self,
        calc_ttl: impl Fn(u32) -> (u32, bool),
        zerostate_id: &BlockIdExt,
    ) -> Result<()> {
        let _tc = time_checker!(|| "shard_state_persistent_gc", 5000);
        let mut for_delete = HashSet::new();
        self.shard_state_persistent_db.for_each_key(&mut |key| {
            let root_hash = UInt256::from(&key[..32]);

            if &root_hash == zerostate_id.root_hash() {
                log::info!("  Zerostate: {:x}", zerostate_id.root_hash());
                return Ok(true);
            }

            let convert_to_utc = |t| {
                chrono::prelude::DateTime::<chrono::Utc>::from(
                    UNIX_EPOCH + Duration::from_secs(t as u64),
                )
                .naive_utc()
            };

            match self.block_handle_storage.load_handle_by_root_hash(&root_hash)? {
                None => {
                    log::warn!("shard_state_persistent_gc: can't load handle for {:x}", root_hash)
                }
                Some(handle) => {
                    // Native ZeroState files are permanent for every workchain.
                    if handle.id().seq_no() == 0 {
                        return Ok(true);
                    }
                    let gen_utime = handle.gen_utime();
                    let (ttl, expired) = calc_ttl(gen_utime);
                    log::info!(
                        "{} Persistent state: {:x}, mc block: {}, \
                        gen_utime: {} UTC ({}), expired at: {} UTC ({})",
                        if expired { "X" } else { " " },
                        root_hash,
                        handle.masterchain_ref_seq_no(),
                        convert_to_utc(gen_utime),
                        handle.gen_utime(),
                        convert_to_utc(ttl),
                        ttl
                    );
                    if expired {
                        for_delete.insert(handle.id().clone());
                    }
                }
            }
            Ok(true)
        })?;

        for id in for_delete {
            let protection = self.repair_leases.protection();
            let _deletion = protection.deletion().await;
            if protection.state(&id) {
                continue;
            }
            match self.shard_state_persistent_db.delete_file(&id).await {
                Ok(_) => log::debug!("shard_state_persistent_gc: {:x} deleted", id.root_hash()),
                Err(e) => log::warn!(
                    "shard_state_persistent_gc: can't delete {:x}: {}",
                    id.root_hash(),
                    e
                ),
            }
        }

        Ok(())
    }

    pub fn store_block_prev1(
        &self,
        handle: &Arc<BlockHandle>,
        prev: &BlockIdExt,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        self.store_block_linkage(
            handle,
            prev,
            &self.prev1_block_db,
            "store_block_prev1",
            |handle| handle.has_prev1(),
            |handle| handle.set_prev1(),
            callback,
        )
    }

    pub fn load_block_prev1(&self, id: &BlockIdExt) -> Result<BlockIdExt> {
        self.load_block_linkage(id, &self.prev1_block_db, "load_block_prev1")?
            .ok_or_else(|| error!("No prev1 block for {}", id))
    }

    pub fn store_block_prev2(
        &self,
        handle: &Arc<BlockHandle>,
        prev2: &BlockIdExt,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        self.store_block_linkage(
            handle,
            prev2,
            &self.prev2_block_db,
            "store_block_prev2",
            |handle| handle.has_prev2(),
            |handle| handle.set_prev2(),
            callback,
        )
    }

    pub fn load_block_prev2(&self, id: &BlockIdExt) -> Result<Option<BlockIdExt>> {
        self.load_block_linkage(id, &self.prev2_block_db, "load_block_prev2")
    }

    pub fn store_block_next1(
        &self,
        handle: &Arc<BlockHandle>,
        next: &BlockIdExt,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        self.store_block_linkage(
            handle,
            next,
            &self.next1_block_db,
            "store_block_next1",
            |handle| handle.has_next1(),
            |handle| handle.set_next1(),
            callback,
        )
    }

    pub fn load_block_next1(&self, id: &BlockIdExt) -> Result<BlockIdExt> {
        self.load_block_linkage(id, &self.next1_block_db, "load_block_next1")?
            .ok_or_else(|| error!("No next1 block for {}", id))
    }

    pub fn store_block_next2(
        &self,
        handle: &Arc<BlockHandle>,
        next2: &BlockIdExt,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        self.store_block_linkage(
            handle,
            next2,
            &self.next2_block_db,
            "store_block_next2",
            |handle| handle.has_next2(),
            |handle| handle.set_next2(),
            callback,
        )
    }

    pub fn load_block_next2(&self, id: &BlockIdExt) -> Result<Option<BlockIdExt>> {
        self.load_block_linkage(id, &self.next2_block_db, "load_block_next2")
    }

    pub fn store_block_applied(
        &self,
        handle: &Arc<BlockHandle>,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<bool> {
        let _tc = time_checker!(|| format!("store_block_applied {}", handle.id()), 30);
        if handle.set_block_applied() {
            self.store_block_handle(handle, callback)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Like `store_block_applied`, but returns only after the applied flag is
    /// durable, so an apply that reports success through this cannot lose it in
    /// a crash. It does not wait for other queued writes;
    /// `sync_publication_metadata` does.
    pub async fn store_block_applied_durable(&self, handle: &Arc<BlockHandle>) -> Result<bool> {
        let _tc = time_checker!(|| format!("store_block_applied_durable {}", handle.id()), 30);
        let newly = handle.set_block_applied();
        // Also re-save an already applied handle: its flag may still be queued.
        self.block_handle_storage.save_handle_durable(handle).await?;
        Ok(newly)
    }

    pub async fn archive_block(
        &self,
        id: &BlockIdExt,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("archive_block {}", id), 200);
        let handle = self
            .load_block_handle(id)?
            .ok_or_else(|| error!("Cannot load handle for archiving block {}", id))?;
        // Even an in-memory archived flag cannot bypass closed admission after
        // an uncertain metadata result. Acquire before inspecting that flag.
        let permit = self
            .archive_admission
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| error!("Archive migration admission stopped"))?;
        let io_custody = self.archive_io_owners.enter()?;
        let manager = self.archive_manager.clone();
        let handles = self.block_handle_storage.clone();
        let tasks = self.archive_tasks.clone();
        let admission = self.archive_admission.clone();
        let observer = self.publication_sync_observer();
        let block_id = id.clone();
        #[cfg(test)]
        let gate = self.archive_test_gate.lock().unwrap().take();
        #[cfg(test)]
        let enqueue_test_gate = self.archive_enqueue_test_gate.lock().unwrap().take();
        let (sent, received) = tokio::sync::oneshot::channel();
        self.archive_tasks.spawn("archive migration IO", async move {
            let _permit = permit;
            let owner_custody = io_custody;
            #[cfg(test)]
            if let Some((entered, release)) = gate {
                entered.notify_one();
                release.notified().await;
            }
            // This worker is not abortable by the observation future. Package IO,
            // migration flag and deletion gate all live inside its awaited work.
            use futures::FutureExt;
            let result = std::panic::AssertUnwindSafe(manager.move_to_archive_with_completion(
                &handle,
                || {
                    let handles = handles.clone();
                    let handle = handle.clone();
                    let callback = callback.clone();
                    let observer = observer.clone();
                    let queue_custody = owner_custody.clone();
                    #[cfg(test)]
                    let enqueue_test_gate = enqueue_test_gate.clone();
                    async move {
                        if handle.set_archived() {
                            handles.save_handle_with_archive_custody(
                                &handle,
                                callback,
                                queue_custody.clone(),
                            )?;
                        }
                        #[cfg(test)]
                        if let Some((entered, release)) = enqueue_test_gate {
                            entered.notify_one();
                            release.notified().await;
                            panic!("controlled archive owner panic after handle enqueue");
                        }
                        handles
                            .sync_pending_observed_with_archive_custody(observer, queue_custody)
                            .await
                    }
                },
            ))
            .catch_unwind()
            .await
            .map_err(|_| error!("Archive migration panicked for {block_id}"))
            .and_then(|result| result)
            .map_err(|err| err.context(format!("Failed to move block to archive: {block_id}")));
            if let Err(error) = &result {
                admission.close();
                tasks.record_error(format!("archive migration {block_id}: {error}"));
            }
            let _ = sent.send(result);
        })?;
        received.await.map_err(|error| error!("Archive migration owner failed: {error}"))?
    }

    #[allow(dead_code)]
    pub fn drop_full_node_state(&self, key: &'static str) -> Result<()> {
        let _tc = time_checker!(|| format!("drop_full_node_state {}", key), 30);
        self.block_handle_storage.drop_full_node_state(key.to_string())
    }

    pub fn load_full_node_state(&self, key: &'static str) -> Result<Option<Arc<BlockIdExt>>> {
        let _tc = time_checker!(|| format!("load_full_node_state {}", key), 30);
        self.block_handle_storage.load_full_node_state(key)
    }

    pub fn save_full_node_state(&self, key: &'static str, block_id: &BlockIdExt) -> Result<()> {
        let _tc = time_checker!(|| format!("save_full_node_state {}", key), 30);
        self.block_handle_storage.save_full_node_state(key.to_string(), block_id)
    }

    /// Publishes the initial fully admitted cold-start checkpoint. Warm
    /// recovery uses the masterchain pointer to recognize this entire cohort.
    pub(crate) fn commit_cold_bootstrap_checkpoint(&self, id: &BlockIdExt) -> Result<()> {
        self.block_handle_storage.write_full_node_state_batch_sync(&[
            (LAST_APPLIED_MC_BLOCK, id),
            (SHARD_CLIENT_MC_BLOCK, id),
            (PSS_KEEPER_MC_BLOCK, id),
            (ARCHIVES_GC_BLOCK, id),
        ])
    }

    /// Saves a block-id pointer and returns after it, and every write queued
    /// before it, is durable. For pointers whose consumers must not move on
    /// before they survive a crash (shard client, init block, GC floors).
    pub async fn save_full_node_state_durable(
        &self,
        key: &'static str,
        block_id: &BlockIdExt,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("save_full_node_state_durable {}", key), 30);
        self.block_handle_storage.save_full_node_state_durable(key.to_string(), block_id).await
    }

    /// Deletes a block-id pointer and returns after the deletion is durable.
    pub async fn drop_full_node_state_durable(&self, key: &'static str) -> Result<()> {
        self.block_handle_storage.drop_full_node_state_durable(key.to_string()).await
    }

    /// Switches the validator-state DB to a fresh WAL (tests only), so its
    /// next write must allocate.
    #[cfg(test)]
    pub(crate) fn rotate_validator_state_wal_for_test(&self) -> Result<()> {
        self.block_handle_storage.flush_validator_state()
    }

    /// Actual physical owners, retained until the SST fixture has drained every
    /// producer and completed native close. Never used by production callers.
    #[cfg(test)]
    pub(crate) fn sst_databases_for_test(&self) -> (Arc<RocksDb>, Arc<RocksDb>) {
        (self.recovery_node_db.clone(), self.catchain_db.clone())
    }

    /// Refuses a truncation whose new head lies below the durable
    /// validator-cleanup GC floor, or when that key is malformed.
    pub(crate) fn check_truncation_above_cleanup_floor(&self, new_head_seqno: u32) -> Result<()> {
        use consensus_common::validator_cleanup::{decode_checkpoint, GC_FLOOR_KEY};
        let Some(value) = self.load_validator_state_key_bounded(GC_FLOOR_KEY, 256)? else {
            return Ok(());
        };
        let floor = decode_checkpoint(&value)
            .ok_or_else(|| error!("Malformed validator-cleanup GC floor; truncation refused"))?;
        if floor.seq_no() > new_head_seqno {
            fail!("Truncation to {new_head_seqno} would go below the cleanup floor {floor}");
        }
        Ok(())
    }

    /// `save_validator_state` as one synced write, readable by
    /// `load_validator_state`.
    pub fn save_validator_state_sync(
        &self,
        key: &'static str,
        block_id: &BlockIdExt,
    ) -> Result<()> {
        let value = storage::traits::Serializable::serialize(block_id).as_ref().to_vec();
        self.block_handle_storage.write_validator_state_batch_sync(&[(key.to_owned(), value)], &[])
    }

    pub fn drop_validator_state(&self, key: &'static str) -> Result<()> {
        let _tc = time_checker!(|| format!("drop_validator_state {}", key), 30);
        self.block_handle_storage.drop_validator_state(key.to_string())
    }

    pub fn load_validator_state(&self, key: &'static str) -> Result<Option<Arc<BlockIdExt>>> {
        let _tc = time_checker!(|| format!("load_validator_state {}", key), 30);
        self.block_handle_storage.load_validator_state(key)
    }

    pub fn save_validator_state(&self, key: &'static str, block_id: &BlockIdExt) -> Result<()> {
        let _tc = time_checker!(|| format!("save_validator_state {}", key), 30);
        self.block_handle_storage.save_validator_state(key.to_string(), block_id)
    }

    pub fn drop_validator_state_raw(&self, key: &'static str) -> Result<()> {
        let _tc = time_checker!(|| format!("drop_validator_state_raw {}", key), 30);
        self.block_handle_storage.drop_validator_state_raw(key)
    }

    pub fn load_validator_state_raw(&self, key: &'static str) -> Result<Option<Vec<u8>>> {
        let _tc = time_checker!(|| format!("load_validator_state_raw {}", key), 30);
        self.block_handle_storage.load_validator_state_raw(key)
    }

    pub fn save_validator_state_raw(&self, key: &'static str, data: &[u8]) -> Result<()> {
        let _tc = time_checker!(|| format!("save_validator_state_raw {}", key), 30);
        self.block_handle_storage.save_validator_state_raw(key, data)
    }

    #[cfg(test)]
    pub(crate) fn set_outbox_sync_observer(&self, observer: Option<Arc<OutboxSyncObserver>>) {
        *self.outbox_sync_observer.lock().unwrap() = observer;
    }
    pub fn save_validator_state_raw_sync(&self, key: &'static str, data: &[u8]) -> Result<()> {
        self.block_handle_storage.save_validator_state_raw_sync(key, data)
    }

    /// One propagation outbox write: its puts and deletes, with any further
    /// validator-state keys among the puts, in one synced batch.
    pub fn write_outbox_batch_sync(
        &self,
        puts: &[(String, Vec<u8>)],
        deletes: &[String],
    ) -> Result<()> {
        #[cfg(test)]
        let observer = self.outbox_sync_observer.lock().unwrap().clone();
        #[cfg(test)]
        if let Some(observer) = &observer {
            observer(OutboxSyncBoundary::BeforeWrite, puts, deletes)?;
        }
        self.block_handle_storage.write_validator_state_batch_sync(puts, deletes)?;
        #[cfg(test)]
        if let Some(observer) = &observer {
            observer(OutboxSyncBoundary::AfterSuccessfulSync, puts, deletes)?;
        }
        Ok(())
    }

    /// Atomically puts and deletes several (possibly dynamic) validator-state
    /// keys with one synced batch.
    pub fn write_validator_state_batch_sync(
        &self,
        puts: &[(String, Vec<u8>)],
        deletes: &[String],
    ) -> Result<()> {
        self.block_handle_storage.write_validator_state_batch_sync(puts, deletes)
    }

    pub fn validator_state_prefix_has_key_other_than(
        &self,
        prefix: &str,
        except: &str,
    ) -> Result<bool> {
        self.block_handle_storage.validator_state_prefix_has_key_other_than(prefix, except)
    }

    pub fn scan_validator_state_prefix(
        &self,
        prefix: &str,
        after: &str,
        max_keys: usize,
        max_value_bytes: usize,
    ) -> Result<storage::block_handle_db::ValidatorStatePage> {
        self.block_handle_storage.scan_validator_state_prefix(
            prefix,
            after,
            max_keys,
            max_value_bytes,
        )
    }

    pub fn load_validator_state_key_bounded(
        &self,
        key: &str,
        maximum: usize,
    ) -> Result<Option<Vec<u8>>> {
        self.block_handle_storage.load_validator_state_raw_bounded(key, maximum)
    }

    pub fn load_validator_state_raw_bounded(
        &self,
        key: &'static str,
        maximum: usize,
    ) -> Result<Option<Vec<u8>>> {
        self.block_handle_storage.load_validator_state_raw_bounded(key, maximum)
    }

    pub(crate) fn claim_propagation_outbox_writer(&self) -> Result<PropagationOutboxWriterLease> {
        if self
            .propagation_outbox_writer
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            fail!("A propagation outbox writer already owns this database");
        }
        Ok(PropagationOutboxWriterLease(self.propagation_outbox_writer.clone()))
    }

    pub async fn get_archive_id(&self, mc_seq_no: u32, shard: &ShardIdent) -> Option<u64> {
        let _tc = time_checker!(|| format!("get_archive_id {mc_seq_no} {shard}"), 30);
        self.archive_manager.get_archive_id(mc_seq_no, shard).await
    }

    pub async fn get_archive_slice(
        &self,
        archive_id: u64,
        offset: u64,
        limit: u32,
    ) -> Result<Vec<u8>> {
        let _tc = time_checker!(
            || format!("get_archive_slice id: {archive_id}, offset: {offset}, limit: {limit}"),
            300
        );
        self.archive_manager.get_archive_slice(archive_id, offset, limit).await
    }

    pub async fn clean_unapplied_files(&self, ids: &[BlockIdExt]) {
        let _tc = time_checker!(|| "clean_unapplied_files", 300);
        self.archive_manager.clean_unapplied_files(ids).await;
    }

    #[cfg(test)]
    pub(crate) async fn test_remove_archived_artifacts(&self, id: &BlockIdExt) -> Result<()> {
        let handle =
            self.load_block_handle(id)?.ok_or_else(|| error!("Fault fixture handle absent"))?;
        self.archive_manager.test_remove_archived_artifacts(&handle).await
    }

    #[cfg(test)]
    pub(crate) fn test_pause_archive_gc_selection(
        &self,
    ) -> (tokio::sync::oneshot::Receiver<Vec<u32>>, Arc<tokio::sync::Notify>) {
        self.archive_manager.test_pause_gc_selection()
    }

    /// `LAST_UNNEEDED_KEY_BLOCK` authorizes deletion at startup: providers
    /// drop archive column families below it and unreadable slices below it
    /// leave the index. So it is a deletion authority, not a completion
    /// cursor, and it must be durable before any slice is removed. Its own
    /// justification is the archives-GC progress the caller derived it from,
    /// which a writer barrier makes durable first. Any failure stops before
    /// destructive work.
    pub async fn archive_gc(&self, last_unneeded_key_block: &BlockIdExt) -> Result<()> {
        let _tc = time_checker!(|| format!("archive_gc {}", last_unneeded_key_block), 300);
        self.block_handle_storage.sync_pending().await?;
        self.block_handle_storage
            .save_full_node_state_durable(
                LAST_UNNEEDED_KEY_BLOCK.to_string(),
                last_unneeded_key_block,
            )
            .await?;
        self.archive_manager.gc(last_unneeded_key_block).await;
        Ok(())
    }

    pub fn assign_mc_ref_seq_no(
        &self,
        handle: &Arc<BlockHandle>,
        mc_seq_no: u32,
        callback: Option<Arc<dyn block_handle_db::Callback>>,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("assign_mc_ref_seq_no {}", handle.id()), 30);
        if handle.set_masterchain_ref_seq_no(mc_seq_no)? {
            self.store_block_handle(handle, callback)?;
        }
        Ok(())
    }

    pub fn save_top_shard_block(
        &self,
        id: &TopBlockDescrId,
        tsb: &TopBlockDescrStuff,
    ) -> Result<()> {
        let _tc = time_checker!(|| format!("save_top_shard_block {}", id), 50);
        self.shard_top_blocks_db.put(&id.to_bytes()?, &tsb.to_bytes()?)
    }

    pub fn load_all_top_shard_blocks(
        &self,
    ) -> Result<HashMap<TopBlockDescrId, TopBlockDescrStuff>> {
        let _tc = time_checker!(|| "load_all_top_shard_blocks", 100);
        let mut result = HashMap::<TopBlockDescrId, TopBlockDescrStuff>::new();

        let mut invalid_entries = Vec::new();
        self.shard_top_blocks_db.for_each(&mut |id_bytes, tsb_bytes| {
            let id = TopBlockDescrId::from_bytes(id_bytes);
            let tbds = TopBlockDescrStuff::from_bytes(tsb_bytes, false);

            match &id {
                Ok(id) => {
                    if let Err(e) = &tbds {
                        log::error!("Skipping invalid top block description for {id}: {e:?}");
                    }
                }
                Err(e) => log::error!("Skipping invalid top block description: {e:?}"),
            }

            if let (Ok(id), Ok(tbds)) = (id, tbds) {
                result.insert(id, tbds);
            } else {
                invalid_entries.push(id_bytes.to_owned());
            }
            Ok(true)
        })?;

        for id in invalid_entries {
            self.shard_top_blocks_db.delete(&id)?;
        }

        Ok(result)
    }

    #[cfg(test)]
    pub fn load_all_top_shard_blocks_raw(&self) -> Result<HashMap<TopBlockDescrId, Vec<u8>>> {
        let _tc = time_checker!(|| "load_all_top_shard_blocks_raw", 100);
        let mut result = HashMap::<TopBlockDescrId, Vec<u8>>::new();
        self.shard_top_blocks_db.for_each(&mut |id_bytes, tsb_bytes| {
            let id = TopBlockDescrId::from_bytes(id_bytes)?;
            result.insert(id, tsb_bytes.to_vec());
            Ok(true)
        })?;
        Ok(result)
    }

    pub fn remove_top_shard_block(&self, id: &TopBlockDescrId) -> Result<()> {
        let _tc = time_checker!(|| format!("remove_top_shard_block {}", id), 50);
        self.shard_top_blocks_db.delete(&id.to_bytes()?)
    }

    pub fn db_root_dir(&self) -> Result<&str> {
        Ok(&self.config.db_directory)
    }

    #[allow(dead_code)]
    pub fn adjust_states_gc_interval(&self, interval_ms: u32) {
        let prev = self.cells_gc_interval.swap(interval_ms, Ordering::Relaxed);
        log::info!("Adjusted states gc interval {} -> {}", prev, interval_ms);
    }

    /// Refuses a truncation that the archive cannot do. Asked before the first
    /// write of a truncation.
    pub fn check_truncation_of_archive(&self) -> Result<()> {
        self.archive_manager.check_truncation()
    }

    pub async fn truncate_database(&self, mc_block_id: &BlockIdExt) -> Result<()> {
        // store shard blocks to truncate
        let prev_id = self.load_block_prev1(mc_block_id)?;
        // Never below the validator-cleanup GC floor, on every path.
        self.check_truncation_above_cleanup_floor(prev_id.seq_no())?;
        let prev_handle = self
            .load_block_handle(&prev_id)?
            .ok_or_else(|| error!("there is no handle for block {}", prev_id))?;
        let prev_block = self.load_block_data(&prev_handle).await?;
        let top_blocks: Arc<[BlockIdExt]> = prev_block.shard_hashes()?.top_blocks_all()?.into();

        // truncate archives
        let selection =
            Arc::new(storage::archives::truncation_selection::TruncationSelection::new(
                mc_block_id.clone(),
                top_blocks.clone(),
            )?);
        self.archive_manager.trunc(selection).await?;

        // truncate handles and prev/next links
        fn clear_dbs(db: &InternalDb, id: BlockIdExt) -> Result<()> {
            let protection = db.repair_leases.protection();
            let Some(_deletion) = protection.try_deletion() else {
                fail!("Truncation handle cleanup conflicts with repair custody for {}", id);
            };
            if protection.artifact(&id) || protection.state(&id) {
                fail!("Truncation handle cleanup conflicts with repair custody for {}", id);
            }
            log::trace!("truncate_database: trying to drop handle {}", id);
            db.block_handle_storage.drop_handle(id.clone(), None)?;
            db.prev2_block_db.delete(&id)?;
            db.prev1_block_db.delete(&id)?;
            db.next2_block_db.delete(&id)?;
            db.next1_block_db.delete(&id)?;
            Ok(())
        }

        self.next1_block_db.for_each(&mut |_key, val| {
            let id = BlockIdExt::deserialize(&val)?;
            if id.shard().is_masterchain() && id.seq_no() >= mc_block_id.seq_no() {
                clear_dbs(self, id)?;
            } else {
                for tb in top_blocks.iter() {
                    if id.shard().intersect_with(tb.shard()) && id.seq_no() > tb.seq_no() {
                        clear_dbs(self, id)?;
                        break;
                    }
                }
            }
            Ok(true)
        })?;
        self.next2_block_db.for_each(&mut |_key, val| {
            let id = BlockIdExt::deserialize(&val)?;
            for tb in top_blocks.iter() {
                if id.shard().intersect_with(tb.shard()) && id.seq_no() > tb.seq_no() {
                    clear_dbs(self, id)?;
                    break;
                }
            }
            Ok(true)
        })?;

        // truncate info related with last handles
        fn clear_last_handle(db: &InternalDb, id: &BlockIdExt) -> Result<()> {
            let protection = db.repair_leases.protection();
            let Some(_deletion) = protection.try_deletion() else {
                fail!("Truncation handle cleanup conflicts with repair custody for {}", id);
            };
            if protection.artifact(id) || protection.state(id) {
                fail!("Truncation handle cleanup conflicts with repair custody for {}", id);
            }
            log::trace!("truncate_database: clear_last_handle {}", id);
            db.next1_block_db.delete(id)?;
            db.next2_block_db.delete(id)?;
            if let Some(handle) = db.load_block_handle(id)? {
                handle.reset_next1();
                handle.reset_next2();
                db.store_block_handle(&handle, None)?;
            }
            Ok(())
        }

        clear_last_handle(self, &prev_id)?;
        for id in top_blocks.iter() {
            clear_last_handle(self, id)?;
        }

        // Queue admission does not persist the reset successor flags. Recovery
        // may publish its cursors only after the ordered writer and WAL barrier.
        self.block_handle_storage.sync_pending().await?;
        Ok(())
    }

    /// Makes every queued node-state and handle write durable.
    pub async fn sync_node_state(&self) -> Result<()> {
        self.block_handle_storage.sync_pending().await
    }

    /// Clears the successor links of masterchain block `mc_block_id` and of
    /// the shard tops it references, deleting nothing else: a truncation to
    /// the block that already is the top.
    pub async fn clear_successor_links(&self, mc_block_id: &BlockIdExt) -> Result<()> {
        let handle = self
            .load_block_handle(mc_block_id)?
            .ok_or_else(|| error!("there is no handle for block {}", mc_block_id))?;
        let block = self.load_block_data(&handle).await?;
        let mut ids = vec![mc_block_id.clone()];
        ids.extend(block.shard_hashes()?.top_blocks_all()?);
        for id in &ids {
            let protection = self.repair_leases.protection();
            let Some(_deletion) = protection.try_deletion() else {
                fail!("Successor cleanup conflicts with repair custody for {}", id);
            };
            if protection.artifact(id) || protection.state(id) {
                fail!("Successor cleanup conflicts with repair custody for {}", id);
            }
            self.next1_block_db.delete(id)?;
            self.next2_block_db.delete(id)?;
            if let Some(handle) = self.load_block_handle(id)? {
                handle.reset_next1();
                handle.reset_next2();
                self.store_block_handle(&handle, None)?;
            }
        }
        self.block_handle_storage.sync_pending().await?;
        Ok(())
    }

    /// Returns once no state deletion that already passed its eligibility
    /// check is still running.
    pub(crate) fn wait_for_running_state_deletion(&self) -> Result<()> {
        match &self.state_db {
            StateDb::Dynamic(db) => db.wait_for_running_deletion(),
            // The archival state database never deletes states.
            StateDb::Archive(_) => Ok(()),
        }
    }

    pub fn create_fast_cell_storage(
        &self,
        index: Vec<(UInt256, u16)>,
    ) -> Result<AsyncCellsStorageAdapter> {
        match &self.state_db {
            StateDb::Dynamic(db) => db.create_fast_cell_storage(index),
            StateDb::Archive(_) => {
                fail!("create_fast_cell_storage is not supported in archival mode")
            }
        }
    }

    pub fn find_full_block_id(&self, root_hash: &UInt256) -> Result<Option<BlockIdExt>> {
        self.block_handle_storage.load_full_block_id(root_hash)
    }

    pub fn cells_factory(&self) -> Result<Arc<dyn CellsFactory>> {
        self.state_db.cells_factory()
    }

    pub fn cells_loader(&self) -> Result<Arc<dyn Fn(&UInt256) -> Result<Cell> + Send + Sync>> {
        let cs = self.state_db.create_hashed_cell_storage(None, 0)?;
        Ok(Arc::new(move |hash| cs.load_cell(hash)))
    }

    pub fn is_archival_mode(&self) -> bool {
        matches!(self.state_db, StateDb::Archive(_))
    }
}

#[cfg(test)]
impl InternalDb {
    // return previous block berore split
    pub fn find_all_split(&self) -> Result<Vec<BlockIdExt>> {
        log::trace!("find_all_split");
        let mut res = vec![];
        self.next2_block_db.for_each(&mut |_handle_bytes, id_bytes| {
            let block_id = BlockIdExt::deserialize(&id_bytes)?;
            if let Ok(id_bytes) = self.prev1_block_db.get(&block_id) {
                res.push(BlockIdExt::deserialize(&id_bytes)?);
            }
            Ok(true)
        })?;
        res.sort_by_key(|a| a.seq_no());
        Ok(res)
    }
    // return next block after merge
    pub fn find_all_merge(&self) -> Result<Vec<BlockIdExt>> {
        log::trace!("find_all_merge");
        let mut res = vec![];
        self.prev2_block_db.for_each(&mut |_handle_bytes, id_bytes| {
            let block_id = BlockIdExt::deserialize(&id_bytes)?;
            if let Ok(id_bytes) = self.next1_block_db.get(&block_id) {
                res.push(BlockIdExt::deserialize(&id_bytes)?);
            } else {
                res.push(block_id);
            }
            Ok(true)
        })?;
        res.sort_by_key(|a| a.seq_no());
        Ok(res)
    }
}

#[cfg(test)]
#[path = "../tests/test_internal_db.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/test_node_db_recovery.rs"]
mod node_db_recovery_tests;

#[cfg(test)]
mod durability_tests;

#[cfg(test)]
#[path = "tests/startup_floor_tests.rs"]
mod startup_floor_tests;

// The pinned DB slice is checked before deserialization; no attacker-sized Vec.
fn validate_repair_linkage(bytes: &[u8], expected: &BlockIdExt) -> Result<()> {
    if bytes.len() != BlockIdExt::SIZE {
        fail!("Invalid repair linkage record length");
    }
    if BlockIdExt::deserialize(bytes)? != *expected {
        fail!("Conflicting persisted repair linkage");
    }
    Ok(())
}

#[cfg(test)]
mod repair_linkage_tests {
    use super::*;
    #[test]
    fn repair_linkage_exact_record_and_full_identity() {
        let expected = BlockIdExt::default();
        let bytes = expected.serialize();
        validate_repair_linkage(&bytes, &expected).unwrap();
        let mut oversized = bytes.to_vec();
        oversized.extend_from_slice(&[0; 1024]);
        assert!(validate_repair_linkage(&oversized, &expected).is_err());
        assert!(validate_repair_linkage(&bytes[..bytes.len() - 1], &expected).is_err());
        let mut wrong = expected.clone();
        wrong.file_hash = UInt256::from([1; 32]);
        assert!(validate_repair_linkage(&wrong.serialize(), &expected).is_err());
    }
}
