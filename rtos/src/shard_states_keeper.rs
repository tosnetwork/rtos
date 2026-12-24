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
    boot,
    config::ShardStatesCacheMode,
    engine::{Engine, Stopper},
    engine_traits::{EngineAlloc, EngineOperations},
    internal_db::{
        state_gc_resolver::{AllowStateGcSmartResolver, FloorBoundary},
        InternalDb, LAST_APPLIED_MC_BLOCK, SHARD_CLIENT_MC_BLOCK,
    },
    shard_state::ShardStateStuff,
    types::awaiters_pool::AwaitersPool,
};
use adnl::common::add_unbound_object_to_map_with_update;
use rtos_block::{
    error, fail, BlockIdExt, BocReader, Cell, CellsArena, Deserializable, HashmapSubtree,
    HashmapType, MerkleProof, OldMcBlocksInfo, Result, Serializable, ShardAccounts, ShardIdent,
    ShardStateUnsplit, SliceData, UInt256, UnixTime, UsageTree, BASE_WORKCHAIN_ID,
};
use std::{
    collections::HashSet,
    ops::Deref,
    sync::{
        atomic::{AtomicU64, AtomicUsize},
        Arc, OnceLock,
    },
    time::{Duration, Instant},
};
use storage::{
    block_handle_db::BlockHandle,
    dynamic_boc_rc_db::AsyncCellsStorageAdapter,
    error::StorageError,
    shardstate_db_async::{AllowStateGcResolver, SsNotificationCallback},
    types::PersistentStatePartId,
};
mod pss_spool;
mod zerostate;

/// Floor service iterations (about a second each) between retired-history
/// reclamation passes while the floor stays put.
#[cfg(not(test))]
const HISTORY_RECLAIM_PERIOD: u32 = 60;
#[cfg(test)]
const HISTORY_RECLAIM_PERIOD: u32 = 1;

pub(crate) struct StateReadLease {
    id: BlockIdExt,
    resolver: Arc<AllowStateGcSmartResolver>,
    active: bool,
}
impl Drop for StateReadLease {
    fn drop(&mut self) {
        if self.active {
            if let Err(error) = self.resolver.unpin_state(&self.id) {
                log::error!("Bounded state unpin failed: {error}");
            }
        }
    }
}

/// A retained state root. Cell reads must finish before the lease drops.
pub struct PinnedStateRoot {
    id: BlockIdExt,
    root: Cell,
    _lease: Option<StateReadLease>,
}

impl PinnedStateRoot {
    pub(crate) fn id(&self) -> &BlockIdExt {
        &self.id
    }

    pub(crate) fn root(&self) -> &Cell {
        &self.root
    }

    #[cfg(test)]
    pub(crate) fn test_state(id: BlockIdExt, root: Cell) -> Self {
        Self { id, root, _lease: None }
    }
}

pub struct PinnedShardStateGuard {
    state: Arc<ShardStateStuff>,
    // None only for fully owned cells decoded from an authenticated zero BOC.
    // Such cells do not depend on the lifetime of a dynamic database record.
    gc_resolver: Option<Arc<AllowStateGcSmartResolver>>,
}
impl PinnedShardStateGuard {
    pub fn new(
        state: Arc<ShardStateStuff>,
        gc_resolver: Arc<AllowStateGcSmartResolver>,
    ) -> Result<Self> {
        let now = UnixTime::now();
        // used a gen time as a save time because can't get save time here
        if !gc_resolver.pin_state(state.block_id(), state.state()?.gen_time() as u64, now)? {
            fail!(StorageError::StateIsAllowedToGc(state.block_id().clone()))
        }
        Ok(Self { state, gc_resolver: Some(gc_resolver) })
    }
    pub(crate) fn state_arc(&self) -> Arc<ShardStateStuff> {
        self.state.clone()
    }
    #[cfg(test)]
    pub(crate) fn from_owned_test_state(state: Arc<ShardStateStuff>) -> Self {
        Self { state, gc_resolver: None }
    }
    pub fn state(&self) -> &ShardStateStuff {
        &self.state
    }
}
impl Clone for PinnedShardStateGuard {
    fn clone(&self) -> Self {
        if let Some(resolver) = &self.gc_resolver {
            if let Err(e) = resolver.add_pin_for_state(self.state.block_id()) {
                log::error!("INTERNAL ERROR: {}", e);
            }
        }
        Self { state: self.state.clone(), gc_resolver: self.gc_resolver.clone() }
    }
}
impl Drop for PinnedShardStateGuard {
    fn drop(&mut self) {
        if let Some(resolver) = &self.gc_resolver {
            if let Err(e) = resolver.unpin_state(self.state.block_id()) {
                log::error!("INTERNAL ERROR: {}", e);
            }
        }
    }
}

/// This structs works beetween engine and db.
/// ValidatorManager  Collator  ValidatorQuery  etc.   <- high level node commponents
///       ↓              ↓             ↓
///                 Engine
///                  ↓ ↑
///           **ShardStatesKeeper**
///                    ↓
///          InternalDb  NodeNetwork                   <- low level node components
///              ↓            ↓
///       databases  network protocols
pub struct ShardStatesKeeper {
    #[cfg(test)]
    pub(crate) worker_retry_counts: [std::sync::atomic::AtomicUsize; 2],
    db: Arc<InternalDb>,
    gc_resolver: Arc<AllowStateGcSmartResolver>,
    cache_resolver: Arc<AllowStateGcSmartResolver>,
    states: lockfree::map::Map<BlockIdExt, (Arc<ShardStateStuff>, Arc<BlockHandle>)>,
    state_awaiters: AwaitersPool<BlockIdExt, Arc<ShardStateStuff>>,
    enable_persistent_gc: bool,
    stopper: Arc<Stopper>,
    max_catch_up_depth: u32,
    skip_saving_pss: bool,
    pss_cells_cache_max_count: usize,
    pss_prev_part_max_size: usize,
    states_cache_mode: ShardStatesCacheMode,
    /// The validator-cleanup GC floor and its state pin, held by the owner of
    /// state GC so the floor's state can never be collected under it.
    cleanup_floor: parking_lot::Mutex<CleanupFloor>,
    /// Advanced when a truncation is admitted and again when it ends; floor
    /// work prepared at another epoch is refused. Changed only under the
    /// `cleanup_floor` lock.
    floor_epoch: std::sync::atomic::AtomicU64,
    /// A truncation is running; no floor is adopted or resolved meanwhile.
    /// Changed only under the `cleanup_floor` lock.
    truncating: std::sync::atomic::AtomicBool,
    /// The reference state TTL, in seconds, that the floor's state age must
    /// exceed before the floor moves.
    cleanup_state_ttl: f64,
    /// The one owner of floor advancement: every driver holds it for a whole
    /// advancement, so floor steps never interleave.
    floor_owner: tokio::sync::Mutex<()>,
    #[cfg(test)]
    fail_floor_write_after_commit: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    fail_floor_resolve_write: std::sync::atomic::AtomicBool,
    #[cfg(feature = "telemetry")]
    telemetry: Arc<EngineTelemetry>,
    allocated: Arc<EngineAlloc>,
}

/// One admitted database truncation. Dropping it publishes the epoch
/// reserved at admission and lets floor work resume.
pub(crate) struct TruncationGuard {
    keeper: Arc<ShardStatesKeeper>,
    exit: u64,
}

impl Drop for TruncationGuard {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        let _slot = self.keeper.cleanup_floor.lock();
        self.keeper.floor_epoch.store(self.exit, Ordering::Release);
        self.keeper.truncating.store(false, Ordering::Release);
    }
}

/// Custody of the durable GC floor.
pub(crate) enum CleanupFloor {
    /// No floor was ever persisted; it is seeded with the boot or init block.
    Unset,
    /// The persisted floor and the pin that keeps its state alive.
    Pinned(BlockIdExt, PinnedShardStateGuard),
    /// A floor write returned an error, so the durable key may hold either
    /// floor. Both pins are kept and cleanup is disabled until the key is
    /// re-read.
    Uncertain {
        previous: Option<(BlockIdExt, PinnedShardStateGuard)>,
        candidate: (BlockIdExt, PinnedShardStateGuard),
    },
}

impl ShardStatesKeeper {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Arc<InternalDb>,
        enable_shard_state_persistent_gc: bool,
        skip_saving_pss: bool,
        pss_cells_cache_max_count: usize,
        pss_prev_part_max_size: usize,
        states_cache_mode: ShardStatesCacheMode,
        state_ttl: f64,
        stopper: Arc<Stopper>,
        max_catch_up_depth: u32,
        #[cfg(feature = "telemetry")] telemetry: Arc<EngineTelemetry>,
        allocated: Arc<EngineAlloc>,
    ) -> Result<Arc<Self>> {
        log::trace!("start_states_gc");
        if !(state_ttl.is_finite() && state_ttl > 0.0) {
            fail!("State TTL must be a positive number of seconds, got {state_ttl}");
        }
        let gc_resolver = Arc::new(AllowStateGcSmartResolver::with_durable_floor(
            db.repair_leases().protection().clone(),
        ));
        let cache_resolver = Arc::new(AllowStateGcSmartResolver::new(0));
        // Re-pin the persisted cleanup floor before state GC can run.
        let cleanup_floor = Self::restore_cleanup_floor(&db, &gc_resolver)?;
        db.start_states_gc(gc_resolver.clone());

        Ok(Arc::new(ShardStatesKeeper {
            #[cfg(test)]
            worker_retry_counts: Default::default(),
            db,
            gc_resolver,
            cache_resolver,
            enable_persistent_gc: enable_shard_state_persistent_gc,
            states: lockfree::map::Map::new(),
            state_awaiters: AwaitersPool::new(
                "shard_states_awaiters",
                #[cfg(feature = "telemetry")]
                telemetry.clone(),
                allocated.clone(),
            ),
            stopper,
            max_catch_up_depth,
            skip_saving_pss,
            pss_cells_cache_max_count,
            pss_prev_part_max_size,
            states_cache_mode,
            cleanup_floor: parking_lot::Mutex::new(cleanup_floor),
            floor_epoch: std::sync::atomic::AtomicU64::new(0),
            truncating: std::sync::atomic::AtomicBool::new(false),
            cleanup_state_ttl: state_ttl,
            floor_owner: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            fail_floor_write_after_commit: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_floor_resolve_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        }))
    }

    pub(crate) fn state_awaiters(&self) -> &AwaitersPool<BlockIdExt, Arc<ShardStateStuff>> {
        &self.state_awaiters
    }

    /// Publish availability, not a new durability guarantee. Normal writes and
    /// recursive recovery share this notification; authenticated repair calls
    /// it after its separate physical installation and metadata barriers.
    pub(crate) fn notify_state_ready(&self, state: Arc<ShardStateStuff>) -> Result<()> {
        self.state_awaiters.shunt(state.block_id(), || Ok(state.clone()))
    }

    /// Pins `id` through a physical read coordinated with state deletion: the
    /// pin is taken inside the read, so GC cannot remove the state between.
    fn pin_physical_state(
        db: &InternalDb,
        resolver: &Arc<AllowStateGcSmartResolver>,
        id: &BlockIdExt,
    ) -> Result<PinnedShardStateGuard> {
        let (state, mut lease) = db.load_shard_state_for_gc_floor(id, |saved_at| {
            if !resolver.pin_state(id, saved_at, UnixTime::now())? {
                fail!(StorageError::StateIsAllowedToGc(id.clone()));
            }
            Ok(StateReadLease { id: id.clone(), resolver: resolver.clone(), active: true })
        })?;
        lease.active = false;
        Ok(PinnedShardStateGuard { state, gc_resolver: Some(resolver.clone()) })
    }

    fn restore_cleanup_floor(
        db: &InternalDb,
        resolver: &Arc<AllowStateGcSmartResolver>,
    ) -> Result<CleanupFloor> {
        use consensus_common::validator_cleanup::{decode_checkpoint, GC_FLOOR_KEY};
        let Some(value) = db.load_validator_state_key_bounded(GC_FLOOR_KEY, 256)? else {
            return Ok(CleanupFloor::Unset);
        };
        let id = decode_checkpoint(&value)
            .ok_or_else(|| error!("Malformed persisted GC floor; the database is inconsistent"))?;
        // As in the reference, a persisted floor whose state is gone stops
        // the node; it is never replaced.
        let guard = Self::pin_physical_state(db, resolver, &id).map_err(|error| {
            error!("GC floor {id} has no state; the database is inconsistent: {error}")
        })?;
        let boundary = FloorBoundary::from_state(guard.state())?;
        // Without a published checkpoint the node starts cold, and the floor
        // belongs to an attempt that never committed. State GC starts before
        // boot selects a snapshot, so it must not delete on that floor; the
        // cold bootstrap establishes its own floor later.
        if db.load_full_node_state(crate::internal_db::LAST_APPLIED_MC_BLOCK)?.is_some() {
            resolver.publish_floor(boundary);
        }
        Ok(CleanupFloor::Pinned(id, guard))
    }

    /// The one owner of floor advancement.
    pub(crate) fn floor_owner(&self) -> &tokio::sync::Mutex<()> {
        &self.floor_owner
    }

    /// Seeds a floor that was never persisted with `id`, the boot block or
    /// the init block, as the reference starts its GC block. The state of
    /// `id` must be present; a missing one is fatal to the caller.
    pub(crate) fn seed_cleanup_floor(&self, id: &BlockIdExt, epoch: u64) -> Result<()> {
        use consensus_common::validator_cleanup::{
            encode_checkpoint, is_full_masterchain_checkpoint, GC_FLOOR_KEY,
        };
        if !is_full_masterchain_checkpoint(id) {
            fail!("GC floor seed {id} is not a full masterchain block");
        }
        let guard = self
            .pin_cleanup_candidate(id)
            .map_err(|error| error!("GC floor seed {id} has no state: {error}"))?;
        let boundary = FloorBoundary::from_state(guard.state())?;
        let mut slot = self.cleanup_floor.lock();
        self.check_floor_epoch(epoch)?;
        if !matches!(&*slot, CleanupFloor::Unset) {
            return Ok(());
        }
        self.db.write_validator_state_batch_sync(
            &[(GC_FLOOR_KEY.to_owned(), encode_checkpoint(id))],
            &[],
        )?;
        self.gc_resolver.publish_floor(boundary);
        *slot = CleanupFloor::Pinned(id.clone(), guard);
        Ok(())
    }

    /// Starts the floor of a cold bootstrap at `id`, replacing a floor that
    /// an earlier, unpublished cold bootstrap persisted. The key is written
    /// synced before the floor is published; the previous pin drops after.
    fn restart_cleanup_floor(&self, id: &BlockIdExt, epoch: u64) -> Result<()> {
        use consensus_common::validator_cleanup::{
            encode_checkpoint, is_full_masterchain_checkpoint, GC_FLOOR_KEY,
        };
        if !is_full_masterchain_checkpoint(id) {
            fail!("GC floor {id} is not a full masterchain block");
        }
        let guard = self
            .pin_cleanup_candidate(id)
            .map_err(|error| error!("GC floor {id} has no state: {error}"))?;
        let boundary = FloorBoundary::from_state(guard.state())?;
        let mut slot = self.cleanup_floor.lock();
        self.check_floor_epoch(epoch)?;
        match &*slot {
            CleanupFloor::Uncertain { .. } => {
                fail!("Cleanup floor write is uncertain; resolve it before a cold start")
            }
            CleanupFloor::Pinned(current, _) if current == id => {
                self.gc_resolver.publish_floor(boundary);
                return Ok(());
            }
            CleanupFloor::Pinned(..) | CleanupFloor::Unset => {}
        }
        self.db.write_validator_state_batch_sync(
            &[(GC_FLOOR_KEY.to_owned(), encode_checkpoint(id))],
            &[],
        )?;
        self.gc_resolver.publish_floor(boundary);
        *slot = CleanupFloor::Pinned(id.clone(), guard);
        Ok(())
    }

    /// A cold bootstrap may select an older snapshot than a floor persisted
    /// by an earlier, unpublished attempt. State GC must not delete the
    /// states it imports on that floor, so the floor is withdrawn until the
    /// bootstrap establishes its own. The pinned floor state stays retained.
    pub(crate) async fn suspend_floor_for_cold_bootstrap(&self) -> Result<()> {
        {
            let slot = self.cleanup_floor.lock();
            if matches!(&*slot, CleanupFloor::Uncertain { .. }) {
                fail!("Cleanup floor write is uncertain; resolve it before a cold start");
            }
            self.gc_resolver.withdraw_floor();
        }
        // A deletion re-checks eligibility under the state write gate and
        // holds it until done. Waiting for the gate fences any deletion that
        // passed its check before the floor was withdrawn.
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || db.wait_for_running_state_deletion()).await?
    }

    /// The reference startup checks of its GC block, and its first value.
    /// After a cold boot the floor starts at the boot block; at a warm start
    /// without a persisted floor, at the init block. Either way the floor's
    /// state must be present, and the floor must not lie above the
    /// masterchain head the node restarts from.
    pub(crate) fn establish_startup_floor(
        &self,
        init: &BlockIdExt,
        head: &BlockIdExt,
        cold: bool,
    ) -> Result<BlockIdExt> {
        if cold {
            // A cold bootstrap never published a checkpoint, so no committed
            // cohort owns a floor that an earlier attempt persisted. As the
            // native reinit rewrites its GC block, the floor starts at the
            // block this bootstrap actually selected.
            self.restart_cleanup_floor(head, self.cleanup_floor_epoch())
                .map_err(|e| error!("Cannot start: the GC floor cannot start at {head}: {e}"))?;
        } else if self.cleanup_floor_unset() {
            self.seed_cleanup_floor(init, self.cleanup_floor_epoch())
                .map_err(|e| error!("Cannot start: the GC floor cannot start at {init}: {e}"))?;
        }
        let Some((floor, _)) = self.cleanup_floor() else {
            fail!("Cannot start: the GC floor is not in custody");
        };
        if floor.seq_no() > head.seq_no() {
            fail!("Cannot start: GC floor {floor} lies above the masterchain head {head}");
        }
        if floor.seq_no() == head.seq_no() && &floor != head {
            fail!("Cannot start: GC floor {floor} differs from the masterchain head {head}");
        }
        Ok(floor)
    }

    /// The current cleanup floor and its pinned state, if one is in custody.
    pub(crate) fn cleanup_floor(&self) -> Option<(BlockIdExt, PinnedShardStateGuard)> {
        match &*self.cleanup_floor.lock() {
            CleanupFloor::Pinned(id, guard) => Some((id.clone(), guard.clone())),
            CleanupFloor::Unset | CleanupFloor::Uncertain { .. } => None,
        }
    }

    /// Re-reads the durable key after an uncertain write. Only a key that
    /// decodes to one of the two floors, or a genuinely absent key when there
    /// was no previous floor, selects it; the selection is then re-written
    /// synced, because a read-back does not prove the failed write durable.
    /// Malformed bytes, any other value or a failed re-write stay uncertain
    /// with both pins kept.
    pub(crate) fn resolve_uncertain_cleanup_floor(&self, epoch: u64) -> Result<()> {
        use consensus_common::validator_cleanup::{
            decode_checkpoint, encode_checkpoint, GC_FLOOR_KEY,
        };
        let mut slot = self.cleanup_floor.lock();
        self.check_floor_epoch(epoch)?;
        let CleanupFloor::Uncertain { previous, candidate } = &*slot else {
            return Ok(());
        };
        let take_candidate = match self.db.load_validator_state_key_bounded(GC_FLOOR_KEY, 256)? {
            None if previous.is_none() => false,
            None => return Ok(()),
            Some(value) => match decode_checkpoint(&value) {
                Some(id) if id == candidate.0 => true,
                Some(id) if previous.as_ref().is_some_and(|(prev, _)| *prev == id) => false,
                _ => return Ok(()),
            },
        };
        let selected =
            if take_candidate { Some(&candidate.0) } else { previous.as_ref().map(|(id, _)| id) };
        let boundary = if take_candidate {
            Some(FloorBoundary::from_state(candidate.1.state())?)
        } else {
            previous
                .as_ref()
                .map(|(_, guard)| FloorBoundary::from_state(guard.state()))
                .transpose()?
        };
        let rewritten = match selected {
            Some(id) => self.db.write_validator_state_batch_sync(
                &[(GC_FLOOR_KEY.to_owned(), encode_checkpoint(id))],
                &[],
            ),
            None => self.db.write_validator_state_batch_sync(&[], &[GC_FLOOR_KEY.to_owned()]),
        };
        #[cfg(test)]
        let rewritten = rewritten.and_then(|()| {
            if self.fail_floor_resolve_write.swap(false, std::sync::atomic::Ordering::AcqRel) {
                fail!("injected floor resolution write error");
            }
            Ok(())
        });
        rewritten?;
        let CleanupFloor::Uncertain { previous, candidate } =
            std::mem::replace(&mut *slot, CleanupFloor::Unset)
        else {
            return Ok(());
        };
        // The re-written key is durable now: its floor may decide deletion.
        if let Some(boundary) = boundary {
            self.gc_resolver.publish_floor(boundary);
        }
        *slot = match (take_candidate, previous) {
            (true, _) => CleanupFloor::Pinned(candidate.0, candidate.1),
            (false, Some((id, guard))) => CleanupFloor::Pinned(id, guard),
            (false, None) => CleanupFloor::Unset,
        };
        Ok(())
    }

    /// The floor epoch; floor work starts by reading it and passes it to
    /// the adoption, which refuses if a truncation ran in between.
    pub(crate) fn cleanup_floor_epoch(&self) -> u64 {
        let _slot = self.cleanup_floor.lock();
        self.floor_epoch.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Under the slot lock: no truncation runs and `epoch` is current.
    fn check_floor_epoch(&self, epoch: u64) -> Result<()> {
        use std::sync::atomic::Ordering;
        if self.truncating.load(Ordering::Acquire) {
            fail!("Cleanup floor is frozen while the database is truncated");
        }
        if self.floor_epoch.load(Ordering::Acquire) != epoch {
            fail!("Cleanup floor work predates a database truncation");
        }
        Ok(())
    }

    /// Admits one truncation to `new_head_seqno`: refused while another runs,
    /// when the epoch cannot advance twice, or when any floor the slot knows
    /// (both pins while uncertain) lies above the new head. Floor adoption
    /// and resolution are refused until the guard drops.
    pub(crate) fn begin_truncation(
        self: &Arc<Self>,
        new_head_seqno: u32,
    ) -> Result<TruncationGuard> {
        use std::sync::atomic::Ordering;
        let slot = self.cleanup_floor.lock();
        if self.truncating.load(Ordering::Acquire) {
            fail!("A database truncation is already running");
        }
        let entry = self.floor_epoch.load(Ordering::Acquire);
        let exit = entry
            .checked_add(2)
            .ok_or_else(|| error!("Cleanup floor epoch exhausted; truncation refused"))?;
        let floors: Vec<&BlockIdExt> = match &*slot {
            CleanupFloor::Unset => vec![],
            CleanupFloor::Pinned(id, _) => vec![id],
            CleanupFloor::Uncertain { previous, candidate } => {
                previous.iter().map(|(id, _)| id).chain([&candidate.0]).collect()
            }
        };
        if let Some(floor) = floors.iter().find(|id| id.seq_no() > new_head_seqno) {
            fail!("Truncation to {new_head_seqno} would go below the cleanup floor {floor}");
        }
        self.truncating.store(true, Ordering::Release);
        self.floor_epoch.store(entry + 1, Ordering::Release);
        drop(slot);
        Ok(TruncationGuard { keeper: self.clone(), exit })
    }

    /// Whether a truncation is admitted and not yet ended.
    pub(crate) fn truncation_active(&self) -> bool {
        let _slot = self.cleanup_floor.lock();
        self.truncating.load(std::sync::atomic::Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn set_floor_epoch_for_test(&self, epoch: u64) {
        let _slot = self.cleanup_floor.lock();
        self.floor_epoch.store(epoch, std::sync::atomic::Ordering::Release);
    }

    /// True when no floor was ever persisted, so a first-run adoption may run.
    pub(crate) fn cleanup_floor_unset(&self) -> bool {
        matches!(&*self.cleanup_floor.lock(), CleanupFloor::Unset)
    }

    pub(crate) fn cleanup_state_ttl(&self) -> f64 {
        self.cleanup_state_ttl
    }

    /// Pins a candidate floor state through a deletion-coordinated read.
    pub(crate) fn pin_cleanup_candidate(&self, id: &BlockIdExt) -> Result<PinnedShardStateGuard> {
        Self::pin_physical_state(&self.db, &self.gc_resolver, id)
    }

    /// Adopts a new floor: the key is persisted synced before the floor is
    /// published, and the previous pin drops only afterwards. A floor whose
    /// state went missing is never replaced.
    pub(crate) fn adopt_cleanup_floor(
        &self,
        id: &BlockIdExt,
        guard: PinnedShardStateGuard,
        epoch: u64,
    ) -> Result<()> {
        use consensus_common::validator_cleanup::{
            encode_checkpoint, is_full_masterchain_checkpoint, GC_FLOOR_KEY,
        };
        if guard.state().block_id() != id || !is_full_masterchain_checkpoint(id) {
            fail!("Cleanup floor pin does not match a full masterchain block");
        }
        // Derived before anything is written, so a published floor always
        // has its boundary.
        let boundary = FloorBoundary::from_state(guard.state())?;
        let mut slot = self.cleanup_floor.lock();
        self.check_floor_epoch(epoch)?;
        // Monotonic under the slot lock: only a strict descendant of the
        // current floor, so a stale caller can never move it back.
        match &*slot {
            CleanupFloor::Uncertain { .. } => {
                fail!("Cleanup floor write is uncertain; resolve it before adopting")
            }
            CleanupFloor::Pinned(current, _) => {
                if id.seq_no() <= current.seq_no() || !guard.state().has_prev_block(current)? {
                    fail!("Cleanup floor {id} is not a strict descendant of {current}");
                }
            }
            CleanupFloor::Unset => {}
        }
        let written = self.db.write_validator_state_batch_sync(
            &[(GC_FLOOR_KEY.to_owned(), encode_checkpoint(id))],
            &[],
        );
        #[cfg(test)]
        let written = written.and_then(|()| {
            if self.fail_floor_write_after_commit.swap(false, std::sync::atomic::Ordering::AcqRel) {
                fail!("injected floor write error after commit");
            }
            Ok(())
        });
        let previous = std::mem::replace(&mut *slot, CleanupFloor::Unset);
        let previous = match previous {
            CleanupFloor::Pinned(old, old_guard) => Some((old, old_guard)),
            _ => None,
        };
        if let Err(error) = written {
            // The key may hold either floor: keep both pins, disable cleanup.
            // State GC keeps deciding by the previous, durable floor.
            *slot = CleanupFloor::Uncertain { previous, candidate: (id.clone(), guard) };
            return Err(error);
        }
        // Published only after the synced write succeeded.
        self.gc_resolver.publish_floor(boundary);
        *slot = CleanupFloor::Pinned(id.clone(), guard);
        drop(slot);
        drop(previous);
        Ok(())
    }

    pub async fn start(
        self: Arc<Self>,
        engine: Arc<Engine>,
        last_applied_mc_block: BlockIdExt,
        shard_client_mc_block: BlockIdExt,
        ss_keeper_block: BlockIdExt,
    ) -> Result<()> {
        log::trace!("start");
        self.restore_states(last_applied_mc_block, shard_client_mc_block.clone()).await?;
        // Restoring may have queued forced state writes even when their handles
        // already say saved. Drain the native owner and make the recovered graph
        // durable before workers and node services can observe completed startup.
        self.db.sync_publication_state().await?;
        self.start_workers(engine, shard_client_mc_block, ss_keeper_block)
    }

    pub(crate) fn start_workers(
        self: Arc<Self>,
        engine: Arc<Engine>,
        shard_client_mc_block: BlockIdExt,
        mut ss_keeper_block: BlockIdExt,
    ) -> Result<()> {
        let engine_ = engine.clone();
        let self_ = self.clone();
        engine_.clone().register_service_task(
            "persistent state keeper",
            Engine::MASK_SERVICE_PSS_KEEPER,
            Box::new(move || {
                tokio::spawn(async move {
                    while let Err(e) = self_.pss_worker(&engine_, &ss_keeper_block).await {
                        #[cfg(test)]
                        self_.worker_retry_counts[0]
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if engine_.check_stop() {
                            break;
                        }
                        log::error!("pss worker: CRITICAL!!! Unexpected error: {:?}", e);
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        ss_keeper_block = 'a: loop {
                            if engine_.check_stop() {
                                return;
                            }
                            match engine_.load_pss_keeper_mc_block_id() {
                                Err(e) => {
                                    log::error!(
                                        "pss worker: CRITICAL!!! load_pss_keeper_mc_block_id: {:?}",
                                        e
                                    );
                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                }
                                Ok(None) => {
                                    log::error!(
                                        "CRITICAL!!! load_pss_keeper_mc_block_id returned None"
                                    );
                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                }
                                Ok(Some(id)) => break 'a (*id).clone(),
                            }
                        };
                    }
                })
            }),
        )?;

        // The reference re-checks its GC block every second; each check runs
        // the floor forward as far as it may go.
        let floor_engine = engine.clone();
        engine.clone().register_service_task(
            "state GC floor",
            0,
            Box::new(move || {
                tokio::spawn(async move {
                    // Retired-history reclamation follows the floor: at once
                    // after it moves, otherwise periodically for new ACKs.
                    let mut reclaimed_at: Option<BlockIdExt> = None;
                    let mut reclaim_wait = 0u32;
                    loop {
                        if floor_engine.check_stop() {
                            return;
                        }
                        // A step may wait on a state; stopping never waits on it.
                        let step = crate::validator::validator_cleanup_gc::maintain_cleanup_floor(
                            floor_engine.as_ref(),
                        );
                        tokio::pin!(step);
                        let result = loop {
                            tokio::select! {
                                result = &mut step => break Some(result),
                                _ = tokio::time::sleep(Duration::from_millis(200)) => {
                                    if floor_engine.check_stop() {
                                        break None;
                                    }
                                }
                            }
                        };
                        match result {
                            None => return,
                            Some(Err(e)) => log::warn!("state GC floor: {e}"),
                            Some(Ok(())) => {
                                let floor = floor_engine
                                    .shard_states_keeper()
                                    .cleanup_floor()
                                    .map(|(id, _)| id);
                                reclaim_wait = reclaim_wait.saturating_sub(1);
                                if floor.is_some() && (floor != reclaimed_at || reclaim_wait == 0) {
                                    reclaim_wait = HISTORY_RECLAIM_PERIOD;
                                    match crate::retired_history::reclaim_capsules(&floor_engine)
                                        .await
                                    {
                                        Ok(report) => {
                                            reclaimed_at = floor;
                                            if report != Default::default() {
                                                log::info!("Retired history reclaimed: {report:?}");
                                            }
                                        }
                                        Err(e) if crate::retired_history::is_retryable(&e) => {
                                            log::debug!("Retired history reclamation busy: {e}")
                                        }
                                        Err(e) => {
                                            reclaimed_at = floor;
                                            log::warn!("Retired history reclamation: {e:#}")
                                        }
                                    }
                                }
                            }
                        }
                        for _ in 0..5 {
                            if floor_engine.check_stop() {
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                })
            }),
        )?;

        engine.clone().register_service_task(
            "state cache keeper",
            Engine::MASK_SERVICE_SS_CACHE_KEEPER,
            Box::new(move || {
                tokio::spawn(async move {
                    let mut states_cache_mc_block = shard_client_mc_block;
                    while let Err(e) =
                        self.clean_cache_worker(&engine, &states_cache_mc_block).await
                    {
                        #[cfg(test)]
                        self.worker_retry_counts[1]
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if engine.check_stop() {
                            return;
                        }
                        log::error!(
                            "CRITICAL!!! Unexpected error in clean states cache worker: {:?}",
                            e
                        );
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        states_cache_mc_block = 'a: loop {
                            if engine.check_stop() {
                                return;
                            }
                            match engine.load_shard_client_mc_block_id() {
                                Err(e) => {
                                    log::error!(
                                        "CRITICAL!!! load_shard_client_mc_block_id: {:?}",
                                        e
                                    );
                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                }
                                Ok(None) => {
                                    log::error!(
                                        "CRITICAL!!! load_shard_client_mc_block_id returned None"
                                    );
                                    tokio::time::sleep(Duration::from_secs(1)).await;
                                }
                                Ok(Some(id)) => break 'a (*id).clone(),
                            }
                        };
                    }
                })
            }),
        )?;

        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_state_gc_pin_count(&self, id: &BlockIdExt) -> u32 {
        self.gc_resolver.test_pin_count(id)
    }

    #[cfg(test)]
    pub(crate) fn test_retire_history_state(&self, id: &BlockIdExt) {
        self.states.remove(id);
        self.gc_resolver.test_advance_expired_mc_boundary(id.seq_no() + 1);
        self.db.adjust_states_gc_interval(1);
    }

    pub fn allow_state_gc(&self, block_id: &BlockIdExt) -> Result<bool> {
        self.gc_resolver.allow_state_gc(block_id, 0, u64::MAX)
    }

    #[async_recursion::async_recursion]
    pub async fn load_state(
        self: &'async_recursion Arc<Self>,
        block_id: &BlockIdExt,
    ) -> Result<Arc<ShardStateStuff>> {
        log::trace!("load_state {}", block_id);
        if block_id.seq_no() == 0 {
            let keeper = self.clone();
            let id = block_id.clone();
            let permit = crate::sync::archive_read_permit();
            return tokio::task::spawn_blocking(move || {
                zerostate::read_with_archive_permit(&keeper, &id, None, permit)
            })
            .await
            .map_err(|error| error!("Zero-state reader failed: {error}"))?;
        }
        if let Some(state) = self.states.get(block_id) {
            log::trace!("load_state {} FROM CACHE", block_id);
            return Ok(state.val().0.clone());
        } else {
            let state = match self.db.load_shard_state_dynamic(block_id) {
                Ok(s) => {
                    let handle = self
                        .db
                        .load_block_handle(block_id)?
                        .ok_or_else(|| error!("Cannot load block handle for {}", block_id))?;
                    self.states.insert(block_id.clone(), (s.clone(), handle));
                    log::trace!("load_state {} FROM DB", block_id);
                    s
                }
                Err(error) => {
                    if let Ok(error) = error.downcast::<StorageError>() {
                        if matches!(error, StorageError::StateIsAllowedToGc(_)) {
                            fail!(error)
                        }
                    }
                    let s = self.catch_up_state(block_id).await?;
                    log::trace!("load_state {} RESTORED", block_id);
                    s
                }
            };
            Ok(state)
        }
    }

    // It is prohibited to use any cell from the state after the guard's disposal.
    pub async fn load_and_pin_state(
        self: &Arc<Self>,
        block_id: &BlockIdExt,
    ) -> Result<PinnedShardStateGuard> {
        log::trace!("load_and_pin_state {}", block_id);
        let state = self.load_state(block_id).await?;
        if block_id.seq_no() == 0 {
            return Ok(PinnedShardStateGuard { state, gc_resolver: None });
        }
        PinnedShardStateGuard::new(state, self.gc_resolver.clone())
    }

    /// Pin an existing physical state without cache fallback or catch-up writes.
    /// Repair callers must not turn a missing dependency into recursive recovery.
    /// Synchronous and called only by the Engine-owned blocking reader.
    pub(crate) fn reserve_repair_target(
        &self,
        candidate: &crate::publication_repair::PreparedRepairCandidate,
    ) -> Result<Option<StateReadLease>> {
        // Candidate fields/constructor are private to authenticated repair.
        self.db.with_absent_repair_target(candidate.block_id(), || {
            self.gc_resolver.reserve_absent_repair_state(candidate.block_id())?;
            Ok(StateReadLease {
                id: candidate.block_id().clone(),
                resolver: self.gc_resolver.clone(),
                active: true,
            })
        })
    }

    pub(crate) fn load_and_pin_bounded_state(
        &self,
        id: &BlockIdExt,
        budget: &Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<PinnedShardStateGuard> {
        if id.seq_no() == 0 {
            let state = zerostate::read(self, id, Some(budget))?;
            return Ok(PinnedShardStateGuard { state, gc_resolver: None });
        }
        budget.detached_read(|| {
            let (state, mut lease) =
                self.db.load_shard_state_bounded(id, budget.as_ref(), |saved_at| {
                    if !self.gc_resolver.pin_state(id, saved_at, UnixTime::now())? {
                        fail!(StorageError::StateIsAllowedToGc(id.clone()));
                    }
                    Ok(StateReadLease {
                        id: id.clone(),
                        resolver: self.gc_resolver.clone(),
                        active: true,
                    })
                })?;
            lease.active = false;
            Ok(PinnedShardStateGuard { state, gc_resolver: Some(self.gc_resolver.clone()) })
        })
    }

    /// An operator read of the verified local root. No state catch-up or cache population.
    pub(crate) fn pin_operator_state(&self, id: &BlockIdExt) -> Result<PinnedStateRoot> {
        let (root, lease) = self.db.load_pinned_state_root(id, |saved_at| {
            if !self.gc_resolver.pin_state(id, saved_at, UnixTime::now())? {
                fail!(StorageError::StateIsAllowedToGc(id.clone()));
            }
            Ok(StateReadLease { id: id.clone(), resolver: self.gc_resolver.clone(), active: true })
        })?;
        Ok(PinnedStateRoot { id: id.clone(), root, _lease: Some(lease) })
    }

    pub(crate) fn load_and_pin_existing_state(
        &self,
        block_id: &BlockIdExt,
    ) -> Result<PinnedShardStateGuard> {
        if block_id.seq_no() == 0 {
            let state = zerostate::read(self, block_id, None)?;
            return Ok(PinnedShardStateGuard { state, gc_resolver: None });
        }
        let state = self.db.load_shard_state_dynamic(block_id)?;
        PinnedShardStateGuard::new(state, self.gc_resolver.clone())
    }

    pub async fn store_state(
        self: &Arc<Self>,
        handle: &Arc<BlockHandle>,
        state: Arc<ShardStateStuff>,
        persistent_state: Option<&[u8]>,
        force: bool,
    ) -> Result<(Arc<ShardStateStuff>, bool)> {
        self.store_state_with_wait(
            handle,
            state,
            persistent_state,
            persistent_state.is_some(),
            force,
        )
        .await
    }

    async fn store_state_with_wait(
        self: &Arc<Self>,
        handle: &Arc<BlockHandle>,
        state: Arc<ShardStateStuff>,
        persistent_state: Option<&[u8]>,
        wait_for_storage: bool,
        force: bool,
    ) -> Result<(Arc<ShardStateStuff>, bool)> {
        if handle.id() != state.block_id() {
            fail!("BlockIdExt and ShardStateStuff block_id mismatch");
        }

        let (cb1, cb2) = if wait_for_storage || self.states_cache_mode.is_disabled() {
            let cb = SsNotificationCallback::new();
            (Some(cb.clone() as Arc<dyn storage::shardstate_db_async::Callback>), Some(cb))
        } else {
            (None, None)
        };
        let (mut state, saving) =
            self.db.store_shard_state_dynamic(handle, &state, None, cb1, force).await?;

        if let (true, Some(cb)) = (saving, cb2) {
            let now = Instant::now();
            log::debug!("store_state {}: waiting for callback...", handle.id());
            loop {
                match tokio::time::timeout(Duration::from_secs(1), cb.wait()).await {
                    Ok(result) => break result?,
                    Err(_) if self.stopper.check_stop() => {
                        fail!("Stopped while saving state for {}", handle.id());
                    }
                    Err(_) => log::warn!(
                        "store_state {}: yet waiting for a callback: TIME {}ms",
                        handle.id(),
                        now.elapsed().as_millis()
                    ),
                }
            }
            let millis = now.elapsed().as_millis();
            if millis > 100 {
                log::warn!("store_state {}: callback done TIME {}ms", millis, handle.id());
            } else {
                log::debug!("store_state {}: callback done TIME {}ms", millis, handle.id());
            }
            // reload state after saving just to free fully loaded tree
            // and use lazy loaded cells futher
            state = self.db.load_shard_state_dynamic(handle.id())?;
        }

        if let Some(state_data) = persistent_state {
            // while boot - zerostate and init persistent state are saved using this parameter
            self.db.store_shard_state_persistent_raw(handle, state_data, None).await?;
        }

        // if state was already saved (by callback) - do nothitng
        let saved =
            add_unbound_object_to_map_with_update(&self.states, handle.id().clone(), |found| {
                if found.is_some() {
                    Ok(None)
                } else {
                    Ok(Some((state.clone(), handle.clone())))
                }
            })?;

        self.notify_state_ready(state.clone())?;
        Ok((state, saved))
    }

    pub async fn read_downloaded_state(
        self: &Arc<Self>,
        id: &PersistentStatePartId,
        expected_root: &UInt256,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<(Cell, Vec<(UInt256, u16)>)> {
        let keeper = self.clone();
        let id = id.clone();
        let expected_root = expected_root.clone();
        let (replayed, storage) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut file = keeper.db.load_shard_state_persistent_obj(&id)?;
            let spool = keeper.db.create_persistent_state_spool()?;
            let db = Arc::downgrade(&keeper.db);
            let loader = Arc::new(move |hash: &UInt256| {
                db.upgrade().ok_or_else(|| error!("State database is closed"))?.load_cell(hash)
            });
            let (verified, cells_index) = pss_spool::VerifiedPssSpool::read(
                &mut file,
                spool,
                cells_index,
                loader,
                &expected_root,
                &|| keeper.stopper.check_stop(),
                pss_spool::MAX_SPOOL_BYTES,
            )
            .map_err(|error| error!("Persistent state {id}: {error}"))?;
            let storage = keeper.db.create_fast_cell_storage(Vec::new())?;
            let replayed = verified
                .replay(|index, cell| storage.enqueue_verified_cell(index, cell), &|| {
                    keeper.check_stop()
                })
                .map(|root| (root, cells_index));
            Ok((replayed, storage))
        })
        .await??;
        // Join the writer even when replay or shutdown interrupted the import.
        storage.finish().await?;
        replayed
    }

    pub async fn store_downloaded_state(
        self: &Arc<Self>,
        handle: &Arc<BlockHandle>,
        expected_root: &UInt256,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<Vec<(UInt256, u16)>> {
        let id = PersistentStatePartId::WholeState(handle.id().clone());
        self.import_downloaded_state(
            handle,
            expected_root,
            vec![(id, expected_root.clone())],
            None,
            cells_index,
        )
        .await
    }

    pub async fn store_downloaded_split_state(
        self: &Arc<Self>,
        handle: &Arc<BlockHandle>,
        expected_root: &UInt256,
        parts: &[(PersistentStatePartId, UInt256)],
        header_boc: Arc<Vec<u8>>,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<Vec<(UInt256, u16)>> {
        for (id, _) in parts {
            if !matches!(id, PersistentStatePartId::Part(_, _)) || id.block_id() != handle.id() {
                fail!("Persistent state part {id} does not belong to {}", handle.id());
            }
        }
        self.import_downloaded_state(
            handle,
            expected_root,
            parts.to_vec(),
            Some(header_boc),
            cells_index,
        )
        .await
    }

    async fn import_downloaded_state(
        self: &Arc<Self>,
        handle: &Arc<BlockHandle>,
        expected_root: &UInt256,
        parts: Vec<(PersistentStatePartId, UInt256)>,
        header: Option<Arc<Vec<u8>>>,
        mut cells_index: Vec<(UInt256, u16)>,
    ) -> Result<Vec<(UInt256, u16)>> {
        if handle.has_state() && handle.has_persistent_state() {
            self.load_state(handle.id()).await?.verify_state_root(handle.id(), expected_root)?;
            return Ok(cells_index);
        }
        let keeper = self.clone();
        let block_id = handle.id().clone();
        let expected = expected_root.clone();
        let (spools, header, cells_index) = tokio::task::spawn_blocking(move || -> Result<_> {
            let stop = || keeper.stopper.check_stop();
            let header = header
                .map(|bytes| read_split_state_header(&block_id, &expected, &bytes, &stop))
                .transpose()?;
            let db = Arc::downgrade(&keeper.db);
            let loader: rtos_block::CellLoader = Arc::new(move |hash| {
                db.upgrade().ok_or_else(|| error!("State database is closed"))?.load_cell(hash)
            });
            let mut spools = Vec::with_capacity(parts.len());
            let mut spool_budget = pss_spool::MAX_SPOOL_BYTES;
            for (id, expected_root) in parts {
                let mut file = keeper.db.load_shard_state_persistent_obj(&id)?;
                let scratch = keeper.db.create_persistent_state_spool()?;
                let staged;
                (staged, cells_index) = pss_spool::VerifiedPssSpool::read(
                    &mut file,
                    scratch,
                    cells_index,
                    loader.clone(),
                    &expected_root,
                    &stop,
                    spool_budget,
                )
                .map_err(|error| error!("Persistent state {id}: {error}"))?;
                spool_budget -= staged.bytes();
                spools.push(staged);
            }
            Ok((spools, header, cells_index))
        })
        .await??;

        let keeper = self.clone();
        let id = handle.id().clone();
        let state_root = self
            .db
            .import_verified_pss(handle, expected_root, move |import| {
                let mut roots = Vec::with_capacity(spools.len());
                for spool in spools {
                    let root = spool
                        .replay_batches(|cells| import.stage(cells), &|| keeper.check_stop())?;
                    roots.push(root);
                }
                let root = if let Some(header) = header {
                    merge_split_pss_parts(
                        header,
                        roots.iter().map(|root| import.load_cell(root.repr_hash())),
                    )?
                } else {
                    roots.pop().ok_or_else(|| error!("Missing whole persistent state root"))?
                };
                let state = ShardStateUnsplit::construct_from_cell(root.clone())?;
                if state.shard() != id.shard() || state.seq_no() != id.seq_no() {
                    fail!("Imported persistent state does not match {id}");
                }
                Ok(root)
            })
            .await?;

        let state = ShardStateStuff::from_root_cell(
            handle.id().clone(),
            state_root,
            #[cfg(feature = "telemetry")]
            &self.telemetry,
            &self.allocated,
        )?;

        // The downloaded BOC is already on disk. Boot marks its persistent
        // state flag after the initial masterchain state has been admitted.
        self.store_state(handle, state, None, false).await?;
        Ok(cells_index)
    }

    // Returns root cell, cells index to reuse.
    pub async fn store_state_part(
        self: &Arc<Self>,
        id: &PersistentStatePartId,
        expected_root: &UInt256,
        data: Arc<Vec<u8>>,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<(Cell, Vec<(UInt256, u16)>)> {
        let now = std::time::Instant::now();
        log::info!("store_state_part: deserialize, length: {}, {}...", data.len(), id);

        let ssk = self.clone();
        let expected_root = expected_root.clone();
        let (state_root, fast_cell_storage) =
            tokio::task::spawn_blocking(move || -> Result<(Cell, AsyncCellsStorageAdapter)> {
                let mut fast_cell_storage = ssk.db.create_fast_cell_storage(cells_index)?;
                let r = BocReader::new()
                    .set_abort(&|| ssk.stopper.check_stop())
                    .read_to_storage(data.as_slice(), &mut fast_cell_storage)?
                    .withdraw_single_root()?;
                if r.repr_hash() != &expected_root {
                    fail!(
                        "Persistent state part root {:x} differs from {:x}",
                        r.repr_hash(),
                        expected_root
                    );
                }
                Ok((r, fast_cell_storage))
            })
            .await??;
        let cells_index = fast_cell_storage.finish().await?;

        log::info!("store_state_part: deserialized {} TIME {:#?}", id, now.elapsed());

        Ok((state_root, cells_index))
    }

    // Save header of split persistent state. Before calling this method,
    // all parts of the persistent state must be already saved by store_state_part.
    pub async fn merge_and_check_state(
        self: &Arc<Self>,
        handle: &Arc<BlockHandle>,
        root_hash: &UInt256,
        part_root_hashes: &[UInt256],
        header_boc: Arc<Vec<u8>>,
    ) -> Result<Arc<ShardStateStuff>> {
        if handle.has_state() && handle.has_persistent_state() {
            let state = self.load_state(handle.id()).await?;
            state.verify_state_root(handle.id(), root_hash)?;
            return Ok(state);
        }
        log::info!(
            "check_and_store_state_header: restore head, length: {}, {}...",
            header_boc.len(),
            handle.id()
        );
        let now = std::time::Instant::now();

        // deserialize state head in memory
        let ssk = self.clone();
        let data_clone = header_boc.clone();
        let id = handle.id().clone();
        let expected_root = root_hash.clone();
        let state = tokio::task::spawn_blocking(move || {
            read_split_state_header(&id, &expected_root, &data_clone, &|| ssk.stopper.check_stop())
        })
        .await??;

        let state_root = merge_split_pss_parts(
            state,
            part_root_hashes.iter().map(|part_id| {
                self.db.load_cell(part_id).map_err(|e| {
                    error!(
                        "Failed to load persistent state part {} of state {}: {}",
                        part_id,
                        handle.id(),
                        e
                    )
                })
            }),
        )?;

        // check and save result
        if state_root.repr_hash() != root_hash {
            fail!("Invalid state hash {:x} != {:x}", state_root.repr_hash(), root_hash);
        }
        let state_stuff = ShardStateStuff::from_root_cell(
            handle.id().clone(),
            state_root,
            #[cfg(feature = "telemetry")]
            &self.telemetry,
            &self.allocated,
        )?;
        let (state_stuff, _) = self.store_state(handle, state_stuff, None, false).await?;

        log::info!(
            "check_and_store_state_header: restored {} TIME {:#?}",
            handle.id(),
            now.elapsed()
        );

        Ok(state_stuff)
    }

    pub async fn check_and_store_state(
        self: &Arc<Self>,
        handle: &Arc<BlockHandle>,
        root_hash: &UInt256,
        data: Arc<Vec<u8>>,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<(Arc<ShardStateStuff>, Vec<(UInt256, u16)>)> {
        if handle.has_state() && handle.has_persistent_state() {
            let state = self.load_state(handle.id()).await?;
            state.verify_state_root(handle.id(), root_hash)?;
            return Ok((state, cells_index));
        }

        let now = std::time::Instant::now();
        log::info!(
            "check_and_store_state: deserialize, length: {}, {}...",
            data.len(),
            handle.id()
        );

        let ssk = self.clone();
        let data_ = data.clone();
        let (state_root, fast_cell_storage) =
            tokio::task::spawn_blocking(move || -> Result<(Cell, AsyncCellsStorageAdapter)> {
                let mut fast_cell_storage = ssk.db.create_fast_cell_storage(cells_index)?;
                let r = BocReader::new()
                    .set_abort(&|| ssk.stopper.check_stop())
                    .read_to_storage(data_.as_slice(), &mut fast_cell_storage)?
                    .withdraw_single_root()?;
                Ok((r, fast_cell_storage))
            })
            .await??;
        let cells_index = fast_cell_storage.finish().await?;

        if state_root.repr_hash() != root_hash {
            fail!("Invalid state hash {:x} != {:x}", state_root.repr_hash(), root_hash);
        }

        log::info!("check_and_store_state: deserialized {} TIME {:#?}", handle.id(), now.elapsed());

        let state = ShardStateStuff::from_root_cell(
            handle.id().clone(),
            state_root,
            #[cfg(feature = "telemetry")]
            &self.telemetry,
            &self.allocated,
        )?;

        let (state, _) = self.store_state(handle, state, Some(&data), false).await?;

        Ok((state, cells_index))
    }

    fn check_stop(&self) -> Result<()> {
        if self.stopper.check_stop() {
            fail!("Stopped")
        } else {
            Ok(())
        }
    }

    async fn restore_states(
        self: &Arc<Self>,
        last_applied_mc_block: BlockIdExt,
        shard_client_mc_block: BlockIdExt,
    ) -> Result<()> {
        log::trace!(
            "restore_states  last_applied_mc_block: {}  shard_client_mc_block: {}...",
            last_applied_mc_block,
            shard_client_mc_block
        );

        let _ = self.load_state(&last_applied_mc_block).await?;

        let mc_state = self.load_state(&shard_client_mc_block).await?;
        let shard_blocks = mc_state.shard_hashes()?.top_blocks_all()?;
        for block_id in &shard_blocks {
            self.load_state(block_id).await?;
        }

        Ok(())
    }

    const MAX_NEW_STATE_OFFSET: u32 = 50;
    async fn catch_up_state(self: &Arc<Self>, id: &BlockIdExt) -> Result<Arc<ShardStateStuff>> {
        log::trace!("catch_up_state {}...", id);
        let now = std::time::Instant::now();

        // load latest block we know
        let latest_mc_id = self
            .db
            .load_full_node_state(LAST_APPLIED_MC_BLOCK)?
            .ok_or_else(|| error!("Can't load LAST_APPLIED_MC_BLOCK in catch_up_state"))?;
        let latest_id = if id.shard().is_masterchain() {
            (*latest_mc_id).clone()
        } else {
            // load latest known block in needed shard
            let latest_mc_state = self.load_state(&latest_mc_id).await?;
            let mut latest_id = None;
            latest_mc_state.shards()?.iterate_shards(|ident, descr| {
                if ident.intersect_with(id.shard()) {
                    latest_id = Some(BlockIdExt {
                        shard_id: ident,
                        seq_no: descr.seq_no,
                        root_hash: descr.root_hash,
                        file_hash: descr.file_hash,
                    });
                }
                Ok(true)
            })?;
            match latest_id {
                None => fail!("Can't find latest known shard for {}", id),
                Some(id) => id,
            }
        };

        // check the state is not too new
        if id.seq_no() > latest_id.seq_no() + Self::MAX_NEW_STATE_OFFSET {
            fail!("Attempt to load too new state {}, latest known block {}", id, latest_id);
        }

        let state = self.restore_state_recursive(id).await?;

        log::trace!("catch_up_state {} CATCHED UP - TIME {}ms", id, now.elapsed().as_millis());
        Ok(state)
    }

    async fn restore_state_recursive(
        self: &Arc<Self>,
        id: &BlockIdExt,
    ) -> Result<Arc<ShardStateStuff>> {
        let try_get_state = |handle: &Arc<BlockHandle>| {
            if let Some(state) = self.states.get(handle.id()) {
                log::trace!("load_state {} FROM CACHE", handle.id());
                Some(state.val().0.clone())
            } else if handle.has_saved_state() {
                if let Ok(state) = self.db.load_shard_state_dynamic(handle.id()) {
                    self.states.insert(handle.id().clone(), (state.clone(), handle.clone()));
                    Some(state)
                } else {
                    log::warn!(
                        "Can't load state for {} from DB, but handle.has_saved_state() == true",
                        handle.id()
                    );
                    None
                }
            } else {
                log::trace!("there is no saved state for {}", handle.id());
                None
            }
        };

        log::trace!("restore_state_recursive {}...", id);

        let handle = self
            .db
            .load_block_handle(id)?
            .ok_or_else(|| error!("Cannot load handle for {}", id))?;
        if let Some(state) = try_get_state(&handle) {
            return Ok(state);
        }

        let top_id = id.clone();
        let mut stack = vec![handle];
        loop {
            self.check_stop()?;

            let handle = stack
                .last()
                .ok_or_else(|| error!("INTERNAL ERROR: restore_state_recursive: stask is empty"))?;
            log::trace!(
                "restore_state_recursive: stack size: {}, handle: {}",
                stack.len(),
                handle.id()
            );

            if stack.len() as u32 >= self.max_catch_up_depth {
                fail!("restore_state_recursive: max depth achived on id {}", handle.id());
            }

            let block = self.db.load_block_data(handle).await?;
            let prev_root = match block.construct_prev_id()? {
                (prev, None) => {
                    let handle = self
                        .db
                        .load_block_handle(&prev)?
                        .ok_or_else(|| error!("Cannot load handle for {}", prev))?;
                    if let Some(pr) = try_get_state(&handle) {
                        pr.root_cell().clone()
                    } else {
                        stack.push(handle);
                        continue;
                    }
                }
                (prev1, Some(prev2)) => {
                    let handle1 = self
                        .db
                        .load_block_handle(&prev1)?
                        .ok_or_else(|| error!("Cannot load handle for {}", prev1))?;
                    let root1 = if let Some(pr) = try_get_state(&handle1) {
                        pr.root_cell().clone()
                    } else {
                        stack.push(handle1);
                        continue;
                    };

                    let handle2 = self
                        .db
                        .load_block_handle(&prev2)?
                        .ok_or_else(|| error!("Cannot load handle for {}", prev2))?;
                    let root2 = if let Some(pr) = try_get_state(&handle2) {
                        pr.root_cell().clone()
                    } else {
                        stack.push(handle2);
                        continue;
                    };
                    ShardStateStuff::construct_split_root(root1, root2)?
                }
            };

            let merkle_update = block.block()?.read_state_update()?;
            let id = block.id().clone();
            let keeper = self.clone();
            let cf = self.db.cells_factory()?;
            let state = tokio::task::spawn_blocking(move || -> Result<Arc<ShardStateStuff>> {
                let now = std::time::Instant::now();
                let (root, _) = match merkle_update.apply_with_factory(&prev_root, &cf) {
                    Ok(r) => r,
                    Err(e) => {
                        log::debug!("Error in merkle update apply while restoring state {id}: {e}");
                        merkle_update.apply_for(&prev_root)?
                    }
                };
                log::trace!(
                    "TIME: restore_state_recursive: applied Merkle update {}ms   {}",
                    now.elapsed().as_millis(),
                    id
                );
                ShardStateStuff::from_root_cell(
                    id,
                    root,
                    #[cfg(feature = "telemetry")]
                    &keeper.telemetry,
                    &keeper.allocated,
                )
            })
            .await??;

            self.store_state(handle, state.clone(), None, true).await?;

            stack.pop().ok_or_else(|| {
                error!("INTERNAL ERROR: restore_state_recursive: stask is empty when pop()")
            })?;

            if stack.is_empty() {
                if *state.block_id() != top_id {
                    fail!(
                        "INTERNAL ERROR: restore_state_recursive: found state is wrong {} != {}",
                        state.block_id(),
                        top_id
                    );
                }
                return Ok(state);
            }
        }
    }

    async fn clean_cache_worker(&self, engine: &Arc<Engine>, id: &BlockIdExt) -> Result<()> {
        let mut handle = engine
            .load_block_handle(id)?
            .ok_or_else(|| error!("Cannot load handle for states cache cleaner block {}", id))?;
        let mut min_id = 0;
        loop {
            if engine.check_stop() {
                return Ok(());
            }

            // update gc resolver
            let new_min_id = Self::cache_boundary_mc_id(engine.db())?;
            if min_id < new_min_id.seq_no() {
                let advanced = self.cache_resolver.advance(&new_min_id, engine.deref()).await?;
                min_id = new_min_id.seq_no();
                if advanced {
                    // clear cache
                    let mut total = 0;
                    let mut cleaned = 0;
                    let now = std::time::Instant::now();
                    for guard in &self.states {
                        total += 1;
                        if self.cache_resolver.allow_state_gc(&guard.0, 0, 0)?
                            && guard.val().1.has_saved_state()
                        {
                            self.states.remove(&guard.0);
                            cleaned += 1;
                        }
                    }
                    log::debug!(
                        "clean_cache_worker: TIME {time}ms, cleaned: {cleaned}, total: {total}",
                        time = now.elapsed().as_millis(),
                    );
                }
            }

            // wait next mc block
            handle = loop {
                if let Ok(h) = engine.wait_next_applied_mc_block(&handle, Some(500)).await {
                    break h.0;
                } else if engine.check_stop() {
                    return Ok(());
                }
            };
        }
    }

    async fn pss_worker(&self, engine: &Arc<Engine>, ss_keeper_block: &BlockIdExt) -> Result<()> {
        if !ss_keeper_block.shard().is_masterchain() {
            fail!("'ss_keeper_block' mast belong master chain");
        }
        let mut handle = engine
            .load_block_handle(ss_keeper_block)?
            .ok_or_else(|| error!("Cannot load handle for ss keeper block {}", ss_keeper_block))?;
        loop {
            let mc_state = engine.load_state(handle.id()).await?;
            let mut is_persistent_state = false;
            if handle.id().seq_no() != 0 && handle.is_key_block()? {
                if let Some(prev_key_block_id) = mc_state
                    .shard_state_extra()?
                    .prev_blocks
                    .get_prev_key_block(handle.id().seq_no() - 1)?
                {
                    let block_id = BlockIdExt {
                        shard_id: ShardIdent::masterchain(),
                        seq_no: prev_key_block_id.seq_no,
                        root_hash: prev_key_block_id.root_hash,
                        file_hash: prev_key_block_id.file_hash,
                    };
                    // A completed bootstrap snapshot is the serializer's initial
                    // baseline. Its authenticated state can reference keys from
                    // before the retained history, including on warm restart.
                    let completed_floor = handle.is_applied()
                        && handle.has_persistent_state()
                        && self.cleanup_floor().is_some_and(|(floor, _)| {
                            handle.id() == &floor && block_id.seq_no() < floor.seq_no()
                        });
                    if !completed_floor {
                        let Some(prev_handle) = engine.load_block_handle(&block_id)? else {
                            fail!("Cannot load handle for ss keeper prev key block {block_id}");
                        };
                        is_persistent_state = engine.is_persistent_state(
                            handle.gen_utime(),
                            prev_handle.gen_utime(),
                            boot::PSS_PERIOD_BITS,
                        );
                    }
                }
            }

            if is_persistent_state {
                if self.skip_saving_pss {
                    log::trace!("pss worker: state is skipped due to config {}", handle.id());
                } else {
                    // store states
                    let storer = PssStorer::new(
                        self.db.clone(),
                        engine.clone(),
                        handle.clone(),
                        self.pss_cells_cache_max_count,
                        self.pss_prev_part_max_size,
                    )
                    .await?;
                    storer.store().await?;
                    // gc iteration for persistent/stored states

                    if engine.check_stop() {
                        return Ok(());
                    }

                    if self.enable_persistent_gc {
                        let calc_ttl = |t| {
                            let ttl = engine.persistent_state_ttl(t, boot::PSS_PERIOD_BITS);
                            let expired = ttl <= engine.now();
                            (ttl, expired)
                        };
                        let zerostate_id = engine.zerostate_id();
                        if let Err(e) =
                            self.db.shard_state_persistent_gc(calc_ttl, zerostate_id).await
                        {
                            log::warn!("pss worker: gc: {}", e);
                        }
                    }

                    if engine.check_stop() {
                        return Ok(());
                    }
                }
            }

            // The state GC follows the durable floor, which the floor
            // driver moves; nothing to update here.

            // wait next mc block
            handle = loop {
                if let Ok(h) = engine.wait_next_applied_mc_block(&handle, Some(500)).await {
                    break h.0;
                } else if engine.check_stop() {
                    return Ok(());
                }
            };
            engine.save_pss_keeper_mc_block_id(handle.id())?;
        }
    }

    /// The masterchain block whose shard tips bound the in-memory state
    /// cache: the shard client's. Only saved states leave the cache, and they
    /// are read back from the database on demand; which saved states the
    /// database keeps is decided by the state GC floor. Bounding the cache by
    /// the older rotation and archive GC frontiers instead kept every state
    /// in memory until the next rotation and archive GC.
    pub(crate) fn cache_boundary_mc_id(db: &InternalDb) -> Result<Arc<BlockIdExt>> {
        db.load_full_node_state(SHARD_CLIENT_MC_BLOCK)?.ok_or_else(|| {
            error!("INTERNAL ERROR: No shard client MC block id in ss keeper worker")
        })
    }
}

pub fn calc_pss_split_parts(
    shard: ShardIdent,
    split_depth: u8,
    parts: &mut Vec<ShardIdent>,
) -> Result<()> {
    if shard.prefix_len() >= split_depth {
        parts.push(shard);
    } else {
        let (s1, s2) = shard.split()?;
        calc_pss_split_parts(s1, split_depth, parts)?;
        calc_pss_split_parts(s2, split_depth, parts)?;
    }
    Ok(())
}

fn visit_split_pss_accounts(
    accounts: &ShardAccounts,
    shard: &ShardIdent,
    split_depth: u8,
    stop: &dyn Fn() -> bool,
    visit: &mut impl FnMut(&ShardIdent, ShardAccounts) -> Result<()>,
) -> Result<()> {
    if stop() {
        fail!("Split state part planning was stopped");
    }
    let part = accounts.subtree_with_prefix(&shard.shard_key(false), &mut 0)?;
    if part.is_empty() {
        return Ok(());
    }
    if shard.prefix_len() == split_depth {
        return visit(shard, part);
    }
    let (left, right) = shard.split()?;
    visit_split_pss_accounts(accounts, &left, split_depth, stop, visit)?;
    visit_split_pss_accounts(accounts, &right, split_depth, stop, visit)
}

fn read_split_state_header(
    id: &BlockIdExt,
    expected_root: &UInt256,
    bytes: &[u8],
    stop: &dyn Fn() -> bool,
) -> Result<ShardStateUnsplit> {
    let root = BocReader::new().set_abort(stop).read(bytes)?.withdraw_single_root()?;
    let proof = MerkleProof::construct_from_cell(root)?;
    if &proof.hash != expected_root {
        fail!("Split state header {} carries a different state root", id);
    }
    let mut raw = ShardStateUnsplit::construct_from_cell(proof.proof.clone())?;
    raw.replace_accounts_cell(ShardAccounts::default().serialize()?);
    if raw.serialize()?.level() != 0 {
        fail!("Split state header {} is pruned outside the accounts dictionary", id);
    }
    let state: ShardStateUnsplit = proof.virtualize()?;
    if state.shard() != id.shard() || state.seq_no() != id.seq_no() {
        fail!("Split state header does not match shard and height of {}", id);
    }
    Ok(state)
}

pub(crate) fn plan_split_pss_parts(
    id: &BlockIdExt,
    expected_root: &UInt256,
    split_depth: u8,
    bytes: &[u8],
    stop: &dyn Fn() -> bool,
) -> Result<Vec<(u64, UInt256)>> {
    if split_depth > 63 || id.shard().prefix_len() >= split_depth {
        fail!("Split depth {} does not subdivide shard {}", split_depth, id.shard());
    }
    let header = read_split_state_header(id, expected_root, bytes, stop)?;
    let accounts = header.read_accounts()?;
    let mut parts = Vec::new();
    visit_split_pss_accounts(&accounts, id.shard(), split_depth, stop, &mut |shard, part| {
        parts.push((shard.shard_prefix_with_tag(), part.serialize()?.repr_hash().clone()));
        Ok(())
    })?;
    Ok(parts)
}

fn merge_split_pss_parts(
    mut state: ShardStateUnsplit,
    parts: impl IntoIterator<Item = Result<Cell>>,
) -> Result<Cell> {
    let mut accounts = ShardAccounts::default();
    for part in parts {
        let dict = ShardAccounts::construct_from_cell(part?)?;
        accounts.merge(&dict, &SliceData::default())?;
    }
    state.replace_accounts_cell(accounts.serialize()?);
    state.serialize()
}

fn build_split_pss_export(
    mut state: ShardStateUnsplit,
    original_root: &Cell,
    split_depth: u8,
    stop: &dyn Fn() -> bool,
) -> Result<(Cell, Vec<(u64, Cell)>)> {
    let raw_accounts = state.read_accounts()?;
    let accounts_root = state.accounts_cell();
    let usage = UsageTree::with_root(accounts_root.clone());
    let accounts = ShardAccounts::construct_from_cell(usage.root_cell())?;
    let mut parts = Vec::new();
    visit_split_pss_accounts(&accounts, state.shard(), split_depth, stop, &mut |prefix, _| {
        let part = raw_accounts.subtree_with_prefix(&prefix.shard_key(false), &mut 0)?;
        parts.push((prefix.shard_prefix_with_tag(), part.serialize()?));
        Ok(())
    })?;
    let accounts_proof = MerkleProof::create_raw(
        &accounts_root,
        &|hash| usage.contains(hash),
        &|_| false,
        0,
        &mut None,
        &mut ahash::AHashMap::new(),
    )?;
    state.replace_accounts_cell(accounts_proof);
    let proof = state.serialize()?;
    if Cell::hash(&proof, 0) != original_root.repr_hash()
        || Cell::depth(&proof, 0) != original_root.repr_depth()
    {
        fail!("Split state export does not reproduce the original state commitment");
    }
    let header = MerkleProof {
        hash: original_root.repr_hash().clone(),
        depth: original_root.repr_depth(),
        proof,
    }
    .serialize()?;
    Ok((header, parts))
}

pub async fn find_prev_pss(
    db: &InternalDb,
    mut handle: Arc<BlockHandle>,
    prev_blocks: &OldMcBlocksInfo,
) -> Result<Option<(Arc<BlockHandle>, Vec<BlockIdExt>)>> {
    let mut iter = 100;
    loop {
        let Some(prev_key_block_id) = prev_blocks
            .get_prev_key_block(handle.id().seq_no() - 1)?
            .map(|id| id.master_block_id().1)
        else {
            return Ok(None);
        };

        log::trace!("find_prev_pss: prev key block is {}", prev_key_block_id);

        // First stored state right after zerostate is small, fast path is not worth it.
        if prev_key_block_id.seq_no() == 0 {
            log::trace!("find_prev_pss: prev key block is zerostate, no prev PSS available");
            return Ok(None);
        }

        let Some(prev_handle) = db.load_block_handle(&prev_key_block_id)? else {
            log::warn!(
                "Cannot load handle for prev key block {} when searching prev pss",
                prev_key_block_id
            );
            return Ok(None);
        };
        if prev_handle.has_persistent_state() {
            let block = db.load_block_data(&prev_handle).await?;
            let top_blocks = block.top_blocks(0)?;
            let mut all_have_persistent = true;
            for prev_id in &top_blocks {
                let Some(prev_handle) = db.load_block_handle(&prev_id)? else {
                    log::warn!(
                        "Cannot load handle for prev block {} when searching prev pss",
                        prev_id
                    );
                    return Ok(None);
                };
                if !prev_handle.has_persistent_state() {
                    log::trace!(
                        "find_prev_pss: prev block {} has no persistent state, continue searching",
                        prev_id
                    );
                    all_have_persistent = false;
                    break;
                }
            }
            if all_have_persistent {
                return Ok(Some((prev_handle, top_blocks)));
            }
        }
        log::trace!(
            "find_prev_pss: prev key block {} has no persistent state, continue searching",
            prev_key_block_id
        );
        handle = prev_handle;
        iter -= 1;
        if iter == 0 {
            log::warn!(
                "Too many iterations while searching for prev PSS block, something is wrong"
            );
            return Ok(None);
        }
    }
}

// This cache is designed to work in non-concurrent (single thread) environment.
// It uses spin::Mutex for synchronization and assumes the mutex is not locked any other thread.
struct CellsCache {
    // Cache is split into 256 maps to use smaller hash maps.
    // Hash maps reallocations (when map grows) needs x2 memory any time.
    // The first byte of the hash is used as a map index.
    cache: spin::Mutex<Vec<ahash::HashMap<[u8; 32 - 1], Cell>>>,
    arena: spin::Mutex<Arc<CellsArena>>,
    db_loader: Arc<dyn Fn(&UInt256) -> Result<Cell> + Send + Sync>,
    cache_loader: OnceLock<Arc<dyn Fn(&UInt256) -> Result<Cell> + Send + Sync>>,
    loaded_from_db: AtomicU64,
    cache_size: AtomicUsize,
    cells_max_count: usize,
}
impl CellsCache {
    const ARENA_CHUNK_SIZE: usize = 16 * 1024 * 1024; // 4 MB
    const ARENA_BYTES_PER_CELL: usize = 2048; // conservative estimate

    pub fn new(
        load_cell_callback: Arc<dyn Fn(&UInt256) -> Result<Cell> + Send + Sync>,
        cells_max_count: usize,
    ) -> Arc<Self> {
        let mut cache = Vec::new();
        for _ in 0..256 {
            cache.push(ahash::HashMap::default());
        }
        let cache = Arc::new(Self {
            cache: spin::Mutex::new(cache),
            arena: spin::Mutex::new(Self::create_arena(cells_max_count)),
            db_loader: load_cell_callback,
            cache_loader: OnceLock::new(),
            loaded_from_db: AtomicU64::new(0),
            cache_size: AtomicUsize::new(0),
            cells_max_count,
        });
        let cache_weak = Arc::downgrade(&cache);
        let _ = cache.cache_loader.set(Arc::new(move |hash| {
            let cache =
                cache_weak.upgrade().ok_or_else(|| error!("CellsCache has been dropped"))?;
            cache.get(hash)
        }));
        cache
    }
    pub fn arena(&self) -> Arc<CellsArena> {
        self.arena.lock().clone()
    }

    fn create_arena(cells_max_count: usize) -> Arc<CellsArena> {
        Arc::new(CellsArena::new(
            Self::ARENA_CHUNK_SIZE,
            cells_max_count * Self::ARENA_BYTES_PER_CELL,
        ))
    }

    pub fn get(self: &Arc<Self>, hash: &UInt256) -> Result<Cell> {
        let arena = self.arena.lock().clone();
        let part = hash.as_slice()[0] as usize;
        let key = hash.as_slice()[1..].try_into().unwrap();
        match self.cache.lock()[part].entry(key) {
            std::collections::hash_map::Entry::Occupied(e) => Ok(e.get().clone()),
            std::collections::hash_map::Entry::Vacant(e) => {
                if let Ok(storage_cell) = (self.db_loader)(hash) {
                    let loader = self.cache_loader.get().unwrap();
                    let cached_cell =
                        Cell::with_cell_and_loader(storage_cell, loader, Some(arena))?;
                    if self.cache_size() < self.cells_max_count {
                        e.insert(cached_cell.clone());
                        self.cache_size.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    self.loaded_from_db.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(cached_cell)
                } else {
                    fail!("Failed to load cell with hash {:x}", hash);
                }
            }
        }
    }
    pub fn insert(&self, cell: Cell, ignore_limit: bool) -> bool {
        if ignore_limit || self.cache_size() < self.cells_max_count {
            let hash = cell.repr_hash();
            let part = hash.as_slice()[0] as usize;
            let key = hash.as_slice()[1..].try_into().unwrap();
            self.cache_size.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.cache.lock()[part].insert(key, cell);
            true
        } else {
            false
        }
    }
    pub fn loaded_from_db(&self) -> u64 {
        self.loaded_from_db.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn cache_size(&self) -> usize {
        self.cache_size.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn clear(&self) {
        for m in self.cache.lock().iter_mut() {
            m.clear();
        }
        let mut arena = self.arena.lock();
        let strong = Arc::strong_count(&arena);
        if strong > 1 {
            log::warn!("pss worker: CellsCache: arena strong count is {}!!!", strong);
        }
        *arena = Self::create_arena(self.cells_max_count);
        self.loaded_from_db.store(0, std::sync::atomic::Ordering::Relaxed);
        self.cache_size.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

struct PssStorerPrevStuff {
    mc_id: BlockIdExt,
    top_blocks: Vec<BlockIdExt>,
    split_depth: u8,
    cells_cache: Arc<CellsCache>,
    cached_states: HashSet<PersistentStatePartId>,
    prev_part_max_size: usize,
}

impl PssStorerPrevStuff {
    fn needed_parts(
        &self,
        part_id: &PersistentStatePartId,
    ) -> Result<HashSet<PersistentStatePartId>> {
        let mut result = HashSet::new();

        // Masterchain is always saved as WholeState
        if part_id.block_id().shard().is_masterchain() {
            result.insert(PersistentStatePartId::WholeState(self.mc_id.clone()));
            return Ok(result);
        }

        let workchain = part_id.block_id().shard().workchain_id();
        let curr_part_shard = match part_id {
            PersistentStatePartId::WholeState(id) => id.shard().clone(),
            PersistentStatePartId::Part(_, prefix) => {
                ShardIdent::with_tagged_prefix(workchain, *prefix)?
            }
            PersistentStatePartId::Head(_) => {
                fail!("INTERNAL ERROR: Head part should not be used in needed_parts()")
            }
        };

        for prev_block in &self.top_blocks {
            if prev_block.shard().workchain_id() != workchain {
                continue;
            }
            if !curr_part_shard.intersect_with(prev_block.shard()) {
                continue;
            }
            if prev_block.shard().prefix_len() >= self.split_depth {
                // Prev shard is not split — stored as WholeState
                result.insert(PersistentStatePartId::WholeState(prev_block.clone()));
            } else {
                // Prev shard is split — enumerate its parts and keep those that intersect
                let mut prev_part_shards = Vec::new();
                calc_pss_split_parts(
                    prev_block.shard().clone(),
                    self.split_depth,
                    &mut prev_part_shards,
                )?;
                for prev_part_shard in prev_part_shards {
                    if curr_part_shard.intersect_with(&prev_part_shard) {
                        result.insert(PersistentStatePartId::Part(
                            prev_block.clone(),
                            prev_part_shard.shard_prefix_with_tag(),
                        ));
                    }
                }
            }
        }
        Ok(result)
    }
}

pub struct PssStorer {
    db: Arc<InternalDb>,
    engine: Arc<dyn EngineOperations>,
    mc_handle: Arc<BlockHandle>,
    top_blocks: Vec<BlockIdExt>,
    split_depth: u8,
    prev_stuff: Option<PssStorerPrevStuff>,
    abort: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl PssStorer {
    async fn new(
        db: Arc<InternalDb>,
        engine: Arc<dyn EngineOperations>,
        handle: Arc<BlockHandle>,
        calls_max_count: usize,
        prev_part_max_size: usize,
    ) -> Result<Self> {
        let mc_state = engine.load_state(handle.id()).await?;
        let split_depth = mc_state.config_params()?.base_workchain()?.persistent_state_split_depth;
        let prev_blocks_dict = &mc_state.shard_state_extra()?.prev_blocks;
        let prev_stuff = if let Some((prev_handle, tops)) =
            find_prev_pss(&db, handle.clone(), prev_blocks_dict).await?
        {
            let prev_block = db.load_block_data(&prev_handle).await?;
            let prev_split_depth =
                prev_block.read_config_params()?.base_workchain()?.persistent_state_split_depth;
            let db_ = db.clone();
            let load_cell_callback = Arc::new(move |hash: &UInt256| db_.load_cell(hash));
            let cells_cache = CellsCache::new(load_cell_callback, calls_max_count);
            Some(PssStorerPrevStuff {
                mc_id: prev_handle.id().clone(),
                top_blocks: tops,
                split_depth: prev_split_depth,
                cells_cache,
                cached_states: HashSet::new(),
                prev_part_max_size,
            })
        } else {
            None
        };
        let top_blocks = mc_state.shard_hashes()?.top_blocks(&[BASE_WORKCHAIN_ID])?;
        let engine_ = engine.clone();
        let abort = Arc::new(move || engine_.check_stop()) as Arc<dyn Fn() -> bool + Send + Sync>;
        Ok(Self { db, engine, mc_handle: handle, top_blocks, split_depth, prev_stuff, abort })
    }

    pub async fn store(mut self) -> Result<()> {
        let started_at = Instant::now();
        log::debug!("pss worker: saving {}", self.mc_handle.id());

        let mc_handle = self.mc_handle.clone();
        self.store_one_shard_attempts(mc_handle).await?;

        let top_blocks = self.top_blocks.clone();
        for block_id in top_blocks {
            log::debug!("pss worker: saving {}", block_id);
            let handle = 'a: loop {
                match self.engine.wait_applied_block(&block_id, Some(1000)).await {
                    Ok(h) => break 'a h,
                    Err(e) => {
                        if self.engine.check_stop() {
                            return Ok(());
                        }
                        log::debug!(
                            "pss worker: haven't got shard block handle {} yet: {:?}",
                            block_id,
                            e
                        );
                    }
                }
            };
            self.store_one_shard_attempts(handle).await?;
        }

        let total_time = started_at.elapsed();
        metrics::histogram!("rtos_node_db_persistent_state_write_seconds").record(total_time);
        log::info!(
            "pss worker: saved mc state {} and all related shards, TIME: {:#?}",
            self.mc_handle.id().seq_no(),
            total_time
        );
        Ok(())
    }

    async fn store_one_shard_attempts(&mut self, handle: Arc<BlockHandle>) -> Result<()> {
        if handle.has_persistent_state() {
            log::debug!("pss worker: state for {} is already stored, skipping", handle.id());
            return Ok(());
        }
        let mut attempts = 1;
        while let Err(e) = self.store_one_shard(&handle).await {
            if self.engine.check_stop() {
                fail!("pss worker: stopped while saving {}", handle.id());
            }
            log::error!(
                "pss worker: CRITICAL Error saving for {} (attempt: {}): {:?}",
                handle.id(),
                attempts,
                e
            );
            attempts += 1;
            futures_timer::Delay::new(Duration::from_millis(5000)).await;
        }
        Ok(())
    }

    async fn store_one_shard(&mut self, handle: &Arc<BlockHandle>) -> Result<()> {
        let id = handle.id();
        let ss = self.engine.load_state(id).await?;
        // masterchain is always saved as a whole regardless of split_depth
        let split_depth = if id.shard().is_masterchain() { 0 } else { self.split_depth };

        if id.shard().prefix_len() >= split_depth {
            self.store_one_part(
                handle,
                &PersistentStatePartId::WholeState(id.clone()),
                ss.root_cell().clone(),
            )
            .await?;
        } else {
            let (header, parts) = build_split_pss_export(
                ss.state()?.clone(),
                ss.root_cell(),
                split_depth,
                self.abort.deref(),
            )?;

            // Store all parts
            for (part_prefix, part_root) in parts {
                let part_id = PersistentStatePartId::Part(id.clone(), part_prefix);
                self.store_one_part(handle, &part_id, part_root).await?;
            }

            // Store the header
            self.store_one_part(handle, &PersistentStatePartId::Head(id.clone()), header).await?;
        }
        Ok(())
    }

    async fn store_one_part(
        &mut self,
        handle: &Arc<BlockHandle>,
        part_id: &PersistentStatePartId,
        root: Cell,
    ) -> Result<()> {
        if !part_id.is_head() {
            if let Some(prev_stuff) = &mut self.prev_stuff {
                if let Err(e) = Self::store_one_part_fast(
                    prev_stuff,
                    &self.db,
                    handle,
                    part_id,
                    root.clone(),
                    self.abort.clone(),
                )
                .await
                {
                    log::warn!(
                        "pss worker: fast PSS saving failed for {}, falling back to slow: {}",
                        part_id,
                        e
                    );
                    if self.engine.check_stop() {
                        fail!("pss worker: stopped while saving {}", handle.id());
                    }
                } else {
                    return Ok(());
                }
            }
        }
        self.db
            .store_shard_state_persistent_part(handle, part_id, root, None, self.abort.clone())
            .await
    }

    async fn store_one_part_fast(
        prev_stuff: &mut PssStorerPrevStuff,
        db: &Arc<InternalDb>,
        handle: &Arc<BlockHandle>,
        part_id: &PersistentStatePartId,
        root: Cell,
        abort: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> Result<()> {
        log::info!("pss worker: starting fast attempt for {}", part_id);
        let started_at = Instant::now();

        // 1. Determine which prev PSS parts are needed
        let needed = prev_stuff.needed_parts(part_id)?;

        // 2. Reload cache if the required set changed
        if needed != prev_stuff.cached_states {
            log::debug!(
                "pss worker: reloading cache for {}, needed: [{}]",
                part_id,
                needed.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
            );
            prev_stuff.cells_cache.clear();
            prev_stuff.cached_states.clear();
            for prev_part_id in &needed {
                let size = db.load_shard_state_persistent_size(prev_part_id).await? as usize;
                if size > prev_stuff.prev_part_max_size {
                    fail!(
                        "Prev part {} is too big for fast saving ({} bytes), max allowed is {}",
                        prev_part_id,
                        size,
                        prev_stuff.prev_part_max_size
                    );
                }

                let now = Instant::now();
                let mut read_obj = db.load_shard_state_persistent_obj(prev_part_id)?;

                let cells_cache = prev_stuff.cells_cache.clone();
                let arena = cells_cache.arena();
                let result = BocReader::new()
                    .set_abort(abort.deref())
                    .set_arena(arena)
                    .set_load_cell_callback(&|cell| cells_cache.insert(cell.clone(), false))
                    .stream_read(&mut read_obj)?;
                let load_time = now.elapsed();
                log::debug!("pss worker: loaded prev {} in {:#?}", prev_part_id, load_time,);
                prev_stuff.cached_states.insert(prev_part_id.clone());
                if result.interrupted {
                    log::warn!(
                        "pss worker: cache size limit reached! Continue saving without additional caching.",
                    );
                    break;
                }
            }
        } else {
            log::debug!(
                "pss worker: reusing cache for {}, cache size: {}",
                part_id,
                prev_stuff.cells_cache.cache_size()
            );
        }

        let cells_cache = prev_stuff.cells_cache.clone();

        // 3. Add new (non-StoredCell) cells to cache, wrapping them as CachedCell
        let mut stack = vec![root.clone()];
        let mut max_inmemory_cells = 100;
        let loader = cells_cache.cache_loader.get().unwrap();
        let arena = cells_cache.arena();
        while let Some(cell) = stack.pop() {
            // Newly constructed cells has loaded refs, so they don't have refs loader
            if cell.loader_data_ptr().is_none() {
                let cached_cell =
                    Cell::with_cell_and_loader(cell.clone(), loader, Some(arena.clone()))?;

                if cells_cache.insert(cached_cell, true) {
                    for r in cell.clone_references()? {
                        stack.push(r);
                    }
                }
            }
            max_inmemory_cells -= 1;
            if max_inmemory_cells == 0 {
                fail!("Too many cells to store in memory for fast saving");
            }
        }

        // 4. Wrap root as CachedCell and write with BocWriter
        let cached_root = Cell::with_cell_and_loader(root, loader, Some(arena))?;

        db.store_shard_state_persistent_part_fast(handle, part_id, cached_root, abort).await?;

        log::info!(
            "pss worker: fast saving done {} in {:#?}; cache size: {}, loaded from DB: {}",
            part_id,
            started_at.elapsed(),
            prev_stuff.cells_cache.cache_size(),
            prev_stuff.cells_cache.loaded_from_db()
        );
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/test_shard_states_keeper.rs"]
mod tests;
