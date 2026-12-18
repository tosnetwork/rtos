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
use crate::{engine_traits::EngineOperations, shard_state::ShardStateStuff};
use rtos_block::{fail, BlockIdExt, Result, ShardIdent};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, OnceLock,
    },
};
use storage::shardstate_db_async::{AllowStateGcResolver, StateInsertionOrder};

/// What the durable GC floor lets the state GC delete: the reference
/// `allow_block_state_gc` decided against the floor's masterchain state.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FloorBoundary {
    seqno: u32,
    workchains: HashSet<i32>,
    /// Shard tops of the floor state, per workchain in shard-tree order
    /// (left to right), which is the order the reference visits them in.
    tops: Vec<BlockIdExt>,
}

impl FloorBoundary {
    pub(crate) fn from_state(state: &ShardStateStuff) -> Result<Self> {
        if !state.block_id().shard().is_masterchain() {
            fail!("GC floor state {} is not a masterchain state", state.block_id());
        }
        let mut tops = state.shard_hashes()?.top_blocks_all()?;
        // Shard tops of one workchain are disjoint, so ordering them by the
        // tagged prefix lists them in the tree's left-to-right order.
        tops.sort_by_key(|id| (id.shard().workchain_id(), id.shard().shard_prefix_with_tag()));
        let workchains = tops.iter().map(|id| id.shard().workchain_id()).collect();
        Ok(Self { seqno: state.block_id().seq_no(), workchains, tops })
    }

    #[cfg(test)]
    pub(crate) fn for_test(seqno: u32, mut tops: Vec<BlockIdExt>) -> Self {
        tops.sort_by_key(|id| (id.shard().workchain_id(), id.shard().shard_prefix_with_tag()));
        let workchains = tops.iter().map(|id| id.shard().workchain_id()).collect();
        Self { seqno, workchains, tops }
    }

    #[cfg(test)]
    pub(crate) fn seqno(&self) -> u32 {
        self.seqno
    }

    /// The reference rule: every masterchain state below the floor goes,
    /// including zero (its authenticated BOC is stored separately); a shard state
    /// goes when its workchain is active in the floor state and it is below
    /// the top of the same shard, or else of the first intersecting shard.
    /// A shard state that intersects no top is kept; the reference treats
    /// that case as unreachable.
    pub(crate) fn allows(&self, block_id: &BlockIdExt) -> bool {
        let shard = block_id.shard();
        if shard.is_masterchain() {
            return block_id.seq_no() < self.seqno;
        }
        if !self.workchains.contains(&shard.workchain_id()) {
            return false;
        }
        if let Some(top) = self.tops.iter().find(|top| top.shard() == shard) {
            return block_id.seq_no() < top.seq_no();
        }
        match self.tops.iter().find(|top| top.shard().intersect_with(shard)) {
            Some(top) => block_id.seq_no() < top.seq_no(),
            None => false,
        }
    }
}

pub struct AllowStateGcSmartResolver {
    live: parking_lot::RwLock<GcProgress>,
    life_time_sec: u64,
    repair_protection: Option<std::sync::Arc<storage::repair_protection::RepairProtection>>,
    pinned_roots: parking_lot::RwLock<HashMap<BlockIdExt, u32>>,
    // When set, deletion decisions use `committed` only: the progress staged
    // before a barrier that made its prerequisite pointer writes durable.
    durable_gate: AtomicBool,
    next_ticket: AtomicU64,
    staged: parking_lot::Mutex<Option<(u64, GcProgress)>>,
    committed: parking_lot::RwLock<GcProgress>,
    /// Set for the state GC of the node database: deletion is decided by
    /// the durable floor alone, in store order, with no age gate.
    floor_mode: bool,
    floor: parking_lot::RwLock<Option<FloorBoundary>>,
    order: OnceLock<Arc<dyn StateInsertionOrder>>,
    #[cfg(test)]
    test_expired: std::sync::atomic::AtomicBool,
}

/// GC boundaries derived from masterchain progress.
#[derive(Clone, Debug, Default, PartialEq)]
struct GcProgress {
    last_processed_block: u32,
    min_ref_mc_block: u32,
    min_actual_ss: HashMap<ShardIdent, u32>,
    // During cold catch-up only the shard boundary uses the durable floor.
    // Keep the masterchain cache boundary at the actual min-ref.
    shard_floor: Option<FloorBoundary>,
}

impl AllowStateGcSmartResolver {
    /// Observe real read/write pin ownership without conflating it with the
    /// native store-order prefix, which can independently retain a state.
    #[cfg(test)]
    pub(crate) fn test_pin_count(&self, id: &BlockIdExt) -> u32 {
        self.pinned_roots.read().get(id).copied().unwrap_or(0)
    }

    /// Moves the masterchain boundary as if that progress had been committed
    /// after a durability barrier.
    #[cfg(test)]
    pub(crate) fn test_advance_expired_mc_boundary(&self, min: u32) {
        self.test_advance_live_mc_boundary(min);
        self.committed.write().min_ref_mc_block = min;
    }

    /// Moves only the live boundary; a gated resolver ignores it until a GC
    /// cycle commits it.
    #[cfg(test)]
    pub(crate) fn test_advance_live_mc_boundary(&self, min: u32) {
        self.live.write().min_ref_mc_block = min;
        self.test_expired.store(true, Ordering::Release);
    }

    pub fn new(life_time_sec: u64) -> Self {
        Self {
            live: parking_lot::RwLock::new(GcProgress::default()),
            life_time_sec,
            repair_protection: None,
            pinned_roots: parking_lot::RwLock::new(HashMap::new()),
            durable_gate: AtomicBool::new(false),
            next_ticket: AtomicU64::new(0),
            staged: parking_lot::Mutex::new(None),
            committed: parking_lot::RwLock::new(GcProgress::default()),
            floor_mode: false,
            floor: parking_lot::RwLock::new(None),
            order: OnceLock::new(),
            #[cfg(test)]
            test_expired: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(crate) fn with_repair_protection(
        life_time_sec: u64,
        protection: std::sync::Arc<storage::repair_protection::RepairProtection>,
    ) -> Self {
        let mut resolver = Self::new(life_time_sec);
        resolver.repair_protection = Some(protection);
        resolver
    }

    /// The state GC resolver of the node database: nothing is deleted until
    /// a durable floor is published, then the floor rule decides.
    pub(crate) fn with_durable_floor(
        protection: std::sync::Arc<storage::repair_protection::RepairProtection>,
    ) -> Self {
        let mut resolver = Self::with_repair_protection(0, protection);
        resolver.floor_mode = true;
        resolver
    }

    /// Publishes a floor whose key is durable. Called only after the synced
    /// floor write succeeded, or for the floor read back at startup.
    pub(crate) fn publish_floor(&self, boundary: FloorBoundary) {
        *self.floor.write() = Some(boundary);
    }

    /// Withdraws the published floor; in floor mode nothing is deleted
    /// until a floor is published again.
    pub(crate) fn withdraw_floor(&self) {
        *self.floor.write() = None;
    }

    #[cfg(test)]
    pub(crate) fn published_floor(&self) -> Option<FloorBoundary> {
        self.floor.read().clone()
    }

    fn floor_eligible(&self, block_id: &BlockIdExt) -> bool {
        self.floor.read().as_ref().is_some_and(|floor| floor.allows(block_id))
    }

    pub async fn advance(
        &self,
        mc_block_id: &BlockIdExt,
        engine: &dyn EngineOperations,
    ) -> Result<bool> {
        let seqno = mc_block_id.seq_no();
        if seqno <= self.live.read().last_processed_block {
            return Ok(false);
        }

        let mc_state = engine.load_state(mc_block_id).await?;
        let min_ref = mc_state.state()?.min_ref_mc_seqno();
        // A cold node starts state custody at the durable GC floor. It need
        // not have a prior min-ref state, even when its block ID is known.
        // At the floor and above, read and verify the exact history as usual.
        let trusted_floor = engine.validator_cleanup_floor();
        let floor = trusted_floor
            .as_ref()
            .map(|(_, guard)| guard.state())
            .filter(|floor| min_ref < floor.seq_no());
        let floor_seqno = floor.map(ShardStateStuff::seq_no);
        {
            let mut progress = self.live.write();
            if seqno <= progress.last_processed_block {
                return Ok(false);
            }
            if min_ref <= progress.min_ref_mc_block
                && progress.shard_floor.as_ref().map(|floor| floor.seqno) == floor_seqno
            {
                progress.last_processed_block = seqno;
                return Ok(false);
            }
        }

        let (shard_floor, top_blocks) = if let Some(floor) = floor {
            (Some(FloorBoundary::from_state(floor)?), Vec::new())
        } else {
            let min_state = if min_ref == seqno {
                mc_state
            } else {
                engine.load_state(&mc_state.find_block_id(min_ref)?).await?
            };
            (None, min_state.shard_hashes()?.top_blocks_all()?)
        };

        // Publish the head, min-ref and shard tips together, once every
        // fallible read is complete. An error leaves the same head retryable.
        let mut progress = self.live.write();
        if seqno <= progress.last_processed_block {
            return Ok(false);
        }
        let min_actual_ss = top_blocks
            .into_iter()
            .map(|id| {
                let previous = progress.min_actual_ss.get(id.shard()).copied().unwrap_or(0);
                (id.shard().clone(), id.seq_no().max(previous))
            })
            .collect();
        log::debug!(
            "State cache GC: MC {mc_block_id}, min-ref {} -> {min_ref}, shard floor {floor_seqno:?}",
            progress.min_ref_mc_block,
        );
        *progress = GcProgress {
            last_processed_block: seqno,
            min_ref_mc_block: min_ref.max(progress.min_ref_mc_block),
            min_actual_ss,
            shard_floor,
        };
        Ok(true)
    }

    pub fn pin_state(&self, block_id: &BlockIdExt, saved_at: u64, gc_utime: u64) -> Result<bool> {
        let mut pinned_roots = self.pinned_roots.write();
        // Transfer an existing live pin (including a repair reservation) without
        // manufacturing a new GC exemption after eligibility has advanced.
        if let Some(count) = pinned_roots.get_mut(block_id) {
            *count =
                count.checked_add(1).ok_or_else(|| rtos_block::error!("State pin overflow"))?;
            return Ok(true);
        }
        let allow = AllowStateGcSmartResolver::allow_state_gc(self, block_id, saved_at, gc_utime)?;
        if allow {
            return Ok(false);
        }
        pinned_roots
            .entry(block_id.clone())
            .and_modify(|e| {
                log::trace!(
                    "AllowStateGcSmartResolver::pin_state: increment pin counter for {}",
                    block_id
                );
                *e += 1;
            })
            .or_insert_with(|| {
                log::trace!("AllowStateGcSmartResolver::pin_state: pinned {}", block_id);
                1
            });
        Ok(true)
    }

    /// Private repair reservation after authenticated candidate construction.
    /// Caller holds the storage write/GC gate and has proved index absence.
    pub(crate) fn reserve_absent_repair_state(&self, id: &BlockIdExt) -> Result<()> {
        let mut pins = self.pinned_roots.write();
        let count = pins.entry(id.clone()).or_insert(0);
        *count = count.checked_add(1).ok_or_else(|| rtos_block::error!("Repair pin overflow"))?;
        Ok(())
    }

    pub fn add_pin_for_state(&self, block_id: &BlockIdExt) -> Result<()> {
        if let Some(counter) = self.pinned_roots.write().get_mut(block_id) {
            *counter += 1;
            log::trace!("AllowStateGcSmartResolver::pin_state: added pin for {}", block_id);
        } else {
            fail!("Can't add pin for state {block_id} - it is not pinned");
        }
        Ok(())
    }

    pub fn unpin_state(&self, block_id: &BlockIdExt) -> Result<()> {
        let mut pinned_roots = self.pinned_roots.write();
        let counter = if let Some(counter) = pinned_roots.get_mut(block_id) {
            *counter -= 1;
            *counter
        } else {
            fail!("Can't unpin state - it is not pinned");
        };
        if counter == 0 {
            pinned_roots.remove(block_id);
            log::trace!("AllowStateGcSmartResolver::unpin_state: unpinned {}", block_id);
        } else {
            log::trace!(
                "AllowStateGcSmartResolver::unpin_state: decrement pin counter for {}",
                block_id
            );
        }
        Ok(())
    }

    fn allow_state_gc(&self, block_id: &BlockIdExt, saved_at: u64, gc_utime: u64) -> Result<bool> {
        if self.repair_protection.as_ref().is_some_and(|p| p.state(block_id)) {
            return Ok(false);
        }
        if self.floor_mode {
            // Gone only once the collector may reach it: an eligible state
            // behind an older kept one stays readable, as in the reference.
            return Ok(self.floor_eligible(block_id)
                && self.order.get().is_none_or(|order| order.in_collectable_prefix(block_id)));
        }
        let recent = gc_utime > saved_at && gc_utime - saved_at < self.life_time_sec;
        #[cfg(test)]
        let recent = recent && !self.test_expired.load(Ordering::Acquire);
        if recent {
            return Ok(false);
        }
        if self.durable_gate.load(Ordering::Acquire) {
            return Ok(Self::progress_allows(&self.committed.read(), block_id));
        }
        Ok(Self::progress_allows(&self.live.read(), block_id))
    }

    fn progress_allows(progress: &GcProgress, block_id: &BlockIdExt) -> bool {
        if block_id.shard().is_masterchain() {
            // The zerostate is always needed.
            return block_id.seq_no() != 0 && block_id.seq_no() < progress.min_ref_mc_block;
        }
        if let Some(floor) = &progress.shard_floor {
            return floor.allows(block_id);
        }
        if let Some(min_actual) = progress.min_actual_ss.get(block_id.shard()) {
            return block_id.seq_no() < *min_actual;
        }
        for (shard, min_actual) in &progress.min_actual_ss {
            if block_id.shard().intersect_with(shard) {
                return block_id.seq_no() < *min_actual;
            }
        }
        false
    }
}

impl AllowStateGcResolver for AllowStateGcSmartResolver {
    fn allow_state_gc(&self, block_id: &BlockIdExt, saved_at: u64, gc_utime: u64) -> Result<bool> {
        let old = AllowStateGcSmartResolver::allow_state_gc(self, block_id, saved_at, gc_utime)?;
        let pinned = self.pinned_roots.read().get(block_id).map(|c| *c > 0).unwrap_or(false);
        Ok(old && !pinned)
    }

    fn state_gc_eligible(&self, block_id: &BlockIdExt) -> Result<bool> {
        if self.floor_mode {
            return Ok(self.floor_eligible(block_id));
        }
        AllowStateGcSmartResolver::allow_state_gc(self, block_id, 0, u64::MAX)
    }

    fn attach_insertion_order(&self, order: Arc<dyn StateInsertionOrder>) {
        let _ = self.order.set(order);
    }

    fn stage_gc_progress(&self) -> Option<u64> {
        if !self.durable_gate.load(Ordering::Acquire) {
            return None;
        }
        let ticket = self.next_ticket.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        *self.staged.lock() = Some((ticket, self.live.read().clone()));
        Some(ticket)
    }

    fn commit_gc_progress(&self, ticket: u64) {
        let mut staged = self.staged.lock();
        if staged.as_ref().is_some_and(|(staged_ticket, _)| *staged_ticket == ticket) {
            if let Some((_, progress)) = staged.take() {
                *self.committed.write() = progress;
            }
        }
    }

    fn require_durable_progress(&self) {
        self.durable_gate.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod durable_progress_tests {
    use super::*;

    fn mc(seq_no: u32) -> BlockIdExt {
        BlockIdExt::with_params(
            ShardIdent::masterchain(),
            seq_no,
            Default::default(),
            Default::default(),
        )
    }

    #[derive(Default)]
    struct History {
        floor: Option<Arc<ShardStateStuff>>,
        states: parking_lot::RwLock<HashMap<BlockIdExt, Arc<ShardStateStuff>>>,
    }

    #[async_trait::async_trait]
    impl EngineOperations for History {
        fn validator_cleanup_floor(
            &self,
        ) -> Option<(BlockIdExt, crate::shard_states_keeper::PinnedShardStateGuard)> {
            let state = self.floor.as_ref()?;
            Some((
                state.block_id().clone(),
                crate::shard_states_keeper::PinnedShardStateGuard::from_owned_test_state(
                    state.clone(),
                ),
            ))
        }

        async fn load_state(&self, id: &BlockIdExt) -> Result<Arc<ShardStateStuff>> {
            self.states
                .read()
                .get(id)
                .cloned()
                .ok_or_else(|| rtos_block::error!("Missing masterchain state {id}"))
        }
    }

    fn mc_state(
        id: &BlockIdExt,
        min_ref: u32,
        prev: Option<&BlockIdExt>,
        shard_top: u32,
    ) -> Result<Arc<ShardStateStuff>> {
        use rtos_block::{
            ExtBlkRef, HashmapAugType, KeyExtBlkRef, KeyMaxLt, McStateExtra, ShardStateUnsplit,
        };
        let mut header = ShardStateUnsplit::with_ident(ShardIdent::masterchain());
        header.set_seq_no(id.seq_no());
        header.set_min_ref_mc_seqno(min_ref);
        let mut extra = McStateExtra::default();
        extra.shards.add_workchain(0, id.seq_no(), Default::default(), Default::default())?;
        extra.shards.update_shard(&ShardIdent::with_workchain_id(0)?, |mut desc| {
            desc.seq_no = shard_top;
            Ok(desc)
        })?;
        if let Some(prev) = prev {
            let reference = KeyExtBlkRef {
                key: false,
                blk_ref: ExtBlkRef {
                    end_lt: 0,
                    seq_no: prev.seq_no(),
                    root_hash: prev.root_hash().clone(),
                    file_hash: prev.file_hash().clone(),
                },
            };
            extra.prev_blocks.set(
                &prev.seq_no(),
                &reference,
                &KeyMaxLt { key: false, max_end_lt: 0 },
            )?;
        }
        header.write_custom(Some(&extra))?;
        ShardStateStuff::from_state(
            id.clone(),
            header,
            #[cfg(feature = "telemetry")]
            &crate::collator_test_bundle::create_engine_telemetry(),
            &crate::collator_test_bundle::create_engine_allocated(),
        )
    }

    #[tokio::test]
    async fn cold_cache_gc_uses_floor_tips_but_retries_exact_history() -> Result<()> {
        let resolver = AllowStateGcSmartResolver::new(0);
        let floor_id = mc(564910);
        let old_id = mc(564906);
        let floor = mc_state(&floor_id, old_id.seq_no(), Some(&old_id), 42)?;
        let history = History { floor: Some(floor.clone()), ..Default::default() };
        history.states.write().insert(floor_id.clone(), floor.clone());

        assert!(resolver.advance(&floor_id, &history).await?);
        let allows = |id| AllowStateGcResolver::allow_state_gc(&resolver, &id, 0, 0);
        let shard_id = |seq, wc| {
            BlockIdExt::with_params(
                ShardIdent::with_workchain_id(wc).unwrap(),
                seq,
                Default::default(),
                Default::default(),
            )
        };
        assert!(allows(shard_id(41, 0))?);
        assert!(!allows(shard_id(42, 0))?);
        assert!(!allows(shard_id(41, 1))?);
        assert!(!allows(mc(0))?);
        assert!(!allows(old_id)?);
        assert!(!allows(floor_id.clone())?);

        let next_id = mc(564911);
        let next = mc_state(&next_id, floor_id.seq_no(), Some(&floor_id), 50)?;
        history.states.write().insert(next_id.clone(), next);
        let before = resolver.live.read().clone();
        history.states.write().remove(&floor_id);
        // An exact reference at the floor still reports missing history. The
        // pinned floor cannot hide an error in the ordinary read path.
        assert!(resolver.advance(&next_id, &history).await.is_err());
        assert_eq!(*resolver.live.read(), before);
        history.states.write().insert(floor_id.clone(), floor.clone());
        assert!(resolver.advance(&next_id, &history).await?);
        assert!(allows(mc(564906))?);
        assert!(!allows(shard_id(42, 0))?);
        assert!(!resolver.advance(&next_id, &history).await?);

        let head_id = mc(564913);
        let required = mc(564912);
        let head = mc_state(&head_id, required.seq_no(), Some(&required), 70)?;
        history.states.write().insert(head_id.clone(), head);
        let before = resolver.live.read().clone();
        assert!(resolver.advance(&head_id, &history).await.is_err());
        assert_eq!(*resolver.live.read(), before);
        let required_state = mc_state(&required, 0, None, 45)?;
        history.states.write().insert(required, required_state);
        assert!(resolver.advance(&head_id, &history).await?);
        assert!(allows(shard_id(44, 0))?);
        assert!(!allows(shard_id(45, 0))?);
        Ok(())
    }

    /// Gated decisions use only committed progress, and commit installs the
    /// progress captured at staging, not progress advanced afterwards.
    #[test]
    fn gated_resolver_uses_only_committed_progress() {
        let resolver = AllowStateGcSmartResolver::new(0);
        resolver.test_advance_live_mc_boundary(10);
        assert!(AllowStateGcResolver::allow_state_gc(&resolver, &mc(5), 0, 0).unwrap());
        resolver.require_durable_progress();
        assert!(
            !AllowStateGcResolver::allow_state_gc(&resolver, &mc(5), 0, 0).unwrap(),
            "live progress must not authorize deletion once gated"
        );
        let ticket = resolver.stage_gc_progress().unwrap();
        resolver.test_advance_live_mc_boundary(20);
        resolver.commit_gc_progress(ticket);
        assert!(AllowStateGcResolver::allow_state_gc(&resolver, &mc(5), 0, 0).unwrap());
        assert!(
            !AllowStateGcResolver::allow_state_gc(&resolver, &mc(15), 0, 0).unwrap(),
            "progress advanced after staging was committed"
        );
        // A stale ticket does not install anything.
        let current = resolver.stage_gc_progress().unwrap();
        resolver.commit_gc_progress(current.wrapping_sub(1));
        assert!(!AllowStateGcResolver::allow_state_gc(&resolver, &mc(15), 0, 0).unwrap());
        resolver.commit_gc_progress(current);
        assert!(AllowStateGcResolver::allow_state_gc(&resolver, &mc(15), 0, 0).unwrap());
        // The zerostate is never eligible, and pins still hold.
        assert!(!AllowStateGcResolver::allow_state_gc(&resolver, &mc(0), 0, 0).unwrap());
        resolver.reserve_absent_repair_state(&mc(5)).unwrap();
        assert!(!AllowStateGcResolver::allow_state_gc(&resolver, &mc(5), 0, 0).unwrap());
    }

    #[test]
    fn ungated_resolver_keeps_live_decisions() {
        let resolver = AllowStateGcSmartResolver::new(0);
        assert_eq!(resolver.stage_gc_progress(), None);
        resolver.test_advance_live_mc_boundary(10);
        assert!(AllowStateGcResolver::allow_state_gc(&resolver, &mc(5), 0, 0).unwrap());
    }
}

#[cfg(test)]
mod repair_pin_tests {
    use super::*;
    #[test]
    fn repair_target_pin_transfers_without_relaxing_ordinary_gc() {
        let resolver = AllowStateGcSmartResolver::new(0);
        let id = BlockIdExt::with_params(
            ShardIdent::masterchain(),
            7,
            Default::default(),
            Default::default(),
        );
        resolver.test_advance_expired_mc_boundary(8);
        assert!(!resolver.pin_state(&id, 0, 0).unwrap());
        assert!(AllowStateGcResolver::allow_state_gc(&resolver, &id, 0, 0).unwrap());
        resolver.reserve_absent_repair_state(&id).unwrap();
        assert!(resolver.pin_state(&id, 0, 0).unwrap(), "transfer existing reservation");
        resolver.unpin_state(&id).unwrap();
        assert!(!AllowStateGcResolver::allow_state_gc(&resolver, &id, 0, 0).unwrap());
        resolver.unpin_state(&id).unwrap();
        assert!(AllowStateGcResolver::allow_state_gc(&resolver, &id, 0, 0).unwrap());
        assert!(!resolver.pin_state(&id, 0, 0).unwrap(), "no permanent GC exception");
    }
}

#[cfg(test)]
mod floor_boundary_tests {
    use super::*;
    use rtos_block::UInt256;

    fn id(workchain: i32, prefix: u64, seq_no: u32) -> BlockIdExt {
        BlockIdExt::with_params(
            ShardIdent::with_tagged_prefix(workchain, prefix).unwrap(),
            seq_no,
            UInt256::from([1; 32]),
            UInt256::from([2; 32]),
        )
    }

    fn mc(seq_no: u32) -> BlockIdExt {
        BlockIdExt::with_params(
            ShardIdent::masterchain(),
            seq_no,
            UInt256::from([3; 32]),
            UInt256::from([4; 32]),
        )
    }

    /// The reference `allow_block_state_gc` decided against one floor: the
    /// basechain is split in two, the left half again; tops carry distinct
    /// seqnos so the chosen top is visible.
    #[test]
    fn floor_rule_matches_the_reference_lookup_order() {
        const ROOT: u64 = 0x8000_0000_0000_0000;
        const LEFT: u64 = 0x4000_0000_0000_0000;
        const LEFT_LEFT: u64 = 0x2000_0000_0000_0000;
        const LEFT_RIGHT: u64 = 0x6000_0000_0000_0000;
        const RIGHT: u64 = 0xC000_0000_0000_0000;
        const RIGHT_LEFT: u64 = 0xA000_0000_0000_0000;
        // Given in an order other than the tree's, to show it is restored.
        let floor = FloorBoundary::for_test(
            100,
            vec![id(0, RIGHT, 70), id(0, LEFT_RIGHT, 40), id(0, LEFT_LEFT, 30)],
        );
        assert_eq!(floor.seqno(), 100);
        // Masterchain: every sequence strictly below the floor, including zero.
        assert!(floor.allows(&mc(99)));
        assert!(!floor.allows(&mc(100)));
        assert!(!floor.allows(&mc(101)));
        assert!(floor.allows(&mc(0)));
        // An exact shard is decided by its own top, strictly.
        assert!(floor.allows(&id(0, RIGHT, 69)));
        assert!(!floor.allows(&id(0, RIGHT, 70)));
        assert!(floor.allows(&id(0, LEFT_RIGHT, 39)));
        assert!(!floor.allows(&id(0, LEFT_RIGHT, 40)));
        // A parent of several tops takes the first in tree order, the
        // leftmost: 35 is below the left-right top (40) but not the
        // left-left one (30), so it is kept.
        assert!(!floor.allows(&id(0, LEFT, 35)));
        assert!(floor.allows(&id(0, LEFT, 29)));
        assert!(!floor.allows(&id(0, ROOT, 35)));
        assert!(floor.allows(&id(0, ROOT, 29)));
        // A child of a top (before a merge) is decided by that top.
        assert!(floor.allows(&id(0, RIGHT_LEFT, 69)));
        assert!(!floor.allows(&id(0, RIGHT_LEFT, 70)));
        // A workchain that is not active in the floor state is kept.
        assert!(!floor.allows(&id(1, ROOT, 1)));
    }

    #[test]
    fn resolver_without_a_floor_keeps_everything() {
        let resolver = AllowStateGcSmartResolver::with_durable_floor(Default::default());
        assert!(!AllowStateGcResolver::state_gc_eligible(&resolver, &mc(5)).unwrap());
        assert!(!AllowStateGcResolver::allow_state_gc(&resolver, &mc(5), 0, u64::MAX).unwrap());
        resolver.publish_floor(FloorBoundary::for_test(10, vec![]));
        assert_eq!(resolver.published_floor().map(|f| f.seqno()), Some(10));
        assert!(AllowStateGcResolver::state_gc_eligible(&resolver, &mc(5)).unwrap());
        // No age gate: a state saved just now goes once the floor allows it.
        let now = rtos_block::UnixTime::now();
        assert!(AllowStateGcResolver::allow_state_gc(&resolver, &mc(5), now, now).unwrap());
        assert!(!AllowStateGcResolver::allow_state_gc(&resolver, &mc(10), 0, u64::MAX).unwrap());
    }
}
