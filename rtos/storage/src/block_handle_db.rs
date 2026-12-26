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
use crate::StorageTelemetry;
use crate::{db_impl_base, traits::Serializable, types::BlockMeta, StorageAlloc, TARGET};
use adnl::{
    common::{
        add_counted_object_to_map, add_unbound_object_to_map_with_update, CountedObject, Counter,
    },
    declare_counted,
};
use futures::FutureExt;
use rtos_block::{error, fail, BlockIdExt, Result, ShardIdent, UInt256};
#[cfg(feature = "telemetry")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    any::type_name,
    sync::{Arc, Weak},
};

#[cfg(test)]
#[path = "tests/test_block_handle_db.rs"]
mod tests;

pub(crate) const FLAG_DATA: u32 = 0x00000001;
pub(crate) const FLAG_PROOF: u32 = 0x00000002;
pub(crate) const FLAG_PROOF_LINK: u32 = 0x00000004;
//const FLAG_EXT_DB: u32                         = 0x00000008;
pub(crate) const FLAG_STATE: u32 = 0x00000010;
const FLAG_PERSISTENT_STATE: u32 = 0x00000020;
const FLAG_NEXT_1: u32 = 0x00000040;
const FLAG_NEXT_2: u32 = 0x00000080;
pub(crate) const FLAG_PREV_1: u32 = 0x00000100;
pub(crate) const FLAG_PREV_2: u32 = 0x00000200;
pub(crate) const FLAG_APPLIED: u32 = 0x00000400;
pub(crate) const FLAG_KEY_BLOCK: u32 = 0x00000800;
pub(crate) const FLAG_MOVED_TO_ARCHIVE: u32 = 0x00002000;
pub(crate) const FLAG_STATE_SAVED: u32 = 0x00010000;
const FLAG_HAS_FULL_ID: u32 = 0x00020000;

// not serializing flags (possible flags - 1, 2, 4, 8)
const FLAG_ARCHIVING: u32 = 0x80000000;

pub const VALIDATOR_STATE_DB_NAME: &str = "validator_state_db";

db_impl_base!(NodeStateDb, &'static str);

/// One-shot interleaving point of a test build.
#[cfg(test)]
#[derive(Default)]
struct TestStep(std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(test)]
impl TestStep {
    fn arm(&self, step: impl FnOnce() + Send + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(step));
    }

    fn reach(&self) {
        let step = self.0.lock().unwrap().take();
        if let Some(step) = step {
            step();
        }
    }
}

#[cfg(test)]
impl std::fmt::Debug for TestStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TestStep")
    }
}

/// Meta information related to block
#[derive(Debug)]
pub struct BlockHandle {
    id: BlockIdExt,
    meta: BlockMeta,
    block_file_lock: tokio::sync::RwLock<()>,
    proof_file_lock: tokio::sync::RwLock<()>,
    archive_routing_lock: tokio::sync::Mutex<()>,
    saving_state_lock: tokio::sync::Mutex<()>,
    block_handle_cache: Arc<BlockHandleCache>,
    #[cfg(feature = "telemetry")]
    got_by_broadcast: AtomicBool,
    // Reached when a snapshot of the handle was taken for a write.
    #[cfg(test)]
    snapshot_taken: TestStep,
}

/// Exclusive ownership of the transient migration bit. Only a successful
/// acquisition may clear it; repairing routing flags never releases this owner.
pub(crate) struct ArchiveMigrationGuard<'a>(&'a BlockHandle);
impl Drop for ArchiveMigrationGuard<'_> {
    fn drop(&mut self) {
        self.0.meta.reset(FLAG_ARCHIVING, false);
    }
}

impl BlockHandle {
    const SIZE: usize = BlockMeta::SIZE + ShardIdent::SIZE + 36;

    fn with_values(
        id: BlockIdExt,
        meta: BlockMeta,
        block_handle_cache: Arc<BlockHandleCache>,
    ) -> Self {
        Self {
            id,
            meta,
            block_file_lock: tokio::sync::RwLock::new(()),
            proof_file_lock: tokio::sync::RwLock::new(()),
            archive_routing_lock: tokio::sync::Mutex::new(()),
            saving_state_lock: tokio::sync::Mutex::new(()),
            block_handle_cache,
            #[cfg(feature = "telemetry")]
            got_by_broadcast: AtomicBool::new(false),
            #[cfg(test)]
            snapshot_taken: Default::default(),
        }
    }

    fn serialize(&self) -> [u8; Self::SIZE] {
        let mut ret = [0u8; Self::SIZE];
        ret[..BlockMeta::SIZE].copy_from_slice(&self.meta.serialize());
        // A stored state flag must imply a stored state. In memory the flag is
        // set once the state is handed to the state writer, which persists it
        // later; only the saved-state flag records that it is in the database.
        // Both flags are taken from the word read above: it is one snapshot.
        if let Ok(word) = u64::deserialize(&ret[..8]) {
            let flags = (word >> 32) as u32;
            if flags & FLAG_STATE != 0 && flags & FLAG_STATE_SAVED == 0 {
                ret[..8].copy_from_slice(&(word & !((FLAG_STATE as u64) << 32)).serialize());
            }
        }
        let id = self.id();
        ret[BlockMeta::SIZE..BlockMeta::SIZE + ShardIdent::SIZE]
            .copy_from_slice(&id.shard().serialize());
        ret[BlockMeta::SIZE + ShardIdent::SIZE..BlockMeta::SIZE + ShardIdent::SIZE + 4]
            .copy_from_slice(&id.seq_no().serialize());
        ret[BlockMeta::SIZE + ShardIdent::SIZE + 4..].copy_from_slice(id.file_hash.as_slice());
        #[cfg(test)]
        self.snapshot_taken.reach();
        ret
    }

    fn deserialize(id: &BlockIdExt, data: &[u8]) -> Result<BlockMeta> {
        let (meta, parts) = Self::deserialize_id_parts(data)?;
        if let Some((shard_id, seq_no, file_hash)) = parts {
            let id2 = BlockIdExt::with_params(shard_id, seq_no, id.root_hash.clone(), file_hash);
            if id != &id2 {
                log::warn!("BlockHandle::deserialize: id mismatch: written {id2} != given {id}");
            }
        }
        Ok(meta)
    }

    fn deserialize_nonchecked(id: &mut BlockIdExt, data: &[u8]) -> Result<BlockMeta> {
        let (meta, parts) = Self::deserialize_id_parts(data)?;
        if let Some((shard_id, seq_no, file_hash)) = parts {
            id.shard_id = shard_id;
            id.seq_no = seq_no;
            id.file_hash = file_hash;
        }
        Ok(meta)
    }

    fn deserialize_full_id(root_hash: &UInt256, data: &[u8]) -> Result<Option<BlockIdExt>> {
        if let (_, Some((shard_id, seq_no, file_hash))) = Self::deserialize_id_parts(data)? {
            Ok(Some(BlockIdExt::with_params(shard_id, seq_no, root_hash.clone(), file_hash)))
        } else {
            Ok(None)
        }
    }

    fn deserialize_id_parts(
        data: &[u8],
    ) -> Result<(BlockMeta, Option<(ShardIdent, u32, UInt256)>)> {
        let meta = BlockMeta::deserialize(data)?;
        if (meta.flags() & FLAG_HAS_FULL_ID) == FLAG_HAS_FULL_ID {
            if data.len() < Self::SIZE {
                fail!("Not enough data to deserialize {}", type_name::<Self>())
            }
            let shard_id = ShardIdent::deserialize_checked(&data[BlockMeta::SIZE..])?;
            let seq_no = u32::deserialize_checked(&data[BlockMeta::SIZE + ShardIdent::SIZE..])?;
            let file_hash = UInt256::from(&data[BlockMeta::SIZE + ShardIdent::SIZE + 4..]);
            Ok((meta, Some((shard_id, seq_no, file_hash))))
        } else {
            Ok((meta, None))
        }
    }

    /*
        pub fn fetch_shard_state(&self, ss: &ShardStateUnsplit) -> Result<()> {
            self.meta.gen_utime().store(ss.gen_time(), Ordering::SeqCst);
            if ss.read_custom()?.map(|c| c.after_key_block).unwrap_or(false) {
                self.set_flags(FLAG_KEY_BLOCK);
            }
            self.meta.set_fetched();
            Ok(())
        }
    */

    /*
        fn fetch_info(&self, info: &BlockInfo) -> Result<()> {
            self.meta.gen_utime().store(info.gen_utime().0, Ordering::SeqCst);
            if info.key_block() {
                self.set_flags(FLAG_KEY_BLOCK);
            }
            self.meta.set_fetched();
            Ok(())
        }
    */

    /*
        pub fn fetch_block_info(&self, block: &Block) -> Result<()> {
            self.fetch_info(&block.read_info()?)
        }
    */

    // This flags might be set into true only. So flush only after transform false -> true.

    pub fn set_data(&self) -> bool {
        self.set_flag(FLAG_DATA)
    }

    pub fn set_proof(&self) -> bool {
        self.set_flag(FLAG_PROOF)
    }

    pub fn set_proof_link(&self) -> bool {
        self.set_flag(FLAG_PROOF_LINK)
    }

    /*
        pub fn set_processed_in_ext_db(&self) -> bool {
            self.set_flag(FLAG_EXT_DB)
        }
    */

    pub fn set_state(&self) -> bool {
        self.set_flag(FLAG_STATE)
    }

    pub fn set_state_saved(&self) -> bool {
        self.set_flag(FLAG_STATE_SAVED)
    }

    pub fn set_persistent_state(&self) -> bool {
        self.set_flag(FLAG_PERSISTENT_STATE)
    }

    pub fn set_next1(&self) -> bool {
        self.set_flag(FLAG_NEXT_1)
    }

    pub fn set_next2(&self) -> bool {
        self.set_flag(FLAG_NEXT_2)
    }

    pub fn set_prev1(&self) -> bool {
        self.set_flag(FLAG_PREV_1)
    }

    pub fn set_prev2(&self) -> bool {
        self.set_flag(FLAG_PREV_2)
    }

    pub fn set_block_applied(&self) -> bool {
        self.set_flag(FLAG_APPLIED)
    }

    pub fn id(&self) -> &BlockIdExt {
        &self.id
    }

    pub fn meta(&self) -> &BlockMeta {
        &self.meta
    }

    pub fn reset_data(&self) {
        self.meta.reset(FLAG_DATA, true)
    }

    pub fn reset_proof(&self) {
        self.meta.reset(FLAG_PROOF, true)
    }

    pub fn reset_proof_link(&self) {
        self.meta.reset(FLAG_PROOF_LINK, true)
    }

    pub fn reset_next1(&self) {
        self.meta.reset(FLAG_NEXT_1, false)
    }

    pub fn reset_next2(&self) {
        self.meta.reset(FLAG_NEXT_2, false)
    }

    pub fn has_data(&self) -> bool {
        self.is_flag_set(FLAG_DATA)
    }

    pub fn has_proof(&self) -> bool {
        self.is_flag_set(FLAG_PROOF)
    }

    pub fn has_proof_link(&self) -> bool {
        self.is_flag_set(FLAG_PROOF_LINK)
    }

    pub fn has_proof_or_link(&self, is_link: &mut bool) -> bool {
        *is_link = !self.id.shard().is_masterchain();
        if *is_link {
            self.has_proof_link()
        } else {
            self.has_proof()
        }
    }

    /*
        pub fn is_processed_in_ext_db(&self) -> bool {
            self.is_flag_set(FLAG_EXT_DB)
        }
    */

    pub fn has_state(&self) -> bool {
        self.is_flag_set(FLAG_STATE)
    }

    pub fn has_saved_state(&self) -> bool {
        self.is_flag_set(FLAG_STATE_SAVED)
    }

    pub fn reset_state(&self) {
        self.meta.reset(FLAG_STATE | FLAG_STATE_SAVED, false);
    }

    pub fn has_persistent_state(&self) -> bool {
        self.is_flag_set(FLAG_PERSISTENT_STATE)
    }

    pub fn has_next1(&self) -> bool {
        self.is_flag_set(FLAG_NEXT_1)
    }

    pub fn has_next2(&self) -> bool {
        self.is_flag_set(FLAG_NEXT_2)
    }

    pub fn has_prev1(&self) -> bool {
        self.is_flag_set(FLAG_PREV_1)
    }

    pub fn has_prev2(&self) -> bool {
        self.is_flag_set(FLAG_PREV_2)
    }

    pub fn is_applied(&self) -> bool {
        self.is_flag_set(FLAG_APPLIED)
    }

    pub fn end_lt(&self) -> u64 {
        self.meta.end_lt
    }

    pub fn gen_utime(&self) -> u32 {
        self.meta.gen_utime
    }

    /*
        pub fn set_gen_utime(&self, time: u32) -> Result<()> {
            if self.fetched() || self.state_inited() {
                if time != self.meta.gen_utime().load(Ordering::Relaxed) {
                    fail!("gen_utime was already set with another value")
                } else {
                    Ok(())
                }
            } else {
                self.meta.gen_utime().store(time, Ordering::SeqCst);
                Ok(())
            }
        }
    */

    pub fn masterchain_ref_seq_no(&self) -> u32 {
        if self.id.shard().is_masterchain() {
            self.id.seq_no()
        } else {
            self.meta.masterchain_ref_seq_no()
        }
    }

    pub fn set_masterchain_ref_seq_no(&self, masterchain_ref_seq_no: u32) -> Result<bool> {
        let prev = self.meta.set_masterchain_ref_seq_no(masterchain_ref_seq_no);
        if prev == 0 {
            Ok(true)
        } else if prev == masterchain_ref_seq_no {
            Ok(false)
        } else {
            fail!(
                "INTERNAL ERROR: set different masterchain ref seqno for block {}: {} -> {}",
                self.id,
                prev,
                masterchain_ref_seq_no
            )
        }
    }

    pub fn is_archived(&self) -> bool {
        self.is_flag_set(FLAG_MOVED_TO_ARCHIVE)
    }

    pub fn set_archived(&self) -> bool {
        self.set_flag(FLAG_MOVED_TO_ARCHIVE)
    }

    pub fn reset_archived(&self) {
        self.meta.reset(FLAG_MOVED_TO_ARCHIVE, false)
    }

    /*
        pub fn fetched(&self) -> bool {
            self.meta().fetched()
        }
    */

    pub fn is_key_block(&self) -> Result<bool> {
        //        if self.fetched() {
        Ok(self.is_flag_set(FLAG_KEY_BLOCK))
        /*
                } else {
                    fail!("Data is not inited yet")
                }
        */
    }

    pub(crate) fn try_begin_archive_migration(&self) -> Option<ArchiveMigrationGuard<'_>> {
        self.set_flag(FLAG_ARCHIVING).then(|| ArchiveMigrationGuard(self))
    }

    pub fn block_file_lock(&self) -> &tokio::sync::RwLock<()> {
        &self.block_file_lock
    }

    pub fn proof_file_lock(&self) -> &tokio::sync::RwLock<()> {
        &self.proof_file_lock
    }

    /// Excludes a migration of this block into the archive while its files are
    /// replaced, and the reverse: a migration copies the loose files, switches
    /// the routing to the archive and deletes them in separate steps. Taken
    /// before the file locks, and after the repair protection gate by a
    /// migration. Its holder must not wait for that gate.
    pub fn archive_routing_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.archive_routing_lock
    }

    pub fn saving_state_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.saving_state_lock
    }

    //    #[inline]
    //    fn flags(&self) -> u32 {
    //        self.meta.flags()
    //    }

    #[inline]
    fn is_flag_set(&self, flag: u32) -> bool {
        (self.meta.flags() & flag) == flag
    }

    #[inline]
    fn set_flag(&self, flag: u32) -> bool {
        (self.meta.set_flags(flag) & flag) != flag
    }
}

#[cfg(feature = "telemetry")]
impl BlockHandle {
    pub fn set_got_by_broadcast(&self, value: bool) {
        self.got_by_broadcast.store(value, Ordering::Relaxed);
    }

    pub fn got_by_broadcast(&self) -> bool {
        self.got_by_broadcast.load(Ordering::Relaxed)
    }
}

impl Drop for BlockHandle {
    fn drop(&mut self) {
        self.block_handle_cache
            .remove_with(self.id.root_hash(), |(_id, weak)| weak.object.strong_count() == 0);
    }
}

// Real value is
// - BlockMeta if FLAG_HAS_FULL_ID is not set
// - BlockMeta + wc (i32) + shard (u64) + seqno (u32) + file_hash (UInt256) if FLAG_HAS_FULL_ID is set
pub const BLOCK_HANDLE_DB_NAME: &str = "block_handle_db";

db_impl_base!(BlockHandleDb, BlockIdExt);

declare_counted!(
    struct HandleObject {
        object: Weak<BlockHandle>,
    }
);

type BlockHandleCache = lockfree::map::Map<UInt256, HandleObject>;

#[derive(Debug)]
pub enum StoreJob {
    SaveHandle(Arc<BlockHandle>),
    DropHandle(BlockIdExt),
    SaveFullNodeState((String, Arc<BlockIdExt>)),
    SaveValidatorState((String, Arc<BlockIdExt>)),
    DropValidatorState(String),
    DropFullNodeState(String),
}

#[async_trait::async_trait]
pub trait Callback: Sync + Send {
    async fn invoke(&self, job: StoreJob, ok: bool);
}

/// Table written by one queued or direct write.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Target {
    Handles,
    FullNodeState,
    ValidatorState,
}

/// One admitted write that is not finished: a queued write until the writer
/// commits or refuses it, a direct write until it returns. Dropping the ticket
/// takes the admission lock, so it must not happen while that lock is held.
struct PendingWrite {
    serializer: Arc<WriteSerializer>,
    sequence: u64,
}

impl Drop for PendingWrite {
    fn drop(&mut self) {
        self.serializer.release(self.sequence);
    }
}

/// One captured write. The value is serialized when the write is queued: that
/// call is the linearization point, so the stored bytes are exactly the state
/// at that moment, never flags set later.
struct WriteOp {
    target: Target,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
    pending: PendingWrite,
}

impl WriteOp {
    fn bytes(&self) -> usize {
        self.key.len().saturating_add(self.value.as_ref().map_or(0, Vec::len))
    }
}

/// The last direct write of a key that was stored.
#[derive(Clone, Copy)]
struct DirectlyStored {
    sequence: u64,
    synced: bool,
}

/// Order of all writes to the tables of the ordered writer.
#[derive(Default)]
struct Admission {
    /// Number of the last admitted write.
    sequence: u64,
    /// Numbers of the writes that are not finished.
    pending: std::collections::BTreeSet<u64>,
    /// Per key, the last stored direct write. Queued writes of that key
    /// admitted before it are not written any more.
    stored_directly: std::collections::HashMap<(Target, Vec<u8>), DirectlyStored>,
    /// Keys of `stored_directly` in the order of their direct writes. An entry
    /// goes when no older write is pending.
    direct_order: std::collections::VecDeque<(u64, Target, Vec<u8>)>,
}

impl Admission {
    fn forget_direct_writes(&mut self) {
        let oldest = self.pending.first().copied().unwrap_or(u64::MAX);
        while self.direct_order.front().is_some_and(|(sequence, _, _)| *sequence <= oldest) {
            let Some((sequence, target, key)) = self.direct_order.pop_front() else { return };
            let key = (target, key);
            // A later direct write of the key has its own entry.
            if self.stored_directly.get(&key).is_some_and(|stored| stored.sequence == sequence) {
                self.stored_directly.remove(&key);
            }
        }
    }
}

/// Decides which of several writes of one key is the last one.
///
/// The order is the order of admission. Under the `admission` lock a write
/// captures its value, gets its number and, if it is queued, its place in the
/// queue, so the later number always has the later value and the later place.
/// A direct write holds `commit` from before its admission until it is stored;
/// the writer holds it for its commits. A queued write is therefore committed
/// either before the direct write was admitted, or after it was stored, when
/// the numbers tell whether it is older.
///
/// Locks are taken in the order `commit`, `admission`, queue sender. A thread
/// that holds a `loading` lock takes only the last two. No database
/// is accessed and no caller's lock is taken under `admission`, so queueing a
/// write never waits for a disk.
#[derive(Default)]
struct WriteSerializer {
    commit: std::sync::Mutex<()>,
    admission: std::sync::Mutex<Admission>,
    #[cfg(test)]
    steps: TestSteps,
}

/// Interleaving points of a test build.
#[cfg(test)]
#[derive(Default)]
struct TestSteps {
    /// A writer is about to wait for another writer.
    blocked: TestStep,
    /// A node-state write is between its cache and its queue update.
    state_half_done: TestStep,
    /// A direct write has captured its values and has not written them.
    direct_captured: TestStep,
    /// A node state was read from the table and is not cached.
    state_read: TestStep,
    /// A handle record was read from the table and is not cached.
    handle_read: TestStep,
    /// The next direct write fails.
    fail_direct: std::sync::atomic::AtomicBool,
}

impl WriteSerializer {
    fn lock<'a, T>(&self, mutex: &'a std::sync::Mutex<T>) -> Result<std::sync::MutexGuard<'a, T>> {
        #[cfg(test)]
        if matches!(mutex.try_lock(), Err(std::sync::TryLockError::WouldBlock)) {
            self.steps.blocked.reach();
        }
        mutex.lock().map_err(|_| error!("Handle write serializer poisoned"))
    }

    fn commit(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.lock(&self.commit)
    }

    fn admission(&self) -> Result<std::sync::MutexGuard<'_, Admission>> {
        self.lock(&self.admission)
    }

    /// Admits one write whose value was captured under the same lock.
    fn admit(self: &Arc<Self>, admission: &mut Admission) -> Result<PendingWrite> {
        let sequence = admission
            .sequence
            .checked_add(1)
            .ok_or_else(|| error!("Handle write sequence overflow"))?;
        admission.sequence = sequence;
        admission.pending.insert(sequence);
        Ok(PendingWrite { serializer: self.clone(), sequence })
    }

    fn release(&self, sequence: u64) {
        if let Ok(mut admission) = self.admission.lock() {
            admission.pending.remove(&sequence);
            admission.forget_direct_writes();
        }
    }

    /// Records that a direct write admitted as `sequence` was stored. Caller
    /// holds `commit`. A write that failed is not recorded: the queued writes
    /// it would have replaced are still acknowledged and must be stored.
    fn stored_directly(
        &self,
        writes: &[DirectWrite<'_>],
        sequence: u64,
        synced: bool,
    ) -> Result<()> {
        let mut admission = self.admission()?;
        if admission.pending.first().is_none_or(|oldest| *oldest >= sequence) {
            return Ok(());
        }
        for (target, key, _) in writes {
            let stored = DirectlyStored { sequence, synced };
            admission.stored_directly.insert((*target, key.to_vec()), stored);
            admission.direct_order.push_back((sequence, *target, key.to_vec()));
        }
        Ok(())
    }

    /// The later direct write that replaced this queued write, if any. Caller
    /// holds `commit`.
    fn superseded(&self, op: &WriteOp) -> Result<Option<DirectlyStored>> {
        let admission = self.admission()?;
        let stored = admission.stored_directly.get(&(op.target, op.key.clone())).copied();
        Ok(stored.filter(|stored| op.pending.sequence < stored.sequence))
    }
}

/// Value of a direct write.
#[derive(Clone, Copy)]
enum DirectValue<'a> {
    Bytes(&'a [u8]),
    /// The handle as it is when the write is admitted.
    Handle(&'a BlockHandle),
    Delete,
}

/// One direct write: table, key and value.
type DirectWrite<'a> = (Target, &'a [u8], DirectValue<'a>);

/// The three tables owned by the ordered writer.
#[derive(Clone)]
struct HandleTables {
    handles: Arc<BlockHandleDb>,
    full_node_state: Arc<NodeStateDb>,
    validator_state: Arc<NodeStateDb>,
}

impl HandleTables {
    fn physical(&self, target: Target) -> &Arc<crate::db::rocksdb::RocksDb> {
        match target {
            Target::Handles => self.handles.physical_db(),
            Target::FullNodeState => self.full_node_state.physical_db(),
            Target::ValidatorState => self.validator_state.physical_db(),
        }
    }

    fn add(
        &self,
        batch: &mut rocksdb::WriteBatch,
        target: Target,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<()> {
        match target {
            Target::Handles => self.handles.add_raw_to_batch(batch, key, value),
            Target::FullNodeState => self.full_node_state.add_raw_to_batch(batch, key, value),
            Target::ValidatorState => self.validator_state.add_raw_to_batch(batch, key, value),
        }
    }

    /// Commits queued jobs in order: each maximal run of jobs on one physical
    /// database is one synchronized batch. Returns how many leading jobs are
    /// durable, and the error that stopped the rest.
    fn commit_jobs(
        &self,
        serializer: &WriteSerializer,
        jobs: Vec<Vec<WriteOp>>,
    ) -> (usize, Option<rtos_block::Error>) {
        let _commit = match serializer.commit() {
            Ok(guard) => guard,
            Err(error) => return (0, Some(error)),
        };
        crate::durability::crash_point("handles.before_commit");
        let mut committed = 0usize;
        let mut index = 0usize;
        while index < jobs.len() {
            let physical = jobs[index].first().map(|op| self.physical(op.target).clone());
            let mut end = index;
            while end < jobs.len() {
                let same = match (&physical, jobs[end].first()) {
                    (Some(db), Some(op)) => Arc::ptr_eq(db, self.physical(op.target)),
                    (_, None) => true,
                    (None, Some(_)) => false,
                };
                if !same {
                    break;
                }
                end += 1;
            }
            if let Some(db) = physical {
                let run = || -> Result<()> {
                    let mut batch = rocksdb::WriteBatch::default();
                    let mut unsynced = false;
                    for op in jobs[index..end].iter().flatten() {
                        match serializer.superseded(op)? {
                            Some(stored) => unsynced |= !stored.synced,
                            None => {
                                self.add(&mut batch, op.target, &op.key, op.value.as_deref())?
                            }
                        }
                    }
                    // The jobs are acknowledged as durable. A synchronized
                    // batch also covers the direct writes that replaced some of
                    // them; without a batch an unsynchronized one needs its own.
                    if !batch.is_empty() {
                        db.write_batch_synced(batch)?;
                    } else if unsynced {
                        db.sync_wal()?;
                    }
                    Ok(())
                };
                if let Err(error) = run() {
                    return (committed, Some(error));
                }
            }
            committed = end;
            index = end;
            if index < jobs.len() {
                crate::durability::crash_point("handles.between_runs");
            }
        }
        crate::durability::crash_point("handles.after_commit");
        (committed, None)
    }

    /// One batch of direct writes, serialized with the ordered writer's
    /// commits and synchronized unless `synced` is false. All writes must
    /// target one physical database. `admitted` runs in the same step that
    /// captures the values and orders the writes; it must not take a lock that
    /// is held around any write.
    fn write_direct(
        &self,
        serializer: &Arc<WriteSerializer>,
        writes: &[DirectWrite<'_>],
        synced: bool,
        admitted: impl FnOnce(),
    ) -> Result<()> {
        let Some((first, _, _)) = writes.first() else { return Ok(()) };
        let physical = self.physical(*first).clone();
        if writes.iter().any(|(target, _, _)| !Arc::ptr_eq(&physical, self.physical(*target))) {
            fail!("Direct handle-storage writes must target one database");
        }
        let _commit = serializer.commit()?;
        let mut batch = rocksdb::WriteBatch::default();
        let pending = {
            let mut admission = serializer.admission()?;
            for (target, key, value) in writes {
                match value {
                    DirectValue::Bytes(value) => self.add(&mut batch, *target, key, Some(value))?,
                    DirectValue::Handle(handle) => {
                        self.add(&mut batch, *target, key, Some(&handle.serialize()))?
                    }
                    DirectValue::Delete => self.add(&mut batch, *target, key, None)?,
                }
            }
            admitted();
            serializer.admit(&mut admission)?
        };
        #[cfg(test)]
        {
            serializer.steps.direct_captured.reach();
            if serializer.steps.fail_direct.swap(false, std::sync::atomic::Ordering::SeqCst) {
                fail!("injected direct write failure");
            }
        }
        if synced {
            physical.write_batch_synced(batch)?;
        } else {
            physical.db().write(batch)?;
        }
        serializer.stored_directly(writes, pending.sequence, synced)
    }
}

type DurableAck = tokio::sync::oneshot::Sender<Result<()>>;

struct QueuedWork {
    job: StoreJob,
    ops: Vec<WriteOp>,
    callback: Option<Arc<dyn Callback>>,
    custody: Option<crate::archives::io_owners::ArchiveIoTicket>,
    ack: Option<DurableAck>,
}

enum HandleCommand {
    Work(QueuedWork),
    Barrier(
        tokio::sync::oneshot::Sender<Result<()>>,
        crate::durability::SyncObservation,
        Option<crate::archives::io_owners::ArchiveIoTicket>,
    ),
}

/// Handles are loaded one at a time per lock, chosen by the root hash.
const LOADING_LOCKS: usize = 256;

/// Bounds of one group commit of the ordered writer.
const MAX_BATCH_COMMANDS: usize = 1024;
const MAX_BATCH_BYTES: usize = 4 << 20;

/// One page of a validator-state prefix scan: the entries read, the last key
/// read, and whether the prefix range was exhausted.
pub type ValidatorStatePage = (Vec<(String, Vec<u8>)>, String, bool);

type WriterCompletion = futures::future::Shared<
    futures::future::BoxFuture<'static, std::result::Result<(), Arc<tokio::task::JoinError>>>,
>;

type WriterShutdown = futures::future::Shared<
    futures::future::BoxFuture<'static, std::result::Result<(), Arc<String>>>,
>;

#[cfg(test)]
struct WriterExitHook {
    entered: tokio::sync::oneshot::Sender<()>,
    release: tokio::sync::oneshot::Receiver<()>,
}

pub struct BlockHandleStorage {
    handle_db: Arc<BlockHandleDb>,
    handle_cache: Arc<BlockHandleCache>,
    no_cache: bool,
    full_node_state_db: Arc<NodeStateDb>,
    validator_state_db: Arc<NodeStateDb>,
    state_cache: lockfree::map::Map<String, Arc<BlockIdExt>>,
    // Held, by key, from a miss in `handle_cache` until the handle is cached.
    // Otherwise another task could load, change, save and drop the handle in
    // between, and the record read before that would be cached and saved again.
    loading: [std::sync::Mutex<()>; LOADING_LOCKS],
    tables: HandleTables,
    serializer: Arc<WriteSerializer>,
    // First failure of the ordered writer, shared with direct durable writes.
    writer_failure: Arc<std::sync::Mutex<Option<String>>>,
    storer: std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<HandleCommand>>>,
    shutdown: std::sync::Mutex<Option<WriterShutdown>>,
    writer: Option<WriterCompletion>,
    #[cfg(test)]
    writer_exit_hook: Arc<std::sync::Mutex<Option<WriterExitHook>>>,
    #[cfg(feature = "telemetry")]
    telemetry: Arc<StorageTelemetry>,
    allocated: Arc<StorageAlloc>,
}

impl BlockHandleStorage {
    pub fn with_dbs(
        handle_db: Arc<BlockHandleDb>,
        full_node_state_db: Arc<NodeStateDb>,
        validator_state_db: Arc<NodeStateDb>,
        #[cfg(feature = "telemetry")] telemetry: Arc<StorageTelemetry>,
        allocated: Arc<StorageAlloc>,
    ) -> Self {
        let (sender, mut reader) = tokio::sync::mpsc::unbounded_channel();
        let tables = HandleTables {
            handles: handle_db.clone(),
            full_node_state: full_node_state_db.clone(),
            validator_state: validator_state_db.clone(),
        };
        let serializer = Arc::new(WriteSerializer::default());
        let writer_failure = Arc::new(std::sync::Mutex::new(None::<String>));
        let shared_failure = writer_failure.clone();
        let record_failure = move |reason: &str| {
            if let Ok(mut slot) = shared_failure.lock() {
                slot.get_or_insert_with(|| reason.to_owned());
            }
        };
        let mut ret = Self {
            handle_db: handle_db.clone(),
            handle_cache: Arc::new(lockfree::map::Map::new()),
            no_cache: false,
            full_node_state_db: full_node_state_db.clone(),
            validator_state_db: validator_state_db.clone(),
            state_cache: lockfree::map::Map::new(),
            loading: std::array::from_fn(|_| Default::default()),
            tables: tables.clone(),
            serializer: serializer.clone(),
            writer_failure,
            storer: std::sync::Mutex::new(Some(sender)),
            shutdown: Default::default(),
            writer: None,
            #[cfg(test)]
            writer_exit_hook: Default::default(),
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        };
        #[cfg(test)]
        let writer_exit_hook = ret.writer_exit_hook.clone();
        let writer = tokio::spawn(async move {
            // First commit or barrier failure. Once set, nothing is written and
            // nothing is acknowledged as durable: later work may depend on the
            // failed write.
            let mut failed: Option<String> = None;
            let mut held: Option<HandleCommand> = None;
            loop {
                let command = match held.take() {
                    Some(command) => command,
                    None => match reader.recv().await {
                        Some(command) => command,
                        None => break,
                    },
                };
                let first = match command {
                    HandleCommand::Barrier(reply, observer, _archive_custody) => {
                        let result = match &failed {
                            Some(reason) => Err(error!(
                                "Handle storage has an unacknowledged write failure: {reason}"
                            )),
                            None => {
                                let tables = tables.clone();
                                tokio::task::spawn_blocking(move || {
                                    tables.handles.sync_wal_observed(observer.as_deref())?;
                                    tables
                                        .full_node_state
                                        .sync_wal_observed(observer.as_deref())?;
                                    tables.validator_state.sync_wal_observed(observer.as_deref())
                                })
                                .await
                                .unwrap_or_else(|join| {
                                    Err(error!("Handle storage barrier task failed: {join}"))
                                })
                            }
                        };
                        if let Err(error) = &result {
                            failed.get_or_insert_with(|| error.to_string());
                            record_failure(&error.to_string());
                        }
                        let _ = reply.send(result);
                        continue;
                    }
                    HandleCommand::Work(work) => work,
                };
                // Group commit: take what is already queued, bounded by count
                // and bytes, and stop in front of the next barrier.
                let mut bytes =
                    first.ops.iter().map(WriteOp::bytes).fold(0usize, usize::saturating_add);
                let mut batch = vec![first];
                while batch.len() < MAX_BATCH_COMMANDS && bytes < MAX_BATCH_BYTES {
                    match reader.try_recv() {
                        Ok(HandleCommand::Work(work)) => {
                            bytes = work
                                .ops
                                .iter()
                                .map(WriteOp::bytes)
                                .fold(bytes, usize::saturating_add);
                            batch.push(work);
                        }
                        Ok(barrier) => {
                            held = Some(barrier);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                let ops: Vec<Vec<WriteOp>> =
                    batch.iter_mut().map(|work| std::mem::take(&mut work.ops)).collect();
                let committed = if failed.is_some() {
                    drop(ops);
                    0
                } else {
                    let tables = tables.clone();
                    let serializer = serializer.clone();
                    let (committed, error) =
                        tokio::task::spawn_blocking(move || tables.commit_jobs(&serializer, ops))
                            .await
                            .unwrap_or_else(|join| {
                                (0, Some(error!("Handle storage commit task failed: {join}")))
                            });
                    if let Some(error) = error {
                        log::error!(target: TARGET, "Handle storage commit failed: {error}");
                        failed.get_or_insert_with(|| error.to_string());
                        record_failure(&error.to_string());
                    }
                    committed
                };
                // Acknowledge and notify in queue order, and only for writes
                // whose synchronized commit succeeded.
                for (index, work) in batch.into_iter().enumerate() {
                    let ok = index < committed;
                    let QueuedWork { job, ops: _, callback, custody, ack } = work;
                    if !ok {
                        log::error!(target: TARGET, "Handle storage write not durable: {job:?}");
                    }
                    if let Some(ack) = ack {
                        let _ = ack.send(if ok {
                            Ok(())
                        } else {
                            Err(error!(
                                "Handle storage write failed: {}",
                                failed.as_deref().unwrap_or("unknown failure")
                            ))
                        });
                    }
                    if let Some(callback) = callback {
                        callback.invoke(job, ok).await;
                    }
                    drop(custody);
                }
            }

            // Graceful close
            reader.close();
            while reader.recv().await.is_some() {}
            #[cfg(test)]
            {
                let hook = writer_exit_hook.lock().unwrap().take();
                if let Some(hook) = hook {
                    let _ = hook.entered.send(());
                    let _ = hook.release.await;
                }
            }
            // Keep all native provider captures alive through the exit boundary.
            drop((tables, handle_db, full_node_state_db, validator_state_db));
        });
        ret.writer = Some(async move { writer.await.map_err(Arc::new) }.boxed().shared());
        ret
    }

    /// Flush queued writes and wait for the writer to release its database references.
    /// Other provider owners must also be dropped before reopening the database.
    /// Cancelling this wait does not abort the writer or imply that it has exited.
    pub async fn close_and_wait(self) -> Result<()> {
        let shutdown = self.begin_writer_shutdown();
        // Consuming close must release this owner's provider references before
        // waiting, even if another observer independently joins the writer.
        drop(self);
        shutdown.await.map_err(|error| error!("{error}"))
    }

    /// Close ordered-write admission, flush accepted work and join the actual writer.
    /// Call only after producers stop. Direct synchronous writes and other provider
    /// owners are separate; this does not release their database references.
    /// The shared receipt survives cancellation and preserves the first close result.
    pub async fn stop_writer_and_wait(&self) -> Result<()> {
        self.begin_writer_shutdown().await.map_err(|error| error!("{error}"))
    }

    fn begin_writer_shutdown(&self) -> WriterShutdown {
        {
            let mut slot = self.shutdown.lock().unwrap();
            slot.get_or_insert_with(|| {
                let (send, receive) = tokio::sync::oneshot::channel();
                let sender = self.storer.lock().unwrap().take().expect("first writer close");
                let sent = sender.send(HandleCommand::Barrier(send, None, None)).is_ok();
                drop(sender);
                let writer = self.writer.as_ref().expect("handle writer installed").clone();
                async move {
                    let flushed = if sent {
                        receive.await.map_err(|_| error!("Handle writer failed during durability barrier"))
                            .and_then(|result| result)
                    } else {
                        Err(error!("Handle writer stopped"))
                    };
                    // Always join, including a poisoned WAL or a panicking callback.
                    let result = match (flushed, writer.await) {
                        (Ok(()), Ok(())) => Ok(()),
                        (Err(flush), Ok(())) => Err(flush),
                        (Ok(()), Err(join)) => Err(error!("Handle writer failed while closing: {join}")),
                        (Err(flush), Err(join)) => Err(error!(
                            "Handle writer flush failed: {flush:#}; Handle writer failed while closing: {join}"
                        )),
                    };
                    result.map_err(|error| Arc::new(format!("{error:#}")))
                }.boxed().shared()
            }).clone()
        }
    }

    /// Queues `command`, or returns it if the writer stopped.
    fn offer_command(&self, command: HandleCommand) -> Option<HandleCommand> {
        let Ok(storer) = self.storer.lock() else { return Some(command) };
        match storer.as_ref() {
            Some(sender) => sender.send(command).err().map(|refused| refused.0),
            None => Some(command),
        }
    }

    fn send_command(&self, command: HandleCommand) -> Result<()> {
        match self.offer_command(command) {
            None => Ok(()),
            Some(_) => fail!("Handle writer stopped"),
        }
    }

    #[cfg(test)]
    fn writer_completion_for_test(&self) -> WriterCompletion {
        self.writer.as_ref().unwrap().clone()
    }

    #[cfg(test)]
    fn hold_writer_exit_for_test(
        &self,
    ) -> (tokio::sync::oneshot::Receiver<()>, tokio::sync::oneshot::Sender<()>) {
        let (entered, arrived) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let mut slot = self.writer_exit_hook.lock().unwrap();
        assert!(slot.is_none());
        *slot = Some(WriterExitHook { entered, release: released });
        (arrived, release)
    }

    pub fn set_no_cache(&mut self) {
        self.no_cache = true;
    }

    /// Creates the handle of a block that has none, or returns `None`.
    pub fn create_handle(
        &self,
        id: BlockIdExt,
        meta: BlockMeta,
        callback: Option<Arc<dyn Callback>>,
    ) -> Result<Option<Arc<BlockHandle>>> {
        meta.set_flags(FLAG_HAS_FULL_ID);
        if self.no_cache {
            return self.create_handle_and_store(id, meta, callback, true);
        }
        let _loading = self.loading(id.root_hash())?;
        // The handle may have been created, saved and dropped since the caller
        // looked for it: a new one would erase that record.
        if self.handle_db.try_get_raw(id.root_hash().as_slice())?.is_some() {
            return Ok(None);
        }
        self.create_handle_and_store(id, meta, callback, true)
    }

    fn loading(&self, root_hash: &UInt256) -> Result<std::sync::MutexGuard<'_, ()>> {
        let index = usize::from(root_hash.as_slice()[0]) % LOADING_LOCKS;
        self.serializer.lock(&self.loading[index])
    }

    fn cached_handle(&self, root_hash: &UInt256) -> Option<Arc<BlockHandle>> {
        self.handle_cache.get(root_hash).and_then(|weak| weak.val().object.upgrade())
    }

    pub fn drop_validator_state(&self, key: String) -> Result<()> {
        self.enqueue(StoreJob::DropValidatorState(key), None, None, None)
            .map_err(|_| error!("Cannot drop validator state: storer thread dropped"))
    }

    pub fn drop_full_node_state(&self, key: String) -> Result<()> {
        self.enqueue(StoreJob::DropFullNodeState(key), None, None, None)
            .map_err(|_| error!("Cannot drop fullnode state: storer thread dropped"))
    }

    pub fn load_handle_by_id(&self, id: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
        self.load_handle(id.clone(), false)
    }

    pub fn load_handle_by_root_hash(&self, rh: &UInt256) -> Result<Option<Arc<BlockHandle>>> {
        let id = BlockIdExt { root_hash: rh.clone(), ..Default::default() };
        self.load_handle(id, true)
    }

    pub fn load_full_block_id(&self, root_hash: &UInt256) -> Result<Option<BlockIdExt>> {
        log::trace!(target: TARGET, "load_full_block_id {:x}", root_hash);
        if !self.no_cache {
            let weak = self.handle_cache.get(root_hash);
            if let Some(Some(handle)) = weak.map(|weak| weak.val().object.upgrade()) {
                return Ok(Some(handle.id.clone()));
            }
        }
        if let Some(data) = self.handle_db.try_get_raw(root_hash.as_slice())? {
            Ok(BlockHandle::deserialize_full_id(root_hash, &data)?)
        } else {
            Ok(None)
        }
    }

    pub fn is_empty(&self) -> Result<bool> {
        self.handle_db.is_empty()
    }

    pub fn load_full_node_state(&self, key: &str) -> Result<Option<Arc<BlockIdExt>>> {
        self.load_state(key, &self.full_node_state_db)
    }

    pub fn load_validator_state(&self, key: &str) -> Result<Option<Arc<BlockIdExt>>> {
        self.load_state(key, &self.validator_state_db)
    }

    pub fn load_validator_state_raw(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.validator_state_db.try_get_raw(key.as_bytes())?.map(|value| value.to_vec()))
    }

    /// Ordered result-bearing barrier, including physical WALs, not queue admission.
    pub async fn sync_pending(&self) -> Result<()> {
        self.sync_pending_observed(None).await
    }
    pub async fn sync_pending_observed(
        &self,
        observer: crate::durability::SyncObservation,
    ) -> Result<()> {
        self.sync_pending_with_custody(observer, None).await
    }

    pub async fn sync_pending_observed_with_archive_custody(
        &self,
        observer: crate::durability::SyncObservation,
        custody: crate::archives::io_owners::ArchiveIoTicket,
    ) -> Result<()> {
        self.sync_pending_with_custody(observer, Some(custody)).await
    }

    async fn sync_pending_with_custody(
        &self,
        observer: crate::durability::SyncObservation,
        custody: Option<crate::archives::io_owners::ArchiveIoTicket>,
    ) -> Result<()> {
        let (send, receive) = tokio::sync::oneshot::channel();
        self.send_command(HandleCommand::Barrier(send, observer, custody))
            .map_err(|_| error!("Handle writer stopped"))?;
        receive.await.map_err(|_| error!("Handle writer failed during durability barrier"))?
    }

    pub fn save_handle(
        &self,
        handle: &Arc<BlockHandle>,
        callback: Option<Arc<dyn Callback>>, // not invoked in no-cache mode
    ) -> Result<()> {
        self.save_handle_with_custody(handle, callback, None)
    }

    pub fn save_handle_with_archive_custody(
        &self,
        handle: &Arc<BlockHandle>,
        callback: Option<Arc<dyn Callback>>,
        custody: crate::archives::io_owners::ArchiveIoTicket,
    ) -> Result<()> {
        self.save_handle_with_custody(handle, callback, Some(custody))
    }

    fn save_handle_with_custody(
        &self,
        handle: &Arc<BlockHandle>,
        callback: Option<Arc<dyn Callback>>,
        custody: Option<crate::archives::io_owners::ArchiveIoTicket>,
    ) -> Result<()> {
        if self.no_cache {
            let _custody = custody;
            // Bulk offline import: the importer owns its final barrier, so
            // this stays an ordinary (unsynchronized) ordered write.
            return self.tables.write_direct(
                &self.serializer,
                &[(
                    Target::Handles,
                    handle.id().root_hash().as_slice(),
                    DirectValue::Handle(handle),
                )],
                false,
                || (),
            );
        }
        self.enqueue(StoreJob::SaveHandle(handle.clone()), callback, custody, None)
            .map_err(|_| error!("Cannot store handle {}: storer thread dropped", handle.id()))
    }

    /// Writes the handle with one synchronized write and returns once that
    /// record is durable. The record is the handle at one moment during this
    /// call, as every save stores it: flags set before the call are in it
    /// unless they were reset meanwhile, and flags that other tasks set during
    /// the call may be. A save of this handle queued before that moment is older
    /// and cannot overwrite the record; a later one is newer and stays. The
    /// synchronization also covers everything written earlier to the same WAL.
    /// It does not wait for queued work or for writer callbacks. It is refused
    /// once the ordered writer has failed.
    pub async fn save_handle_durable(&self, handle: &Arc<BlockHandle>) -> Result<()> {
        if let Some(reason) = self
            .writer_failure
            .lock()
            .map_err(|_| error!("Handle writer failure record poisoned"))?
            .as_ref()
        {
            fail!("Handle storage has an unacknowledged write failure: {reason}");
        }
        // Owned by the write, so the handle stays cached until the record is
        // stored even if the caller stops waiting.
        let handle = handle.clone();
        let tables = self.tables.clone();
        let serializer = self.serializer.clone();
        let synced = !self.no_cache;
        tokio::task::spawn_blocking(move || {
            let key: &[u8] = handle.id().root_hash().as_slice();
            let write = (Target::Handles, key, DirectValue::Handle(&handle));
            tables.write_direct(&serializer, &[write], synced, || ())
        })
        .await
        .map_err(|e| error!("Durable handle write task failed: {e}"))?
    }

    pub fn save_full_node_state(&self, key: String, id: &BlockIdExt) -> Result<()> {
        self.enqueue(StoreJob::SaveFullNodeState((key, Arc::new(id.clone()))), None, None, None)
            .map_err(|_| error!("Cannot store full node state {}: storer thread dropped", id))
    }

    /// Like `save_full_node_state`, but returns only after the write and every
    /// earlier queued write are durable.
    pub async fn save_full_node_state_durable(&self, key: String, id: &BlockIdExt) -> Result<()> {
        self.enqueue_durable(StoreJob::SaveFullNodeState((key, Arc::new(id.clone())))).await
    }

    /// Deletes a full-node state key and waits until the deletion is durable.
    pub async fn drop_full_node_state_durable(&self, key: String) -> Result<()> {
        self.enqueue_durable(StoreJob::DropFullNodeState(key)).await
    }

    /// Writes a raw full-node state value with a synchronized write that is
    /// ordered against every queued write of the same key.
    pub fn save_full_node_state_raw_sync(&self, key: &str, data: &[u8]) -> Result<()> {
        self.write_states_direct(
            &[(Target::FullNodeState, key.as_bytes(), DirectValue::Bytes(data))],
            [key],
        )
    }

    /// Publishes an initialized node-state cohort in one synchronized commit.
    /// The startup owner must first drain prerequisite handle writes and must
    /// hold exclusive ownership of the cursor keys until this completes.
    pub fn write_full_node_state_batch_sync(&self, states: &[(&str, &BlockIdExt)]) -> Result<()> {
        let values: Vec<_> = states.iter().map(|(_, id)| id.serialize()).collect();
        let writes: Vec<DirectWrite<'_>> = states
            .iter()
            .zip(&values)
            .map(|((key, _), value)| {
                (Target::FullNodeState, key.as_bytes(), DirectValue::Bytes(value.as_slice()))
            })
            .collect();
        self.write_states_direct(&writes, states.iter().map(|(key, _)| *key))
    }

    /// Writes node states with one synchronized batch. Their cached values go
    /// when the write is admitted: a value cached later is a newer one.
    fn write_states_direct<'a>(
        &self,
        writes: &[DirectWrite<'_>],
        keys: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        self.tables.write_direct(&self.serializer, writes, true, || {
            for key in keys {
                self.state_cache.remove(key);
            }
        })
    }

    pub fn save_validator_state(&self, key: String, id: &BlockIdExt) -> Result<()> {
        self.enqueue(StoreJob::SaveValidatorState((key, Arc::new(id.clone()))), None, None, None)
            .map_err(|_| error!("Cannot store validator state {}: storer thread dropped", id))
    }

    /// Flushes the validator-state memtable, switching to a fresh WAL.
    pub fn flush_validator_state(&self) -> Result<()> {
        self.validator_state_db.flush_family()
    }

    /// Raw validator-state values are written synchronously: they record
    /// session retirement, which the reference implementation also syncs.
    pub fn save_validator_state_raw(&self, key: &str, data: &[u8]) -> Result<()> {
        self.save_validator_state_raw_sync(key, data)
    }

    pub fn save_validator_state_raw_sync(&self, key: &str, data: &[u8]) -> Result<()> {
        self.write_states_direct(
            &[(Target::ValidatorState, key.as_bytes(), DirectValue::Bytes(data))],
            [key],
        )
    }

    pub fn load_validator_state_raw_bounded(
        &self,
        key: &str,
        maximum: usize,
    ) -> Result<Option<Vec<u8>>> {
        match self.validator_state_db.try_get_raw(key.as_bytes())? {
            Some(value) => {
                if value.len() > maximum {
                    fail!("Validator metadata {key} exceeds its {maximum} byte limit");
                }
                Ok(Some(value.to_vec()))
            }
            None => Ok(None),
        }
    }

    /// Atomically puts and deletes several validator-state keys in one synced
    /// batch. Keys may be dynamic; none may alias a cached block-id state.
    pub fn write_validator_state_batch_sync(
        &self,
        puts: &[(String, Vec<u8>)],
        deletes: &[String],
    ) -> Result<()> {
        let mut writes: Vec<DirectWrite<'_>> = Vec::new();
        for (key, value) in puts.iter() {
            writes.push((Target::ValidatorState, key.as_bytes(), DirectValue::Bytes(value)));
        }
        for key in deletes {
            writes.push((Target::ValidatorState, key.as_bytes(), DirectValue::Delete));
        }
        let keys = puts.iter().map(|(key, _)| key).chain(deletes).map(String::as_str);
        self.write_states_direct(&writes, keys)
    }

    /// Reads at most `max_keys` validator-state entries whose key starts with
    /// `prefix`, strictly after `after` (or from the prefix when empty), each
    /// value at most `max_value_bytes`. Returns the entries, the last key
    /// read, and whether the prefix range was exhausted.
    pub fn scan_validator_state_prefix(
        &self,
        prefix: &str,
        after: &str,
        max_keys: usize,
        max_value_bytes: usize,
    ) -> Result<ValidatorStatePage> {
        let start = if after.is_empty() { prefix } else { after };
        let mut entries = Vec::new();
        let mut examined = 0usize;
        let mut last_key = String::new();
        let mut reached_end = true;
        let mut failure = None;
        self.validator_state_db.for_each_from(start.as_bytes(), &mut |key, value| {
            if !key.starts_with(prefix.as_bytes()) {
                return Ok(false);
            }
            if key == after.as_bytes() {
                return Ok(true);
            }
            if examined == max_keys {
                reached_end = false;
                return Ok(false);
            }
            let Ok(key) = std::str::from_utf8(key) else {
                failure = Some(error!("Validator-state key under {prefix} is not UTF-8"));
                return Ok(false);
            };
            examined = examined.saturating_add(1);
            last_key = key.to_owned();
            // An oversized value is counted and passed, never copied, so one
            // malformed entry cannot hold the cursor in place.
            if value.len() <= max_value_bytes {
                entries.push((last_key.clone(), value.to_vec()));
            }
            Ok(true)
        })?;
        if let Some(error) = failure {
            return Err(error);
        }
        Ok((entries, last_key, reached_end))
    }

    /// Whether any validator-state key under `prefix` other than `except`
    /// exists. Key-only: a value's size or validity never hides a key, and a
    /// non-UTF-8 key counts as present.
    pub fn validator_state_prefix_has_key_other_than(
        &self,
        prefix: &str,
        except: &str,
    ) -> Result<bool> {
        let mut found = false;
        self.validator_state_db.for_each_from(prefix.as_bytes(), &mut |key, _| {
            if !key.starts_with(prefix.as_bytes()) {
                return Ok(false);
            }
            if key == except.as_bytes() {
                return Ok(true);
            }
            found = true;
            Ok(false)
        })?;
        Ok(found)
    }

    /// Deletes one raw validator-state key with a synchronized write.
    pub fn drop_validator_state_raw(&self, key: &str) -> Result<()> {
        self.write_states_direct(
            &[(Target::ValidatorState, key.as_bytes(), DirectValue::Delete)],
            [key],
        )
    }

    pub fn drop_handle(&self, id: BlockIdExt, callback: Option<Arc<dyn Callback>>) -> Result<()> {
        let _ = self.handle_cache.remove(id.root_hash());
        self.enqueue(StoreJob::DropHandle(id.clone()), callback, None, None)
            .map_err(|_| error!("Cannot drop handle {}: storer thread dropped", id))
    }

    /// Queues `job`. Capturing its value, numbering it, placing it in the queue
    /// and updating the state cache are one step with respect to every other
    /// write, so the write queued last holds the newest value.
    fn enqueue(
        &self,
        job: StoreJob,
        callback: Option<Arc<dyn Callback>>,
        custody: Option<crate::archives::io_owners::ArchiveIoTicket>,
        ack: Option<DurableAck>,
    ) -> Result<()> {
        let (target, key): (_, &[u8]) = match &job {
            StoreJob::SaveHandle(handle) => (Target::Handles, handle.id().root_hash().as_slice()),
            StoreJob::DropHandle(id) => (Target::Handles, id.root_hash().as_slice()),
            StoreJob::SaveFullNodeState((key, _)) | StoreJob::DropFullNodeState(key) => {
                (Target::FullNodeState, key.as_bytes())
            }
            StoreJob::SaveValidatorState((key, _)) | StoreJob::DropValidatorState(key) => {
                (Target::ValidatorState, key.as_bytes())
            }
        };
        let key = key.to_vec();
        let cached = match &job {
            StoreJob::SaveHandle(_) | StoreJob::DropHandle(_) => None,
            StoreJob::SaveFullNodeState((key, id)) | StoreJob::SaveValidatorState((key, id)) => {
                Some((key.clone(), Some(id.clone())))
            }
            StoreJob::DropFullNodeState(key) | StoreJob::DropValidatorState(key) => {
                Some((key.clone(), None))
            }
        };
        // A refused command holds a pending write: it is dropped after the lock.
        let refused = {
            let mut admission = self.serializer.admission()?;
            let value = match &job {
                StoreJob::SaveHandle(handle) => Some(handle.serialize().to_vec()),
                StoreJob::SaveFullNodeState((_, id)) | StoreJob::SaveValidatorState((_, id)) => {
                    Some(id.serialize().to_vec())
                }
                StoreJob::DropHandle(_)
                | StoreJob::DropFullNodeState(_)
                | StoreJob::DropValidatorState(_) => None,
            };
            let pending = self.serializer.admit(&mut admission)?;
            let ops = vec![WriteOp { target, key, value, pending }];
            let work = QueuedWork { job, ops, callback, custody, ack };
            let refused = self.offer_command(HandleCommand::Work(work));
            if refused.is_none() {
                if let Some((key, state)) = cached {
                    #[cfg(test)]
                    self.serializer.steps.state_half_done.reach();
                    match state {
                        Some(id) => self.cache_state(key, id)?,
                        None => drop(self.state_cache.remove(&key)),
                    }
                }
            }
            refused
        };
        match refused {
            None => Ok(()),
            Some(_) => fail!("Handle storer stopped"),
        }
    }

    /// Queues `job` and waits until its synchronized commit succeeded.
    async fn enqueue_durable(&self, job: StoreJob) -> Result<()> {
        let (send, receive) = tokio::sync::oneshot::channel();
        self.enqueue(job, None, None, Some(send))?;
        receive
            .await
            .map_err(|_| error!("Handle writer stopped before a durable acknowledgement"))?
    }

    pub fn for_each_keys(
        &self,
        predicate: &mut dyn FnMut(BlockIdExt) -> Result<bool>,
    ) -> Result<bool> {
        self.handle_db.for_each(&mut |key_bytes, _value_bytes| {
            let id = BlockIdExt::with_params(
                ShardIdent::default(),
                0,
                UInt256::from(key_bytes),
                UInt256::default(),
            );
            predicate(id)
        })
    }

    fn create_handle_and_store(
        &self,
        id: BlockIdExt,
        meta: BlockMeta,
        callback: Option<Arc<dyn Callback>>,
        store: bool,
    ) -> Result<Option<Arc<BlockHandle>>> {
        let rh = id.root_hash().clone();
        let ret = Arc::new(BlockHandle::with_values(id, meta, self.handle_cache.clone()));
        let ret = if self.no_cache {
            if self.handle_db.try_get_raw(rh.as_slice())?.is_some() {
                None
            } else {
                if store {
                    self.save_handle(&ret, callback)?
                }
                Some(ret)
            }
        } else {
            let added = add_counted_object_to_map(&self.handle_cache, rh, || {
                let ret = HandleObject {
                    object: Arc::downgrade(&ret),
                    counter: self.allocated.handles.clone().into(),
                };
                #[cfg(feature = "telemetry")]
                self.telemetry.handles.update(self.allocated.handles.load(Ordering::Relaxed));
                Ok(ret)
            })?;
            if added {
                if store {
                    self.save_handle(&ret, callback)?
                }
                Some(ret)
            } else {
                None
            }
        };
        Ok(ret)
    }

    /// Caller holds the admission lock.
    fn cache_state(&self, key: String, id: Arc<BlockIdExt>) -> Result<()> {
        if !add_unbound_object_to_map_with_update(&self.state_cache, key.clone(), |_| {
            Ok(Some(id.clone()))
        })? {
            fail!("INTERNAL ERROR: cannot create {key} state")
        }
        Ok(())
    }

    fn load_handle(&self, mut id: BlockIdExt, rh_only: bool) -> Result<Option<Arc<BlockHandle>>> {
        if rh_only {
            log::trace!(target: TARGET, "load block handle by root hash {:x}", id.root_hash())
        } else {
            log::trace!(target: TARGET, "load block handle by id {id}")
        }
        let ret = if self.no_cache {
            if let Some(data) = self.handle_db.try_get_raw(id.root_hash().as_slice())? {
                let meta = if rh_only {
                    BlockHandle::deserialize_nonchecked(&mut id, &data)?
                } else {
                    let meta = BlockHandle::deserialize(&id, &data)?;
                    meta.set_flags(FLAG_HAS_FULL_ID);
                    meta
                };
                Some(Arc::new(BlockHandle::with_values(id, meta, self.handle_cache.clone())))
            } else {
                None
            }
        } else if let Some(handle) = self.cached_handle(id.root_hash()) {
            Some(handle)
        } else {
            let _loading = self.loading(id.root_hash())?;
            // Repeats only until a dropped handle has left the cache.
            loop {
                if let Some(handle) = self.cached_handle(id.root_hash()) {
                    break Some(handle);
                }
                if let Some(data) = self.handle_db.try_get_raw(id.root_hash().as_slice())? {
                    let meta = if rh_only {
                        BlockHandle::deserialize_nonchecked(&mut id, &data)?
                    } else {
                        let meta = BlockHandle::deserialize(&id, &data)?;
                        meta.set_flags(FLAG_HAS_FULL_ID);
                        meta
                    };
                    #[cfg(test)]
                    self.serializer.steps.handle_read.reach();
                    let handle = self.create_handle_and_store(id.clone(), meta, None, false)?;
                    if let Some(handle) = handle {
                        break Some(handle);
                    }
                } else {
                    break None;
                }
            }
        };
        Ok(ret)
    }

    fn load_state(&self, key: &str, db: &Arc<NodeStateDb>) -> Result<Option<Arc<BlockIdExt>>> {
        log::trace!(target: TARGET, "load state {}", key);
        if let Some(id) = self.state_cache.get(key) {
            return Ok(Some(id.val().clone()));
        }
        let before = {
            let admission = self.serializer.admission()?;
            admission.pending.is_empty().then_some(admission.sequence)
        };
        let Some(db_slice) = db.try_get_raw(key.as_bytes())? else { return Ok(None) };
        let id = Arc::new(BlockIdExt::deserialize(db_slice.as_ref())?);
        #[cfg(test)]
        self.serializer.steps.state_read.reach();
        // Cache the stored value only if no write was pending or admitted since:
        // the value read may already be replaced.
        let admission = self.serializer.admission()?;
        if let Some(id) = self.state_cache.get(key) {
            return Ok(Some(id.val().clone()));
        }
        if before == Some(admission.sequence) {
            self.cache_state(key.to_string(), id.clone())?;
        }
        Ok(Some(id))
    }
}

#[cfg(test)]
impl BlockHandleStorage {}

#[cfg(test)]
#[path = "tests/test_handle_write_order.rs"]
mod write_order_tests;

#[cfg(test)]
#[path = "tests/test_archive_queue_custody.rs"]
mod archive_queue_custody_tests;
