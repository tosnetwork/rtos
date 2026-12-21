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
use crate::block::BlockStuff;
use adnl::common::add_unbound_object_to_map_with_update;
use lockfree::map::{Insertion, Map, Preview};
use rtos_block::{
    fail, types::UInt256, BocReader, ConfigParams, Deserializable, HashmapAugType, InMsg, Message,
    Result, ShardIdent, UnixTime, MAX_SAFE_DEPTH,
};
use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc,
    },
};
use tokio::sync::mpsc;

#[cfg(test)]
#[path = "tests/test_ext_messages.rs"]
mod tests;

const LIMIT_MEMPOOL_PER_ADDRESS: u32 = 256;
const MESSAGE_LIFETIME: u32 = 600; // seconds
const MESSAGE_MAX_GENERATIONS: u8 = 3;
// home_seqno value before a keeper's order slot is published. u32::MAX is never
// a real seqno (that would need 2^32 messages in one bucket), so a stale slot
// can never match a keeper still in this state.
const ORDER_SEQNO_UNSET: u32 = u32::MAX;

pub const EXT_MESSAGES_TRACE_TARGET: &str = "ext_messages";

#[cfg(test)]
type KeeperTransitionHook = Arc<dyn Fn(&'static str, u64) + Send + Sync>;

#[derive(Clone)]
struct MessageKeeper {
    addr_key: (i32, UInt256),
    message: Arc<Message>,

    // active: bool,            0x1_00_00000000
    // generation: u8,          0x0_ff_00000000
    // reactivate_at: u32,      0x0_00_ffffffff
    atomic_storage: Arc<AtomicU64>,
    #[cfg(test)]
    transition_hook: Arc<std::sync::Mutex<Option<KeeperTransitionHook>>>,

    hash_norm: UInt256,

    // The keeper's canonical `order` slot is (home_ts, home_seqno): the bucket
    // timestamp and the seqno within it. A remove+re-add leaves stale slots
    // pointing at this id in other slots; MessagePoolIter yields only through
    // the canonical slot (exact match), and clear_expired_messages evicts only
    // when home_ts == the expiring bucket, so a re-added keeper isn't dropped
    // early. home_seqno is filled in on admission (set before its slot is
    // published); ORDER_SEQNO_UNSET until then so no stale slot can match it.
    home_ts: u32,
    home_seqno: Arc<AtomicU32>,
}

impl MessageKeeper {
    fn new(message: Arc<Message>, addr_key: (i32, UInt256), home_ts: u32) -> Result<Self> {
        let mut atomic_storage = 0;
        Self::set_active(&mut atomic_storage, true);
        let hash_norm = message.normalized_hash()?;

        Ok(Self {
            addr_key,
            message,
            atomic_storage: Arc::new(AtomicU64::new(atomic_storage)),
            #[cfg(test)]
            transition_hook: Arc::new(std::sync::Mutex::new(None)),
            hash_norm,
            home_ts,
            home_seqno: Arc::new(AtomicU32::new(ORDER_SEQNO_UNSET)),
        })
    }

    fn message(&self) -> &Arc<Message> {
        &self.message
    }

    #[cfg(test)]
    fn before_transition(&self, operation: &'static str, snapshot: u64) {
        let hook = self.transition_hook.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(operation, snapshot);
        }
    }

    fn check_active(&self, now: u32) -> bool {
        let mut snapshot = self.atomic_storage.load(Ordering::Relaxed);
        loop {
            if Self::fetch_active(snapshot) {
                return true;
            }
            if Self::fetch_reactivate_at(snapshot) > now {
                return false;
            }
            let mut next = snapshot;
            Self::set_active(&mut next, true);
            Self::set_generation(&mut next, Self::fetch_generation(snapshot) + 1);
            #[cfg(test)]
            self.before_transition("check_active", snapshot);
            // The packed state is the entire transition; no other data is published.
            match self.atomic_storage.compare_exchange_weak(
                snapshot,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => snapshot = current,
            }
        }
    }

    #[cfg(test)]
    fn can_postpone(&self) -> bool {
        Self::fetch_generation(self.atomic_storage.load(Ordering::Relaxed))
            < MESSAGE_MAX_GENERATIONS
    }

    // False asks the pool to remove an exhausted keeper. Test the generation in
    // the same snapshot as the update, including after every failed CAS.
    fn postpone(&self, now: u32) -> bool {
        let mut snapshot = self.atomic_storage.load(Ordering::Relaxed);
        loop {
            let generation = Self::fetch_generation(snapshot);
            if generation >= MESSAGE_MAX_GENERATIONS {
                return false;
            }
            if !Self::fetch_active(snapshot) {
                return true;
            }
            let mut next = snapshot;
            Self::set_active(&mut next, false);
            // Preserve the first five-second grace window and subsequent delays.
            Self::set_reactivate_at(&mut next, now + (generation as u32 + 1) * 5);
            #[cfg(test)]
            self.before_transition("postpone", snapshot);
            match self.atomic_storage.compare_exchange_weak(
                snapshot,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(current) => snapshot = current,
            }
        }
    }

    fn fetch_active(atomic_storage: u64) -> bool {
        atomic_storage & 0x1_00_00000000 != 0
    }
    fn set_active(atomic_storage: &mut u64, active: bool) {
        if active {
            *atomic_storage |= 0x1_00_00000000;
        } else {
            *atomic_storage &= 0x0_ff_ffffffff;
        }
    }

    fn fetch_generation(atomic_storage: u64) -> u8 {
        ((atomic_storage & 0x0_ff_00000000) >> 32) as u8
    }
    fn set_generation(atomic_storage: &mut u64, generation: u8) {
        *atomic_storage &= 0x1_00_ffffffff;
        *atomic_storage |= (generation as u64) << 32;
    }

    fn fetch_reactivate_at(atomic_storage: u64) -> u32 {
        (atomic_storage & 0x0_00_ffffffff) as u32
    }
    fn set_reactivate_at(atomic_storage: &mut u64, reactivate_at: u32) {
        *atomic_storage &= 0x1_ff_00000000;
        *atomic_storage |= reactivate_at as u64;
    }
}

#[derive(Clone)]
struct MessageDescription {
    id: UInt256,
    workchain_id: i32,
    prefix: u64,
}

struct OrderMap {
    seqno: Arc<AtomicU32>,
    map: Map<u32, MessageDescription>,
}

impl OrderMap {
    // home_seqno is written before the slot is published so any iterator that
    // can see the slot also sees the keeper's canonical seqno.
    fn new(id: UInt256, workchain_id: i32, prefix: u64, home_seqno: &AtomicU32) -> Self {
        let seqno = Arc::new(AtomicU32::new(1));
        let map = Map::new();
        home_seqno.store(0, Ordering::Relaxed);
        map.insert(0, MessageDescription { id, workchain_id, prefix });
        Self { seqno, map }
    }
    fn insert(&self, id: UInt256, workchain_id: i32, prefix: u64, home_seqno: &AtomicU32) {
        let seqno = self.seqno.fetch_add(1, Ordering::Relaxed);
        home_seqno.store(seqno, Ordering::Relaxed);
        self.map.insert(seqno, MessageDescription { id, workchain_id, prefix });
    }
}

pub struct MessagesPool {
    // per-address message count for rate limiting (key = (workchain_id, account_id))
    per_address: Map<(i32, UInt256), AtomicU32>,
    // map by hash of message
    messages: Map<UInt256, MessageKeeper>,
    // map by timestamp, inside map by seqno for hash of message, workchain_id and prefix of dst address
    order: Map<u32, Arc<OrderMap>>,
    // timestamps that may have an `order` bucket: always a superset of the
    // bucket timestamps, so an iterator can skip seconds without messages
    // instead of probing `order` for every one of them
    populated: parking_lot::Mutex<BTreeSet<u32>>,
    // map by normalized hash to set of raw hashes (for variant-aware cleanup)
    norm_messages: Map<UInt256, Arc<Map<UInt256, ()>>>,
    // minimal timestamp
    min_timestamp: AtomicU32,

    // maximum number of messages in pool
    maximum_queue_length: Option<u32>,

    // total number of messages in pool
    total_messages: AtomicU32,
    #[cfg(test)]
    total_in_order: AtomicU32,

    // sender for applied-block cleanup worker
    applied_blocks_tx: mpsc::UnboundedSender<Arc<BlockStuff>>,
}

impl MessagesPool {
    pub fn new(
        now: u32,
        maximum_queue_length: Option<u32>,
    ) -> (Self, mpsc::UnboundedReceiver<Arc<BlockStuff>>) {
        metrics::gauge!("rtos_node_ext_messages_queue_size").set(0f64);
        let (applied_blocks_tx, applied_blocks_rx) = mpsc::unbounded_channel();

        let pool = Self {
            per_address: Map::new(),
            messages: Map::with_hasher(Default::default()),
            order: Map::with_hasher(Default::default()),
            populated: parking_lot::Mutex::new(BTreeSet::new()),
            norm_messages: Map::with_hasher(Default::default()),
            min_timestamp: AtomicU32::new(now),
            maximum_queue_length,
            total_messages: AtomicU32::new(0),
            #[cfg(test)]
            total_in_order: AtomicU32::new(0),
            applied_blocks_tx,
        };
        (pool, applied_blocks_rx)
    }

    pub fn push_applied_block(&self, block: Arc<BlockStuff>) {
        if let Err(e) = self.applied_blocks_tx.send(block) {
            log::warn!(
                target: EXT_MESSAGES_TRACE_TARGET,
                "Failed to send applied block to cleanup worker: {e}"
            );
        }
    }

    pub fn start_applied_blocks_worker(
        self: Arc<Self>,
        mut rx: mpsc::UnboundedReceiver<Arc<BlockStuff>>,
        cancellation: tokio_util::sync::CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                let block = tokio::select! {
                    biased;
                    _ = cancellation.cancelled(), if !rx.is_closed() => {
                        rx.close();
                        continue;
                    }
                    block = rx.recv() => match block { Some(block) => block, None => break },
                };
                if let Err(e) = self.process_applied_block(&block) {
                    log::error!(
                        target: EXT_MESSAGES_TRACE_TARGET,
                        "Failed to process applied block {}: {e}",
                        block.id()
                    );
                }
            }
            log::info!(target: EXT_MESSAGES_TRACE_TARGET, "Applied blocks cleanup worker stopped");
        })
    }

    fn process_applied_block(&self, block: &BlockStuff) -> Result<()> {
        let extra = block.block()?.read_extra()?;
        let in_msg_descr = extra.read_in_msg_descr()?;
        let mut hash_norms = Vec::new();
        in_msg_descr.iterate_with_keys(|_key: UInt256, in_msg: InMsg| {
            if let InMsg::External(ext) = in_msg {
                match ext.read_message() {
                    Ok(message) => match message.normalized_hash() {
                        Ok(hash_norm) => hash_norms.push(hash_norm),
                        Err(e) => log::warn!(
                            target: EXT_MESSAGES_TRACE_TARGET,
                            "process_applied_block {}: failed to compute hash_norm: {e}",
                            block.id()
                        ),
                    },
                    Err(e) => log::warn!(
                        target: EXT_MESSAGES_TRACE_TARGET,
                        "process_applied_block {}: failed to read ext message: {e}",
                        block.id()
                    ),
                }
            }
            Ok(true)
        })?;
        if !hash_norms.is_empty() {
            log::debug!(
                target: EXT_MESSAGES_TRACE_TARGET,
                "process_applied_block {}: erasing {} norm hash(es) from pool",
                block.id(),
                hash_norms.len()
            );
            self.erase_by_hash_norm(&hash_norms);
        }
        Ok(())
    }

    fn erase_by_hash_norm(&self, hash_norms: &[UInt256]) {
        for hash_norm in hash_norms {
            let bucket = match self.norm_messages.get(hash_norm) {
                Some(b) => b,
                None => continue,
            };
            let ids_to_remove: Vec<UInt256> =
                bucket.val().iter().map(|e| e.key().clone()).collect();
            for raw_id in ids_to_remove {
                log::debug!(
                    target: EXT_MESSAGES_TRACE_TARGET,
                    "erase_by_hash_norm: removing external message {:x}", raw_id
                );
                if let Some(guard) = self.messages.remove(&raw_id) {
                    self.finalize_removal(&raw_id, guard.val());
                }
            }
        }
    }

    #[cfg(test)]
    pub fn set_now(&self, now: u32) {
        self.min_timestamp.store(now, Ordering::Relaxed);
    }

    pub fn new_message_raw(&self, data: &[u8], now: u32, limits: ExtMsgLimits) -> Result<()> {
        let (id, message) = create_ext_message(data, limits)?;
        let message = Arc::new(message);
        self.new_message(&id, message, now)?;
        Ok(())
    }

    pub fn new_message(&self, id: &UInt256, message: Arc<Message>, now: u32) -> Result<()> {
        let timestamp = self.min_timestamp.load(Ordering::Relaxed);
        if now < timestamp {
            fail!("now {} is less than minimum {} for {:x}", now, timestamp, id)
        }
        if self.messages.get(id).is_some() {
            return Ok(());
        }
        for timestamp in
            self.min_timestamp.load(Ordering::Relaxed)..now.saturating_sub(MESSAGE_LIFETIME)
        {
            self.clear_expired_messages(timestamp, u64::MAX);
            self.increment_min_timestamp(timestamp);
        }

        // Use extract_dst_std_address so AddrVar destinations (>= 64 dst bits,
        // no anycast - anycast is rejected by create_ext_message) are routed and
        // rate-limited by their real workchain/address rather than collapsing to
        // (wc, 0) like int_dst_account_id() would.
        let (workchain_id, account_slice) = message.extract_dst_std_address(true)?;
        let addr_key = (workchain_id, UInt256::from_slice(&account_slice.get_bytestring(0)));
        let prefix = account_slice.get_int(64)?;

        // Build the keeper before reserving any admission slot so a failure here
        // (e.g. normalized_hash) can't leak a reserved counter. home_ts = now,
        // matching the `order` bucket this message is inserted into below.
        let keeper = MessageKeeper::new(message, addr_key.clone(), now)?;
        let hash_norm = keeper.hash_norm.clone();

        // Reserve a global slot atomically. fetch_update guarantees we never go
        // above the configured cap regardless of admission concurrency.
        if let Some(cap) = self.maximum_queue_length {
            if self
                .total_messages
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    if v >= cap {
                        None
                    } else {
                        Some(v + 1)
                    }
                })
                .is_err()
            {
                fail!("maximum number of messages in pool is reached")
            }
        } else {
            self.total_messages.fetch_add(1, Ordering::Relaxed);
        }

        // Reserve a per-address slot atomically. On failure, roll back the
        // global slot we just took.
        if let Err(e) = self.try_admit_per_address(&addr_key) {
            self.total_messages.fetch_sub(1, Ordering::Relaxed);
            return Err(e);
        }

        log::debug!(target: EXT_MESSAGES_TRACE_TARGET, "adding external message {:x}", id);

        // Atomically install the keeper. On a concurrent duplicate the second
        // admitter must back out reservations instead of double-counting.
        let inserted = self.messages.insert_with(id.clone(), |_, _, found| {
            if found.is_some() {
                Preview::Discard
            } else {
                Preview::New(keeper.clone())
            }
        });
        if !matches!(inserted, Insertion::Created) {
            self.total_messages.fetch_sub(1, Ordering::Relaxed);
            self.decrement_per_address(&addr_key);
            return Ok(());
        }

        // Index by normalized hash for variant-aware cleanup
        add_unbound_object_to_map_with_update(&self.norm_messages, hash_norm, |bucket| {
            if let Some(bucket) = bucket {
                bucket.insert(id.clone(), ());
                Ok(None)
            } else {
                let m = Arc::new(Map::with_hasher(Default::default()));
                m.insert(id.clone(), ());
                Ok(Some(m))
            }
        })?;

        #[cfg(test)]
        self.total_in_order.fetch_add(1, Ordering::Relaxed);
        metrics::gauge!("rtos_node_ext_messages_queue_size").increment(1f64);

        // Indexed before the bucket can exist, so the index never misses one.
        self.populated.lock().insert(now);
        add_unbound_object_to_map_with_update(&self.order, now, |map| {
            if let Some(map) = map {
                map.insert(id.clone(), workchain_id, prefix, &keeper.home_seqno);
                Ok(None)
            } else {
                let entry =
                    Arc::new(OrderMap::new(id.clone(), workchain_id, prefix, &keeper.home_seqno));
                Ok(Some(entry))
            }
        })?;
        Ok(())
    }

    fn try_admit_per_address(&self, addr_key: &(i32, UInt256)) -> Result<()> {
        let mut limit_reached = false;
        add_unbound_object_to_map_with_update(&self.per_address, addr_key.clone(), |existing| {
            if let Some(counter) = existing {
                if counter
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                        if v >= LIMIT_MEMPOOL_PER_ADDRESS {
                            None
                        } else {
                            Some(v + 1)
                        }
                    })
                    .is_err()
                {
                    limit_reached = true;
                }
                Ok(None)
            } else {
                Ok(Some(AtomicU32::new(1)))
            }
        })?;
        if limit_reached {
            fail!(
                "per-address limit ({}) reached for {}:{}",
                LIMIT_MEMPOOL_PER_ADDRESS,
                addr_key.0,
                addr_key.1.to_hex_string()
            )
        }
        Ok(())
    }

    pub fn iter(
        self: Arc<MessagesPool>,
        shard: ShardIdent,   // shard is used to filter messages
        now: u32,            // now is used to check if message is active
        finish_time_ms: u64, // finish_time_ms is used to limit the time of iteration
    ) -> MessagePoolIter {
        MessagePoolIter::new(self, shard, now, finish_time_ms)
    }

    pub fn complete_messages(
        &self,
        to_delay: &[UInt256],
        to_delete: &[UInt256],
        now: u32,
    ) -> Result<()> {
        for id in to_delay {
            let result = self.messages.remove_with(id, |(_, keeper)| {
                if keeper.postpone(now) {
                    log::debug!(
                        target: EXT_MESSAGES_TRACE_TARGET,
                        "complete_messages: postponed external message {:x}", id
                    );
                    false
                } else {
                    true
                }
            });
            if let Some(guard) = result {
                log::debug!(
                    target: EXT_MESSAGES_TRACE_TARGET,
                    "complete_messages: removing external message {:x} because can't postpone",
                    id,
                );
                self.finalize_removal(id, guard.val());
            }
        }

        // Erase rejected messages by raw id only. Normalized-hash siblings are
        // intentionally kept: a rejected variant (e.g. bad signature on a wallet
        // message) does not invalidate sibling variants that may still succeed.
        // Norm-hash-wide cleanup only happens on actual block apply, in
        // process_applied_block.
        for id in to_delete {
            if let Some(guard) = self.messages.remove(id) {
                log::debug!(
                    target: EXT_MESSAGES_TRACE_TARGET,
                    "complete_messages: removing rejected external message {:x}", id
                );
                self.finalize_removal(id, guard.val());
            }
        }

        Ok(())
    }

    pub fn total_messages(&self) -> u32 {
        self.total_messages.load(Ordering::Relaxed)
    }

    fn increment_min_timestamp(&self, timestamp: u32) {
        let _ = self.min_timestamp.compare_exchange(
            timestamp,
            timestamp + 1,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    fn remove_from_norm_index(&self, id: &UInt256, hash_norm: &UInt256) {
        let became_empty = if let Some(bucket) = self.norm_messages.get(hash_norm) {
            bucket.val().remove(id);
            bucket.val().iter().next().is_none()
        } else {
            false
        };
        // Drop the empty bucket.
        // remove_with re-checks emptiness atomically with the CAS, so we won't
        // delete a bucket that a concurrent insertion has just populated.
        if became_empty {
            self.norm_messages.remove_with(hash_norm, |(_, bucket)| bucket.iter().next().is_none());
        }
    }

    // Completes removal of a message that has already been extracted from `messages`.
    // Updates norm_messages, per_address counter, queue size gauge, and total count.
    fn finalize_removal(&self, id: &UInt256, keeper: &MessageKeeper) {
        self.remove_from_norm_index(id, &keeper.hash_norm);
        self.decrement_per_address(&keeper.addr_key);
        metrics::gauge!("rtos_node_ext_messages_queue_size").decrement(1f64);
        self.total_messages.fetch_sub(1, Ordering::Relaxed);
    }

    fn decrement_per_address(&self, addr_key: &(i32, UInt256)) {
        let prev = match self.per_address.get(addr_key) {
            Some(guard) => guard.val().fetch_sub(1, Ordering::Relaxed),
            None => return,
        };
        if prev == 1 {
            // Drop the entry only if it is still at zero. A concurrent admission
            // may have just incremented the same counter through the existing
            // Arc; in that case we must keep the entry to avoid losing the count.
            self.per_address
                .remove_with(addr_key, |(_, counter)| counter.load(Ordering::Relaxed) == 0);
        }
    }

    fn clear_expired_messages(&self, timestamp: u32, finish_time_ms: u64) -> bool {
        let order = match self.order.get(&timestamp) {
            Some(guard) => guard.val().clone(),
            None => {
                self.populated.lock().remove(&timestamp);
                return true;
            }
        };
        log::debug!(
            target: EXT_MESSAGES_TRACE_TARGET,
            "removing order map for timestamp {} because it is expired", timestamp
        );
        for seqno in 0..order.seqno.load(Ordering::Relaxed) {
            if finish_time_ms < UnixTime::now_ms() {
                self.order.insert(timestamp, order);
                return false;
            }
            if let Some(slot) = order.map.remove(&seqno) {
                // Evict the live keeper only if this expiring bucket is its home
                // bucket. A stale slot left by a remove+re-add points at a keeper
                // that now lives in a newer bucket; removing by id alone would
                // evict that re-added message early.
                let removed = self
                    .messages
                    .remove_with(&slot.val().id, |(_, keeper)| keeper.home_ts == timestamp);
                if let Some(guard) = removed {
                    metrics::counter!("rtos_node_ext_messages_expired_total").increment(1);
                    log::debug!(
                        target: EXT_MESSAGES_TRACE_TARGET,
                        "removing external message {:x} because it is expired", guard.key()
                    );
                    self.finalize_removal(guard.key(), guard.val());
                }
                #[cfg(test)]
                self.total_in_order.fetch_sub(1, Ordering::Relaxed);
            }
        }
        self.order.remove(&timestamp);
        self.populated.lock().remove(&timestamp);
        true
    }

    /// The newest timestamp at or below `timestamp` that may hold a bucket.
    fn populated_at_or_below(&self, timestamp: u32) -> Option<u32> {
        self.populated.lock().range(..=timestamp).next_back().copied()
    }
}

#[cfg(test)]
impl MessagesPool {
    fn get_messages(
        self: &Arc<Self>,
        shard: &ShardIdent,
        now: u32,
    ) -> Result<Vec<(Arc<Message>, UInt256)>> {
        Ok(self.clone().iter(shard.clone(), now, u64::MAX).collect())
    }

    pub fn has_messages(&self) -> bool {
        self.messages.iter().next().is_some()
    }

    pub fn clear(&mut self) {
        self.messages.clear()
    }
}

pub struct MessagePoolIter {
    pool: Arc<MessagesPool>,
    shard: ShardIdent,
    now: u32,
    timestamp: u32,
    seqno: u32,
    finish_time_ms: u64,
}

impl MessagePoolIter {
    fn new(pool: Arc<MessagesPool>, shard: ShardIdent, now: u32, finish_time_ms: u64) -> Self {
        // Start from newest messages (now) and iterate backwards to oldest
        // (matching C++ behavior where newest messages get priority)
        Self { pool, shard, now, timestamp: now, seqno: 0, finish_time_ms }
    }

    fn find_in_map(
        &mut self,
        map: &Map<u32, MessageDescription>,
    ) -> Option<(Arc<Message>, UInt256)> {
        let descr = map.get(&self.seqno)?;
        let id = descr.val().id.clone();
        let workchain_id = descr.val().workchain_id;
        let prefix = descr.val().prefix;
        // A slot of another shard is never yielded here; leave it, and its
        // cleanup, to that shard's passes and to expiry instead of paying a
        // live-map lookup for it in every collation of this shard.
        if !self.shard.contains_prefix(workchain_id, prefix) {
            return None;
        }
        if let Some(keeper) = self.pool.messages.get(&id) {
            // Yield only through the keeper's canonical slot. A remove + re-add
            // leaves stale slots pointing at this (now live again) id; matching
            // (timestamp, seqno) against the keeper's own slot ignores them, so
            // the message can't be yielded — and executed — twice in one pass.
            if (self.timestamp, self.seqno)
                != (keeper.val().home_ts, keeper.val().home_seqno.load(Ordering::Relaxed))
            {
                // Stale slot: drop it so later passes don't re-scan it. The
                // keeper still yields through its canonical slot elsewhere.
                drop(keeper);
                drop(descr);
                map.remove(&self.seqno);
                return None;
            }
            if keeper.val().check_active(self.now) {
                return Some((keeper.val().message().clone(), id));
            }
            None
        } else {
            // Tombstone: the message was removed from the live map but its
            // OrderMap slot was left behind. Drop it so subsequent scans do
            // not re-pay the missed live lookup for the same seqno.
            drop(descr);
            map.remove(&self.seqno);
            None
        }
    }
}

impl Iterator for MessagePoolIter {
    type Item = (Arc<Message>, UInt256);

    fn next(&mut self) -> Option<Self::Item> {
        let min_timestamp = self.pool.min_timestamp.load(Ordering::Relaxed);
        // Iterate from newest to oldest (reverse chronological order).
        // Deadline is re-read on every check so a single next() call cannot
        // overrun finish_time_ms while sweeping past tombstones or non-shard
        // entries.
        loop {
            if self.finish_time_ms <= UnixTime::now_ms() {
                log::debug!(
                    target: EXT_MESSAGES_TRACE_TARGET,
                    "external messages timeout has expired, finishing iteration",
                );
                return None;
            }
            if self.timestamp < min_timestamp {
                return None;
            }
            // Check if this timestamp is expired
            if self.timestamp + MESSAGE_LIFETIME < self.now {
                if self.timestamp == min_timestamp {
                    if !self.pool.clear_expired_messages(self.timestamp, self.finish_time_ms) {
                        return None;
                    }
                    self.pool.increment_min_timestamp(self.timestamp);
                }
                // Skip expired timestamps
                if self.timestamp == 0 {
                    return None;
                }
                self.timestamp -= 1;
                self.seqno = 0;
                continue;
            }
            if let Some(order) =
                self.pool.order.get(&self.timestamp).map(|guard| guard.val().clone())
            {
                while self.seqno < order.seqno.load(Ordering::Relaxed) {
                    if self.finish_time_ms <= UnixTime::now_ms() {
                        log::debug!(
                            target: EXT_MESSAGES_TRACE_TARGET,
                            "external messages timeout has expired, finishing iteration",
                        );
                        return None;
                    }
                    let result = self.find_in_map(&order.map);
                    self.seqno += 1;
                    if result.is_some() {
                        return result;
                    }
                }
            }
            if self.timestamp == 0 {
                return None;
            }
            self.timestamp = self.previous_live_timestamp(self.timestamp - 1);
            self.seqno = 0;
        }
    }
}

impl MessagePoolIter {
    /// Where to continue after the live timestamp above `next`: the newest
    /// timestamp at or below `next` that has a bucket, without visiting the
    /// seconds between that have none. Expired timestamps are still walked
    /// one by one, so their cleanup is unchanged.
    fn previous_live_timestamp(&self, next: u32) -> u32 {
        // Newest expired timestamp (`t + MESSAGE_LIFETIME < now`), or 0.
        let expired = self.now.saturating_sub(MESSAGE_LIFETIME + 1);
        if next <= expired {
            return next;
        }
        self.pool.populated_at_or_below(next).map_or(expired, |t| t.max(expired))
    }
}

/// Size and depth limits of an inbound external message: the
/// `max_ext_msg_size` and `max_ext_msg_depth` fields of ConfigParam 43 of the
/// last applied masterchain state, as the reference node admits them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtMsgLimits {
    pub max_size: u32,
    pub max_depth: u16,
}

impl Default for ExtMsgLimits {
    /// The reference defaults, used when ConfigParam 43 is absent.
    fn default() -> Self {
        Self { max_size: 65535, max_depth: 512 }
    }
}

impl ExtMsgLimits {
    /// Limits of a masterchain configuration. As in the reference, an absent
    /// or unreadable ConfigParam 43 yields the defaults.
    pub fn from_config(config: &ConfigParams) -> Self {
        match config.size_limits_config() {
            Ok(limits) => {
                Self { max_size: limits.max_ext_msg_size, max_depth: limits.max_ext_msg_depth }
            }
            Err(error) => {
                log::warn!(
                    target: EXT_MESSAGES_TRACE_TARGET,
                    "ConfigParam 43 is unreadable, using default external message limits: {error}"
                );
                Self::default()
            }
        }
    }
}

/// Check-only verdict on a broadcast external message: the size, BOC shape,
/// depth and inbound header this node requires before any pool decision.
/// It neither adds the message to the pool nor approves its relay by itself.
pub fn check_external_message(data: &[u8], limits: ExtMsgLimits) -> Result<UInt256> {
    create_ext_message(data, limits).map(|(id, _)| id)
}

/// Refusal of a client-submitted external message whose size or bag-of-cells
/// header already disqualifies it, worded as the reference node words it.
///
/// The reference checks the size against ConfigParam 43, then parses the bag
/// header before reading any cell, and answers a client with the header
/// parser's own message. A message whose header is sound gets `None`; its
/// cells are then read by `create_ext_message`.
pub fn native_ext_message_refusal(data: &[u8], limits: ExtMsgLimits) -> Option<String> {
    let max_size = usize::try_from(limits.max_size).unwrap_or(usize::MAX);
    if data.len() > max_size {
        return Some("external message too large, rejecting".to_string());
    }
    let size_est = native_bag_size_estimate(data);
    let present = data.len();
    if size_est == 0 {
        return Some("cannot deserialize bag-of-cells: invalid header, error 0".to_string());
    }
    if size_est < 0 {
        return Some(format!(
            "cannot deserialize bag-of-cells: not enough bytes ({present} present, {} required)",
            size_est.unsigned_abs()
        ));
    }
    if u64::try_from(present).map_or(true, |present| size_est.unsigned_abs() > present) {
        return Some(format!(
            "cannot deserialize bag-of-cells: not enough bytes ({present} present, {size_est} required)"
        ));
    }
    if native_bag_root_count(data).is_some_and(|roots| roots > 1) {
        return Some("Bag-of-cells has more root cells than expected".to_string());
    }
    None
}

const BOC_GENERIC_MAGIC: u32 = 0xb5ee_9c72;
const BOC_IDX_MAGIC: u32 = 0x68ff_65f3;
const BOC_IDX_CRC32C_MAGIC: u32 = 0xacc3_a728;

fn read_be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte))
}

/// The reference header parser's verdict on a bag of cells: the total size
/// the header declares, 0 for an invalid header, or the negated number of
/// bytes it needs before it can tell.
fn native_bag_size_estimate(data: &[u8]) -> i64 {
    let sz = data.len().min(0xffff);
    if sz < 4 {
        return -10;
    }
    let magic = read_be(&data[..4]) as u32;
    if magic != BOC_GENERIC_MAGIC && magic != BOC_IDX_MAGIC && magic != BOC_IDX_CRC32C_MAGIC {
        return 0;
    }
    if sz < 5 {
        return -10;
    }
    let byte = data[4];
    let (has_index, has_crc32c, has_cache_bits) = if magic == BOC_GENERIC_MAGIC {
        (byte & 0x80 != 0, byte & 0x40 != 0, byte & 0x20 != 0)
    } else {
        (true, magic == BOC_IDX_CRC32C_MAGIC, false)
    };
    if has_cache_bits && !has_index {
        return 0;
    }
    let ref_size = usize::from(byte & 7);
    if !(1..=4).contains(&ref_size) {
        return 0;
    }
    // ref_size <= 4 and the offset size <= 8 keep every quantity below small.
    let ref_i = ref_size as i64;
    if sz < 6 {
        return -7 - 3 * ref_i;
    }
    let offset_size = usize::from(data[5]);
    if !(1..=8).contains(&offset_size) {
        return 0;
    }
    let roots_offset = 6 + 3 * ref_i + offset_size as i64;
    let body = &data[6..sz];
    if body.len() < ref_size {
        return -roots_offset;
    }
    // The reference reads the counts into an int: a top bit set is negative.
    let as_int = |bytes: &[u8]| read_be(bytes) as u32 as i32;
    let cell_count = as_int(&body[..ref_size]);
    if cell_count <= 0 {
        return 0;
    }
    if body.len() < 2 * ref_size {
        return -roots_offset;
    }
    let root_count = as_int(&body[ref_size..2 * ref_size]);
    if root_count <= 0 {
        return 0;
    }
    let cells = i64::from(cell_count);
    let mut data_offset = roots_offset;
    if magic == BOC_GENERIC_MAGIC {
        data_offset += i64::from(root_count) * ref_i;
    } else if root_count != 1 {
        return 0;
    }
    if has_index {
        data_offset += cells * offset_size as i64;
    }
    if body.len() < 3 * ref_size {
        return -roots_offset;
    }
    let absent_count = as_int(&body[2 * ref_size..3 * ref_size]);
    if absent_count < 0 || absent_count > cell_count {
        return 0;
    }
    if body.len() < 3 * ref_size + offset_size {
        return -roots_offset;
    }
    let data_size = read_be(&body[3 * ref_size..3 * ref_size + offset_size]);
    let cells_u = cells.unsigned_abs();
    if data_size > (cells_u << 10) || data_size > (1u64 << 40) {
        return 0;
    }
    let min_data = cells_u.saturating_mul(2 + ref_size as u64).saturating_sub(ref_size as u64);
    if data_size < min_data {
        return 0;
    }
    // data_size <= 2^40 and data_offset is bounded by the 0xffff-byte header
    // window times the 8-byte offset size, so the sum fits an i64.
    data_offset.saturating_add(data_size as i64).saturating_add(if has_crc32c { 4 } else { 0 })
}

fn native_bag_root_count(data: &[u8]) -> Option<u64> {
    let ref_size = usize::from(*data.get(4)? & 7);
    let start = 6usize.checked_add(ref_size)?;
    Some(read_be(data.get(start..start.checked_add(ref_size)?)?))
}

/// Parse an inbound external message under `limits`. The size is checked
/// before decoding, and the BOC is read with at most one root, so a BOC
/// that declares more is refused at its header before any root or cell is
/// decoded.
pub fn create_ext_message(data: &[u8], limits: ExtMsgLimits) -> Result<(UInt256, Message)> {
    let max_size = usize::try_from(limits.max_size).unwrap_or(usize::MAX);
    if data.len() > max_size {
        fail!("External message is too large: {} > {}", data.len(), max_size)
    }

    let read_result = BocReader::new()
        .set_max_roots(1)
        .set_max_cell_depth(limits.max_depth.min(MAX_SAFE_DEPTH))
        .read(data)?;
    let root = read_result.withdraw_single_root()?;
    if root.level() != 0 {
        fail!("External message must have zero level, but has {}", root.level())
    }
    if root.repr_depth() >= limits.max_depth {
        fail!("External message {:x} is too deep: {}", root.repr_hash(), root.repr_depth())
    }
    let message = Message::construct_from_cell(root.clone())?;
    if let Some(header) = message.ext_in_header() {
        if header.dst.rewrite_pfx().is_some() {
            fail!(
                "External inbound message {:x} contains anycast info - it is not supported",
                root.repr_hash()
            )
        }
        Ok((root.repr_hash().clone(), message))
    } else {
        fail!("External inbound message {:x} doesn't have proper header", root.repr_hash())
    }
}
