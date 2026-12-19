// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Native RLDP2 connection admission, expiration and retirement ownership.
use super::*;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, Weak},
};
use tokio::{
    sync::{Notify, OwnedSemaphorePermit, Semaphore},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

type Key = (Arc<KeyId>, Arc<KeyId>);
struct Entry {
    peer: Arc<RldpPeer>,
    expires: Instant,
}
#[derive(Default)]
struct State {
    /// Legacy peers and when each was last used.
    v1: BTreeMap<Key, (Arc<RldpPeer>, Instant)>,
    v2: BTreeMap<Key, Entry>,
    retiring: BTreeMap<Key, CancellationToken>,
    order: BTreeMap<Arc<KeyId>, BTreeSet<(Instant, Arc<KeyId>)>>,
}
impl State {
    fn refresh(&mut self, key: &Key, expires: Instant) -> Option<Arc<RldpPeer>> {
        let entry = self.v2.get_mut(key)?;
        if expires > entry.expires {
            let order = self.order.get_mut(&key.0).unwrap();
            order.remove(&(entry.expires, key.1.clone()));
            order.insert((expires, key.1.clone()));
            entry.expires = expires;
        }
        Some(entry.peer.clone())
    }
    fn remove(&mut self, key: &Key) -> Option<Arc<RldpPeer>> {
        let entry = self.v2.remove(key)?;
        self.retiring.insert(key.clone(), entry.peer.drained.clone());
        let order = self.order.get_mut(&key.0).unwrap();
        order.remove(&(entry.expires, key.1.clone()));
        if order.is_empty() {
            self.order.remove(&key.0);
        }
        Some(entry.peer)
    }
    fn oldest(&self, min_share: usize) -> Option<(Key, Instant)> {
        let mut best = None;
        for (local, order) in &self.order {
            if order.len() < min_share {
                continue;
            }
            if let Some((expires, remote)) = order.first() {
                if best.as_ref().is_none_or(|(_, old)| expires < old) {
                    best = Some(((local.clone(), remote.clone()), *expires));
                }
            }
        }
        best
    }
    fn victim(&self, local: &Arc<KeyId>) -> Option<Key> {
        let share = (PeerTable::MAX_CONNECTIONS / self.order.len().max(1)).max(1);
        if let Some(mine) = self.order.get(local).filter(|order| order.len() >= share) {
            return mine.first().map(|(_, remote)| (local.clone(), remote.clone()));
        }
        self.oldest(share).or_else(|| self.oldest(0)).map(|(key, _)| key)
    }
}

pub(super) struct PeerTable {
    node: std::sync::OnceLock<Weak<RldpNode>>,
    native_enabled: std::sync::atomic::AtomicBool,
    state: Mutex<State>,
    admission: tokio::sync::Mutex<()>,
    capacity: Arc<Semaphore>,
    wake: Arc<Notify>,
    adnl: Arc<AdnlNode>,
    pool: Arc<SendWorkerPool>,
    transfers: Arc<lockfree::map::Map<TransferId, RldpTransfer>>,
    counter: Arc<AtomicU64>,
    min_timeout_ms: u64,
    pub(super) evicted: AtomicU64,
}
impl PeerTable {
    pub(super) const MAX_CONNECTIONS: usize = 4096;
    const IDLE: Duration = Duration::from_secs(120);
    pub(super) fn new(
        adnl: Arc<AdnlNode>,
        pool: Arc<SendWorkerPool>,
        transfers: Arc<lockfree::map::Map<TransferId, RldpTransfer>>,
        counter: Arc<AtomicU64>,
        min_timeout_ms: u64,
    ) -> Result<Arc<Self>> {
        let ret = Arc::new(Self {
            node: std::sync::OnceLock::new(),
            native_enabled: std::sync::atomic::AtomicBool::new(true),
            state: Mutex::new(State::default()),
            admission: tokio::sync::Mutex::new(()),
            capacity: Arc::new(Semaphore::new(Self::MAX_CONNECTIONS)),
            wake: Arc::new(Notify::new()),
            adnl,
            pool,
            transfers,
            counter,
            min_timeout_ms,
            evicted: AtomicU64::new(0),
        });
        let weak = Arc::downgrade(&ret);
        let wake = ret.wake.clone();
        let owner = ret.adnl.tasks().clone();
        let lifetime = owner.clone();
        let token = owner.enter()?;
        owner.spawn_admitted("RLDP connection expiration", token, async move {
            loop {
                let next = match weak.upgrade() {
                    Some(table) => table.expire(Instant::now()),
                    None => break,
                };
                tokio::select! {
                    biased;
                    _ = lifetime.cancelled() => {
                        if let Some(table) = weak.upgrade() { table.close(); }
                        break;
                    }
                    _ = wake.notified() => {},
                    _ = async {
                        match next {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {},
                }
            }
        });
        Ok(ret)
    }
    pub(super) fn attach(&self, node: Weak<RldpNode>) {
        assert!(self.node.set(node).is_ok());
    }
    pub(super) fn native_enabled(&self) -> bool {
        self.native_enabled.load(Ordering::Acquire)
    }
    #[cfg(test)]
    pub(super) fn use_legacy_for_tests(&self) {
        assert!(self.state.lock().unwrap().v2.is_empty());
        self.native_enabled.store(false, Ordering::Release);
    }
    #[cfg(test)]
    pub(super) fn enable_native_for_tests(&self) {
        assert!(self.state.lock().unwrap().v2.is_empty());
        self.native_enabled.store(true, Ordering::Release);
    }
    #[cfg(test)]
    pub(super) fn connection_count_for_tests(&self) -> usize {
        self.state.lock().unwrap().v2.len()
    }
    #[cfg(test)]
    pub(super) fn evict_for_test(&self, route: &AdnlPeers) -> Arc<RldpPeer> {
        let peer = self
            .state
            .lock()
            .unwrap()
            .remove(&(route.local().clone(), route.other().clone()))
            .unwrap();
        peer.close(&self.transfers);
        peer
    }
    pub(super) fn expire(&self, now: Instant) -> Option<Instant> {
        let mut state = self.state.lock().unwrap();
        state.retiring.retain(|_, drained| !drained.is_cancelled());
        while let Some((key, at)) = state.oldest(0) {
            if at > now {
                return Some(at);
            }
            if let Some(peer) = state.remove(&key) {
                peer.close(&self.transfers);
            }
        }
        None
    }
    fn close(&self) {
        let mut state = self.state.lock().unwrap();
        for (peer, _) in state.v1.values() {
            peer.close(&self.transfers);
        }
        for entry in state.v2.values() {
            entry.peer.close(&self.transfers);
        }
        state.v1.clear();
        state.v2.clear();
        state.order.clear();
        state.retiring.clear();
    }
    pub(super) async fn get(
        &self,
        local: &Arc<KeyId>,
        remote: &Arc<KeyId>,
        v2: bool,
        deadline: Option<Instant>,
    ) -> Result<Arc<RldpPeer>> {
        if self.adnl.tasks().is_closed() {
            return Err(SendCancelled::OwnerClosed.into());
        }
        let key = (local.clone(), remote.clone());
        let expires = deadline.unwrap_or_else(Instant::now) + Self::IDLE;
        {
            let mut state = self.state.lock().unwrap();
            if !v2 {
                let now = Instant::now();
                if let Some((peer, used)) = state.v1.get_mut(&key) {
                    *used = now;
                    return Ok(peer.clone());
                }
                if state.v1.len() >= Self::MAX_CONNECTIONS {
                    // As many legacy peers as native connections. Make room
                    // by retiring the least recently used peer that has been
                    // idle for the native idle time and has no transfer left.
                    let victim = state
                        .v1
                        .iter()
                        .filter(|(_, (peer, used))| {
                            now.saturating_duration_since(*used) >= Self::IDLE
                                && peer.registrations.lock().is_ok_and(|ids| ids.is_empty())
                        })
                        .min_by_key(|(_, (_, used))| *used)
                        .map(|(key, _)| key.clone());
                    let Some((peer, _)) = victim.and_then(|victim| state.v1.remove(&victim)) else {
                        fail!("RLDP legacy peer table is full ({} peers)", Self::MAX_CONNECTIONS)
                    };
                    peer.close(&self.transfers);
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                }
                let peer = self.create(None, local, remote)?;
                state.v1.insert(key, (peer.clone(), now));
                return Ok(peer);
            }
            if let Some(peer) = state.refresh(&key, expires) {
                return Ok(peer);
            }
        }
        // Serialize new admission, but existing connections can still refresh
        // and progress while an evicted connection joins actual blocking work.
        let _admission = loop {
            let admission = tokio::select! {
                _ = self.adnl.tasks().cancelled() => return Err(SendCancelled::OwnerClosed.into()),
                guard = self.admission.lock() => guard,
            };
            let retiring = {
                let mut state = self.state.lock().unwrap();
                if let Some(peer) = state.refresh(&key, expires) {
                    return Ok(peer);
                }
                let retiring =
                    state.retiring.get(&key).filter(|done| !done.is_cancelled()).cloned();
                if retiring.is_none() && state.v2.len() >= Self::MAX_CONNECTIONS {
                    let victim =
                        state.victim(local).ok_or_else(|| error!("RLDP connection order drift"))?;
                    let peer = state.remove(&victim).unwrap();
                    peer.close(&self.transfers);
                    self.evicted.fetch_add(1, Ordering::Relaxed);
                }
                retiring
            };
            if let Some(retiring) = retiring {
                // Reopening the same identity cannot race an old generation's
                // real join and ID cleanup, even if other slots are free.
                drop(admission);
                tokio::select! {
                    _ = self.adnl.tasks().cancelled() => return Err(SendCancelled::OwnerClosed.into()),
                    _ = retiring.cancelled() => {},
                }
                continue;
            }
            break admission;
        };
        let permit = tokio::select! {
            _ = self.adnl.tasks().cancelled() => return Err(SendCancelled::OwnerClosed.into()),
            permit = self.capacity.clone().acquire_owned() => permit?,
        };
        let peer = self.create(Some(permit), local, remote)?;
        let expires = deadline.unwrap_or_else(Instant::now) + Self::IDLE;
        {
            let mut state = self.state.lock().unwrap();
            if self.adnl.tasks().is_closed() {
                peer.close(&self.transfers);
                return Err(SendCancelled::OwnerClosed.into());
            }
            state.order.entry(local.clone()).or_default().insert((expires, remote.clone()));
            state.v2.insert(key, Entry { peer: peer.clone(), expires });
        }
        self.wake.notify_one();
        Ok(peer)
    }
    pub(super) fn find_v2(&self, local: &Arc<KeyId>, remote: &Arc<KeyId>) -> Option<Arc<RldpPeer>> {
        self.state
            .lock()
            .unwrap()
            .v2
            .get(&(local.clone(), remote.clone()))
            .filter(|entry| !entry.peer.closed.is_cancelled())
            .map(|entry| entry.peer.clone())
    }
    fn create(
        &self,
        permit: Option<OwnedSemaphorePermit>,
        local: &Arc<KeyId>,
        remote: &Arc<KeyId>,
    ) -> Result<Arc<RldpPeer>> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let transfers = if permit.is_some() {
            // Keep the existing node-wide reclamation domain while isolating keys.
            // Independent idle collectors can retain retired sender state in worker TLS.
            Arc::new(lockfree::map::Map::with_incin(self.transfers.incin()))
        } else {
            self.transfers.clone()
        };
        // Native has separate directional namespaces. V1 retains its shared table.
        let inbound_transfers = if permit.is_some() {
            Arc::new(lockfree::map::Map::with_incin(self.transfers.incin()))
        } else {
            transfers.clone()
        };
        let peer = Arc::new(RldpPeer {
            native: std::sync::OnceLock::new(),
            inbound_active: Default::default(),
            inbound_transfers: inbound_transfers.clone(),
            transfers: transfers.clone(),
            outbound_semaphore: Arc::new(Semaphore::new(RldpNode::MAX_OUTBOUNDS_PER_PEER as usize)),
            transfer_slots: Arc::new(Semaphore::new(256)),
            tx,
            closed: CancellationToken::new(),
            drained: CancellationToken::new(),
            registrations: Arc::new(Mutex::new(HashSet::new())),
            completed: Mutex::new(std::collections::VecDeque::new()),
            stats: StatsV2::new(StatsConfigV2::default(), self.min_timeout_ms)?,
            #[cfg(test)]
            idle: Arc::new(Notify::new()),
            counter: self.counter.clone().into(),
        });
        if permit.is_some() && self.native_enabled() {
            let native = native_connection::NativeConnection::start(
                self.node.get().cloned().ok_or_else(|| error!("RLDP node is not attached"))?,
                self.adnl.clone(),
                AdnlPeers::with_keys(local.clone(), remote.clone()),
                &self.pool,
                peer.closed.clone(),
                peer.drained.clone(),
                permit.unwrap(),
                self.wake.clone(),
            )?;
            assert!(peer.native.set(native).is_ok());
            drop(rx);
            return Ok(peer);
        }
        let weak: Weak<RldpPeer> = Arc::downgrade(&peer);
        let closed = peer.closed.clone();
        let drained = peer.drained.clone();
        let wake = self.wake.clone();
        let registrations = peer.registrations.clone();
        #[cfg(test)]
        let idle = peer.idle.clone();
        let pool = self.pool.clone();
        let min_timeout_ms = self.min_timeout_ms;
        let owner = self.adnl.tasks().clone();
        let lifetime = owner.clone();
        let token = owner.enter()?;
        owner.spawn_admitted("RLDP peer sender", token, async move {
            let _permit = permit;
            let mut tasks = futures::stream::FuturesUnordered::new();
            loop {
                #[cfg(test)]
                idle.notify_one();
                tokio::select! {
                    biased;
                    _ = lifetime.cancelled() => { closed.cancel(); break; },
                    _ = closed.cancelled() => break,
                    job = rx.recv() => match job {
                        Some(job) => {
                            if let Some(peer) = weak.upgrade() {
                                tasks.push(job.run(peer, &transfers, &pool, min_timeout_ms));
                            } else {
                                job.ctx.control.cancel(SendCancelled::PeerEvicted);
                                let _ = job.done.send(Err(SendCancelled::PeerEvicted.into()));
                            }
                        }
                        None => break,
                    },
                    _ = tasks.next(), if !tasks.is_empty() => {},
                }
            }
            rx.close();
            while let Ok(job) = rx.try_recv() {
                job.ctx.control.cancel(SendCancelled::PeerEvicted);
                let _ = job.done.send(Err(SendCancelled::PeerEvicted.into()));
            }
            while tasks.next().await.is_some() {}
            let mut ids = registrations.lock().unwrap();
            for id in ids.drain() {
                if let Some(entry) = transfers.get(&id) {
                    entry.val().release_v2_sender();
                }
                transfers.remove(&id);
                inbound_transfers.remove(&id);
            }
            if let Some(peer) = weak.upgrade() {
                peer.completed.lock().unwrap().clear();
                peer.inbound_active.lock().unwrap().clear();
            }
            drop(ids);
            drained.cancel();
            wake.notify_one();
        });
        Ok(peer)
    }
}
impl Drop for PeerTable {
    fn drop(&mut self) {
        self.close();
        self.wake.notify_one();
    }
}
impl RldpPeer {
    pub(super) fn admit_inbound(
        &self,
        id: TransferId,
        valid_geometry: bool,
        first_part: bool,
        within_default_mtu: bool,
    ) -> Result<bool> {
        let _ids = self.registrations.lock().unwrap();
        if self.closed.is_cancelled() {
            return Err(SendCancelled::PeerEvicted.into());
        }
        // Completed duplicates still receive their completion acknowledgement.
        if self
            .inbound_transfers
            .get(&id)
            .is_some_and(|entry| matches!(entry.val(), RldpTransfer::Done))
        {
            return Ok(true);
        }
        if !valid_geometry {
            return Ok(false);
        }
        // A local query registration has its own receive limit. Otherwise
        // native rejects over-MTU packets before creating transport state.
        if !within_default_mtu && self.inbound_transfers.get(&id).is_none() {
            return Ok(false);
        }
        let mut active = self.inbound_active.lock().unwrap();
        if active.contains(&id) {
            return Ok(true);
        }
        // A response registration alone is not an open native transfer.
        // Only part zero may claim the first active receive slot.
        if !first_part || active.len() >= 256 {
            return Ok(false);
        }
        active.insert(id);
        Ok(true)
    }
    pub(super) fn finish_inbound(
        &self,
        transfers: &lockfree::map::Map<TransferId, RldpTransfer>,
        id: TransferId,
        finished: &CancellationToken,
        now: Instant,
    ) {
        let mut ids = self.registrations.lock().unwrap();
        if finished.is_cancelled() {
            return;
        }
        // Old expiry and registration drops must not touch this ID again,
        // including after the completed-ID cache evicts it and it is reused.
        finished.cancel();
        self.inbound_active.lock().unwrap().remove(&id);
        if self.closed.is_cancelled() {
            return;
        }
        transfers.insert(id, RldpTransfer::Done);
        ids.insert(id);
        let mut completed = self.completed.lock().unwrap();
        completed.push_back((id, now + Duration::from_secs(20)));
        // Native trims only on completion: retain a minimum128 entries, expire
        // older entries after20s, and bound the cache unconditionally at2048.
        while completed.len() > 2048
            || (completed.len() > 128 && completed.front().is_some_and(|(_, at)| *at <= now))
        {
            let (old, _) = completed.pop_front().unwrap();
            if transfers.get(&old).is_some_and(|entry| matches!(entry.val(), RldpTransfer::Done)) {
                transfers.remove(&old);
                // Keep the union registration while the other direction is active.
                if self.transfers.get(&old).is_none() {
                    ids.remove(&old);
                }
            }
        }
    }
    fn close(&self, _transfers: &lockfree::map::Map<TransferId, RldpTransfer>) {
        let _ids = self.registrations.lock().unwrap();
        self.closed.cancel();
    }
    pub(super) fn insert_transfer(
        &self,
        transfers: &lockfree::map::Map<TransferId, RldpTransfer>,
        id: TransferId,
        value: RldpTransfer,
    ) -> Result<()> {
        self.insert_transfer_with(transfers, id, || Ok((value, ())))
    }
    pub(super) fn try_insert_outbound_with<T>(
        &self,
        id: TransferId,
        create: impl FnOnce() -> Result<(RldpTransfer, T)>,
    ) -> Result<Option<T>> {
        let mut ids = self.registrations.lock().unwrap();
        if self.closed.is_cancelled() {
            return Err(SendCancelled::PeerEvicted.into());
        }
        // Native send() ignores an already active outbound ID before creating
        // its replacement's encoder or timeout registration.
        if self.transfers.get(&id).is_some_and(|entry| entry.val().sender_state().is_some()) {
            return Ok(None);
        }
        let (value, result) = create()?;
        self.transfers.insert(id, value);
        ids.insert(id);
        Ok(Some(result))
    }
    pub(super) fn insert_transfer_with<T>(
        &self,
        transfers: &lockfree::map::Map<TransferId, RldpTransfer>,
        id: TransferId,
        create: impl FnOnce() -> Result<(RldpTransfer, T)>,
    ) -> Result<T> {
        let mut ids = self.registrations.lock().unwrap();
        if self.closed.is_cancelled() {
            return Err(SendCancelled::PeerEvicted.into());
        }
        let (value, result) = create()?;
        if matches!(value, RldpTransfer::Done) {
            if let Some(entry) = transfers.get(&id) {
                entry.val().release_v2_sender();
            }
        }
        transfers.insert(id, value);
        ids.insert(id);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn connection_victim_policy_matches_pinned_native() {
        let context = include_str!("../../../ci/conformance/rldp2_connection_policy_context.tsv");
        let expected = include_str!("../../../ci/conformance/rldp2_connection_policy_effects.tsv");
        let meta: serde_json::Value = serde_json::from_str(include_str!(
            "../../../ci/conformance/rldp2_connection_policy_metadata.json"
        ))
        .unwrap();
        assert_eq!(
            meta["reference_commit"],
            include_str!("../../../ci/conformance/REFERENCE").trim()
        );
        for (key, bytes) in [
            ("cases_sha256", context.as_bytes()),
            ("effects_sha256", expected.as_bytes()),
            (
                "probe_source_sha256",
                include_bytes!("../../../ci/conformance/rldp2_connection_policy_reference.cpp")
                    .as_slice(),
            ),
            (
                "runner_source_sha256",
                include_bytes!("../../../ci/conformance/rldp2_runtime_reference.py").as_slice(),
            ),
        ] {
            assert_eq!(meta[key], hex::encode(rtos_block::sha256_digest(bytes)), "{key}");
        }
        let identity = |value: u32| {
            let mut bytes = [0; 32];
            bytes[28..].copy_from_slice(&value.to_be_bytes());
            KeyId::from_data(bytes)
        };
        let now = Instant::now();
        let mut actual = String::new();
        for line in context.lines() {
            let v: Vec<u32> = line.split_whitespace().map(|v| v.parse().unwrap()).collect();
            assert_eq!(v.len(), 7);
            assert_eq!(v[1] + v[2], 4096);
            let mut state = State::default();
            for (local, count, expiry) in [(1, v[1], v[3]), (2, v[2], v[4])] {
                for peer in 0..count {
                    state
                        .order
                        .entry(identity(local))
                        .or_default()
                        .insert((now + Duration::from_secs(expiry as u64), identity(peer)));
                }
            }
            if v[6] != 0 {
                let order = state.order.get_mut(&identity(1)).unwrap();
                assert!(order.remove(&(now + Duration::from_secs(v[3] as u64), identity(0))));
                order.insert((now + Duration::from_secs(30), identity(0)));
            }
            let (local, remote) = state.victim(&identity(v[5])).unwrap();
            let local = u32::from_be_bytes(local.data()[28..].try_into().unwrap());
            let remote = u32::from_be_bytes(remote.data()[28..].try_into().unwrap());
            actual.push_str(&format!("{} {local} {remote}\n", v[0]));
        }
        assert_eq!(actual, expected);
    }
}
