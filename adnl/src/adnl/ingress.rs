// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//! Bounds on what peers can make an ADNL node hold on its receive path.
//!
//! A datagram is admitted to the receive queue only while the queue holds
//! fewer than `max_queued_packets` packets and `max_queued_bytes` bytes.
//! A datagram to a local identity (not to a channel) must also pass that
//! identity's pre-authentication gate, as in the reference node: its source
//! (an IPv4 address or an IPv6 /64) needs a token from its own rate limiter,
//! then from the node's and the identity's decryption budgets. The gate's
//! ticket travels with the packet and returns the budgets once the packet is
//! handled, so packets waiting for decryption are bounded by the budgets'
//! concurrency, not by time. A source may introduce at most
//! `unique_peers_per_source` peer identities a window, and packets may create
//! at most `max_inbound_peers` peers for each local identity. Of those that
//! are idle, a node regularly removes all but `max_idle_inbound_peers`.
//!
//! Message parts are charged to the part budgets of their source. One
//! source holds at most `part_source_transfers` transfers and
//! `part_source_bytes` declared bytes, an eighth of the global part budgets,
//! so one source cannot keep every other source's parts out.
use crate::preauth::{monotonic_now, preauth_source, DecryptBudget, PreauthGate, Ticket};
use rtos_block::KeyId;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard,
    },
};

/// Receive-path limits of one ADNL node. The defaults follow the reference
/// node where it has a limit; see each field.
#[derive(Clone, Debug)]
pub struct IngressLimits {
    /// Packets the receive queue holds, waiting or being handled. A
    /// datagram that finds the queue full is dropped before it is queued.
    pub max_queued_packets: usize,
    /// Bytes of the packets the receive queue holds.
    pub max_queued_bytes: usize,
    /// Whether datagrams to local identities pass the pre-authentication
    /// gate. Off only for measurements of the unbounded path.
    pub preauth: bool,
    /// Peers that received packets may create for one local identity (the
    /// reference peer-pair ceiling). Peers added by the node itself are not
    /// counted.
    pub max_inbound_peers: usize,
    /// Idle peers of that kind a local identity keeps (the reference limit).
    /// The rest is removed regularly, those idle for the longest time first.
    pub max_idle_inbound_peers: usize,
    /// Seconds without use after which a packet-created peer is idle (the
    /// reference idle mark).
    pub inbound_peer_idle_sec: u32,
    /// Distinct peer identities one source may introduce to a local
    /// identity in a window (the reference per-IP limit).
    pub unique_peers_per_source: usize,
    /// Length of that window in seconds.
    pub unique_peers_window_sec: f64,
    /// Part transfers one source may hold open at once.
    pub part_source_transfers: u64,
    /// Bytes the open part transfers of one source may declare together.
    pub part_source_bytes: usize,
}

/// The reference node divides a shared budget so that one source holds at
/// most an eighth of it.
pub const SOURCE_SHARE_DIVISOR: usize = 8;

impl Default for IngressLimits {
    fn default() -> Self {
        Self {
            max_queued_packets: 65536,
            max_queued_bytes: 256 << 20,
            preauth: true,
            max_inbound_peers: 1 << 16,
            max_idle_inbound_peers: 2048,
            inbound_peer_idle_sec: 130,
            unique_peers_per_source: 60,
            unique_peers_window_sec: 60.0,
            part_source_transfers: super::node::MAX_PART_TRANSFERS / SOURCE_SHARE_DIVISOR as u64,
            part_source_bytes: super::node::MAX_PART_TRANSFER_BYTES / SOURCE_SHARE_DIVISOR,
        }
    }
}

impl IngressLimits {
    /// No bound at all: the receive path as it was before these limits.
    /// For measurements and red controls only.
    pub fn unbounded() -> Self {
        Self {
            max_queued_packets: usize::MAX,
            max_queued_bytes: usize::MAX,
            preauth: false,
            max_inbound_peers: usize::MAX,
            max_idle_inbound_peers: usize::MAX,
            inbound_peer_idle_sec: u32::MAX,
            unique_peers_per_source: usize::MAX,
            unique_peers_window_sec: 60.0,
            part_source_transfers: u64::MAX,
            part_source_bytes: usize::MAX,
        }
    }
}

/// A snapshot of the receive-path state the limits bound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngressStats {
    pub queued_packets: usize,
    pub queued_bytes: usize,
    pub preauth_sources: usize,
    pub decrypt_in_flight: usize,
    pub inbound_peers: usize,
    pub part_transfers: u64,
    pub part_bytes: usize,
    pub part_sources: usize,
    pub refused_queue: u64,
    pub refused_preauth: u64,
    pub refused_unique_peers: u64,
    pub refused_inbound_peers: u64,
    pub refused_part_source: u64,
}

/// Per-source state behind the gate: the peer identities the source
/// introduced in the current window.
#[derive(Default)]
pub(crate) struct InboundSourceState {
    peers: BTreeSet<[u8; 32]>,
    window_start: f64,
}

struct LocalAdmission {
    gate: PreauthGate<InboundSourceState>,
    budget: Arc<DecryptBudget>,
    /// Addresses of peers the node added itself, and their own gate.
    trusted: Mutex<HashSet<SocketAddr>>,
    trusted_gate: PreauthGate<InboundSourceState>,
    trusted_budget: Arc<DecryptBudget>,
}

/// Addresses one local identity trusts at most. Past it, a newly added
/// peer's address passes the ordinary gate.
pub const MAX_TRUSTED_ADDRESSES: usize = 1 << 16;

/// What an admitted datagram holds until it is handled: its share of the
/// queue and, for a datagram to a local identity, its gate ticket.
pub(crate) struct Admitted {
    _queue: QueueCharge,
    ticket: Option<Ticket<InboundSourceState>>,
    source: Option<SocketAddr>,
}

impl Admitted {
    pub(crate) fn source(&self) -> Option<SocketAddr> {
        self.source
    }
}

struct QueueCharge {
    bytes: usize,
    admission: Arc<RecvAdmission>,
}

impl Drop for QueueCharge {
    fn drop(&mut self) {
        release(&self.admission.queued_packets, 1);
        release(&self.admission.queued_bytes, self.bytes);
    }
}

/// Receive-path admission of one ADNL node.
pub(crate) struct RecvAdmission {
    limits: IngressLimits,
    process: Arc<DecryptBudget>,
    locals: Mutex<HashMap<Arc<KeyId>, Arc<LocalAdmission>>>,
    queued_packets: AtomicUsize,
    queued_bytes: AtomicUsize,
    pub(crate) refused_queue: AtomicU64,
    pub(crate) refused_preauth: AtomicU64,
    pub(crate) refused_unique_peers: AtomicU64,
    pub(crate) refused_inbound_peers: AtomicU64,
    pub(crate) refused_part_source: AtomicU64,
    parts: Arc<PartLedger>,
}

impl RecvAdmission {
    pub(crate) fn new(limits: IngressLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            // One reference process is one node: the node's identities share
            // one process budget, and nodes in one test process do not.
            process: DecryptBudget::process_pool(),
            locals: Mutex::new(HashMap::new()),
            queued_packets: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            refused_queue: AtomicU64::new(0),
            refused_preauth: AtomicU64::new(0),
            refused_unique_peers: AtomicU64::new(0),
            refused_inbound_peers: AtomicU64::new(0),
            refused_part_source: AtomicU64::new(0),
            parts: Arc::new(PartLedger::default()),
        })
    }

    pub(crate) fn limits(&self) -> &IngressLimits {
        &self.limits
    }

    pub(crate) fn parts(&self) -> &Arc<PartLedger> {
        &self.parts
    }

    /// Admit a datagram of `len` bytes to the receive queue. `local` is the
    /// local identity it is addressed to, `None` for a channel datagram;
    /// `source` is its sender, `None` for one this node sent itself.
    pub(crate) fn admit(
        self: &Arc<Self>,
        len: usize,
        local: Option<&Arc<KeyId>>,
        source: Option<SocketAddr>,
    ) -> Result<Admitted, &'static str> {
        if !reserve(&self.queued_packets, 1, self.limits.max_queued_packets) {
            self.refused_queue.fetch_add(1, Ordering::Relaxed);
            return Err("receive queue packet limit");
        }
        if !reserve(&self.queued_bytes, len, self.limits.max_queued_bytes) {
            release(&self.queued_packets, 1);
            self.refused_queue.fetch_add(1, Ordering::Relaxed);
            return Err("receive queue byte limit");
        }
        let queue = QueueCharge { bytes: len, admission: self.clone() };
        let ticket = match (local, source) {
            (Some(local), Some(source)) if self.limits.preauth => {
                let local = self.local(local);
                let trusted = lock(&local.trusted).contains(&source);
                let admitted = if trusted {
                    local.trusted_gate.admit(
                        source,
                        self.process.clone(),
                        local.trusted_budget.clone(),
                    )
                } else {
                    local.gate.admit(source, self.process.clone(), local.budget.clone())
                };
                match admitted {
                    Ok(ticket) => Some(ticket),
                    Err(error) => {
                        self.refused_preauth.fetch_add(1, Ordering::Relaxed);
                        return Err(error.code());
                    }
                }
            }
            _ => None,
        };
        Ok(Admitted { _queue: queue, ticket, source })
    }

    /// Whether the packet's source may introduce `peer`. A packet without a
    /// gate ticket (a channel packet or one this node sent) always may.
    pub(crate) fn admit_peer(&self, admitted: &Admitted, peer: &[u8; 32]) -> bool {
        let Some(ticket) = &admitted.ticket else { return true };
        let limit = self.limits.unique_peers_per_source;
        let window = self.limits.unique_peers_window_sec;
        let now = monotonic_now();
        let admitted = ticket
            .with_source(|source| {
                let state = &mut source.extra;
                if now - state.window_start >= window || now < state.window_start {
                    state.peers.clear();
                    state.window_start = now;
                }
                if state.peers.contains(peer) {
                    return true;
                }
                if state.peers.len() >= limit {
                    return false;
                }
                state.peers.insert(*peer);
                true
            })
            .unwrap_or(false);
        if !admitted {
            self.refused_unique_peers.fetch_add(1, Ordering::Relaxed);
        }
        admitted
    }

    /// Trust `address`, the address of a peer the node added itself for
    /// `local`: its datagrams pass a gate sized for the multi-part messages
    /// nodes of this implementation send before a channel is ready. Such
    /// datagrams still take tokens of the node's decryption pool and of the
    /// identity's trusted pool, so a forged trusted address costs at most
    /// those pools.
    pub(crate) fn trust(&self, local: &Arc<KeyId>, address: SocketAddr) {
        let local = self.local(local);
        let mut trusted = lock(&local.trusted);
        if trusted.len() < MAX_TRUSTED_ADDRESSES {
            trusted.insert(address);
        }
    }

    fn local(&self, key: &Arc<KeyId>) -> Arc<LocalAdmission> {
        lock(&self.locals)
            .entry(key.clone())
            .or_insert_with(|| {
                Arc::new(LocalAdmission {
                    gate: PreauthGate::for_local_id(),
                    budget: DecryptBudget::local_default(),
                    trusted: Mutex::new(HashSet::new()),
                    trusted_gate: PreauthGate::for_trusted_sources(),
                    trusted_budget: DecryptBudget::trusted_default(),
                })
            })
            .clone()
    }

    pub(crate) fn stats(&self) -> IngressStats {
        let (preauth_sources, local_in_flight) =
            lock(&self.locals).values().fold((0, 0), |(sources, flight), local| {
                (sources + local.gate.len(), flight + local.budget.in_flight())
            });
        let (part_sources, _, _) = self.parts.totals();
        IngressStats {
            queued_packets: self.queued_packets.load(Ordering::Relaxed),
            queued_bytes: self.queued_bytes.load(Ordering::Relaxed),
            preauth_sources,
            decrypt_in_flight: local_in_flight.max(self.process.in_flight()),
            refused_queue: self.refused_queue.load(Ordering::Relaxed),
            refused_preauth: self.refused_preauth.load(Ordering::Relaxed),
            refused_unique_peers: self.refused_unique_peers.load(Ordering::Relaxed),
            refused_inbound_peers: self.refused_inbound_peers.load(Ordering::Relaxed),
            refused_part_source: self.refused_part_source.load(Ordering::Relaxed),
            part_sources,
            ..IngressStats::default()
        }
    }
}

/// The source a part transfer is charged to: the sender's address (an IPv4
/// address or an IPv6 /64) when the packet came from the network, otherwise
/// the sending peer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum PartSource {
    Address(IpAddr),
    Peer([u8; 32]),
}

impl PartSource {
    pub(crate) fn new(address: Option<SocketAddr>, peer: &Arc<KeyId>) -> Self {
        match address {
            Some(address) => Self::Address(preauth_source(address).ip()),
            None => Self::Peer(*peer.data()),
        }
    }
}

/// Open part transfers and their declared bytes, per source.
#[derive(Default)]
pub(crate) struct PartLedger {
    sources: Mutex<HashMap<PartSource, (u64, usize)>>,
}

impl PartLedger {
    /// Charge a new transfer declaring `bytes` to `source`, unless the source
    /// already holds `max_transfers` transfers or would pass `max_bytes`.
    pub(crate) fn try_charge(
        self: &Arc<Self>,
        source: PartSource,
        bytes: usize,
        max_transfers: u64,
        max_bytes: usize,
    ) -> Option<PartCharge> {
        let mut sources = lock(&self.sources);
        let (transfers, held) = sources.get(&source).copied().unwrap_or((0, 0));
        let transfers = transfers.checked_add(1).filter(|count| *count <= max_transfers)?;
        let held = held.checked_add(bytes).filter(|total| *total <= max_bytes)?;
        sources.insert(source.clone(), (transfers, held));
        Some(PartCharge { source, bytes, ledger: self.clone() })
    }

    /// Sources holding transfers, their transfers and their bytes.
    pub(crate) fn totals(&self) -> (usize, u64, usize) {
        let sources = lock(&self.sources);
        let (transfers, bytes) = sources.values().fold((0u64, 0usize), |(t, b), (st, sb)| {
            (t.saturating_add(*st), b.saturating_add(*sb))
        });
        (sources.len(), transfers, bytes)
    }

    #[cfg(test)]
    pub(crate) fn usage(&self, source: &PartSource) -> (u64, usize) {
        lock(&self.sources).get(source).copied().unwrap_or((0, 0))
    }
}

/// One transfer's share of its source's part budget, returned on drop.
pub(crate) struct PartCharge {
    source: PartSource,
    bytes: usize,
    ledger: Arc<PartLedger>,
}

impl Drop for PartCharge {
    fn drop(&mut self) {
        let mut sources = lock(&self.ledger.sources);
        let empty = match sources.get_mut(&self.source) {
            Some((transfers, bytes)) => {
                *transfers = transfers.saturating_sub(1);
                *bytes = bytes.saturating_sub(self.bytes);
                *transfers == 0
            }
            None => false,
        };
        if empty {
            sources.remove(&self.source);
        }
    }
}

/// Add `amount` to `counter` unless the sum would pass `limit`.
fn reserve(counter: &AtomicUsize, amount: usize, limit: usize) -> bool {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
            held.checked_add(amount).filter(|total| *total <= limit)
        })
        .is_ok()
}

fn release(counter: &AtomicUsize, amount: usize) {
    // Only a holder releases what it reserved; never wrap on a mismatch.
    let _ = counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |held| Some(held.saturating_sub(amount)));
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Arc<KeyId> {
        KeyId::from_data([byte; 32])
    }

    #[test]
    fn queue_admission_is_bounded_and_returns_on_drop() {
        let limits =
            IngressLimits { max_queued_packets: 3, max_queued_bytes: 250, ..Default::default() };
        let admission = RecvAdmission::new(limits);
        let a = admission.admit(100, None, None).expect("first");
        let b = admission.admit(100, None, None).expect("second");
        assert!(admission.admit(100, None, None).is_err(), "byte limit");
        let c = admission.admit(50, None, None).expect("fits the bytes");
        assert!(admission.admit(1, None, None).is_err(), "packet limit");
        assert_eq!(admission.stats().queued_packets, 3);
        drop((a, b, c));
        assert_eq!(admission.stats().queued_packets, 0);
        assert_eq!(admission.stats().queued_bytes, 0);
        assert!(admission.admit(250, None, None).is_ok());
        assert_eq!(admission.stats().refused_queue, 2);
    }

    #[test]
    fn local_datagrams_pass_the_gate_and_channel_datagrams_do_not() {
        let admission = RecvAdmission::new(IngressLimits::default());
        let local = key(1);
        let source: SocketAddr = "192.0.2.1:3000".parse().expect("address");
        let mut tickets = Vec::new();
        // The identity's decryption budget allows 64 packets at once.
        while let Ok(admitted) = admission.admit(10, Some(&local), Some(source)) {
            tickets.push(admitted);
        }
        assert_eq!(tickets.len(), 64);
        assert_eq!(admission.stats().refused_preauth, 1);
        // Channel and self-sent datagrams are not gated.
        assert!(admission.admit(10, None, Some(source)).is_ok());
        assert!(admission.admit(10, Some(&local), None).is_ok());
        tickets.clear();
        assert_eq!(admission.stats().decrypt_in_flight, 0);
        assert!(admission.admit(10, Some(&local), Some(source)).is_ok());
    }

    #[test]
    fn a_trusted_address_passes_a_wider_gate_that_is_still_bounded() {
        let admission = RecvAdmission::new(IngressLimits::default());
        let local = key(1);
        let peer: SocketAddr = "192.0.2.1:3000".parse().expect("address");
        let same_host: SocketAddr = "192.0.2.1:3001".parse().expect("address");
        admission.trust(&local, peer);
        // Handled one at a time, a trusted address sends its whole burst.
        let mut admitted = 0;
        while let Ok(ticket) = admission.admit(10, Some(&local), Some(peer)) {
            drop(ticket);
            admitted += 1;
            assert!(admitted <= 2048, "the trusted gate is bounded");
        }
        assert!(admitted >= crate::preauth::TRUSTED_SOURCE_BURST as usize);
        // Another port on the same host is not trusted: the reference gate.
        let mut untrusted = 0;
        while let Ok(ticket) = admission.admit(10, Some(&local), Some(same_host)) {
            drop(ticket);
            untrusted += 1;
            assert!(untrusted <= 2048);
        }
        assert!(untrusted < 100, "{untrusted}");
        // Held at once, trusted datagrams are bounded by the trusted pool.
        let other = key(2);
        admission.trust(&other, peer);
        let held: Vec<_> =
            std::iter::from_fn(|| admission.admit(10, Some(&other), Some(peer)).ok())
                .take(4096)
                .collect();
        assert!(held.len() <= 512, "{}", held.len());
    }

    #[test]
    fn a_source_introduces_a_bounded_number_of_peers_a_window() {
        let limits = IngressLimits { unique_peers_per_source: 2, ..Default::default() };
        let admission = RecvAdmission::new(limits);
        let local = key(1);
        let source: SocketAddr = "192.0.2.1:3000".parse().expect("address");
        let admitted = admission.admit(10, Some(&local), Some(source)).expect("admitted");
        assert!(admission.admit_peer(&admitted, &[1; 32]));
        assert!(admission.admit_peer(&admitted, &[2; 32]));
        assert!(admission.admit_peer(&admitted, &[1; 32]), "a known peer stays admitted");
        assert!(!admission.admit_peer(&admitted, &[3; 32]));
        let other: SocketAddr = "192.0.2.2:3000".parse().expect("address");
        let admitted = admission.admit(10, Some(&local), Some(other)).expect("admitted");
        assert!(admission.admit_peer(&admitted, &[3; 32]), "another source has its own window");
        assert_eq!(admission.stats().refused_unique_peers, 1);
    }

    #[test]
    fn part_shares_are_bounded_per_source_and_returned() {
        let ledger = Arc::new(PartLedger::default());
        let a = PartSource::Address("192.0.2.1".parse().expect("ip"));
        let b = PartSource::Address("192.0.2.2".parse().expect("ip"));
        let first = ledger.try_charge(a.clone(), 10, 2, 15).expect("first");
        assert!(ledger.try_charge(a.clone(), 6, 2, 15).is_none(), "bytes");
        let second = ledger.try_charge(a.clone(), 5, 2, 15).expect("second");
        assert!(ledger.try_charge(a.clone(), 0, 2, 15).is_none(), "transfers");
        assert!(ledger.try_charge(b.clone(), 15, 2, 15).is_some(), "another source");
        assert!(ledger.try_charge(a.clone(), usize::MAX, u64::MAX, usize::MAX).is_none());
        assert_eq!(ledger.usage(&a), (2, 15));
        drop((first, second));
        assert_eq!(ledger.usage(&a), (0, 0));
        assert_eq!(ledger.totals().0, 0);
    }
}
