// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
//! Floods of a live ADNL node over loopback UDP, each run against the
//! node's receive-path limits and against the same node with every limit
//! off (the receive path as it was before them).
//!
//! Attackers are raw UDP sockets on their own loopback addresses that send
//! well-formed, signed and encrypted ADNL packets: first parts of transfers
//! that are never finished, packets from fresh peer identities, and datagrams
//! that decrypt to nothing. An honest node on another address sends a real
//! multi-part message during and after each flood. Every run prints
//! `EVIDENCE` lines: what the node holds, what it refused, its resident
//! memory and the CPU the process spent.

use adnl::{
    common::{AdnlHandshake, AdnlPeers, Subscriber, TaggedByteSlice},
    node::{AdnlNode, AdnlNodeConfig, IngressLimits, IngressStats, IpAddress},
};
use rtos_api::{
    serialize_boxed,
    ton::{
        adnl::{
            address::address::Udp,
            addresslist::AddressList,
            message::message::{CreateChannel, Part},
            packetcontents::PacketContents,
            Address, Message,
        },
        PublicKey,
    },
    IntoBoxed,
};
use rtos_block::{Ed25519KeyOption, KeyOption, Result, UInt256, ZeroizingBytes};
use std::{
    convert::TryInto,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const KEY_TAG: usize = 0;

/// The floods run one at a time: each measures the process's memory and CPU,
/// and a concurrent flood would also shift the others' timing.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const HONEST_MESSAGE: usize = 64 << 10;
const DECLARED: i32 = 1 << 20;
const FILLER: i32 = (HONEST_MESSAGE / 2) as i32;

struct Counter {
    delivered: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Subscriber for Counter {
    async fn try_consume_custom(&self, data: &[u8], _peers: &AdnlPeers) -> Result<bool> {
        if data.len() == HONEST_MESSAGE {
            self.delivered.fetch_add(1, Ordering::SeqCst);
        }
        Ok(true)
    }
}

fn now() -> i32 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i32).unwrap_or(0)
}

fn private_key(seed: u8) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[0] = seed;
    key[31] = 0x5a;
    key
}

async fn node(
    ip: &str,
    seed: u8,
    limits: IngressLimits,
    delivered: &Arc<AtomicUsize>,
) -> Arc<AdnlNode> {
    let (_, mut config) =
        AdnlNodeConfig::from_ip_address_and_private_keys(ip, vec![(private_key(seed), KEY_TAG)])
            .unwrap();
    config.set_ingress_limits(limits);
    let node = AdnlNode::with_config(config).await.unwrap();
    let subscribers: Vec<Arc<dyn Subscriber>> =
        vec![Arc::new(Counter { delivered: delivered.clone() })];
    node.start_over_udp(subscribers).await.unwrap();
    node
}

/// Resident set size of this process in KiB.
fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmRSS:"))
                .and_then(|line| line.split_whitespace().nth(1).and_then(|kib| kib.parse().ok()))
        })
        .unwrap_or(0)
}

/// CPU time this process has spent, user plus system, in clock ticks.
fn cpu_ticks() -> u64 {
    std::fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| {
            let fields: Vec<&str> = stat.rsplit(')').next()?.split_whitespace().collect();
            let user: u64 = fields.get(11)?.parse().ok()?;
            let system: u64 = fields.get(12)?.parse().ok()?;
            Some(user + system)
        })
        .unwrap_or(0)
}

fn evidence(run: &str, name: &str, value: impl std::fmt::Display) {
    println!("EVIDENCE {run} {name}={value}");
}

fn report(run: &str, stats: &IngressStats) {
    evidence(run, "part_transfers", stats.part_transfers);
    evidence(run, "part_bytes", stats.part_bytes);
    evidence(run, "part_sources", stats.part_sources);
    evidence(run, "inbound_peers", stats.inbound_peers);
    evidence(run, "queued_packets", stats.queued_packets);
    evidence(run, "refused_queue", stats.refused_queue);
    evidence(run, "refused_preauth", stats.refused_preauth);
    evidence(run, "refused_unique_peers", stats.refused_unique_peers);
    evidence(run, "refused_inbound_peers", stats.refused_inbound_peers);
    evidence(run, "refused_part_source", stats.refused_part_source);
}

/// A raw ADNL sender on its own loopback address.
struct Attacker {
    socket: UdpSocket,
    key: Arc<dyn KeyOption>,
    seqno: i64,
}

impl Attacker {
    fn new(ip: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind(SocketAddr::new(ip.into(), 0)).unwrap();
        Self { socket, key: Self::fresh_key(), seqno: 0 }
    }

    fn fresh_key() -> Arc<dyn KeyOption> {
        Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap()
    }

    fn address(&self) -> AddressList {
        let local = self.socket.local_addr().unwrap();
        let ip = match local.ip() {
            std::net::IpAddr::V4(ip) => u32::from(ip) as i32,
            std::net::IpAddr::V6(_) => 0,
        };
        let date = now();
        AddressList {
            addrs: vec![Address::Adnl_Address_Udp(Udp { ip, port: local.port() as i32 })].into(),
            version: date,
            reinit_date: date,
            priority: 0,
            expire_at: date + 600,
        }
    }

    /// Send one signed packet carrying `message` to `target`.
    fn send(&mut self, target: &Arc<dyn KeyOption>, to: SocketAddr, message: Message) {
        self.seqno += 1;
        let date = now();
        let from: PublicKey = (&self.key).try_into().unwrap();
        let mut packet = PacketContents {
            rand1: vec![1; 7].into(),
            from: Some(from),
            message: Some(message),
            address: Some(self.address()),
            seqno: Some(self.seqno),
            confirm_seqno: Some(0),
            reinit_date: Some(date),
            dst_reinit_date: Some(0),
            rand2: vec![2; 15].into(),
            ..Default::default()
        };
        let signature = self.key.sign(&serialize_boxed(&packet.clone().into_boxed()).unwrap());
        packet.signature = Some(signature.unwrap().into());
        let mut data = serialize_boxed(&packet.into_boxed()).unwrap();
        let ephemeral: Arc<dyn KeyOption> = Self::fresh_key();
        AdnlHandshake::build_packet(&mut data, &ephemeral, target, None).unwrap();
        let _ = self.socket.send_to(&data, to);
    }

    /// Open a transfer that declares `total` bytes and send only its first part.
    fn open_transfer(&mut self, target: &Arc<dyn KeyOption>, to: SocketAddr, n: u64, total: i32) {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&n.to_le_bytes());
        hash[8..16].copy_from_slice(&self.seqno.to_le_bytes());
        hash[16..24].copy_from_slice(&self.key.id().data()[..8]);
        let part = Part {
            hash: UInt256::with_array(hash),
            total_size: total,
            offset: 0,
            data: vec![0x33; 512].into(),
        };
        self.send(target, to, part.into_boxed());
    }

    /// Datagrams addressed to the target that decrypt to garbage.
    fn junk(&self, target: &Arc<dyn KeyOption>, to: SocketAddr, count: usize) {
        for n in 0..count {
            let mut data = target.id().data().to_vec();
            data.extend((0..256).map(|i| (i as u8) ^ (n as u8)));
            let _ = self.socket.send_to(&data, to);
        }
    }
}

struct Rig {
    receiver: Arc<AdnlNode>,
    receiver_key: Arc<dyn KeyOption>,
    receiver_addr: SocketAddr,
    honest: Arc<AdnlNode>,
    peers: AdnlPeers,
    delivered: Arc<AtomicUsize>,
}

impl Rig {
    async fn new(port: u16, limits: IngressLimits) -> Self {
        let delivered = Arc::new(AtomicUsize::new(0));
        let receiver_ip = format!("127.0.0.1:{port}");
        let honest_ip = format!("127.0.0.100:{}", port + 1);
        let receiver = node(&receiver_ip, 1, limits, &delivered).await;
        let honest =
            node(&honest_ip, 2, IngressLimits::default(), &Arc::new(AtomicUsize::new(0))).await;
        let receiver_key = receiver.key_by_tag(KEY_TAG).unwrap();
        let honest_key = honest.key_by_tag(KEY_TAG).unwrap();
        let receiver_peer = honest
            .add_peer(
                honest_key.id(),
                &IpAddress::from_versioned_string(&receiver_ip, None).unwrap(),
                None,
                &receiver_key,
            )
            .unwrap()
            .unwrap();
        receiver
            .add_peer(
                receiver_key.id(),
                &IpAddress::from_versioned_string(&honest_ip, None).unwrap(),
                None,
                &honest_key,
            )
            .unwrap();
        let peers = AdnlPeers::with_keys(honest_key.id().clone(), receiver_peer);
        let receiver_addr: SocketAddr = receiver_ip.parse().unwrap();
        Self { receiver, receiver_key, receiver_addr, honest, peers, delivered }
    }

    /// Send one honest multi-part message and wait up to 3 s for it.
    async fn honest_delivery(&self) -> bool {
        let before = self.delivered.load(Ordering::SeqCst);
        let data = vec![0x42u8; HONEST_MESSAGE];
        let slice = TaggedByteSlice {
            object: &data,
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        let send = self.honest.send_custom(&slice, &self.peers);
        if tokio::time::timeout(Duration::from_secs(3), send).await.is_err() {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if self.delivered.load(Ordering::SeqCst) > before {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// The same after a reset, when messages on the old channel may still get lost.
    async fn honest_delivery_in_the_end(&self) -> bool {
        for _ in 0..5 {
            if self.honest_delivery().await {
                return true;
            }
        }
        false
    }

    async fn settle(&self) -> IngressStats {
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.receiver.ingress_stats()
    }

    async fn stop(self) {
        let stopped = tokio::time::timeout(Duration::from_secs(30), async {
            self.honest.stop().await;
            self.receiver.stop().await;
        })
        .await;
        assert!(stopped.is_ok(), "the nodes stop");
    }
}

/// Packets of one peer are handled concurrently; a burst far ahead of the
/// handlers would fall outside the peer's sequence-number window. Two
/// milliseconds a packet also stays within an identity's decryption rate.
async fn pace() {
    tokio::time::sleep(Duration::from_millis(2)).await;
}

fn attacker_ip(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(127, 0, 0, 10 + n)
}

/// One source opens as many 1 MiB transfers as it can. Without limits it
/// takes the whole 128 MiB part budget and the honest node's message is
/// refused; with them it holds its eighth and the honest message arrives.
async fn one_source_part_flood(
    run: &str,
    port: u16,
    limits: IngressLimits,
) -> (IngressStats, bool) {
    let rig = Rig::new(port, limits).await;
    assert!(rig.honest_delivery().await, "{run}: honest message before the flood");
    let (rss, cpu) = (rss_kib(), cpu_ticks());
    let mut attacker = Attacker::new(attacker_ip(0));
    for n in 0..200 {
        attacker.open_transfer(&rig.receiver_key, rig.receiver_addr, n, DECLARED);
        pace().await;
    }
    // Transfers smaller than the honest message fill what is left.
    for n in 200..300 {
        attacker.open_transfer(&rig.receiver_key, rig.receiver_addr, n, FILLER);
        pace().await;
    }
    let stats = rig.settle().await;
    let served = rig.honest_delivery().await;
    report(run, &stats);
    evidence(run, "honest_served_during_flood", served);
    evidence(run, "rss_growth_kib", rss_kib().saturating_sub(rss));
    evidence(run, "cpu_ticks", cpu_ticks().saturating_sub(cpu));
    rig.stop().await;
    (stats, served)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_source_cannot_take_the_part_budget() {
    let _serial = SERIAL.lock().await;
    let (open, open_served) =
        one_source_part_flood("unbounded_one_source", 47100, IngressLimits::unbounded()).await;
    // Red control: with no per-source share one source fills the whole
    // global part budget, and the honest source is shut out.
    let total = adnl::node::MAX_PART_TRANSFER_BYTES;
    assert!(open.part_bytes > total - HONEST_MESSAGE && open.part_bytes <= total);
    assert!(!open_served, "without limits the honest message is refused");

    let (bounded, served) =
        one_source_part_flood("bounded_one_source", 47110, IngressLimits::default()).await;
    let share = adnl::node::MAX_PART_TRANSFER_BYTES / adnl::ingress::SOURCE_SHARE_DIVISOR;
    assert!(
        bounded.part_bytes > share - HONEST_MESSAGE && bounded.part_bytes <= share,
        "one source holds its eighth"
    );
    assert_eq!(bounded.part_sources, 1);
    assert!(bounded.refused_part_source > 0);
    assert!(served, "the honest source is served during the flood");
}

/// Sixteen sources together fill the global part budget. New transfers are
/// refused until the open ones expire; then the honest node is served again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_sources_exhaust_the_part_budget_then_it_recovers() {
    let _serial = SERIAL.lock().await;
    let run = "bounded_many_sources";
    let rig = Rig::new(47120, IngressLimits::default()).await;
    assert!(rig.honest_delivery().await);
    let (rss, cpu) = (rss_kib(), cpu_ticks());
    let mut attackers: Vec<Attacker> = (0..16).map(|n| Attacker::new(attacker_ip(n))).collect();
    for n in 0..20 {
        for attacker in attackers.iter_mut() {
            attacker.open_transfer(&rig.receiver_key, rig.receiver_addr, n, DECLARED);
            pace().await;
        }
    }
    for n in 20..30 {
        for attacker in attackers.iter_mut() {
            attacker.open_transfer(&rig.receiver_key, rig.receiver_addr, n, FILLER);
            pace().await;
        }
    }
    let stats = rig.settle().await;
    report(run, &stats);
    evidence(run, "rss_growth_kib", rss_kib().saturating_sub(rss));
    evidence(run, "cpu_ticks", cpu_ticks().saturating_sub(cpu));
    let exhausted_served = rig.honest_delivery().await;
    evidence(run, "honest_served_while_exhausted", exhausted_served);
    // Recovery: the open transfers expire five seconds after their last part.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let after = rig.receiver.ingress_stats();
    evidence(run, "part_bytes_after_expiry", after.part_bytes);
    let recovered = rig.honest_delivery().await;
    evidence(run, "honest_served_after_recovery", recovered);
    rig.stop().await;

    // The plateau: the global budget, and no source above its share.
    let total = adnl::node::MAX_PART_TRANSFER_BYTES;
    assert!(stats.part_bytes > total - HONEST_MESSAGE && stats.part_bytes <= total);
    assert!(stats.part_sources >= 8);
    assert!(!exhausted_served, "the exhausted budget refuses new transfers");
    assert_eq!(after.part_bytes, 0, "every abandoned transfer released its share");
    assert!(recovered, "honest transfers are admitted again");
}

/// One source sends datagrams that cost a decryption each. The gate admits
/// its burst and refuses the rest before any decryption; another source is
/// served throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undecryptable_datagrams_are_refused_before_decryption() {
    let _serial = SERIAL.lock().await;
    for (run, port, limits) in [
        ("unbounded_junk", 47130u16, IngressLimits::unbounded()),
        ("bounded_junk", 47140u16, IngressLimits::default()),
    ] {
        let rig = Rig::new(port, limits).await;
        let attacker = Attacker::new(attacker_ip(20));
        let (rss, cpu) = (rss_kib(), cpu_ticks());
        let start = Instant::now();
        // Paced so that the kernel socket buffer does not drop the flood.
        for _ in 0..40 {
            attacker.junk(&rig.receiver_key, rig.receiver_addr, 500);
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let stats = rig.settle().await;
        report(run, &stats);
        evidence(run, "send_ms", start.elapsed().as_millis());
        evidence(run, "rss_growth_kib", rss_kib().saturating_sub(rss));
        evidence(run, "cpu_ticks", cpu_ticks().saturating_sub(cpu));
        let served = rig.honest_delivery().await;
        evidence(run, "honest_served_after_flood", served);
        rig.stop().await;
        assert!(served);
        if run == "bounded_junk" {
            assert!(stats.refused_preauth > 10_000, "most junk is refused at the gate");
        } else {
            assert_eq!(stats.refused_preauth, 0);
        }
    }
}

/// Fresh peer identities from several sources. Each source introduces a
/// bounded number of identities a window, and packet-created peers stop at
/// the table ceiling until idle ones make room; the node's own peers stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_peer_table_is_bounded_and_idle_peers_make_room() {
    let _serial = SERIAL.lock().await;
    let run = "bounded_peer_table";
    let limits = IngressLimits {
        max_inbound_peers: 24,
        inbound_peer_idle_sec: 2,
        unique_peers_per_source: 10,
        ..IngressLimits::default()
    };
    let rig = Rig::new(47150, limits).await;
    let mut attackers: Vec<Attacker> = (0..4).map(|n| Attacker::new(attacker_ip(30 + n))).collect();
    for attacker in attackers.iter_mut() {
        for _ in 0..20 {
            attacker.key = Attacker::fresh_key();
            attacker.seqno = 0;
            attacker.send(&rig.receiver_key, rig.receiver_addr, Message::Adnl_Message_Nop);
        }
    }
    let stats = rig.settle().await;
    report(run, &stats);
    let own_peer_served = rig.honest_delivery().await;
    // After the idle mark, a new identity from a new source takes an idle slot.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let mut late = Attacker::new(attacker_ip(40));
    late.send(&rig.receiver_key, rig.receiver_addr, Message::Adnl_Message_Nop);
    let after = rig.settle().await;
    evidence(run, "inbound_peers_after_idle", after.inbound_peers);
    evidence(run, "refused_inbound_peers_after_idle", after.refused_inbound_peers);
    rig.stop().await;

    // Four sources, ten identities each, 24 of them fit.
    assert_eq!(stats.refused_unique_peers, 40, "ten identities a source");
    assert_eq!(stats.inbound_peers, 24, "the table ceiling");
    assert_eq!(stats.refused_inbound_peers, 16);
    assert!(own_peer_served, "the node's own peer is untouched");
    assert!(after.inbound_peers >= 1 && after.inbound_peers <= 24);
    assert_eq!(after.refused_inbound_peers, 16, "the late peer found room");
}

/// Lowers the limit of locked memory for the whole test process, as service managers do, and
/// raises it again at the end.
struct LockedMemoryLimit(libc::rlimit);

impl LockedMemoryLimit {
    fn lower(bytes: libc::rlim_t) -> Self {
        let mut old = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: both calls only access the given structures.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut old), 0);
            let new = libc::rlimit { rlim_cur: bytes.min(old.rlim_max), ..old };
            assert_eq!(libc::setrlimit(libc::RLIMIT_MEMLOCK, &new), 0);
        }
        Self(old)
    }
}

impl Drop for LockedMemoryLimit {
    fn drop(&mut self) {
        // SAFETY: the call only reads the given structure.
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &self.0) };
    }
}

fn memory_mappings() -> usize {
    std::fs::read_to_string("/proc/self/maps").unwrap().lines().count()
}

/// Many peers introduce themselves and ask for a channel. Locked and guarded memory is limited
/// for the whole process, so they must not take any of it: the node still has its own keys, adds
/// and resets its own peers and hears from them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_inbound_peers_take_no_protected_memory() {
    let _serial = SERIAL.lock().await;
    let run = "many_inbound_peers";
    let _limit = LockedMemoryLimit::lower(1 << 20);
    let rig = Rig::new(47160, IngressLimits::default()).await;
    let served_before = rig.honest_delivery().await;
    let before = memory_mappings();
    for source in 0..10 {
        let mut attacker = Attacker::new(attacker_ip(50 + source));
        for _ in 0..50 {
            attacker.key = Attacker::fresh_key();
            attacker.seqno = 0;
            let key = Attacker::fresh_key().pub_key().unwrap().try_into().unwrap();
            let key = UInt256::with_array(key);
            let request = CreateChannel { key, date: now() }.into_boxed();
            attacker.send(&rig.receiver_key, rig.receiver_addr, request);
            pace().await;
        }
    }
    let stats = rig.settle().await;
    report(run, &stats);
    let mappings = memory_mappings().saturating_sub(before);
    evidence(run, "new_mappings", mappings);

    let (receiver, local) = (&rig.receiver, rig.receiver_key.id());
    let own_key = secrets_vault::vault_block::get_key_option_factory().generate();
    let added = (0..10)
        .filter(|n| {
            let ip = IpAddress::from_versioned_string(&format!("127.0.0.{}:9", 200 + n), None);
            let key = Attacker::fresh_key();
            receiver.add_peer(local, &ip.unwrap(), None, &key).is_ok_and(|added| added.is_some())
        })
        .count();
    let honest = AdnlPeers::with_keys(local.clone(), rig.peers.local().clone());
    let receiver_reset = receiver.reset_peers(&honest);
    let served_after_receiver_reset = rig.honest_delivery_in_the_end().await;
    let sender_reset = rig.honest.reset_peers(&rig.peers);
    let served_after_sender_reset = rig.honest_delivery_in_the_end().await;
    rig.stop().await;

    assert!(served_before);
    assert_eq!(stats.inbound_peers, 500);
    assert!(mappings < 100, "{mappings} new mappings");
    assert!(own_key.is_ok(), "the node can protect a new key");
    assert_eq!(added, 10, "the node adds its own peers");
    assert!(receiver_reset.is_ok() && served_after_receiver_reset);
    assert!(sender_reset.is_ok() && served_after_sender_reset);
}

/// Idle peers are removed without a new one that needs their place, except a few.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_inbound_peers_go_without_new_ones() {
    let _serial = SERIAL.lock().await;
    let run = "idle_inbound_peers";
    let limits = IngressLimits {
        max_idle_inbound_peers: 10,
        inbound_peer_idle_sec: 2,
        ..IngressLimits::default()
    };
    let rig = Rig::new(47170, limits).await;
    let mut attacker = Attacker::new(attacker_ip(60));
    for _ in 0..40 {
        attacker.key = Attacker::fresh_key();
        attacker.seqno = 0;
        attacker.send(&rig.receiver_key, rig.receiver_addr, Message::Adnl_Message_Nop);
        pace().await;
    }
    let before = rig.settle().await;
    let deadline = Instant::now() + Duration::from_secs(40);
    while rig.receiver.ingress_stats().inbound_peers > 10 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let after = rig.receiver.ingress_stats();
    evidence(run, "inbound_peers_after_idle", after.inbound_peers);
    let served = rig.honest_delivery().await;
    rig.stop().await;
    assert_eq!(before.inbound_peers, 40);
    assert_eq!(after.inbound_peers, 10);
    assert_eq!(after.refused_inbound_peers, 0);
    assert!(served, "the node's own peer is still there");
}
