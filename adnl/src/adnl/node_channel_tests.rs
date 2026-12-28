// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A node that starts to talk puts a channel request into every packet until the
//! channel exists, so requests for one channel arrive late and more than once.
//! A repeated request or confirmation must leave the channel in use as it is, and
//! so must one with a key that is not newer than the key of that channel.
use super::*;
use rtos_api::AnyBoxedSerialize;
use std::net::UdpSocket;

const URGENT: AdnlSendMethodDetailed = AdnlSendMethodDetailed::FastUrgent;
const STREAM: AdnlSendMethodDetailed = AdnlSendMethodDetailed::Safe;

struct TestNode(Arc<AdnlNode>);
impl Drop for TestNode {
    fn drop(&mut self) {
        self.0.tasks.close();
    }
}

struct Pair {
    /// Date of the next channel key of the remote side.
    date: AtomicI32,
    node: TestNode,
    peers: AdnlPeers,
    remote: Arc<dyn KeyOption>,
}

impl Pair {
    async fn node(seed: u8) -> TestNode {
        Self::node_with_limits(seed, IngressLimits::default()).await
    }

    async fn node_with_limits(seed: u8, limits: IngressLimits) -> TestNode {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let (_, mut config) = AdnlNodeConfig::from_ip_address_and_private_keys(
            &format!("127.0.0.1:{port}"),
            vec![([seed; 32], 0)],
        )
        .unwrap();
        config.set_ingress_limits(limits);
        let node = AdnlNode::with_config(
            config,
            #[cfg(feature = "dump")]
            None,
        )
        .await
        .unwrap();
        TestNode(node)
    }

    async fn new() -> Self {
        Self::with_limits(IngressLimits::default()).await
    }

    async fn with_limits(limits: IngressLimits) -> Self {
        let node = Self::node_with_limits(81, limits).await;
        let local = node.0.key_by_tag(0).unwrap();
        let remote: Arc<dyn KeyOption> =
            Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[82; 32]).unwrap();
        let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
        node.0.add_peer(local.id(), &address, None, &remote).unwrap().unwrap();
        let peers = AdnlPeers::with_keys(local.id().clone(), remote.id().clone());
        Self { date: AtomicI32::new(Version::get()), node, peers, remote }
    }

    async fn receive(&self, msg: AdnlMessage) {
        let source = PartSource::Peer(*self.remote.id().data());
        self.node
            .0
            .process_message(
                &[],
                msg,
                &self.peers,
                false,
                &AdnlSendMethodDetailed::FastNormal,
                &source,
            )
            .await
            .unwrap();
    }

    fn newer_date(&self) -> i32 {
        self.date.fetch_add(1, Ordering::Relaxed)
    }

    async fn request(&self, key: &Arc<dyn KeyOption>) {
        self.request_at(key, self.newer_date()).await
    }

    async fn request_at(&self, key: &Arc<dyn KeyOption>, date: i32) {
        self.receive(CreateChannel { key: public(key), date }.into_boxed()).await;
    }

    async fn confirm(&self, key: &Arc<dyn KeyOption>) {
        self.confirm_at(key, self.newer_date()).await
    }

    async fn confirm_at(&self, key: &Arc<dyn KeyOption>, date: i32) {
        let peer_key = self.with_peer(|_, peer| public(&peer.address.channel_key));
        self.receive(ConfirmChannel { key: public(key), peer_key, date }.into_boxed()).await;
    }

    fn with_peer<T>(&self, get: impl FnOnce(&Peers, &Peer) -> T) -> T {
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        get(&peers, peer.val())
    }

    fn reinit(&self, date: i32) -> bool {
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        self.node.0.try_reinit(&peers, peer.val(), date).unwrap()
    }

    /// A packet with this number arrives outside a channel. Returns false if it is refused.
    fn received(&self, seqno: u64) -> bool {
        self.with_peer(|_, peer| {
            let update = peer.recv_state.normal_history.update(seqno, TARGET);
            futures::executor::block_on(update).unwrap()
        })
    }

    /// Packets sent outside a channel or in the normal part of one.
    fn sent(&self) -> u64 {
        self.with_peer(|_, peer| peer.send_state.normal_history.seqno())
    }

    fn channel(&self, wait: bool) -> Option<Arc<AdnlChannel>> {
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        let map = if wait { &peers.channels_wait } else { &peers.channels_send };
        map.get(self.peers.other()).map(|found| found.val().clone())
    }

    fn receiving(&self, channel: &Arc<AdnlChannel>) -> bool {
        [&channel.recv.normal.id, &channel.recv.stream.id, &channel.recv.urgent.id].iter().all(
            |id| {
                self.node.0.channels_recv.get(*id).is_some_and(|found| {
                    found.val().get_channel().is_some_and(|(found, _)| Arc::ptr_eq(found, channel))
                })
            },
        )
    }

    /// What the first packet on a channel does: the channel becomes usable for
    /// sending, and packets are counted in both directions.
    async fn use_channel(&self) {
        if let Some(waiting) = self.channel(true) {
            self.packet_on(&waiting);
        }
        self.count(&self.channel(false).unwrap(), 1..=3).await
    }

    /// Packets with these numbers are sent and received on the channel.
    async fn count(&self, channel: &AdnlChannel, numbers: std::ops::RangeInclusive<u64>) {
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        for method in [&URGENT, &STREAM] {
            for seqno in numbers.clone() {
                assert_eq!(peer.val().send_history(Some(channel), method).next_seqno(), seqno);
                let received = peer.val().recv_history(Some(channel), method);
                assert!(received.update(seqno, TARGET).await.unwrap());
            }
        }
    }

    /// A packet that the remote side encrypted on this channel arrives.
    fn packet_on(&self, channel: &Arc<AdnlChannel>) {
        let mut remote = [AdnlNode::gen_rand(), AdnlNode::gen_rand()].concat();
        let side = &channel.recv.normal;
        AdnlChannel::encrypt(&mut remote, side, Default::default()).unwrap();
        let method = AdnlSendMethodDetailed::FastNormal;
        self.node.0.decrypt_packet_from_channel(&mut remote, channel, &method).unwrap();
    }

    /// How many packets are counted on the channel with the peer.
    fn counters(&self) -> [u64; 4] {
        let Some(channel) = self.channel(false).or_else(|| self.channel(true)) else {
            return [0; 4];
        };
        self.with_peer(|_, peer| {
            let sent = [&URGENT, &STREAM].map(|m| peer.send_history(Some(&channel), m).seqno());
            let received = [&URGENT, &STREAM].map(|m| peer.recv_history(Some(&channel), m).seqno());
            [sent[0], sent[1], received[0], received[1]]
        })
    }
}

fn public(key: &Arc<dyn KeyOption>) -> UInt256 {
    UInt256::with_array(key.pub_key().unwrap().try_into().unwrap())
}

fn channel_key(seed: u8) -> Arc<dyn KeyOption> {
    Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[seed; 32]).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_request_leaves_the_channel_in_use_as_it_is() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let key = channel_key(83);
    pair.request(&key).await;
    assert!(pair.channel(true).is_some() && pair.channel(false).is_none());
    pair.use_channel().await;
    let used = pair.channel(false).unwrap();

    pair.request(&key).await;

    assert_eq!(pair.counters(), [3; 4], "the packets must not be counted from zero again");
    assert!(pair.channel(false).is_some_and(|now| Arc::ptr_eq(&now, &used)));
    assert!(pair.channel(true).is_none());
    assert!(pair.receiving(&used));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_makes_the_waiting_channel_usable() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let key = channel_key(84);
    pair.request(&key).await;
    let waiting = pair.channel(true).unwrap();

    pair.confirm(&key).await;

    let used = pair.channel(false).unwrap();
    assert!(Arc::ptr_eq(&used, &waiting), "packets must be sent and received on one channel");
    assert!(pair.channel(true).is_none());
    assert!(pair.receiving(&used));
    pair.use_channel().await;
    pair.confirm(&key).await;
    assert_eq!(pair.counters(), [3; 4], "a repeated confirmation must not reset the counters");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_another_key_replaces_the_channel() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(85)).await;
    pair.use_channel().await;
    let old = pair.channel(false).unwrap();

    pair.request(&channel_key(86)).await;

    let new = pair.channel(true).unwrap();
    assert!(new.send.normal.id != old.send.normal.id);
    assert!(pair.channel(false).is_none());
    assert!(!pair.receiving(&old) && pair.receiving(&new));
    assert_eq!(pair.counters(), [0; 4], "a new channel counts its packets from the start");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_on_an_old_channel_leaves_the_new_one_waiting() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(87)).await;
    let old = pair.channel(true).unwrap();
    let key = channel_key(88);
    pair.request(&key).await;
    let new = pair.channel(true).unwrap();

    pair.packet_on(&old);

    assert!(pair.channel(false).is_none(), "the peer has not shown that it has the new channel");
    pair.request(&key).await;
    assert!(pair.channel(true).is_some_and(|waiting| Arc::ptr_eq(&waiting, &new)));
    pair.packet_on(&new);
    assert!(pair.channel(false).is_some_and(|used| Arc::ptr_eq(&used, &new)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_is_not_newer_leaves_the_channel_in_use() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let date = pair.newer_date();
    pair.request_at(&channel_key(89), date).await;
    pair.use_channel().await;
    let live = pair.channel(false).unwrap();
    let sent = pair.sent();

    for (seed, date) in [(90, date), (101, date - 1), (102, 0)] {
        pair.request_at(&channel_key(seed), date).await;
        pair.confirm_at(&channel_key(seed), date).await;
    }

    assert!(pair.channel(false).is_some_and(|used| Arc::ptr_eq(&used, &live)));
    assert!(pair.channel(true).is_none() && pair.receiving(&live));
    assert_eq!(pair.counters(), [3; 4]);
    assert_eq!(pair.sent(), sent, "a refused key must not be confirmed");

    // No date is too far in the future. Dates are compared without a sign, so that negative ones
    // are the latest. The date of a known key does not matter.
    for (seed, date) in [(103, i32::MAX), (104, i32::MIN), (105, -1)] {
        let key = channel_key(seed);
        pair.request_at(&key, date).await;
        let new = pair.channel(true).unwrap();
        pair.confirm_at(&key, 0).await;
        assert!(pair.channel(false).is_some_and(|used| Arc::ptr_eq(&used, &new)), "{date}");
    }
    let last = pair.channel(false).unwrap();
    pair.request_at(&channel_key(106), i32::MAX).await;
    assert!(pair.channel(false).is_some_and(|used| Arc::ptr_eq(&used, &last)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_that_has_started_again_brings_a_key_of_any_date() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let start = Version::get();
    assert!(pair.reinit(start));
    pair.request_at(&channel_key(107), start + 50).await;
    pair.use_channel().await;
    let old = pair.channel(false).unwrap();
    assert!(pair.sent() > 0);

    assert!(pair.reinit(start) && pair.reinit(0) && !pair.reinit(start - 1));
    assert!(pair.channel(false).is_some() && pair.receiving(&old));

    assert!(pair.reinit(start + 1));
    assert!(pair.channel(false).is_none() && !pair.receiving(&old));
    assert_eq!(pair.sent(), 0);
    pair.request_at(&channel_key(108), start).await;
    assert!(pair.channel(true).is_some_and(|new| pair.receiving(&new)));
    assert_eq!(pair.counters(), [0; 4]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_packet_for_a_replaced_peer_leaves_the_new_channel() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let start = Version::get();
    assert!(pair.reinit(start));
    pair.request(&channel_key(110)).await;
    pair.use_channel().await;
    // A packet that is being checked keeps the entry of the peer that it has found.
    let peers = pair.node.0.peers(pair.peers.local()).unwrap();
    let found = peers.map_of.get(pair.peers.other()).unwrap();
    pair.node.0.reset_peers(&pair.peers).unwrap();
    pair.request(&channel_key(111)).await;
    pair.use_channel().await;
    let used = pair.channel(false).unwrap();

    assert!(pair.node.0.try_reinit(&peers, found.val(), start + 1).is_err());

    assert!(pair.channel(false).is_some_and(|now| Arc::ptr_eq(&now, &used)));
    assert!(pair.receiving(&used));
    assert_eq!(pair.counters(), [3; 4]);
    // The next packet finds the new entry.
    assert!(pair.reinit(start + 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_date_of_a_peer_leaves_its_channel() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(109)).await;
    pair.use_channel().await;
    assert!(pair.reinit(Version::get()));
    assert!(pair.channel(false).is_some());
    assert_eq!(pair.counters(), [3; 4]);
}

/// Several packets of a peer that has started again are processed at once, and none is refused
/// because of the packets from before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_packets_of_a_peer_that_has_started_again_are_all_taken() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Arc::new(Pair::new().await);
    let start = Version::get();
    assert!(pair.reinit(start));
    for round in 1..=3000 {
        assert!(pair.received(100_000));
        let together = Arc::new(std::sync::Barrier::new(3));
        let packets: Vec<_> = (1..=3)
            .map(|seqno| {
                let (pair, together) = (pair.clone(), together.clone());
                std::thread::spawn(move || {
                    together.wait();
                    assert!(pair.reinit(start + round));
                    pair.received(seqno)
                })
            })
            .collect();
        for packet in packets {
            assert!(packet.join().unwrap(), "round {round}");
        }
    }
}

/// Packets are sent while the peer starts again. None may take a number from before to the new
/// start date.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_start_date_never_goes_out_with_an_old_number() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    // After each start the counter is set so far ahead that a number shows its round.
    const ROUND: u64 = 1 << 40;
    let pair = Arc::new(Pair::new().await);
    let start = Version::get();
    let stop = Arc::new(AtomicBool::new(false));
    let senders: Vec<_> = (0..3)
        .map(|_| {
            let (pair, stop) = (pair.clone(), stop.clone());
            std::thread::spawn(move || {
                pair.with_peer(|_, peer| {
                    let sent = &peer.send_state.normal_history;
                    while !stop.load(Ordering::Relaxed) {
                        let (date, seqno) = peer.date_and_next_seqno(sent);
                        let round = date.saturating_sub(start).max(0) as u64;
                        if seqno >= ROUND && seqno / ROUND < round {
                            return Some((round, seqno / ROUND));
                        }
                    }
                    None
                })
            })
        })
        .collect();
    for round in 1..=20_000 {
        assert!(pair.reinit(start + round));
        pair.with_peer(|_, peer| peer.send_state.normal_history.reset(round as u64 * ROUND))
            .unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    for sender in senders {
        assert_eq!(sender.join().unwrap(), None, "a round with a number of an earlier one");
    }
}

/// Tasks that still have the old channel go on with its counters and not with those of the new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_channel_does_not_change_the_counters_of_the_new_one() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(110)).await;
    pair.use_channel().await;
    let old = pair.channel(false).unwrap();
    pair.request(&channel_key(111)).await;
    pair.use_channel().await;

    pair.count(&old, 4..=9).await;

    assert_eq!(pair.counters(), [3; 4]);
    pair.count(&pair.channel(false).unwrap(), 4..=5).await;
}

/// A query of 20 KiB is sent in 21 parts, as the query itself has a header.
fn long_query(id: UInt256) -> TaggedAdnlMessage {
    let query = vec![0; 20 * AdnlNode::MAX_ADNL_MESSAGE];
    TaggedAdnlMessage {
        object: AdnlQueryMessage { query_id: id, query }.into_boxed(),
        #[cfg(feature = "telemetry")]
        tag: 0,
    }
}

/// The first query to a peer may be long. There is no channel yet, and so no priority.
#[tokio::test]
async fn all_parts_of_a_first_message_are_sent() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let before = pair.sent();
    let query = long_query(UInt256::rand());
    let (_, repeat) = pair.node.0.send_message_to_peer(query, &pair.peers, URGENT).unwrap();
    assert_eq!(repeat, MessageRepeat::NotNeeded);
    assert_eq!(pair.sent() - before, 21);
}

#[tokio::test]
async fn all_parts_of_a_message_are_sent_with_the_same_priority() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(113)).await;
    pair.packet_on(&pair.channel(true).unwrap());
    let send = || {
        let query = long_query(UInt256::rand());
        pair.node.0.send_message_to_peer(query, &pair.peers, URGENT).unwrap().1
    };
    // The peer has not answered with priority, and this takes more parts than there are tries.
    assert_eq!(send(), MessageRepeat::Required);
    assert_eq!(pair.counters(), [21, 0, 0, 0]);
    assert_eq!(send(), MessageRepeat::NotNeeded);
    assert_eq!(pair.counters()[0], 21);
}

#[tokio::test]
async fn a_query_that_is_not_sent_is_forgotten() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let unknown = AdnlPeers::with_keys(pair.peers.local().clone(), channel_key(114).id().clone());
    let query = rtos_api::ton::rpc::dht::Ping { random_id: 1 }.into_tl_object().into();
    let known = || pair.node.0.queries.iter().count();
    assert!(pair.node.0.query(&query, &unknown, None).await.is_err());
    assert_eq!(known(), 0);
}

/// A lookup that takes too long stops to wait for the answers.
#[tokio::test]
async fn a_query_that_nobody_waits_for_is_forgotten() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let query = rtos_api::ton::rpc::dht::Ping { random_id: 1 }.into_tl_object().into();
    let known = || pair.node.0.queries.iter().count();
    {
        let answer = pair.node.0.query(&query, &pair.peers, None);
        let wait = std::time::Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, answer).await.is_err());
    }
    assert_eq!(known(), 0);
    // It was there while somebody waited.
    let mut answer = Box::pin(pair.node.0.query(&query, &pair.peers, None));
    assert!(futures::poll!(answer.as_mut()).is_pending());
    assert_eq!(known(), 1);
    drop(answer);
    assert_eq!(known(), 0);
}

/// The first packet on a channel may arrive as soon as the channel is known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_right_after_the_channel_is_known_is_counted() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let key = channel_key(112);
    let date = pair.newer_date();
    let make = || {
        let key = public(&key);
        Arc::clone(&pair.node.0).create_channel(&pair.peers, None, key.as_slice(), date, "test")
    };
    let channel = make().unwrap();
    let peers = pair.node.0.peers(pair.peers.local()).unwrap();
    let added = pair.node.0.add_waiting_channel(&peers, &channel).unwrap();
    assert!(added.is_some_and(|added| Arc::ptr_eq(&added, &channel)));
    pair.packet_on(&channel);
    pair.count(&channel, 1..=3).await;

    // What the task that adds the channel does next, and a second task with the same request
    assert!(pair.node.0.add_channel(&channel, false).unwrap());
    assert!(pair.node.0.add_channel(&make().unwrap(), true).unwrap());

    assert!(pair.channel(false).is_some_and(|used| Arc::ptr_eq(&used, &channel)));
    assert_eq!(pair.counters(), [3; 4]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_channel_with_an_earlier_key_of_this_node_is_not_kept() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let key = channel_key(113);
    let date = pair.newer_date();
    pair.request_at(&key, date).await;
    let old = pair.channel(true).unwrap();
    pair.node.0.reset_peers(&pair.peers).unwrap();
    let own_date = pair.with_peer(|_, peer| peer.address.channel_key_date);
    assert!(own_date > old.own_channel_date, "the peer takes only a newer key");
    assert!(pair.node.0.add_channel(&old, false).is_err());
    assert!(pair.channel(true).is_none() && !pair.receiving(&old));

    // The peer is removed and added again, and its key is still the same.
    pair.request_at(&key, date).await;
    let old = pair.channel(true).unwrap();
    pair.node.0.delete_peer(pair.peers.local(), pair.peers.other()).unwrap();
    let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
    pair.node.0.add_peer(pair.peers.local(), &address, None, &pair.remote).unwrap().unwrap();
    assert!(pair.node.0.add_channel(&old, false).is_err());
    pair.request_at(&key, date).await;
    let new = pair.channel(true).unwrap();
    assert!(!Arc::ptr_eq(&new, &old) && pair.receiving(&new) && !pair.receiving(&old));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_peer_leaves_no_channel() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let other: Arc<dyn KeyOption> =
        Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[83; 32]).unwrap();
    let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
    let add = |key| pair.node.0.add_peer(pair.peers.local(), &address, None, key).unwrap();
    add(&other).unwrap();
    let others = AdnlPeers::with_keys(pair.peers.local().clone(), other.id().clone());
    let key = channel_key(115);
    let kept = Arc::clone(&pair.node.0)
        .create_channel(&others, None, public(&key).as_slice(), 1, "test")
        .unwrap();
    assert!(pair.node.0.add_channel(&kept, true).unwrap());

    for used in [false, true] {
        pair.request(&channel_key(116)).await;
        if used {
            pair.use_channel().await;
        }
        let old = pair.channel(!used).unwrap();
        assert!(pair.receiving(&old));

        assert!(pair.node.0.delete_peer(pair.peers.local(), pair.peers.other()).unwrap());

        assert!(pair.channel(true).is_none() && pair.channel(false).is_none());
        assert!(!pair.receiving(&old));
        assert!(!pair.node.0.delete_peer(pair.peers.local(), pair.peers.other()).unwrap());
        add(&pair.remote).unwrap();
    }

    assert!(pair.receiving(&kept), "the channel with another peer must stay");
    assert!(pair.node.0.delete_key(pair.peers.local(), 0).unwrap());
    assert_eq!(pair.node.0.channels_recv.iter().count(), 0);
}

/// The peer compares only dates, so a key must have a later one than every key before it, however
/// many are made in one second and whatever happens to the clock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_new_channel_key_has_a_later_date() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let key_date = || pair.with_peer(|_, peer| peer.address.channel_key_date);
    let add_again = || {
        pair.node.0.delete_peer(pair.peers.local(), pair.peers.other()).unwrap();
        let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
        pair.node.0.add_peer(pair.peers.local(), &address, None, &pair.remote).unwrap().unwrap();
    };
    let start = Version::get();
    let mut last = key_date();
    assert!((start - 1..=start).contains(&last), "a key gets the time when it is made");
    for round in 0..10 {
        if round == 5 {
            // As if the last key had been made before the clock was set back
            last = start + 1000;
            pair.node.0.channel_key_date.store(last, Ordering::Relaxed);
        }
        add_again();
        assert!(key_date() > last, "round {round}: a peer that is added again");
        last = key_date();
        pair.request(&channel_key(114)).await;
        pair.node.0.reset_peers(&pair.peers).unwrap();
        assert!(key_date() > last, "round {round}: a peer that is reset");
        last = key_date();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_request_replaces_the_waiting_and_the_used_channel() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let mut old = Vec::new();
    pair.request(&channel_key(93)).await;
    old.extend(pair.channel(true));
    pair.confirm(&channel_key(94)).await;
    old.extend(pair.channel(false));
    assert_eq!(old.len(), 2);

    pair.request(&channel_key(95)).await;

    let new = pair.channel(true).unwrap();
    assert!(pair.channel(false).is_none(), "the answer must not go out on an old channel");
    assert!(old.iter().all(|channel| !pair.receiving(channel)) && pair.receiving(&new));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_drops_the_waiting_and_the_used_channel() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(96)).await;
    pair.use_channel().await;
    let used = pair.channel(false).unwrap();
    // The two can only be there together when packets race with each other.
    let peers = pair.node.0.peers(pair.peers.local()).unwrap();
    peers.channels_wait.insert(pair.peers.other().clone(), used.clone());

    pair.node.0.reset_peers(&pair.peers).unwrap();

    assert!(pair.channel(true).is_none() && pair.channel(false).is_none());
    assert!(!pair.receiving(&used));
    assert_eq!(pair.counters(), [0; 4]);
}

/// The first packet on a channel is still being processed when a newer channel
/// takes its place and is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_channel_does_not_push_out_the_newer_one() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(97)).await;
    let old = pair.channel(true).unwrap();
    pair.confirm(&channel_key(98)).await;
    let new = pair.channel(false).unwrap();

    let peers = pair.node.0.peers(pair.peers.local()).unwrap();
    pair.node.0.use_channel_for_sending(&peers, &old);

    assert!(pair.channel(false).is_some_and(|used| Arc::ptr_eq(&used, &new)));
    assert!(pair.receiving(&new) && !pair.receiving(&old));
}

/// Whatever the order in which they are processed, one channel is left, and it is
/// received on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn packets_on_an_old_channel_race_with_a_new_one() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Arc::new(Pair::new().await);
    let keys = [channel_key(99), channel_key(100)];
    for round in 0..2000 {
        pair.request(&keys[round % 2]).await;
        let old = pair.channel(true).unwrap();
        let start = Arc::new(std::sync::Barrier::new(2));
        let packet = {
            let (pair, start) = (pair.clone(), start.clone());
            tokio::task::spawn_blocking(move || {
                start.wait();
                pair.packet_on(&old);
            })
        };
        start.wait();
        pair.confirm(&keys[(round + 1) % 2]).await;
        packet.await.unwrap();

        let new = pair.channel(false).expect("the confirmed channel must be used");
        assert!(pair.channel(true).is_none() && pair.receiving(&new), "round {round}");
        assert_eq!(pair.node.0.channels_recv.iter().count(), 3, "round {round}");
        // The next round starts with a channel that the peer has not used yet.
        pair.node.0.reset_peers(&pair.peers).unwrap();
    }
}

struct Echo;

#[async_trait::async_trait]
impl Subscriber for Echo {
    async fn try_consume_raw_query(
        &self,
        _: &[u8],
        _: &AdnlPeers,
    ) -> Result<Option<crate::common::QueryAnswer>> {
        let answer = crate::common::TaggedByteVec {
            object: serialize_boxed(&rtos_api::ton::adnl::pong::Pong { value: 7 }.into_boxed())?,
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        Ok(Some(crate::common::QueryAnswer::Ready(Some(crate::common::Answer::Raw(answer)))))
    }
}

/// Two nodes over real sockets that use a channel with each other.
struct Talk {
    server: TestNode,
    client: TestNode,
    peers: AdnlPeers,
}

impl Talk {
    async fn new() -> Self {
        Self::with_subscribers([Arc::new(Echo), Arc::new(Echo)]).await
    }

    /// Both nodes answer queries, and the server and the client have one more subscriber each.
    async fn with_subscribers<S: Subscriber + 'static>(
        [server_too, client_too]: [Arc<S>; 2],
    ) -> Self {
        let (server, client) = (Pair::node(91).await, Pair::node(92).await);
        // The dates of the two sides differ, so that one cannot be taken for the other.
        server.0.channel_key_date.store(Version::get() + 1000, Ordering::Relaxed);
        server.0.start_over_udp(vec![server_too, Arc::new(Echo)]).await.unwrap();
        client.0.start_over_udp(vec![client_too, Arc::new(Echo)]).await.unwrap();
        let local = client.0.key_by_tag(0).unwrap();
        let remote = server.0.key_by_tag(0).unwrap();
        client.0.add_peer(local.id(), server.0.ip_address_adnl(), None, &remote).unwrap().unwrap();
        let peers = AdnlPeers::with_keys(local.id().clone(), remote.id().clone());
        let talk = Self { server, client, peers };
        // The answers to more urgent queries than a node sends before it gives them up show that
        // the urgent part of the channel is in use.
        for _ in 0..30 {
            assert!(talk.ask().await);
        }
        talk
    }

    async fn ask(&self) -> bool {
        let query = TaggedTlObject {
            object: rtos_api::ton::rpc::adnl::Ping { value: 7 }.into_tl_object(),
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        self.client.0.query(&query, &self.peers, Some(1000)).await.unwrap().is_some()
    }

    /// The key of the client for the channel.
    fn key(&self) -> UInt256 {
        let peers = self.client.0.peers(self.peers.local()).unwrap();
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        public(&peer.val().address.channel_key)
    }

    /// The server gets a request from the client that has been on the way for long.
    async fn late_request(&self, key: UInt256, date: i32) {
        let back = self.back();
        self.server
            .0
            .process_message(
                &[],
                CreateChannel { key, date }.into_boxed(),
                &back,
                false,
                &AdnlSendMethodDetailed::FastNormal,
                &PartSource::Peer(*self.peers.local().data()),
            )
            .await
            .unwrap();
    }
}

/// The request that opened the channel arrives a second time after the nodes have used it, and
/// the next query is still answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_is_answered_after_a_late_request() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let talk = Talk::new().await;
    talk.late_request(talk.key(), Version::get()).await;
    assert!(talk.ask().await, "the query after the late request must be answered");
}

/// A request with a key that the client no longer uses arrives, and then one with the key in use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_are_answered_after_a_late_request_with_an_old_key() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let talk = Talk::new().await;
    talk.late_request(public(&channel_key(103)), Version::get() - 100).await;
    talk.late_request(talk.key(), Version::get()).await;
    let mut answered = 0;
    for _ in 0..12 {
        answered += usize::from(talk.ask().await);
    }
    assert_eq!(answered, 12);
}

/// Requests and confirmations carry the date of the key that they bring.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_sides_know_the_date_of_the_key_of_the_other() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let talk = Talk::new().await;
    let channel = |node: &TestNode, local: &Arc<KeyId>, other: &Arc<KeyId>| {
        node.0.peers(local).unwrap().channels_send.get(other).unwrap().val().clone()
    };
    let client = channel(&talk.client, talk.peers.local(), talk.peers.other());
    let server = channel(&talk.server, talk.peers.other(), talk.peers.local());
    assert!(client.own_channel_date < server.own_channel_date);
    assert_eq!(client.peer_channel_date, server.own_channel_date as u32);
    assert_eq!(server.peer_channel_date, client.own_channel_date as u32);
}

/// A side that has reset the other gets a new channel at once, within the same second, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_are_answered_after_a_reset() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let talk = Talk::new().await;
    for _ in 0..3 {
        talk.client.0.reset_peers(&talk.peers).unwrap();
        for _ in 0..12 {
            assert!(talk.ask().await);
        }
    }
}

struct Count(AtomicU64);

#[async_trait::async_trait]
impl Subscriber for Count {
    async fn try_consume_custom(&self, _: &[u8], _: &AdnlPeers) -> Result<bool> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }
}

impl Talk {
    fn back(&self) -> AdnlPeers {
        AdnlPeers::with_keys(self.peers.other().clone(), self.peers.local().clone())
    }

    /// The client removes the server and adds it again.
    fn add_again(&self) {
        assert!(self.client.0.delete_peer(self.peers.local(), self.peers.other()).unwrap());
        let remote = self.server.0.key_by_tag(0).unwrap();
        let address = self.server.0.ip_address_adnl();
        self.client.0.add_peer(self.peers.local(), address, None, &remote).unwrap().unwrap();
    }

    async fn tell(&self, from_client: bool) {
        let data = TaggedByteSlice {
            object: &[1, 2, 3, 4],
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        let (node, peers) = if from_client {
            (&self.client, self.peers.clone())
        } else {
            (&self.server, self.back())
        };
        node.0.send_custom(&data, &peers).await.unwrap();
    }

    /// Wait until so many messages have arrived. They may still be on the way.
    async fn arrived(count: &Count, expected: u64) -> bool {
        for _ in 0..300 {
            if count.0.load(Ordering::Relaxed) >= expected {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }
}

/// The numbers of the packets start from one for a peer that is added again. The other side must
/// not compare them with the many from before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn messages_arrive_after_the_peer_is_removed_and_added_again() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let at = [Arc::new(Count(AtomicU64::new(0))), Arc::new(Count(AtomicU64::new(0)))];
    let talk = Talk::with_subscribers(at.clone()).await;
    // More than the window of numbers that are still compared one by one
    let before = 2 * HISTORY_BITS as u64;
    for sent in 1..=before {
        talk.tell(true).await;
        talk.tell(false).await;
        if sent % 100 == 0 {
            assert!(Talk::arrived(&at[0], sent).await && Talk::arrived(&at[1], sent).await);
        }
    }
    for round in 0..3 {
        assert!(Talk::arrived(&at[0], before + round).await);
        assert!(Talk::arrived(&at[1], before + round).await);
        talk.add_again();
        talk.tell(true).await;
        assert!(Talk::arrived(&at[0], before + round + 1).await, "round {round}: to the server");
        talk.tell(false).await;
        assert!(Talk::arrived(&at[1], before + round + 1).await, "round {round}: to the client");
        for _ in 0..12 {
            assert!(talk.ask().await, "round {round}");
        }
    }
}

/// A reset gives the peer a later start date. If the peer is then removed and added again, the
/// date must not go back, because the other side refuses an earlier one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queries_are_answered_after_a_reset_and_a_removal() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let talk = Talk::new().await;
    for _ in 0..3 {
        talk.client.0.reset_peers(&talk.peers).unwrap();
        assert!(talk.ask().await);
        talk.add_again();
        for _ in 0..12 {
            assert!(talk.ask().await);
        }
    }
}

/// Other nodes may know the start date of this node from its address record and use it in their
/// first packet, so that only the peer that was removed gets a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_peer_that_was_removed_gets_a_later_start_date() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let (node, local) = (&pair.node.0, pair.peers.local());
    let start = node.start_timestamp;
    let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
    let add = |key: &Arc<dyn KeyOption>, inbound: bool| {
        let id = node.add_peer_with_origin(local, &address, None, key, inbound).unwrap().unwrap();
        node.peers(local).unwrap().map_of.get(&id).unwrap().val().recv_state.reinit_date()
    };
    assert_eq!(add(&channel_key(117), false), start);
    for round in 1..=3 {
        assert!(node.delete_peer(local, pair.peers.other()).unwrap());
        assert_eq!(add(&channel_key(120 + round as u8), false), start, "a new peer");
        assert_eq!(add(&channel_key(130 + round as u8), true), start, "a new inbound peer");
        assert_eq!(add(&pair.remote, round == 2), start + round, "the peer that was removed");
    }
    assert_eq!(node.build_address_list(None).unwrap().reinit_date, start);
}

/// Only so many removed peers are remembered. After that the date is later for all, so that no
/// forgotten peer gets one that it has seen before.
#[test]
fn a_forgotten_peer_gets_a_later_start_date_too() {
    let key = |n| KeyId::from_data([n; 32]);
    let (one, two) = (key(1), key(2));
    let mut dates = StartDates::new(100, 3);
    dates.remove(&one, &key(10), 100);
    dates.remove(&two, &key(10), 107);
    dates.remove(&one, &key(11), 103);
    dates.remove(&one, &key(11), 104);
    assert_eq!(dates.removed.len(), 3, "a peer that is removed again takes no more room");
    assert_eq!([&one, &two].map(|local| dates.date(local, &key(10))), [101, 108]);
    assert_eq!([key(11), key(12)].map(|other| dates.date(&one, &other)), [105, 100]);

    dates.remove(&one, &key(12), 100);

    assert!(dates.removed.is_empty());
    for local in [&one, &two] {
        assert!([10, 11, 12, 13].iter().all(|n| dates.date(local, &key(*n)) == 108));
    }
    // A peer that was there all the time and still has an early date
    dates.remove(&one, &key(13), 100);
    assert_eq!(dates.date(&one, &key(13)), 108);
    dates.remove(&one, &key(13), 108);
    assert_eq!(dates.date(&one, &key(13)), 109);
}

/// Several tasks add and remove one peer. Whoever adds it, its date is later than all before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_added_by_several_tasks_never_gets_an_earlier_start_date() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Arc::new(Pair::new().await);
    let tasks: Vec<_> = (0..4)
        .map(|_| {
            let pair = pair.clone();
            std::thread::spawn(move || {
                let (node, local, other) = (&pair.node.0, pair.peers.local(), pair.peers.other());
                let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
                let peers = node.peers(local).unwrap();
                for round in 0..5000 {
                    node.add_peer(local, &address, None, &pair.remote).unwrap().unwrap();
                    {
                        let _change = peers.change_channels();
                        if let Some(peer) = peers.map_of.get(other) {
                            let date = peer.val().recv_state.reinit_date();
                            let needed = node.start_dates().date(local, other);
                            assert!(date >= needed, "round {round}: {date} instead of {needed}");
                        }
                    }
                    node.delete_peer(local, other).unwrap();
                }
            })
        })
        .collect();
    for task in tasks {
        task.join().unwrap();
    }
}

/// A private peer that is removed and added again hears from this node at once, and does not go
/// on sending on the old channel until its reset timer runs out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_peer_that_is_added_again_can_ask_at_once() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let talk = Talk::new().await;
    let back = talk.back();
    let ask_client = || async {
        let query = TaggedTlObject {
            object: rtos_api::ton::rpc::adnl::Ping { value: 7 }.into_tl_object(),
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        talk.server.0.query(&query, &back, Some(1000)).await.unwrap().is_some()
    };
    let overlay = crate::overlay::OverlayNode::with_params(talk.client.0.clone(), &[0; 32], 0);
    let overlay = overlay.unwrap();
    for round in 0..3 {
        for _ in 0..12 {
            assert!(ask_client().await, "round {round}");
        }
        assert!(talk.client.0.delete_peer(talk.peers.local(), talk.peers.other()).unwrap());
        let remote = talk.server.0.key_by_tag(0).unwrap();
        let address = talk.server.0.ip_address_adnl().to_string();
        let address = IpAddress::from_versioned_string(&address, None).unwrap();
        let peer = vec![(address, None, remote)];
        let added = overlay.add_private_peers_to_adnl(talk.peers.local(), peer).unwrap();
        assert_eq!(added.len(), 1);
        // The client itself sends nothing more. Its greeting may still be on the way.
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    assert!(ask_client().await);
}

/// Only a peer that was removed is greeted, and only once, also if it does not answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_peer_is_greeted_once_and_only_after_a_removal() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.node.0.start_over_udp(vec![Arc::new(Echo)]).await.unwrap();
    let overlay = crate::overlay::OverlayNode::with_params(pair.node.0.clone(), &[0; 32], 0);
    let overlay = overlay.unwrap();
    let add = |key: &Arc<dyn KeyOption>| {
        let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
        let peer = vec![(address, None, key.clone())];
        assert_eq!(overlay.add_private_peers_to_adnl(pair.peers.local(), peer).unwrap().len(), 1);
    };
    add(&pair.remote);
    assert_eq!(pair.sent(), 0, "the peer was there before");
    let new = channel_key(118);
    add(&new);
    let peers = pair.node.0.peers(pair.peers.local()).unwrap();
    let sent_to_new = || {
        let peer = peers.map_of.get(new.id()).unwrap();
        peer.val().send_state.normal_history.seqno()
    };
    assert_eq!(sent_to_new(), 0, "the peer is new");

    assert!(pair.node.0.delete_peer(pair.peers.local(), pair.peers.other()).unwrap());
    add(&pair.remote);
    assert_eq!(pair.sent(), 1);
    add(&pair.remote);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(pair.sent(), 1, "nothing is repeated");
    assert!(pair.channel(true).is_none() && pair.channel(false).is_none());
    assert_eq!(sent_to_new(), 0);
}

/// A packet that was decrypted with the channel of the old entry does not move the counters of
/// the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_packet_on_an_old_channel_leaves_the_counters_of_the_new_peer() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    pair.request(&channel_key(110)).await;
    pair.use_channel().await;
    let old = pair.channel(false).unwrap();
    pair.node.0.delete_peer(pair.peers.local(), pair.peers.other()).unwrap();
    let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
    pair.node.0.add_peer(pair.peers.local(), &address, None, &pair.remote).unwrap().unwrap();
    let packet =
        AdnlPacketContents { seqno: Some(1_000_000), confirm_seqno: Some(0), ..Default::default() };
    let admitted = pair.node.0.admission.admit(100, None, None).unwrap();
    let checked = pair
        .node
        .0
        .check_packet(
            &packet,
            &AdnlSendMethodDetailed::FastNormal,
            pair.peers.local(),
            Some(&old),
            &admitted,
        )
        .await;
    let peers = pair.node.0.peers(pair.peers.local()).unwrap();
    let peer = peers.map_of.get(pair.peers.other()).unwrap();
    let first = peer.val().recv_state.normal_history.update(1, TARGET).await.unwrap();
    assert!(first && checked.is_err());
}

/// Of the peers that packets created, a few idle ones are kept, and those stay that were used
/// last. Peers that this node added itself are never removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_inbound_peers_are_removed_and_no_others() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let idle_sec = 1;
    let pair = Pair::with_limits(IngressLimits {
        inbound_peer_idle_sec: idle_sec,
        ..IngressLimits::default()
    })
    .await;
    let (node, local) = (&pair.node.0, pair.peers.local());
    let peers = node.peers(local).unwrap();
    let keys: Vec<_> = (140..150).map(channel_key).collect();
    let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
    for key in &keys {
        node.add_inbound_peer(local, &address, None, key).unwrap().unwrap();
    }
    let there = || {
        let known = |key: &Arc<dyn KeyOption>| node.have_peer(local, key.id()).unwrap();
        keys.iter().map(known).collect::<Vec<_>>()
    };
    tokio::time::sleep(Duration::from_millis(4100)).await;
    let now = node.elapsed_sec();
    assert!(now >= 4);
    for (n, key) in keys.iter().enumerate() {
        // The first are idle for the longest time, the last two are just idle.
        let used = if n < 8 { n as u32 / 4 } else { now - idle_sec };
        peers.map_of.get(key.id()).unwrap().val().last_used_sec.store(used, Ordering::Relaxed);
    }
    // One is asked for its address, one gets a message, and one this node adds itself.
    node.peer_ip_address(local, keys[0].id()).unwrap().unwrap();
    let to = AdnlPeers::with_keys(local.clone(), keys[1].id().clone());
    node.push_peer_to_refresh(&to).unwrap();
    node.add_peer(local, &address, None, &keys[2]).unwrap().unwrap();
    peers.map_of.get(keys[2].id()).unwrap().val().last_used_sec.store(0, Ordering::Relaxed);
    let own = peers.map_of.get(pair.peers.other()).unwrap();
    own.val().last_used_sec.store(0, Ordering::Relaxed);
    assert_eq!(peers.inbound.load(Ordering::Relaxed), 9);

    node.evict_idle_inbound_peers(&peers, local, 7);
    assert!(there().iter().all(|there| *there), "seven of the nine are idle");
    node.evict_idle_inbound_peers(&peers, local, 6);
    assert_eq!(there().iter().position(|there| !there), Some(3), "the only one of its age");
    assert_eq!(peers.inbound.load(Ordering::Relaxed), 8);
    node.evict_idle_inbound_peers(&peers, local, 2);
    let kept = [true, true, true, false, false, false, false, false, true, true];
    assert_eq!(there(), kept);
    node.evict_idle_inbound_peers(&peers, local, 0);
    assert_eq!(there()[..3], [true; 3]);
    assert_eq!(there()[3..], [false; 7]);
    assert_eq!(peers.inbound.load(Ordering::Relaxed), 2);
    assert!(node.have_peer(local, pair.peers.other()).unwrap());
}

/// A peer that is found idle may be added by this node itself before it is removed. It stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_peer_that_this_node_adds_is_not_removed() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let limits = IngressLimits { inbound_peer_idle_sec: 0, ..IngressLimits::default() };
    let pair = Pair::with_limits(limits).await;
    let (node, local) = (pair.node.0.clone(), pair.peers.local().clone());
    let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let evict = {
        let (node, local, stop) = (node.clone(), local.clone(), stop.clone());
        std::thread::spawn(move || {
            let peers = node.peers(&local).unwrap();
            while !stop.load(Ordering::Relaxed) {
                node.evict_idle_inbound_peers(&peers, &local, 0);
            }
        })
    };
    let key = channel_key(151);
    for round in 0..5000 {
        node.add_inbound_peer(&local, &address, None, &key).unwrap().unwrap();
        node.add_peer(&local, &address, None, &key).unwrap().unwrap();
        for _ in 0..20 {
            assert!(node.have_peer(&local, key.id()).unwrap(), "round {round}");
        }
        node.delete_peer(&local, key.id()).unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    evict.join().unwrap();
    assert_eq!(node.ingress_stats().inbound_peers, 0);
}
