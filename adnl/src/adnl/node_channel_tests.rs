// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A node that starts to talk puts a channel request into every packet until the
//! channel exists, so requests for one channel arrive late and more than once.
//! A repeated request or confirmation must leave the channel in use as it is.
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
    node: TestNode,
    peers: AdnlPeers,
    remote: Arc<dyn KeyOption>,
}

impl Pair {
    async fn node(seed: u8) -> TestNode {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let (_, config) = AdnlNodeConfig::from_ip_address_and_private_keys(
            &format!("127.0.0.1:{port}"),
            vec![([seed; 32], 0)],
        )
        .unwrap();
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
        let node = Self::node(81).await;
        let local = node.0.key_by_tag(0).unwrap();
        let remote: Arc<dyn KeyOption> =
            Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[82; 32]).unwrap();
        let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
        node.0.add_peer(local.id(), &address, None, &remote).unwrap().unwrap();
        let peers = AdnlPeers::with_keys(local.id().clone(), remote.id().clone());
        Self { node, peers, remote }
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

    async fn request(&self, key: &Arc<dyn KeyOption>) {
        let key = UInt256::with_array(key.pub_key().unwrap().try_into().unwrap());
        self.receive(CreateChannel { key, date: Version::get() }.into_boxed()).await;
    }

    async fn confirm(&self, key: &Arc<dyn KeyOption>) {
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        let own = peer.val().address.channel_key.pub_key().unwrap().try_into().unwrap();
        let confirm = ConfirmChannel {
            key: UInt256::with_array(key.pub_key().unwrap().try_into().unwrap()),
            peer_key: UInt256::with_array(own),
            date: Version::get(),
        };
        self.receive(confirm.into_boxed()).await;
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
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        for method in [&URGENT, &STREAM] {
            for seqno in 1..=3 {
                assert_eq!(peer.val().send_state.next_seqno(method), seqno);
                assert!(peer.val().recv_state.save_seqno(seqno, method).await.unwrap());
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

    fn counters(&self) -> [u64; 4] {
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        let (send, recv) = (&peer.val().send_state, &peer.val().recv_state);
        [send.seqno(&URGENT), send.seqno(&STREAM), recv.seqno(&URGENT), recv.seqno(&STREAM)]
    }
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
async fn a_late_confirmation_of_an_old_key_does_not_strand_the_channel() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let pair = Pair::new().await;
    let key = channel_key(89);
    pair.request(&key).await;
    pair.use_channel().await;
    let live = pair.channel(false).unwrap();

    pair.confirm(&channel_key(90)).await;
    assert!(!pair.receiving(&live), "a replaced channel is not received on");
    pair.request(&key).await;

    let again = pair.channel(true).unwrap();
    assert!(again.send.normal.id == live.send.normal.id && pair.receiving(&again));
    assert!(pair.channel(false).is_none(), "nothing is sent on the old channel any more");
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

/// Two nodes over real sockets: the request that opened their channel arrives a
/// second time after they have used it, and the next query is still answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_is_answered_after_a_late_request() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let (server, client) = (Pair::node(91).await, Pair::node(92).await);
    server.0.start_over_udp(vec![Arc::new(Echo)]).await.unwrap();
    client.0.start_over_udp(Vec::new()).await.unwrap();
    let local = client.0.key_by_tag(0).unwrap();
    let remote = server.0.key_by_tag(0).unwrap();
    client.0.add_peer(local.id(), server.0.ip_address_adnl(), None, &remote).unwrap().unwrap();
    let peers = AdnlPeers::with_keys(local.id().clone(), remote.id().clone());
    let ask = || async {
        let query = TaggedTlObject {
            object: rtos_api::ton::rpc::adnl::Ping { value: 7 }.into_tl_object(),
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        client.0.query(&query, &peers, Some(1000)).await.unwrap().is_some()
    };
    let urgent = || {
        let peers = client.0.peers(peers.local()).unwrap();
        let peer = peers.map_of.get(remote.id()).unwrap();
        peer.val().recv_state.seqno(&URGENT)
    };
    for _ in 0..50 {
        assert!(ask().await);
        if urgent() > 1 {
            break;
        }
    }
    assert!(urgent() > 1, "the channel must be in use before the late request");

    let key = {
        let peers = client.0.peers(peers.local()).unwrap();
        let peer = peers.map_of.get(remote.id()).unwrap();
        let key = peer.val().address.channel_key.pub_key().unwrap().try_into().unwrap();
        UInt256::with_array(key)
    };
    let back = AdnlPeers::with_keys(remote.id().clone(), local.id().clone());
    server
        .0
        .process_message(
            &[],
            CreateChannel { key, date: Version::get() }.into_boxed(),
            &back,
            false,
            &AdnlSendMethodDetailed::FastNormal,
            &PartSource::Peer(*local.id().data()),
        )
        .await
        .unwrap();

    assert!(ask().await, "the query after the late request must be answered");
}
