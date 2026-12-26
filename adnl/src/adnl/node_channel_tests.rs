// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A node that starts to talk puts a channel request into every packet until the
//! channel exists, so requests for one channel arrive late and more than once.
//! A repeated request or confirmation must leave the channel in use as it is.
use super::*;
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
    async fn new() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let (_, config) = AdnlNodeConfig::from_ip_address_and_private_keys(
            &format!("127.0.0.1:{port}"),
            vec![([81; 32], 0)],
        )
        .unwrap();
        let node = AdnlNode::with_config(
            config,
            #[cfg(feature = "dump")]
            None,
        )
        .await
        .unwrap();
        let local = node.key_by_tag(0).unwrap();
        let remote: Arc<dyn KeyOption> =
            Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[82; 32]).unwrap();
        let address = IpAddress::from_versioned_string("127.0.0.1:9", None).unwrap();
        node.add_peer(local.id(), &address, None, &remote).unwrap().unwrap();
        let peers = AdnlPeers::with_keys(local.id().clone(), remote.id().clone());
        Self { node: TestNode(node), peers, remote }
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
        let peers = self.node.0.peers(self.peers.local()).unwrap();
        if let Some(waiting) = peers.channels_wait.remove(self.peers.other()) {
            peers.channels_send.reinsert(waiting);
        }
        let peer = peers.map_of.get(self.peers.other()).unwrap();
        for method in [&URGENT, &STREAM] {
            for seqno in 1..=3 {
                assert_eq!(peer.val().send_state.next_seqno(method), seqno);
                assert!(peer.val().recv_state.save_seqno(seqno, method).await.unwrap());
            }
        }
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
