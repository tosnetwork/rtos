// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A query names a node. It is remembered if it sent the query, and no other node is.
use super::*;
use crate::adnl::node::AdnlNodeConfig;
use rtos_block::{Ed25519KeyOption, ZeroizingBytes};

pub(super) fn key(seed: u8) -> Arc<dyn KeyOption> {
    Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[seed; 32]).unwrap()
}

pub(super) async fn dht_at(port: u16, seed: u8) -> Arc<DhtNode> {
    dht_at_ip(&format!("127.0.0.1:{port}"), seed).await
}

pub(super) async fn dht_at_ip(address: &str, seed: u8) -> Arc<DhtNode> {
    let config = AdnlNodeConfig::from_ip_address_and_private_keys(address, vec![([seed; 32], 0)]);
    let adnl = AdnlNode::with_config(
        config.unwrap().1,
        #[cfg(feature = "dump")]
        None,
    )
    .await
    .unwrap();
    DhtNode::with_adnl_node(adnl, 0).unwrap()
}

pub(super) fn signed_node(dht: &DhtNode, key: &Arc<dyn KeyOption>) -> Node {
    let node = Node {
        id: key.try_into().unwrap(),
        addr_list: dht.adnl.build_address_list(None).unwrap(),
        signature: Default::default(),
        version: Version::get(),
    };
    node.sign(key).unwrap()
}

fn listed(dht: &DhtNode) -> Vec<Arc<KeyId>> {
    let key_id = |node: &Node| -> Arc<KeyId> {
        let key: Arc<dyn KeyOption> = (&node.id).try_into().unwrap();
        key.id().clone()
    };
    match dht.get_known_nodes(100) {
        Ok(nodes) => nodes.iter().map(key_id).collect(),
        Err(e) => panic!("{e}"),
    }
}

pub(super) async fn ask(dht: &DhtNode, sender: &Arc<KeyId>, node: Node) {
    let query = vec![DhtQuery { node }.into_tl_object(), DhtPing { random_id: 7 }.into_tl_object()];
    let peers = AdnlPeers::with_keys(dht.key().id().clone(), sender.clone());
    let answer = dht.try_consume_query_bundle(query, &peers).await.unwrap();
    assert!(matches!(answer, QueryResult::Consumed(_)), "the query is answered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_query_adds_its_sender_and_no_other_node() {
    let dht = dht_at(4199, 201).await;
    let known = |id: &Arc<KeyId>| dht.adnl.have_peer(dht.key().id(), id).unwrap();
    let (sender, other) = (key(202), key(203));

    ask(&dht, sender.id(), signed_node(&dht, &other)).await;
    assert!(listed(&dht).is_empty());
    assert!(!known(other.id()) && !known(sender.id()));

    ask(&dht, sender.id(), signed_node(&dht, &sender)).await;
    assert_eq!(listed(&dht), [sender.id().clone()]);
    // Its packets are what makes it a peer.
    assert!(!known(sender.id()));

    // A node that cannot be used does not keep the query from being answered.
    let mut unsigned = signed_node(&dht, &other);
    unsigned.signature = Default::default();
    ask(&dht, other.id(), unsigned).await;
    let mut no_key = signed_node(&dht, &other);
    no_key.id = PublicKey::Pub_Overlay(Overlay { name: vec![1].into() });
    ask(&dht, other.id(), no_key).await;
    let mut no_address = signed_node(&dht, &other);
    no_address.addr_list.addrs = Default::default();
    ask(&dht, other.id(), no_address.sign(&other).unwrap()).await;
    assert_eq!(listed(&dht), [sender.id().clone()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_that_queries_over_the_network_is_added() {
    let server = dht_at(4200, 204).await;
    let client = dht_at(4201, 205).await;
    for dht in [&server, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let to = client.add_peer(&server.get_signed_node().unwrap()).unwrap().unwrap();

    // The packets of the client come from its own key, but the query names another node.
    let named = key(206);
    let other = DhtQuery { node: signed_node(&client, &named) };
    let prefix = serialize_boxed(&other).unwrap();
    let query = DhtPing { random_id: 7 }.into_tl_object().into();
    let peers = AdnlPeers::with_keys(client.key().id().clone(), to.clone());
    let answer = client.adnl.query_with_prefix(Some(&prefix), &query, &peers, None).await;
    let after_other = listed(&server);

    let answered = client.get_signed_address_list(&to).await;
    let after_own = listed(&server);
    client.adnl.stop().await;
    server.adnl.stop().await;
    assert!(answer.unwrap().is_some(), "the query is answered");
    assert!(!after_other.contains(named.id()), "{after_other:?}");
    assert!(answered.unwrap());
    assert_eq!(after_own, [client.key().id().clone()]);
}
