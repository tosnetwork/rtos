// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Anybody can name DHT nodes that do not exist. They must not push out the nodes that answer.
use super::*;
use crate::{
    adnl::common::{hash, AdnlPeers, QueryResult, Subscriber},
    dht::{
        lookup::DhtIterator,
        querying_peer_tests::{ask, dht_at, key, signed_node},
        values::Sender,
        AddressSearchContext, DhtSearchPolicy, NodeObject,
    },
};
use rtos_api::{
    ton::{
        adnl::{address::address::Udp, Address},
        dht::nodes::Nodes as NamedNodes,
        rpc::dht::{FindNode, Store},
    },
    Signing, TLObject,
};
use rtos_block::{Ed25519KeyOption, KeyOption, Result, ZeroizingBytes};
use std::{
    collections::HashSet,
    sync::atomic::AtomicU64,
    time::{Duration, Instant},
};

const OWN_ID: DhtKeyId = [0; 32];

/// The ID of a node in the bucket for keys that share `bucket` < 8 bits with ours
fn id(bucket: u8, n: u32) -> Arc<KeyId> {
    let mut id = [0; 32];
    id[0] = 0x80 >> bucket;
    id[28..].copy_from_slice(&n.to_be_bytes());
    KeyId::from_data(id)
}

fn node(version: i32) -> Arc<NodeObject> {
    let object = Node { version, ..Default::default() };
    Arc::new(NodeObject { object, counter: Arc::new(AtomicU64::new(0)).into() })
}

fn table(nodes: &[Arc<KeyId>]) -> NodeTable {
    let table = NodeTable::new(OWN_ID);
    for id in nodes {
        assert!(table.add(id.clone(), node(0), 0));
        table.answered(id, 0);
    }
    table
}

fn ids(nodes: Vec<NodeWithId>) -> HashSet<Arc<KeyId>> {
    nodes.into_iter().map(|(id, _)| id).collect()
}

fn active(table: &NodeTable) -> HashSet<Arc<KeyId>> {
    let nodes = table.lock();
    let active = nodes.buckets.values().flat_map(|bucket| &bucket.active);
    active.chain(&nodes.bootstrap).map(|node| node.id.clone()).collect()
}

fn ping_all(table: &NodeTable, now: u32) -> HashSet<Arc<KeyId>> {
    let mut ret = HashSet::new();
    loop {
        let pinged = ids(table.to_ping(now));
        if pinged.is_empty() {
            return ret;
        }
        assert!(pinged.len() <= MAX_PINGS_AT_ONCE + 1);
        ret.extend(pinged);
    }
}

#[test]
fn the_number_of_nodes_is_limited() {
    let bootstrap = id(0, 0);
    let good: Vec<_> = (1..=3).map(|n| id(0, n)).collect();
    let table = table(&good);
    table.add_bootstrap(bootstrap.clone(), node(0), 0);
    for n in 100..10_100 {
        // They come over a long time, so that they replace each other.
        table.add(id(0, n), node(0), n);
    }
    let nodes = ids(table.all());
    assert_eq!(nodes.len(), 1 + good.len() + BUCKET_SIZE);
    assert!(nodes.contains(&bootstrap) && good.iter().all(|id| nodes.contains(id)));
    // Other buckets have places of their own.
    assert!(table.add(id(1, 1), node(0), 0));
    assert!(!table.add(KeyId::from_data(OWN_ID), node(0), 0), "this node itself");
}

#[test]
fn a_node_gets_an_active_place_when_it_answers() {
    let table = NodeTable::new(OWN_ID);
    let nodes: Vec<_> = (0..2 * BUCKET_SIZE as u32).map(|n| id(0, n)).collect();
    let (first, second) = nodes.split_at(BUCKET_SIZE);
    for id in first {
        assert!(table.add(id.clone(), node(0), 0));
    }
    assert!(active(&table).is_empty() && table.nearest(&OWN_ID, 100).is_empty());
    for id in first {
        table.answered(id, 0);
    }
    assert_eq!(active(&table), first.iter().cloned().collect());
    assert_eq!(table.nearest(&OWN_ID, 100).len(), BUCKET_SIZE);

    // All active places are taken now. These wait until one is free.
    for id in second {
        assert!(table.add(id.clone(), node(0), 0));
        table.answered(id, 0);
    }
    assert_eq!(active(&table), first.iter().cloned().collect());
    assert!(!table.add(id(0, 1000), node(0), 1000), "a node that answers keeps its place");
}

#[test]
fn a_node_that_stops_to_answer_loses_its_place() {
    let (alive, dead, waiting, bootstrap) = (id(0, 1), id(0, 2), id(0, 3), id(1, 0));
    let table = table(&[alive.clone(), dead.clone()]);
    table.add_bootstrap(bootstrap.clone(), node(0), 0);
    table.answered(&bootstrap, 0);
    let mut now = 0;
    for missed in 1..=MAX_MISSED_PINGS + 1 {
        assert!(active(&table).contains(&dead), "it missed {} pings", missed - 1);
        assert_eq!(ping_all(&table, now).len(), 3);
        assert!(ping_all(&table, now + PING_INTERVAL - 1).is_empty(), "too early");
        table.answered(&alive, now);
        table.answered(&bootstrap, now);
        now += PING_INTERVAL;
    }
    assert_eq!(active(&table), HashSet::from([alive.clone(), bootstrap.clone()]));
    assert!(ids(table.all()).contains(&dead), "it is a backup now");

    // It is pinged less and less often, but the node from the configuration is not.
    let mut pings = 0;
    let mut bootstrap_pings = Vec::new();
    for second in now..now + 24 * 3600 {
        let pinged = ids(table.to_ping(second));
        pings += u32::from(pinged.contains(&dead));
        if pinged.contains(&alive) {
            table.answered(&alive, second);
        }
        if pinged.contains(&bootstrap) {
            bootstrap_pings.push(second - now);
        }
    }
    assert!((24 * 60..24 * 60 + 20).contains(&bootstrap_pings.len()));
    assert!((10..60).contains(&pings), "{pings} pings in a day");
    table.add(waiting, node(0), 0);
    table.answered(&dead, now);
    assert!(active(&table).contains(&dead), "it answers again");
}

#[test]
fn a_node_that_comes_back_is_pinged_soon() {
    let (away, there) = (id(0, 1), id(0, 2));
    let table = NodeTable::new(OWN_ID);
    table.add(away.clone(), node(0), 0);
    let last = (0..24 * 3600).filter(|now| !table.to_ping(*now).is_empty()).last().unwrap();
    let start = last + 1000;
    assert!((last + 1..start).all(|now| table.to_ping(now).is_empty()));
    // It sends queries again and again, which must not cause a ping each time.
    let pinged = |id: &Arc<KeyId>, range: std::ops::Range<u32>| -> Vec<u32> {
        let mut ret = Vec::new();
        for n in range {
            table.contacted(id, start + n);
            if ids(table.to_ping(start + n)).contains(id) {
                ret.push(n)
            }
        }
        ret
    };
    assert_eq!(pinged(&away, 0..12), [5, 11]);
    // An active node is pinged as always.
    table.add(there.clone(), node(0), start + 100);
    table.to_ping(start + 100);
    table.answered(&there, start + 100);
    assert_eq!(pinged(&there, 101..170), [160]);
}

#[test]
fn a_bootstrap_node_that_starts_late_is_found_soon() {
    let table = NodeTable::new(OWN_ID);
    table.add_bootstrap(id(0, 1), node(0), 0);
    let pinged = |range: std::ops::Range<u32>| -> Vec<u32> {
        range.filter(|now| !table.to_ping(*now).is_empty()).collect()
    };
    assert_eq!(pinged(0..80), [0, 5, 15, 30, 50, 75]);
    table.answered(&id(0, 1), 80);
    assert_eq!(pinged(81..300), [105, 165, 225, 285]);
}

#[test]
fn a_dead_backup_node_is_replaced_after_a_while() {
    let table = NodeTable::new(OWN_ID);
    for n in 0..BUCKET_SIZE as u32 {
        assert!(table.add(id(0, n), node(0), n));
    }
    let new = id(0, 100);
    assert!(!table.add(new.clone(), node(0), REPLACE_AFTER), "too early");
    assert!(table.add(new.clone(), node(0), REPLACE_AFTER + 1));
    let nodes = ids(table.all());
    assert!(nodes.contains(&new) && !nodes.contains(&id(0, 0)), "the oldest one goes first");
    assert_eq!(nodes.len(), BUCKET_SIZE);
}

#[test]
fn an_answer_names_the_nearest_active_nodes() {
    let table = table(&[1, 2, 3, 4, 5].map(|n| id(0, n)));
    for n in 1..=6 {
        // The version tells which node it is.
        table.add(id(0, n), node(n as i32), 0);
    }
    let nearest = |limit| -> Vec<i32> {
        table.nearest(id(0, 6).data(), limit).iter().map(|node| node.version).collect()
    };
    // 6 ^ 4 = 2, 6 ^ 5 = 3, 6 ^ 2 = 4, 6 ^ 3 = 5, 6 ^ 1 = 7, and the sixth one never answered.
    assert_eq!(nearest(3), [4, 5, 2]);
    assert_eq!(nearest(10), [4, 5, 2, 3, 1]);
}

#[test]
fn only_a_newer_record_replaces_a_known_one() {
    let table = table(&[id(0, 1)]);
    table.add_bootstrap(id(0, 2), node(5), 0);
    for (version, expected) in [(5, 5), (4, 5), (6, 6)] {
        for n in [1, 2] {
            assert!(table.add(id(0, n), node(version), 0));
            assert_eq!(table.get(&id(0, n)).unwrap().object.version, expected);
        }
    }
    assert_eq!(table.all().len(), 2);
    // A node that is known already may be named in the configuration too.
    table.add_bootstrap(id(0, 1), node(7), 0);
    assert_eq!(table.all().len(), 2);
}

#[test]
fn a_value_is_kept_by_the_nodes_nearest_to_its_key() {
    let far = *id(0, 0).data();
    let near = *id(7, 0).data();
    let table = NodeTable::new(OWN_ID);
    let add = |nodes: std::ops::Range<u32>, answers: bool| {
        for n in nodes {
            // Nodes in the bucket of the far key, and in those that are nearer to it than we are
            let id = id(0, n * 7 + 1);
            table.add_bootstrap(id.clone(), node(0), 0);
            if answers {
                table.answered(&id, 0);
            }
        }
    };
    add(0..1000, false);
    assert!(table.is_near(&far), "nodes that never answered do not count");
    add(0..MAX_NEARER_NODES as u32 - 1, true);
    assert!(table.is_near(&far));
    add(0..MAX_NEARER_NODES as u32, true);
    assert!(!table.is_near(&far) && table.is_near(&near) && table.is_near(&OWN_ID));
}

#[test]
fn a_lookup_asks_backup_nodes_last() {
    let table = table(&[id(0, 1), id(0, 2)]);
    table.add_bootstrap(id(0, 3), node(0), 0);
    for n in 4..=6 {
        table.add(id(0, n), node(0), 0);
    }
    // Only the first of these get active places.
    let answering = BUCKET_SIZE as u32 + 2;
    for n in 0..answering {
        table.add(id(1, n), node(0), 0);
        table.answered(&id(1, n), 0);
    }
    let key = Arc::new(*id(0, 6).data());
    let own_id = KeyId::from_data(OWN_ID);
    let lookup = || DhtIterator::new(key.clone(), &own_id, &table);
    let rest = |mut iter: DhtIterator| -> Vec<_> {
        std::iter::from_fn(|| iter.next(0)).map(|(id, _)| id).collect()
    };

    // No node answers. The nearest of each kind come first: 6 ^ 2 = 4, 6 ^ 3 = 5, 6 ^ 1 = 7.
    let asked = rest(lookup());
    assert_eq!(asked.len(), 6 + answering as usize);
    assert_eq!(asked[..3], [2, 3, 1].map(|n| id(0, n)));
    let waiting = HashSet::from([id(1, answering - 2), id(1, answering - 1)]);
    assert_eq!(asked[3 + BUCKET_SIZE..][..2].iter().cloned().collect::<HashSet<_>>(), waiting);
    assert_eq!(asked[5 + BUCKET_SIZE..], [6, 4, 5].map(|n| id(0, n)));

    // If one answers, those that never did are not asked.
    let mut iter = lookup();
    let first = iter.next(0).unwrap();
    iter.answered(first, Vec::new());
    assert_eq!(rest(iter).len(), 2 + answering as usize);

    // They are not asked either while others may still answer.
    let mut iter = lookup();
    let mut running = 0;
    while iter.next(running).is_some() {
        running += 1;
    }
    assert_eq!(running, 3 + answering as usize);
    assert!(!iter.is_finished());
    assert_eq!(rest(iter).len(), 3);

    // If enough answer, only nodes that are nearer are asked.
    let named = |range: std::ops::Range<u32>| range.map(|n| (id(0, n), node(0))).collect();
    for (range, nearest) in [(0..0, 3), (100..200, 10), (4..7, 6)] {
        let mut iter = lookup();
        let mut asked = Vec::new();
        while let Some(node) = iter.next(0) {
            asked.push(node.0.clone());
            iter.answered(node, if asked.len() == 1 { named(range.clone()) } else { Vec::new() });
        }
        assert_eq!(asked.len(), 10, "{range:?}");
        assert_eq!(asked.iter().filter(|id| id.data()[0] == 0x80).count(), nearest, "{range:?}");
    }

    // A lookup ends even if each answer names nodes that are still nearer.
    let mut iter = lookup();
    let mut asked = 0;
    while iter.next(0).is_some() {
        asked += 1;
        iter.answered((id(1, asked), node(0)), named(1000 * asked..1000 * asked + 10));
    }
    assert!(asked <= 50, "{asked} nodes asked");
}

/// Dead nodes name themselves to this node and to the one that it starts with. The addresses of
/// others must still be found.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dead_nodes_do_not_stop_lookups() {
    for (test, dead) in [0u32, 100, 1_000, 10_000].into_iter().enumerate() {
        let (port, seed) = (4230 + 10 * test as u16, 130 + 10 * test as u8);
        let mut nodes = Vec::new();
        for n in 0..7 {
            let dht = dht_at(port + n, seed + n as u8).await;
            dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
            nodes.push(dht);
        }
        let bootstrap = nodes[0].get_signed_node().unwrap();
        for dht in &nodes[1..] {
            dht.add_peer(&bootstrap).unwrap().unwrap();
        }
        for n in 0..dead {
            let mut secret = [test as u8; 32];
            secret[..4].copy_from_slice(&n.to_be_bytes());
            let key: Arc<dyn KeyOption> =
                Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&secret).unwrap();
            // Nobody listens there.
            let mut node = signed_node(&nodes[0], &key);
            let nowhere = Address::Adnl_Address_Udp(Udp { ip: 0x7f00_0001, port: 9 });
            node.addr_list.addrs = vec![nowhere].into();
            let node = node.sign(&key).unwrap();
            for dht in &nodes[..2] {
                ask(dht, key.id(), node.clone()).await;
            }
        }
        let start = Instant::now();
        for dht in &nodes[2..] {
            assert!(dht.store_ip_address(dht.key()).await.unwrap(), "{dead} dead nodes");
        }
        let stored = start.elapsed();
        let start = Instant::now();
        for dht in &nodes[2..] {
            let mut context =
                AddressSearchContext::with_params(dht.key().id(), DhtSearchPolicy::FastSearch(5))
                    .unwrap();
            let mut found = nodes[1].find_address(&mut context).await.unwrap();
            while found.is_none() && context.can_iterate() {
                found = nodes[1].find_address(&mut context).await.unwrap();
            }
            assert!(found.is_some(), "{dead} dead nodes");
        }
        println!("{dead} dead nodes: stored in {stored:?}, found in {:?}", start.elapsed());
        assert!(start.elapsed() < Duration::from_secs(60));

        let start = Instant::now();
        assert!(nodes[1].store_ip_address(nodes[1].key()).await.unwrap(), "{dead} dead nodes");
        let stored = start.elapsed();
        let start = Instant::now();
        let mut context =
            AddressSearchContext::with_params(&id(0, 0), DhtSearchPolicy::FullSearch(5)).unwrap();
        assert!(nodes[1].find_address(&mut context).await.unwrap().is_none());
        println!("{dead} dead nodes known: stored in {stored:?}, missing in {:?}", start.elapsed());
        assert!(stored.max(start.elapsed()) < Duration::from_secs(4));
        let known = nodes[1].network.nodes.all().len();
        assert!(known <= 6 + 14 * BUCKET_SIZE, "{known} nodes known");
        for dht in &nodes {
            dht.adnl.stop().await;
        }
    }
}

#[test]
fn a_node_that_misses_pings_is_asked_last() {
    let (alive, dead) = (id(0, 1), id(0, 2));
    let (bootstrap, dead_bootstrap) = (id(0, 3), id(0, 4));
    let table = table(&[alive.clone(), dead.clone()]);
    table.add_bootstrap(bootstrap.clone(), node(0), 0);
    table.add_bootstrap(dead_bootstrap.clone(), node(0), 0);
    let silent = || -> HashSet<_> {
        let nodes = table.for_lookup().into_iter();
        nodes.filter(|(rank, _)| *rank != Rank::First).map(|(_, (id, _))| id).collect()
    };
    assert!(silent().is_empty(), "nobody was pinged yet");
    ping_all(&table, 0);
    assert!(silent().is_empty(), "the answers may still arrive");
    table.answered(&alive, 0);
    table.answered(&bootstrap, 0);
    ping_all(&table, PING_INTERVAL);
    assert_eq!(silent(), HashSet::from([dead.clone(), dead_bootstrap.clone()]));
    table.answered(&dead, PING_INTERVAL);
    table.answered(&dead_bootstrap, PING_INTERVAL);
    assert!(silent().is_empty(), "they answer again");
}

/// A node of the configuration that is gone must not make each lookup wait for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_bootstrap_node_does_not_delay_lookups() {
    let (server, client) = (dht_at(4290, 175).await, dht_at(4291, 176).await);
    let gone = dht_at(4292, 177).await;
    for dht in [&server, &gone] {
        client.add_peer(&dht.get_signed_node().unwrap()).unwrap().unwrap();
    }
    for dht in [&server, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    // Until it has missed two pings
    tokio::time::sleep(Duration::from_secs(8)).await;
    let start = Instant::now();
    let stored = client.store_ip_address(client.key()).await;
    let mut context =
        AddressSearchContext::with_params(&id(0, 0), DhtSearchPolicy::FastSearch(5)).unwrap();
    let found = client.find_address(&mut context).await;
    let time = start.elapsed();
    server.adnl.stop().await;
    client.adnl.stop().await;
    assert!(stored.unwrap() && found.unwrap().is_none());
    assert!(time < Duration::from_secs(2), "{time:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nodes_become_active_without_any_lookup() {
    let (server, client) = (dht_at(4270, 170).await, dht_at(4271, 171).await);
    client.add_peer(&server.get_signed_node().unwrap()).unwrap().unwrap();
    for dht in [&server, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    // The client pings the server, which then pings the client.
    let start = Instant::now();
    let both_active = || {
        let answers = |dht: &DhtNode| dht.network.nodes.nearest(&OWN_ID, 10).len();
        answers(&server) == 1 && answers(&client) == 1
    };
    while !both_active() && start.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ok = both_active();
    server.adnl.stop().await;
    client.adnl.stop().await;
    assert!(ok);
}

/// Others look for the address of a new node at once, so it does not wait for dead nodes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_value_is_stored_before_a_dead_node_times_out() {
    let (server, client) = (dht_at(4280, 180).await, dht_at(4281, 181).await);
    let gone = dht_at(4282, 182).await;
    for dht in [&server, &gone] {
        client.add_peer(&dht.get_signed_node().unwrap()).unwrap().unwrap();
    }
    for dht in [&server, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let key = DhtNode::dht_key_from_key_id(client.key().id(), "address");
    let key = hash(key).unwrap();
    let storing = {
        let client = client.clone();
        tokio::spawn(async move { client.store_ip_address(client.key()).await })
    };
    let start = Instant::now();
    while server.network.search_dht_key(&key).is_none() && start.elapsed().as_secs() < 10 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let time = start.elapsed();
    let stored = storing.await.unwrap();
    server.adnl.stop().await;
    client.adnl.stop().await;
    assert!(stored.unwrap());
    // A query lasts at least 500 ms if there is no answer.
    assert!(time < Duration::from_millis(400), "{time:?}");
}

/// Names nodes to everybody who asks for some.
struct Names(Vec<Node>);

#[async_trait::async_trait]
impl Subscriber for Names {
    async fn try_consume_query(&self, object: TLObject, _: &AdnlPeers) -> Result<QueryResult> {
        match object.downcast::<FindNode>() {
            Ok(_) => QueryResult::consume(
                NamedNodes { nodes: self.0.clone().into() },
                #[cfg(feature = "telemetry")]
                None,
            ),
            Err(object) => Ok(QueryResult::Rejected(object)),
        }
    }

    async fn try_consume_query_bundle(
        &self,
        mut objects: Vec<TLObject>,
        peers: &AdnlPeers,
    ) -> Result<QueryResult> {
        let Some(query) = objects.pop() else { return Ok(QueryResult::RejectedBundle(objects)) };
        Ok(match self.try_consume_query(query, peers).await? {
            QueryResult::Rejected(query) => QueryResult::RejectedBundle(vec![query]),
            result => result,
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_adds_as_many_nodes_as_were_asked_for() {
    let (node, liar) = (dht_at(4272, 172).await, dht_at(4273, 173).await);
    // These nodes exist nowhere.
    let named = (0..60).map(|n| signed_node(&liar, &key(n))).collect();
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    liar.adnl.start_over_udp(vec![Arc::new(Names(named))]).await.unwrap();
    let to = node.add_peer(&liar.get_signed_node().unwrap()).unwrap().unwrap();
    let answered = node.find_dht_nodes(&to).await;
    let known = node.network.nodes.all().len();
    // After the pings they are peers, but not such that stay forever.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let inbound = node.adnl.ingress_stats().inbound_peers;
    node.adnl.stop().await;
    liar.adnl.stop().await;
    assert!(answered.unwrap());
    assert_eq!((known, inbound), (11, 10));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn values_for_nearer_nodes_are_refused() {
    let dht = dht_at(4274, 174).await;
    let owner = key(175);
    let value = DhtNode::sign_value("address", b"any".to_vec(), &owner).unwrap();
    let value_key = hash(value.key.key.clone()).unwrap();
    let nodes = &dht.network.nodes;
    let near = |n: usize| {
        let mut id = value_key;
        id[31] ^= n as u8;
        KeyId::from_data(id)
    };
    let store = || {
        dht.process_store(&dht.network, Store { value: value.clone() }, Sender::Unproven).is_ok()
    };
    for n in 0..MAX_NEARER_NODES {
        nodes.add_bootstrap(near(n), node(0), 0);
        nodes.answered(&near(n), 0);
        assert_eq!(store(), n + 1 < MAX_NEARER_NODES, "{} nodes are nearer", n + 1);
    }
}
