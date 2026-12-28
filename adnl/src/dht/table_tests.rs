// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Anybody can name DHT nodes that do not exist. They must not push out the nodes that answer.
use super::*;
use crate::{
    adnl::common::{hash, AdnlPeers, QueryResult, Subscriber},
    dht::{
        lookup::DhtIterator,
        querying_peer_tests::{ask, dht_at, dht_at_ip, key, signed_node},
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

/// Each node has an address of its own.
fn address(id: &KeyId) -> Option<u32> {
    let id = id.data();
    Some(u32::from_be_bytes([id[0], id[29], id[30], id[31]]))
}

fn node(version: i32) -> Arc<NodeObject> {
    let object = Node { version, ..Default::default() };
    Arc::new(NodeObject { object, counter: Arc::new(AtomicU64::new(0)).into() })
}

fn table(nodes: &[Arc<KeyId>]) -> NodeTable {
    let table = NodeTable::new(OWN_ID);
    for id in nodes {
        assert!(table.add(id.clone(), node(0), None, 0));
        table.answered(id, address(id));
    }
    table
}

fn ids(nodes: Vec<NodeWithId>) -> HashSet<Arc<KeyId>> {
    nodes.into_iter().map(|(id, _)| id).collect()
}

fn active(table: &NodeTable) -> HashSet<Arc<KeyId>> {
    let nodes = table.lock();
    let active = nodes.buckets.values().flat_map(|bucket| &bucket.active);
    active
        .filter(|node| node.is_ready)
        .chain(&nodes.bootstrap)
        .map(|node| node.id.clone())
        .collect()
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
        table.add(id(0, n), node(0), None, n);
    }
    let nodes = ids(table.all());
    assert_eq!(nodes.len(), 1 + good.len() + BUCKET_SIZE);
    assert!(nodes.contains(&bootstrap) && good.iter().all(|id| nodes.contains(id)));
    // Other buckets have places of their own.
    assert!(table.add(id(1, 1), node(0), None, 0));
    assert!(!table.add(KeyId::from_data(OWN_ID), node(0), None, 0), "this node itself");
}

#[test]
fn a_node_gets_an_active_place_when_it_answers() {
    let table = NodeTable::new(OWN_ID);
    let nodes: Vec<_> = (0..2 * BUCKET_SIZE as u32).map(|n| id(0, n)).collect();
    let (first, second) = nodes.split_at(BUCKET_SIZE);
    for id in first {
        assert!(table.add(id.clone(), node(0), None, 0));
    }
    assert!(active(&table).is_empty() && table.nearest(&OWN_ID, 100).is_empty());
    for id in first {
        table.answered(id, address(id));
    }
    assert_eq!(active(&table), first.iter().cloned().collect());
    assert_eq!(table.nearest(&OWN_ID, 100).len(), BUCKET_SIZE);

    // All active places are taken now. These wait until one is free.
    for id in second {
        assert!(table.add(id.clone(), node(0), None, 0));
        table.answered(id, address(id));
    }
    assert_eq!(active(&table), first.iter().cloned().collect());
    assert!(!table.add(id(0, 1000), node(0), None, 1000), "a node that answers keeps its place");
}

#[test]
fn a_node_that_stops_to_answer_loses_its_place() {
    let (alive, dead, waiting, bootstrap) = (id(0, 1), id(0, 2), id(0, 3), id(1, 0));
    let table = table(&[alive.clone(), dead.clone()]);
    table.add_bootstrap(bootstrap.clone(), node(0), 0);
    table.answered(&bootstrap, address(&bootstrap));
    let mut now = 0;
    for missed in 1..=MAX_MISSED_PINGS + 1 {
        assert!(active(&table).contains(&dead), "it missed {} pings", missed - 1);
        assert_eq!(ping_all(&table, now).len(), 3);
        assert!(ping_all(&table, now + PING_INTERVAL - 1).is_empty(), "too early");
        table.answered(&alive, address(&alive));
        table.answered(&bootstrap, address(&bootstrap));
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
            table.answered(&alive, address(&alive));
        }
        if pinged.contains(&bootstrap) {
            bootstrap_pings.push(second - now);
        }
    }
    assert!((24 * 60..24 * 60 + 20).contains(&bootstrap_pings.len()));
    assert!((10..60).contains(&pings), "{pings} pings in a day");
    table.add(waiting, node(0), None, 0);
    table.answered(&dead, address(&dead));
    assert!(active(&table).contains(&dead), "it answers again");
}

#[test]
fn a_node_that_comes_back_is_pinged_soon() {
    let (away, there) = (id(0, 1), id(0, 2));
    let table = NodeTable::new(OWN_ID);
    table.add(away.clone(), node(0), None, 0);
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
    table.add(there.clone(), node(0), None, start + 100);
    table.to_ping(start + 100);
    table.answered(&there, address(&there));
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
    table.answered(&id(0, 1), address(&id(0, 1)));
    assert_eq!(pinged(81..300), [105, 165, 225, 285]);
}

#[test]
fn a_dead_backup_node_is_replaced_after_a_while() {
    let table = NodeTable::new(OWN_ID);
    for n in 0..BUCKET_SIZE as u32 {
        assert!(table.add(id(0, n), node(0), None, n));
    }
    let new = id(0, 100);
    assert!(!table.add(new.clone(), node(0), None, REPLACE_AFTER), "too early");
    assert!(table.add(new.clone(), node(0), None, REPLACE_AFTER + 1));
    let nodes = ids(table.all());
    assert!(nodes.contains(&new) && !nodes.contains(&id(0, 0)), "the oldest one goes first");
    assert_eq!(nodes.len(), BUCKET_SIZE);
}

#[test]
fn an_answer_names_the_nearest_active_nodes() {
    let table = table(&[1, 2, 3, 4, 5].map(|n| id(0, n)));
    for n in 1..=6 {
        // The version tells which node it is.
        table.add(id(0, n), node(n as i32), None, 0);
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
            assert!(table.add(id(0, n), node(version), None, 0));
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
                table.answered(&id, address(&id));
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
        table.add(id(0, n), node(0), None, 0);
    }
    // Only the first of these get active places.
    let answering = BUCKET_SIZE as u32 + 2;
    for n in 0..answering {
        table.add(id(1, n), node(0), None, 0);
        table.answered(&id(1, n), address(&id(1, n)));
    }
    let key = Arc::new(*id(0, 6).data());
    let own_id = KeyId::from_data(OWN_ID);
    let lookup = || DhtIterator::new(key.clone(), &own_id, &table);
    let rest = |mut iter: DhtIterator| -> Vec<_> {
        std::iter::from_fn(|| iter.next(0)).map(|(id, _)| id).collect()
    };

    // No node answers. That from the configuration comes first, then the nearest of each kind:
    // 6 ^ 2 = 4, 6 ^ 1 = 7.
    let asked = rest(lookup());
    assert_eq!(asked.len(), 6 + answering as usize);
    assert_eq!(asked[..3], [3, 2, 1].map(|n| id(0, n)));
    let waiting = HashSet::from([id(1, answering - 2), id(1, answering - 1)]);
    assert_eq!(asked[3 + BUCKET_SIZE..][..2].iter().cloned().collect::<HashSet<_>>(), waiting);
    assert_eq!(asked[5 + BUCKET_SIZE..], [6, 4, 5].map(|n| id(0, n)));

    // If one answers, those that never did are not asked.
    let mut iter = lookup();
    let first = iter.next(0).unwrap();
    iter.answered(first, None, Vec::new());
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
            iter.answered(
                node,
                None,
                if asked.len() == 1 { named(range.clone()) } else { Vec::new() },
            );
        }
        assert!((10..=11).contains(&asked.len()), "{range:?}: {}", asked.len());
        assert_eq!(asked.iter().filter(|id| id.data()[0] == 0x80).count(), nearest, "{range:?}");
    }

    // A lookup ends even if each answer names nodes that are still nearer.
    let mut iter = lookup();
    let mut asked = 0;
    while iter.next(0).is_some() {
        asked += 1;
        iter.answered((id(1, asked), node(0)), None, named(1000 * asked..1000 * asked + 10));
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
        nodes.filter(|(rank, _)| *rank == Rank::Silent).map(|(_, (id, _))| id).collect()
    };
    assert!(silent().is_empty(), "nobody was pinged yet");
    ping_all(&table, 0);
    assert!(silent().is_empty(), "the answers may still arrive");
    table.answered(&alive, address(&alive));
    table.answered(&bootstrap, address(&bootstrap));
    ping_all(&table, PING_INTERVAL);
    assert_eq!(silent(), HashSet::from([dead.clone(), dead_bootstrap.clone()]));
    table.answered(&dead, address(&dead));
    table.answered(&dead_bootstrap, address(&dead_bootstrap));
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
        nodes.answered(&near(n), address(&near(n)));
        assert_eq!(store(), n + 1 < MAX_NEARER_NODES, "{} nodes are nearer", n + 1);
    }
}

/// Add nodes with these numbers to the bucket and let them answer from one address.
fn add_all(table: &NodeTable, bucket: u8, nodes: std::ops::Range<u32>, address: u32, now: u32) {
    for id in nodes.map(|n| id(bucket, n)) {
        table.add(id.clone(), node(0), Some(address), now);
        table.answered(&id, Some(address));
    }
}

fn count(nodes: &HashSet<Arc<KeyId>>, numbers: std::ops::Range<u32>) -> usize {
    numbers.filter(|n| nodes.contains(&id(0, *n))).count()
}

#[test]
fn addresses_take_turns() {
    let nodes = [(1, 'a'), (1, 'b'), (1, 'c'), (2, 'd'), (1, 'e'), (1, 'f'), (2, 'g'), (3, 'h')];
    let order = |nodes: &[(u32, char)]| -> String {
        take_turns(nodes, |(address, _)| Some(*address)).iter().map(|(_, name)| *name).collect()
    };
    assert_eq!(order(&nodes), "abdghcef");
    assert_eq!(order(&nodes[..3]), "abc");
    assert_eq!(order(&[]), "");
}

#[test]
fn one_address_takes_no_places_that_others_need() {
    let table = NodeTable::new(OWN_ID);
    // Many keys on one address come first. While nobody else is there they have all places.
    add_all(&table, 0, 0..100, 1, 0);
    assert_eq!(count(&active(&table), 0..100), BUCKET_SIZE);
    assert_eq!(table.all().len(), 2 * BUCKET_SIZE);

    // A name is not enough to take a place of a node that answers, also not one with an address
    // that is the same.
    assert!(!table.add(id(0, 200), node(0), None, 1000));
    assert!(!table.add(id(0, 200), node(0), Some(1), 1000));
    for n in 200..218 {
        assert!(table.add(id(0, n), node(0), Some(n), 1000), "node {n}");
        table.answered(&id(0, n), Some(n));
    }
    assert_eq!(count(&active(&table), 0..100), 2);
    assert_eq!(count(&active(&table), 200..218), BUCKET_SIZE - 2);
    assert_eq!(table.all().len(), 2 * BUCKET_SIZE);
    // The others keep their places when still more keys come.
    let before = active(&table);
    add_all(&table, 0, 300..400, 1, 2000);
    add_all(&table, 0, 400..420, 400, 2000);
    assert_eq!(active(&table), before);
}

/// Anybody can name dead nodes again and again. They do not keep a new node out.
#[test]
fn a_node_with_a_proven_address_needs_no_free_place() {
    let table = NodeTable::new(OWN_ID);
    let mut dead = 100;
    for now in 0..600 {
        for _ in 0..3 {
            dead += 1;
            table.add(id(0, dead), node(0), None, now);
        }
        if now % 100 == 50 {
            let new = id(0, now / 100);
            assert!(table.add(new.clone(), node(0), address(&new), now));
            table.answered(&new, address(&new));
        }
    }
    assert_eq!(active(&table), (0..6).map(|n| id(0, n)).collect());

    // Nor does a new one take the place of a node that answers while there are such names.
    let table = NodeTable::new(OWN_ID);
    let on_one_server = 0..BUCKET_SIZE as u32 + 2;
    add_all(&table, 0, on_one_server.clone(), 1, 0);
    for n in 100..200 {
        table.add(id(0, n), node(0), None, 0);
    }
    assert_eq!(table.all().len(), 2 * BUCKET_SIZE);
    assert!(table.add(id(0, 200), node(0), Some(2), 1));
    let known = ids(table.all());
    assert!(known.contains(&id(0, 200)));
    assert_eq!(count(&known, on_one_server), BUCKET_SIZE + 2);
}

/// While the network is gone no node answers. They are all there when it comes back.
#[test]
fn nodes_keep_their_places_without_a_network() {
    let table = NodeTable::new(OWN_ID);
    let all: HashSet<_> = (0..2 * BUCKET_SIZE as u32).map(|n| id(0, n)).collect();
    for id in &all {
        table.add(id.clone(), node(0), None, 0);
        table.answered(id, address(id));
    }
    for now in 0..3600 {
        table.to_ping(now);
    }
    assert!(active(&table).is_empty());
    assert_eq!(ids(table.all()), all);
    // One that answers again needs a place, and all are taken by those that do not.
    let back = table.lock().buckets.values().flat_map(|b| &b.backup).next().unwrap().id.clone();
    table.answered(&back, address(&back));
    assert_eq!(active(&table), HashSet::from([back]));
    assert_eq!(ids(table.all()), all);
}

/// Nobody can choose the keys of the nodes in the configuration, so each lookup and store uses them.
#[test]
fn nodes_from_the_configuration_are_always_asked() {
    let table = NodeTable::new(OWN_ID);
    // More than the nodes that a lookup looks for
    let configured: HashSet<_> = (0..12).map(|n| id(3, n)).collect();
    for id in &configured {
        table.add_bootstrap(id.clone(), node(0), 0);
    }
    for n in 0..100 {
        table.add(id(n as u8 % 2, n), node(0), None, 0);
        table.answered(&id(n as u8 % 2, n), Some(n));
    }
    let key = Arc::new(*id(0, 0).data());
    let mut iter = DhtIterator::new(key, &KeyId::from_data(OWN_ID), &table);
    while let Some(next) = iter.next(0) {
        let address = address(&next.0);
        iter.answered(next, address, Vec::new());
    }
    let chosen: HashSet<_> = iter.nearest().map(|(id, _)| id.clone()).collect();
    assert!(configured.is_subset(&chosen));
    assert_eq!(chosen.len(), 10 + configured.len());
}

/// Several honest nodes on one server
#[test]
fn nodes_on_one_address_keep_their_places_while_there_is_room() {
    let table = NodeTable::new(OWN_ID);
    add_all(&table, 0, 0..6, 1, 0);
    // Others come, go and come back.
    for round in 0..5 {
        let now = 1000 * round;
        add_all(&table, 0, 10..14, 2 + round, now);
        assert_eq!(count(&active(&table), 0..20), BUCKET_SIZE, "round {round}");
        for second in now..now + 600 {
            for (id, _) in table.to_ping(second) {
                if id.data()[31] < 6 {
                    table.answered(&id, Some(1));
                }
            }
            assert_eq!(count(&active(&table), 0..6), 6, "second {second}");
        }
        assert_eq!(count(&active(&table), 10..14), 0);
    }
}

#[test]
fn one_address_does_not_keep_values_from_a_node() {
    let far = *id(0, 0).data();
    for (addresses, is_near) in [(1, true), (9, true), (10, false), (100, false)] {
        let table = NodeTable::new(OWN_ID);
        for n in 0..100 {
            table.add_bootstrap(id(0, n + 1), node(0), 0);
            table.answered(&id(0, n + 1), Some(n % addresses));
        }
        assert_eq!(table.is_near(&far), is_near, "{addresses} addresses");
    }
}

#[test]
fn an_answer_names_nodes_of_other_addresses_too() {
    let table = NodeTable::new(OWN_ID);
    for n in 1..=100 {
        table.add_bootstrap(id(0, n), node(n as i32), 0);
        table.answered(&id(0, n), Some(if n > 90 { n } else { 0 }));
    }
    let named: Vec<_> = table.nearest(id(0, 0).data(), 10).iter().map(|n| n.version).collect();
    // 96 to 98 and 91 to 95 of other addresses. The nearest one is that with the lowest number.
    assert_eq!(named, [1, 2, 91, 92, 93, 94, 95, 96, 97, 98]);
    let far = id(1, 0);
    assert_eq!(table.nearest(far.data(), 100).len(), 100);
}

/// A lookup in a network where `liars` nodes of `addresses` addresses are nearest to the key and
/// name each other. Returns the honest ones among those that get a value, and all of these.
fn lookup_among_liars(liars: u32, addresses: u32, honest: &[u32]) -> (usize, usize) {
    let table = NodeTable::new(OWN_ID);
    let all_honest = 1000..1000 + honest.len() as u32;
    for n in [0, 1, 1000, 1001].into_iter().filter(|n| *n < liars || *n >= 1000) {
        table.add(id(0, n), node(0), None, 0);
        table.answered(&id(0, n), Some(n));
    }
    let key = Arc::new(*id(0, 0).data());
    let mut iter = DhtIterator::new(key, &KeyId::from_data(OWN_ID), &table);
    let mut asked = 0;
    while let Some(next) = iter.next(0) {
        asked += 1;
        let n = u32::from_be_bytes(next.0.data()[28..].try_into().unwrap());
        let (address, named) = if n < 1000 {
            let start = (asked * 10) % liars.max(1);
            (n % addresses, (start..start + 10).filter(|n| *n < liars).collect::<Vec<_>>())
        } else {
            (honest[n as usize - 1000], all_honest.clone().collect())
        };
        let named = named.into_iter().map(|n| (id(0, n), node(0))).collect();
        iter.answered(next, Some(address), named);
    }
    assert!(asked <= 50, "{asked} nodes asked");
    let chosen: Vec<_> = iter.nearest().map(|(id, _)| id.data()[30] >= 3).collect();
    (chosen.iter().filter(|is_honest| **is_honest).count(), chosen.len())
}

#[test]
fn a_lookup_finds_nodes_of_other_addresses() {
    let own_addresses: Vec<u32> = (100..120).collect();
    let (honest, all) = lookup_among_liars(100, 1, &own_addresses);
    assert_eq!((honest, all), (8, 18), "the ten nearest ones get the value too");
    let (honest, _) = lookup_among_liars(100, 3, &own_addresses);
    assert_eq!(honest, 4);
    // All honest nodes on one server share the places with the other address.
    let (honest, _) = lookup_among_liars(100, 1, &[100; 20]);
    assert!(honest >= 4, "{honest}");
    // Without liars nothing changes, whatever the addresses are.
    assert_eq!(lookup_among_liars(0, 1, &own_addresses), (10, 10));
    assert_eq!(lookup_among_liars(0, 1, &[100; 20]), (10, 10));
}

/// Anybody can claim the address of somebody else.
#[test]
fn a_claimed_address_does_not_count() {
    let table = NodeTable::new(OWN_ID);
    let claims = signed_with_address(0x7f000001);
    for n in 0..3 {
        table.add(id(0, n), claims.clone(), None, 0);
        table.answered(&id(0, n), Some(n));
    }
    table.add(id(0, 100), node(0), None, 0);
    table.answered(&id(0, 100), Some(100));
    let lookup = || {
        let key = Arc::new(*id(0, 0).data());
        DhtIterator::new(key, &KeyId::from_data(OWN_ID), &table)
    };
    for (address, next) in [(0x7f000002, 2), (0x7f000001, 100)] {
        let mut iter = lookup();
        for n in 0..2 {
            let node = iter.next(0).unwrap();
            assert_eq!(node.0, id(0, n));
            iter.answered(node, Some(address), Vec::new());
        }
        assert_eq!(iter.next(0).unwrap().0, id(0, next), "they answered from {address:x}");
    }
}

fn signed_with_address(ip: i32) -> Arc<NodeObject> {
    let addrs = vec![Address::Adnl_Address_Udp(Udp { ip, port: 1 })].into();
    let mut object = Node { id: (&key(1)).try_into().unwrap(), ..Default::default() };
    object.addr_list.addrs = addrs;
    Arc::new(NodeObject { object, counter: Arc::new(AtomicU64::new(0)).into() })
}

/// Answers with nodes that do not exist and are nearest to the key, new ones each time.
struct NamesDeadNodes(AtomicU64);

#[async_trait::async_trait]
impl Subscriber for NamesDeadNodes {
    async fn try_consume_query(&self, object: TLObject, _: &AdnlPeers) -> Result<QueryResult> {
        let named = (0..10).map(|_| {
            let mut secret = [0xDD; 32];
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            secret[..8].copy_from_slice(&n.to_le_bytes());
            let key = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&secret).unwrap();
            let key: Arc<dyn KeyOption> = key;
            let mut object = Node { id: (&key).try_into().unwrap(), ..Default::default() };
            let udp = Udp { ip: 0x7f000063, port: 9 };
            object.addr_list.addrs = vec![Address::Adnl_Address_Udp(udp)].into();
            object.sign(&key).unwrap()
        });
        match object.downcast::<FindNode>() {
            Ok(_) => QueryResult::consume(
                NamedNodes { nodes: named.collect::<Vec<_>>().into() },
                #[cfg(feature = "telemetry")]
                None,
            ),
            Err(object) => Ok(QueryResult::Rejected(object)),
        }
    }
}

/// Those who look for an address wait for 10 s, and a store is tried again only after it has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dead_nodes_that_others_name_do_not_delay_a_store_for_long() {
    let node = dht_at(4297, 197).await;
    let honest = dht_at_ip("127.0.0.2:4298", 198).await;
    let mut liars = Vec::new();
    for n in 0..4 {
        let liar = dht_at_ip(&format!("127.0.0.{}:4299", 3 + n), 199 + n).await;
        let names = Arc::new(NamesDeadNodes(AtomicU64::new(1000 * u64::from(n))));
        liar.adnl.start_over_udp(vec![names]).await.unwrap();
        node.add_peer(&liar.get_signed_node().unwrap()).unwrap().unwrap();
        liars.push(liar);
    }
    node.add_peer(&honest.get_signed_node().unwrap()).unwrap().unwrap();
    for dht in [&node, &honest] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let start = Instant::now();
    let stored = node.store_ip_address(node.key()).await;
    let time = start.elapsed();
    let value = DhtNode::dht_key_from_key_id(node.key().id(), "address");
    let is_kept = honest.network.search_dht_key(&hash(value).unwrap()).is_some();
    for dht in liars.iter().chain([&node, &honest]) {
        dht.adnl.stop().await;
    }
    assert!(stored.is_ok() && is_kept);
    assert!(time < Duration::from_secs(16), "{time:?}");
}
