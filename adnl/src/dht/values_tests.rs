// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Bad values are neither stored nor believed when another node answers with them.
use super::{
    querying_peer_tests::{dht_at, dht_at_ip, key, signed_node},
    values::Sender,
    *,
};
use futures::future::join_all;
use rtos_api::ton::{
    adnl::address::address::Udp,
    overlay::{membercertificate::MemberCertificate, node::tosign::ToSign},
    pub_::publickey::Unenc,
};
use std::sync::Mutex;

/// Answers each query for a value with the one that it was given, and names no nodes.
struct Answers(Mutex<Option<DhtValue>>);

#[async_trait::async_trait]
impl Subscriber for Answers {
    async fn try_consume_query(&self, object: TLObject, _: &AdnlPeers) -> Result<QueryResult> {
        let Some(value) = self.0.lock().unwrap().clone() else {
            return Ok(QueryResult::Rejected(object));
        };
        let object = match object.downcast::<FindNode>() {
            Ok(_) => {
                return QueryResult::consume(
                    Nodes::default(),
                    #[cfg(feature = "telemetry")]
                    None,
                )
            }
            Err(object) => object,
        };
        match object.downcast::<FindValue>() {
            Ok(_) => QueryResult::consume_boxed(
                ValueFound { value: value.into_boxed() }.into_boxed(),
                #[cfg(feature = "telemetry")]
                None,
            ),
            Err(object) => Ok(QueryResult::Rejected(object)),
        }
    }
}

/// Answers with those of the values that are asked for, without any check of its own.
struct Holds(Vec<DhtValue>);

#[async_trait::async_trait]
impl Subscriber for Holds {
    async fn try_consume_query(&self, object: TLObject, _: &AdnlPeers) -> Result<QueryResult> {
        let query = match object.downcast::<FindValue>() {
            Ok(query) => query,
            Err(object) => return Ok(QueryResult::Rejected(object)),
        };
        match self.0.iter().find(|value| &key_id(value) == query.key.as_slice()) {
            Some(value) => QueryResult::consume_boxed(
                ValueFound { value: value.clone().into_boxed() }.into_boxed(),
                #[cfg(feature = "telemetry")]
                None,
            ),
            None => Ok(QueryResult::Rejected(query.into_tl_object())),
        }
    }
}

/// Sign a value again after a change, with the key of its owner or with another one.
fn signed(mut value: DhtValue, key: &Arc<dyn KeyOption>) -> DhtValue {
    value.signature = Default::default();
    value.key.signature = Default::default();
    value.key = value.key.sign(key).unwrap();
    value.sign(key).unwrap()
}

fn address_value(owner: &Arc<dyn KeyOption>, port: i32) -> DhtValue {
    let list = rtos_api::ton::adnl::addresslist::AddressList {
        addrs: vec![Udp { ip: 0x7f000001, port }.into_boxed()].into(),
        version: Version::get(),
        ..Default::default()
    };
    let list = serialize_boxed(&list.into_boxed()).unwrap();
    DhtNode::sign_value("address", list, owner).unwrap()
}

fn overlay(name: u8) -> (PublicKey, Arc<OverlayShortId>) {
    let id = Overlay { name: vec![name; 32].into() }.into_boxed();
    let short_id = OverlayShortId::from_data(hash_boxed(&id).unwrap());
    (id, short_id)
}

fn overlay_node(overlay_id: &Arc<OverlayShortId>, seed: u8, version: i32) -> OverlayNodeV1 {
    let key = key(seed);
    let overlay = UInt256::with_array(*overlay_id.data());
    let to_sign = ToSign {
        id: rtos_api::ton::adnl::id::short::Short { id: UInt256::with_array(*key.id().data()) },
        overlay: overlay.clone(),
        flags: 0,
        version,
    };
    OverlayNodeV1 {
        id: (&key).try_into().unwrap(),
        overlay,
        flags: 0,
        version,
        signature: key.sign(&serialize_boxed(&to_sign.into_boxed()).unwrap()).unwrap().into(),
        certificate: Default::default(),
    }
}

fn overlay_value(name: u8, nodes: Vec<OverlayNodeV1>) -> DhtValue {
    let (id, short_id) = overlay(name);
    DhtValue {
        key: DhtKeyDescription {
            id,
            key: DhtNode::dht_key_from_key_id(&short_id, "nodes"),
            signature: Default::default(),
            update_rule: UpdateRule::Dht_UpdateRule_OverlayNodes,
        },
        ttl: Version::get() + 3600,
        signature: Default::default(),
        value: serialize_boxed(&OverlayNodesV1 { nodes: nodes.into() }.into_boxed())
            .unwrap()
            .into(),
    }
}

fn from_anybody(id: PublicKey) -> DhtValue {
    let owner = KeyId::from_data(hash_boxed(&id).unwrap());
    DhtValue {
        key: DhtKeyDescription {
            id,
            key: DhtNode::dht_key_from_key_id(&owner, "address"),
            signature: Default::default(),
            update_rule: UpdateRule::Dht_UpdateRule_Anybody,
        },
        signature: Default::default(),
        ..address_value(&key(221), 9)
    }
}

fn key_id(value: &DhtValue) -> DhtKeyId {
    hash(value.key.key.clone()).unwrap()
}

/// Good values, each with the bad ones made from it.
fn cases() -> Vec<(DhtValue, Vec<(&'static str, DhtValue)>)> {
    let (owner, other) = (key(221), key(222));
    let good = address_value(&owner, 9);
    let change = |change: &dyn Fn(&mut DhtValue)| {
        let mut value = good.clone();
        change(&mut value);
        value
    };
    // Only the signature of the key is wrong, the one of the value fits.
    let with_key_signature = |signature| {
        let mut value = good.clone();
        value.key.signature = signature;
        value.signature = Default::default();
        value.sign(&owner).unwrap()
    };
    let addresses = vec![
        ("no signature of the value", change(&|v| v.signature = Default::default())),
        ("no signature of the key", with_key_signature(Default::default())),
        ("changed after it was signed", change(&|v| v.ttl += 1)),
        ("signed by another key", signed(good.clone(), &other)),
        (
            "key signed by another key",
            with_key_signature(signed(good.clone(), &other).key.signature),
        ),
        ("another owner", signed(change(&|v| v.key.id = (&other).try_into().unwrap()), &other)),
        ("expired", signed(change(&|v| v.ttl = Version::get()), &owner)),
        ("too long", signed(change(&|v| v.value = vec![0; 769].into()), &owner)),
        (
            "taken for one from anybody",
            change(&|v| {
                v.key.update_rule = UpdateRule::Dht_UpdateRule_Anybody;
                v.signature = Default::default();
            }),
        ),
    ];
    let mut long_name = good.clone();
    long_name.key.key.name = vec![b'a'; 127].into();
    let long_name = signed(long_name, &owner);
    let mut bad_name = long_name.clone();
    bad_name.key.key.name = vec![b'a'; 128].into();
    let mut last_index = good.clone();
    last_index.key.key.idx = 15;
    let last_index = signed(last_index, &owner);
    let mut bad_index = last_index.clone();
    bad_index.key.key.idx = 16;

    let (_, id) = overlay(1);
    let now = Version::get();
    let good_node = overlay_node(&id, 223, now);
    let nodes = |node: OverlayNodeV1| overlay_value(1, vec![good_node.clone(), node]);
    let good_nodes = overlay_value(1, vec![good_node.clone()]);
    let mut changed = overlay_node(&id, 224, now);
    changed.version += 1;
    let mut certified = overlay_node(&id, 224, now);
    certified.certificate = MemberCertificate::default().into_boxed();
    let mut signed_nodes = good_nodes.clone();
    signed_nodes.signature = vec![1; 64].into();
    let mut signed_key = good_nodes.clone();
    signed_key.key.signature = vec![1; 64].into();
    let mut old_nodes = good_nodes.clone();
    old_nodes.ttl = now;
    let signed_at = |version| overlay_value(1, vec![overlay_node(&id, 224, version)]);
    let mut other_owner = good_nodes.clone();
    other_owner.key.id = overlay(2).0;
    let mut not_an_overlay = from_anybody((&owner).try_into().unwrap());
    not_an_overlay.key.update_rule = UpdateRule::Dht_UpdateRule_OverlayNodes;
    let owner_id = OverlayShortId::from_data(*owner.id().data());
    not_an_overlay.value = overlay_value(1, vec![overlay_node(&owner_id, 223, now)]).value;
    not_an_overlay.key.key = DhtNode::dht_key_from_key_id(owner.id(), "nodes");
    let mut too_many = good_nodes.clone();
    let many: Vec<_> = (0..8).map(|n| overlay_node(&id, 230 + n, now)).collect();
    too_many.value = overlay_value(1, many).value;
    let overlays = vec![
        ("one node changed after it was signed", nodes(changed)),
        ("one node of another overlay", nodes(overlay_node(&overlay(2).1, 224, now))),
        ("one node with a certificate", nodes(certified)),
        ("nodes with a signature", signed_nodes),
        ("nodes with a signed key", signed_key),
        ("expired nodes", old_nodes),
        ("nodes of another owner", other_owner),
        ("nodes of a key that is no overlay", not_an_overlay),
        ("no nodes", overlay_value(1, vec![])),
        ("nodes signed too long ago", signed_at(now - 601)),
        ("nodes signed in the future", signed_at(now + 120)),
        ("too many nodes", too_many),
    ];

    let open = from_anybody(Unenc { data: vec![1].into() }.into_boxed());
    let mut signed_open = open.clone();
    signed_open.signature = vec![1; 64].into();
    vec![
        (good, addresses),
        (long_name, vec![("too long name", signed(bad_name, &owner))]),
        (last_index, vec![("too high index", signed(bad_index, &owner))]),
        (good_nodes, overlays),
        (
            open,
            vec![
                ("signed one from anybody", signed_open),
                ("one from anybody of an overlay", from_anybody(overlay(1).0)),
            ],
        ),
    ]
}

/// Look for a value, all of them or the first one.
async fn find(dht: &Arc<DhtNode>, value: &DhtValue, all: bool) -> Vec<DhtKeyDescription> {
    let key_id = Arc::new(key_id(value));
    let policy = DhtSearchPolicy::default();
    let found = dht.find_value(&key_id, |_| true, &policy, all, &mut None).await.unwrap();
    found.into_iter().map(|(key, _)| key).collect()
}

async fn serve(port: u16, seed: u8) -> (Arc<DhtNode>, Arc<Answers>) {
    let dht = dht_at(port, seed).await;
    let answers = Arc::new(Answers(Mutex::new(None)));
    dht.adnl.start_over_udp(vec![answers.clone()]).await.unwrap();
    (dht, answers)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_passes_over_bad_values() {
    let node = dht_at(4206, 206).await;
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    let (liar, lies) = serve(4207, 207).await;
    let (honest, truth) = serve(4208, 208).await;
    node.add_peer(&liar.get_signed_node().unwrap()).unwrap().unwrap();
    let mut wrong = Vec::new();
    let mut only_lies = Vec::new();
    for (good, bad) in cases() {
        *lies.0.lock().unwrap() = Some(good.clone());
        if find(&node, &good, false).await != [good.key.clone()] {
            wrong.push("a good value is not found")
        }
        for (name, value) in bad {
            *lies.0.lock().unwrap() = Some(value.clone());
            if !find(&node, &value, false).await.is_empty() {
                wrong.push(name)
            }
            only_lies.push((good.clone(), name, value));
        }
        // A value that is good, but not the one that was asked for
        *lies.0.lock().unwrap() = Some(address_value(&key(225), 9));
        if !find(&node, &good, false).await.is_empty() {
            wrong.push("a value of another key")
        }
    }
    // With a node that has the good value the lookup goes on to it.
    node.add_peer(&honest.get_signed_node().unwrap()).unwrap().unwrap();
    for (good, name, value) in only_lies {
        *lies.0.lock().unwrap() = Some(value);
        *truth.0.lock().unwrap() = Some(good.clone());
        for all in [false, true] {
            if find(&node, &good, all).await != [good.key.clone()] {
                wrong.push(name)
            }
        }
    }
    for dht in [&node, &liar, &honest] {
        dht.adnl.stop().await;
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_from_a_liar_is_not_used() {
    let node = dht_at(4209, 209).await;
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    let (liar, lies) = serve(4210, 210).await;
    node.add_peer(&liar.get_signed_node().unwrap()).unwrap().unwrap();
    let owner = key(221);
    let mut found = Vec::new();
    for value in [address_value(&owner, 9), signed(address_value(&owner, 10), &key(222))] {
        *lies.0.lock().unwrap() = Some(value);
        let mut context =
            AddressSearchContext::with_params(owner.id(), DhtSearchPolicy::default()).unwrap();
        found.push(node.find_address(&mut context).await.unwrap().map(|(ip, _, _)| ip.port()));
    }
    node.adnl.stop().await;
    liar.adnl.stop().await;
    assert_eq!(found, [Some(9), None]);
}

#[tokio::test]
async fn our_own_values_live_for_an_hour() {
    let node = dht_at(4278, 178).await;
    let overlay_id = [9; 32];
    let name = Overlay { name: overlay_id.to_vec().into() };
    let short_id = OverlayShortId::from_data(hash(name).unwrap());
    let ours = overlay_node(&short_id, 178, Version::get());
    // No other node is known, but the values are in our own store.
    let _ = node.store_ip_address(node.key()).await;
    let _ = node.store_overlay_node(&overlay_id, &ours).await;
    for (id, name) in [(node.key().id(), "address"), (&short_id, "nodes")] {
        let key = hash(DhtNode::dht_key_from_key_id(id, name)).unwrap();
        let lifetime = node.network.search_dht_key(&key).unwrap().ttl - Version::get();
        assert!((3590..=3600).contains(&lifetime), "{name}: {lifetime} s");
    }
}

/// Send values to a node. Tells for each whether the node confirmed that it is stored.
async fn store(from: &DhtNode, to: &Arc<KeyId>, values: Vec<DhtValue>) -> Vec<Result<bool>> {
    let peers = AdnlPeers::with_keys(from.key().id().clone(), to.clone());
    let stores = values.into_iter().map(|value| {
        let (from, peers) = (&from, &peers);
        async move {
            let query = Store { value }.into_tl_object().into();
            Ok(from.adnl.query(&query, peers, None).await?.is_some())
        }
    });
    join_all(stores).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_values_are_not_stored() {
    let node = dht_at(4211, 211).await;
    let client = dht_at(4212, 212).await;
    for dht in [&node, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let to = client.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
    let mut names = Vec::new();
    let mut bad = Vec::new();
    let mut good = Vec::new();
    for (value, others) in cases() {
        // Values that anybody may change are not kept at all.
        if value.key.update_rule != UpdateRule::Dht_UpdateRule_Anybody {
            good.push(value)
        }
        for (name, value) in others {
            names.push(name);
            bad.push(value);
        }
    }
    let keys: Vec<_> = bad.iter().map(key_id).collect();
    // The channel is there before the values come.
    let ready = client.ping(&to).await;
    let stored = store(&client, &to, bad).await;
    let kept: Vec<_> = keys.iter().map(|key| node.network.search_dht_key(key).is_some()).collect();
    let good_keys: Vec<_> = good.iter().map(key_id).collect();
    let good_stored = store(&client, &to, good.clone()).await;
    let good_kept: Vec<_> = good_keys.iter().map(|key| node.network.search_dht_key(key)).collect();
    client.adnl.stop().await;
    node.adnl.stop().await;
    assert!(ready.unwrap());
    for ((name, stored), kept) in names.iter().zip(stored).zip(kept) {
        assert!(!stored.unwrap() && !kept, "{name}");
    }
    assert!(good_stored.into_iter().all(|stored| stored.unwrap()));
    assert_eq!(good_kept, good.into_iter().map(Some).collect::<Vec<_>>());
}

#[tokio::test]
async fn overlay_nodes_are_merged_up_to_the_size_of_a_value() {
    let dht = dht_at(4213, 213).await;
    let (_, id) = overlay(1);
    let now = Version::get();
    let store = |nodes: Vec<OverlayNodeV1>, ttl: i32| {
        let mut value = overlay_value(1, nodes);
        value.ttl = now + ttl;
        let key_id = key_id(&value);
        dht.process_store(&dht.network, Store { value }, Sender::Unproven).unwrap();
        let value = dht.network.search_dht_key(&key_id).unwrap();
        values::check(&key_id, &value, now).unwrap();
        let mut nodes = DhtNode::deserialize_overlay_nodes(&value.value).unwrap();
        nodes.sort_by_key(|node| node.version);
        (nodes, value.ttl - now)
    };
    let (first, second) = (overlay_node(&id, 223, now - 9), overlay_node(&id, 224, now - 8));
    assert_eq!(store(vec![first.clone()], 600), (vec![first.clone()], 600));
    // A value that ends earlier adds its nodes and does not shorten the life of the others.
    assert_eq!(store(vec![second.clone()], 300), (vec![first.clone(), second.clone()], 600));
    // The same record stored again lives longer.
    assert_eq!(store(vec![first.clone()], 700), (vec![first.clone(), second.clone()], 700));
    let renewed = overlay_node(&id, 223, now);
    assert_eq!(store(vec![renewed.clone()], 700), (vec![second.clone(), renewed.clone()], 700));
    assert_eq!(store(vec![first], 700), (vec![second.clone(), renewed.clone()], 700));

    // Records that are too old make room, whether they were known or are new.
    let (gone, soon_gone) =
        (overlay_node(&id, 225, now - 9_000), overlay_node(&id, 226, now - 598));
    let fresh = overlay_node(&id, 227, now);
    let (nodes, _) = store(vec![gone, soon_gone.clone(), fresh.clone()], 700);
    assert_eq!(nodes, [soon_gone, second, renewed.clone(), fresh.clone()]);
    std::thread::sleep(std::time::Duration::from_secs(4));
    let (nodes, _) = store(vec![fresh], 700);
    assert_eq!(nodes.len(), 3, "{nodes:?}");

    let mut most = 0;
    for n in 0..20 {
        let (nodes, _) = store(vec![overlay_node(&id, 230 + n, now)], 600);
        most = most.max(nodes.len());
        assert!(nodes.len() + 1 >= most, "only what does not fit is left out");
    }
    assert!((3..20).contains(&most), "{most}");
}

#[tokio::test]
async fn our_own_node_stays_in_our_list_of_overlay_nodes() {
    let dht = dht_at(4222, 222).await;
    let (_, short_id) = overlay(1);
    let now = Version::get();
    let own = overlay_node(&short_id, 223, now);
    let store = |node: &OverlayNodeV1, sender: Sender| {
        let value = overlay_value(1, vec![node.clone()]);
        let key_id = key_id(&value);
        dht.process_store_overlay_nodes(&dht.network, key_id, value, sender).unwrap();
        let value = dht.network.search_dht_key(&key_id).unwrap();
        DhtNode::deserialize_overlay_nodes(&value.value).unwrap()
    };
    let mut most = 0;
    for n in 0..30 {
        store(&overlay_node(&short_id, 100 + n, now), Sender::Unproven);
        if n == 10 {
            assert!(store(&own, Sender::Own).contains(&own));
        }
    }
    for n in 0..100 {
        let nodes = store(&overlay_node(&short_id, 100 + n, now), Sender::Unproven);
        assert!(nodes.contains(&own), "after {n} others");
        most = most.max(nodes.len());
    }
    assert!(most < 10, "{most}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn old_overlay_nodes_in_a_list_are_not_used() {
    let node = dht_at(4220, 220).await;
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    let list = dht_at(4221, 221).await;
    let (_, id) = overlay(1);
    let now = Version::get();
    let nodes = vec![overlay_node(&id, 223, now - 9_000), overlay_node(&id, 224, now)];
    let known =
        [overlay_value(1, nodes), address_value(&key(223), 9), address_value(&key(224), 10)];
    list.adnl.start_over_udp(vec![Arc::new(Holds(known.to_vec()))]).await.unwrap();
    node.add_peer(&list.get_signed_node().unwrap()).unwrap().unwrap();
    let mut context =
        OverlayNodesSearchContext::with_params(&id, DhtSearchPolicy::default()).unwrap();
    let found = node.find_overlay_nodes(&mut context).await;
    node.adnl.stop().await;
    list.adnl.stop().await;
    let ports: Vec<_> = found.unwrap().iter().map(|(ip, _)| ip.port()).collect();
    assert_eq!(ports, [10]);
}

/// A node may still have a list when all records in it are too old. It must then name other nodes,
/// so that a search gets to one with a list that can be used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_with_old_overlay_nodes_only_does_not_end_a_search() {
    let (node, next) = (dht_at(4283, 183).await, dht_at(4284, 184).await);
    let client = dht_at(4285, 185).await;
    let (_, id) = overlay(1);
    let now = Version::get();
    let keep = |dht: &DhtNode, value: DhtValue| {
        let (key, counter) = (key_id(&value), Arc::new(AtomicU64::new(0)));
        dht.network.storage.update(key, now, Sender::Own, &counter, |_| Ok(Some(value))).unwrap()
    };
    let old = |seed, age| overlay_node(&id, seed, now - age);
    keep(&node, overlay_value(1, vec![old(186, 9_000), old(187, 700)]));
    // A list with old and new records is served as it was stored.
    let mixed = overlay_value(1, vec![old(186, 9_000), old(188, 60)]);
    keep(&next, mixed.clone());
    keep(&next, address_value(&key(188), 10));
    for dht in [&node, &next, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let ready = node.ping(&node.add_peer(&next.get_signed_node().unwrap()).unwrap().unwrap()).await;
    client.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
    let mut context =
        OverlayNodesSearchContext::with_params(&id, DhtSearchPolicy::default()).unwrap();
    let found = client.find_overlay_nodes(&mut context).await;
    let served = next.network.search_dht_key(&key_id(&mixed));
    for dht in [&node, &next, &client] {
        dht.adnl.stop().await;
    }
    assert!(ready.unwrap());
    let ports: Vec<_> = found.unwrap().iter().map(|(ip, _)| ip.port()).collect();
    assert_eq!(ports, [10]);
    assert_eq!(served, Some(mixed));
}

/// Some nodes answer with a value that cannot be used, such as a list of old overlay nodes. They
/// may still know the nodes that have a good one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bad_value_does_not_end_a_search() {
    let (node, next) = (dht_at(4286, 186).await, dht_at(4287, 187).await);
    let client = dht_at(4288, 188).await;
    let good = address_value(&key(189), 10);
    let mut bad = good.clone();
    bad.value = address_value(&key(189), 11).value;
    node.adnl.start_over_udp(vec![Arc::new(Holds(vec![bad])), node.clone()]).await.unwrap();
    for dht in [&next, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let ready = node.ping(&node.add_peer(&next.get_signed_node().unwrap()).unwrap().unwrap()).await;
    let to_next = client.add_peer(&next.get_signed_node().unwrap()).unwrap().unwrap();
    let stored = store(&client, &to_next, vec![good]).await;
    // The other client knows only the node with the bad value.
    let other = dht_at(4289, 190).await;
    other.adnl.start_over_udp(vec![other.clone()]).await.unwrap();
    other.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
    let mut context =
        AddressSearchContext::with_params(key(189).id(), DhtSearchPolicy::FastSearch(5)).unwrap();
    let found = other.find_address(&mut context).await;
    for dht in [&node, &next, &client, &other] {
        dht.adnl.stop().await;
    }
    assert!(ready.unwrap() && stored.into_iter().all(|stored| stored.unwrap()));
    let (address, _, _) = found.unwrap().unwrap();
    assert_eq!(address.port(), 10);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_names_a_limited_number_of_nodes() {
    let node = dht_at(4214, 214).await;
    let client = dht_at(4215, 215).await;
    for dht in [&node, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    for seed in 1..=60 {
        let key = key(seed);
        let mut other = node.get_signed_node().unwrap();
        other.id = (&key).try_into().unwrap();
        other.signature = Default::default();
        node.add_peer(&other.sign(&key).unwrap()).unwrap().unwrap();
        node.network.nodes.answered(key.id(), Some(u32::from(seed)));
    }
    let to = client.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
    let peers = AdnlPeers::with_keys(client.key().id().clone(), to);
    // The key that differs from that of the node in its first bit has the most nodes near it.
    let mut far = *node.key().id().data();
    far[0] ^= 0x80;
    let far = UInt256::with_array(far);
    let mut named = Vec::new();
    for k in [3, 10, 11, 1000, -1, i32::MIN] {
        let query = FindNode { key: far.clone(), k }.into_tl_object().into();
        let nodes = client.adnl.query(&query, &peers, None).await.map(|answer| {
            let nodes: NodesBoxed = Query::parse(answer.unwrap(), &query.object).unwrap();
            nodes.only().nodes.len()
        });
        let query = FindValue { key: far.clone(), k }.into_tl_object().into();
        let instead =
            client.adnl.query(&query, &peers, None).await.map(|answer| {
                match Query::parse(answer.unwrap(), &query.object).unwrap() {
                    DhtValueResult::Dht_ValueNotFound(nodes) => nodes.nodes.nodes.len(),
                    found => panic!("{found:?}"),
                }
            });
        named.push((k, nodes.ok(), instead.ok()));
    }
    client.adnl.stop().await;
    node.adnl.stop().await;
    let expected = [(3, 3), (10, 10), (11, 10), (1000, 10), (-1, 10), (i32::MIN, 10)];
    assert_eq!(named, expected.map(|(k, n)| (k, Some(n), Some(n))));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn values_from_others_are_limited_in_time_and_size() {
    let node = dht_at(4216, 216).await;
    let client = dht_at(4217, 217).await;
    for dht in [&node, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let to = client.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
    let ready = client.ping(&to).await;
    // The node pings the client too. If the first packets of that arrive while a message of several
    // parts is being sent, ADNL gives up on the message.
    while node.network.nodes.nearest(client.key().id().data(), 1).is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let lives = |seed: u8, seconds: i32| {
        let mut value = address_value(&key(seed), 9);
        value.ttl = Version::get() + seconds;
        signed(value, &key(seed))
    };
    let named = |length: usize| {
        let id = Overlay { name: vec![1; length].into() }.into_boxed();
        let short_id = OverlayShortId::from_data(hash_boxed(&id).unwrap());
        let mut value = overlay_value(1, vec![overlay_node(&short_id, 223, Version::get())]);
        value.key.id = id;
        value.key.key = DhtNode::dht_key_from_key_id(&short_id, "nodes");
        value
    };
    let values = vec![lives(1, 2), lives(2, 3600), lives(3, 3700), named(32), named(2048)];
    let keys: Vec<_> = values.iter().map(key_id).collect();
    let stored = store(&client, &to, values).await;
    let kept: Vec<_> = keys.iter().map(|key| node.network.search_dht_key(key).is_some()).collect();
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let before = node.allocated.values.load(std::sync::atomic::Ordering::Relaxed);
    let another = store(&client, &to, vec![lives(4, 600)]).await;
    let after = node.allocated.values.load(std::sync::atomic::Ordering::Relaxed);
    client.adnl.stop().await;
    node.adnl.stop().await;
    assert!(ready.unwrap());
    let stored: Vec<_> = stored.into_iter().map(|stored| stored.unwrap()).collect();
    assert_eq!(stored, [true, true, false, true, false]);
    // The first one may be over by the time that the refused ones are.
    assert_eq!(kept[1..], [true, false, true, false]);
    assert!(another.into_iter().all(|stored| stored.unwrap()));
    assert!((2..=3).contains(&before), "{before}");
    assert_eq!(after, 3, "the expired value is gone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_values_that_expire_first_make_room_but_not_own_ones() {
    let node = dht_at(4218, 218).await;
    let client = dht_at(4219, 219).await;
    for dht in [&node, &client] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let to = client.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
    let ready = client.ping(&to).await;
    node.network.storage.set_limit(4);
    let now = Version::get();
    let lives = |seed: u8, seconds: i32| {
        let mut value = address_value(&key(seed), 9);
        value.ttl = now + seconds;
        signed(value, &key(seed))
    };
    let own = lives(1, 300);
    node.process_store_signed_value(&node.network, key_id(&own), own.clone(), Sender::Own).unwrap();
    let mut stored = Vec::new();
    for (seed, seconds) in [(2, 900), (3, 700), (4, 800), (5, 600), (6, 1000), (4, 1100)] {
        stored.extend(store(&client, &to, vec![lives(seed, seconds)]).await);
    }
    let kept: Vec<_> = (1..=6)
        .filter(|seed| node.network.search_dht_key(&key_id(&lives(*seed, 1))).is_some())
        .collect();
    let count = node.allocated.values.load(std::sync::atomic::Ordering::Relaxed);
    client.adnl.stop().await;
    node.adnl.stop().await;
    assert!(ready.unwrap());
    let stored: Vec<_> = stored.into_iter().map(|stored| stored.unwrap()).collect();
    // What is not kept is not confirmed either.
    assert_eq!(stored, [true, true, true, false, true, true]);
    assert_eq!(kept, [1, 2, 4, 6]);
    assert_eq!(count, 4);
}

fn lives(seed: u8, seconds: i32) -> DhtValue {
    let mut value = address_value(&key(seed), 9);
    value.ttl = Version::get() + seconds;
    signed(value, &key(seed))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_sender_cannot_push_out_the_values_of_others() {
    let node = dht_at(4223, 223).await;
    let honest = dht_at_ip("127.0.0.2:4224", 224).await;
    // The same sender with one key after the other
    let greedy = [
        dht_at_ip("127.0.0.3:4225", 225).await,
        dht_at_ip("127.0.0.3:4226", 226).await,
        dht_at_ip("127.0.0.3:4227", 227).await,
    ];
    let mut others = Vec::new();
    for dht in [&node, &honest].into_iter().chain(&greedy) {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    for dht in [&honest].into_iter().chain(&greedy) {
        let to = dht.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
        others.push((dht, dht.ping(&to).await, to));
    }
    node.network.storage.set_limit(30);
    let kept = |seeds: std::ops::Range<u8>| {
        let is_kept = |seed: &u8| node.network.search_dht_key(&key_id(&lives(*seed, 1))).is_some();
        seeds.filter(is_kept).count()
    };
    let first = store(others[0].0, &others[0].2, (0..8).map(|n| lives(n, 600)).collect()).await;
    for (n, (dht, _, to)) in others[1..].iter().enumerate() {
        let from = 20 + 40 * n as u8;
        store(dht, to, (from..from + 40).map(|n| lives(n, 3600)).collect()).await;
    }
    let after_flood = (kept(0..8), kept(20..140));
    // One that ends before all others of the greedy sender is not kept and not confirmed.
    let refused = store(others[1].0, &others[1].2, vec![lives(150, 900)]).await;
    let accepted = store(others[0].0, &others[0].2, vec![lives(151, 300)]).await;
    let at_the_end = (kept(0..8), kept(20..140), kept(150..152));
    let count = node.allocated.values.load(std::sync::atomic::Ordering::Relaxed);
    for dht in [&node, &honest].into_iter().chain(&greedy) {
        dht.adnl.stop().await;
    }
    assert!(others.into_iter().all(|(_, ready, _)| ready.unwrap()));
    assert!(first.into_iter().all(|stored| stored.unwrap()));
    assert_eq!(after_flood, (8, 22));
    assert!(!refused.into_iter().any(|stored| stored.unwrap()));
    assert!(accepted.into_iter().all(|stored| stored.unwrap()));
    assert_eq!(at_the_end, (8, 21, 1));
    assert_eq!(count, 30);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_counts_by_an_address_only_if_it_is_proven() {
    let node = dht_at(4228, 228).await;
    let other = dht_at_ip("127.0.0.2:4229", 229).await;
    for dht in [&node, &other] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let peers = AdnlPeers::with_keys(node.key().id().clone(), other.key().id().clone());
    let unknown = node.sender(&peers).unwrap();
    let to = node.add_peer(&other.get_signed_node().unwrap()).unwrap().unwrap();
    let named = node.sender(&peers).unwrap();
    let mut ready = node.ping(&to).await;
    let to_node = other.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
    ready = ready.and(other.ping(&to_node).await).and(node.ping(&to).await);
    let proven = node.sender(&peers).unwrap();
    // The peer names other addresses, and then the first one again.
    let mut moved = Vec::new();
    for (n, ip) in ["127.0.0.9:4229", "127.0.0.2:4229"].into_iter().enumerate() {
        let version = Version::get() + 10 + n as i32;
        let address = IpAddress::from_versioned_string(ip, Some(version)).unwrap();
        node.adnl.add_peer(peers.local(), &address, None, &other.key()).unwrap();
        moved.push(node.sender(&peers).unwrap());
    }
    // It really is at the last one and answers there. Nobody has answered at the other one.
    let mut again = Vec::new();
    while again.last() != Some(&proven) && again.len() < 100 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        again.push(node.sender(&peers).unwrap());
    }
    node.adnl.stop().await;
    other.adnl.stop().await;
    assert!(ready.unwrap());
    assert_eq!([unknown, named], [Sender::Unproven; 2]);
    assert_eq!(proven, Sender::Address(0x7f000002));
    assert_eq!(moved, [Sender::Unproven; 2]);
    assert_eq!(again.pop(), Some(proven));
    assert!(again.into_iter().all(|sender| sender == Sender::Unproven));
}

/// Only a real answer proves the new address, and only as long as the peer does not move on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_sender_proves_its_new_address() {
    let node = dht_at(4293, 193).await;
    let old = dht_at_ip("127.0.0.2:4294", 194).await;
    let peers = AdnlPeers::with_keys(node.key().id().clone(), old.key().id().clone());
    let move_to = |ip: &str, later: i32| {
        let address = IpAddress::from_versioned_string(ip, Some(Version::get() + later)).unwrap();
        node.adnl.add_peer(peers.local(), &address, None, &old.key()).unwrap();
    };
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    old.adnl.start_over_udp(vec![old.clone()]).await.unwrap();
    move_to("127.0.0.2:4294", 0);
    let mut answers = vec![node.ping(peers.other()).await];
    let mut senders = vec![node.sender(&peers).unwrap()];
    old.adnl.stop().await;

    // It starts again elsewhere, with a later start date.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let new = dht_at_ip("127.0.0.3:4294", 194).await;
    new.adnl.start_over_udp(vec![new.clone()]).await.unwrap();
    move_to("127.0.0.3:4294", 10);
    senders.push(node.sender(&peers).unwrap());
    // It knows nothing of the old channel, and a ping on that is lost.
    for _ in 0..4 {
        answers.push(node.ping(peers.other()).await);
        senders.push(node.sender(&peers).unwrap());
        if senders.last() != Some(&Sender::Unproven) {
            break;
        }
        let to_node = new.add_peer(&node.get_signed_node().unwrap()).unwrap().unwrap();
        let _ = new.ping(&to_node).await;
    }
    let found = senders.last().copied();
    move_to("127.0.0.9:4294", 20);
    let moved_on = node.sender(&peers).unwrap();
    for dht in [&node, &new] {
        dht.adnl.stop().await;
    }
    assert!(answers.remove(0).unwrap());
    assert_eq!(senders[..2], [Sender::Address(0x7f000002), Sender::Unproven]);
    assert_eq!(found, Some(Sender::Address(0x7f000003)), "{answers:?} {senders:?}");
    assert_eq!(moved_on, Sender::Unproven);
}

/// The pings may go to somebody who has never sent anything, and somebody may cause many of them.
/// That must not keep others from proving their address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_sender_without_a_proof_is_asked_once_at_a_time() {
    let node = dht_at(4295, 195).await;
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    let silent = tokio::net::UdpSocket::bind("127.0.0.9:4296").await.unwrap();
    let senders = 20;
    for seed in 0..senders {
        let address = IpAddress::from_versioned_string("127.0.0.9:4296", Some(1)).unwrap();
        node.adnl.add_peer(node.key().id(), &address, None, &key(seed)).unwrap();
        let peers = AdnlPeers::with_keys(node.key().id().clone(), key(seed).id().clone());
        for _ in 0..3 {
            assert_eq!(node.sender(&peers).unwrap(), Sender::Unproven);
        }
    }
    let mut sizes = Vec::new();
    let mut buf = [0; 2048];
    let wait = std::time::Duration::from_secs(1);
    while let Ok(size) = tokio::time::timeout(wait, silent.recv(&mut buf)).await {
        sizes.push(size.unwrap());
    }
    let asked = node.asked_for_proof().len();
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    let left = node.asked_for_proof().len();

    // Others wait for answers that never come, as many as are remembered.
    let (kept, new) = (key(100).id().clone(), key(101).id().clone());
    node.asked_for_proof().extend((0..DhtNode::MAX_ASKED_FOR_PROOF).map(|_| kept.clone()));
    node.ask_for_proof(&new);
    let last = node.asked_for_proof().back().cloned();
    let after = (node.asked_for_proof().len(), last);
    node.adnl.stop().await;
    assert_eq!((sizes.len(), asked, left), (senders as usize, senders as usize, 0));
    assert_eq!(after, (DhtNode::MAX_ASKED_FOR_PROOF, Some(new)));
}

#[test]
fn a_value_counts_for_the_sender_that_has_less() {
    use Sender::{Address, Own, Unproven};
    // Who stores a value after whom, and whose value goes then when a third sender stores one:
    // the first sender has 3 values more, the second one more.
    let cases = [
        (Address(1), Address(2), Address(2)),
        (Address(2), Address(1), Address(2)),
        (Unproven, Address(1), Address(1)),
        (Address(1), Unproven, Address(1)),
        (Address(1), Own, Own),
        (Own, Address(1), Own),
    ];
    for (first, second, expected) in cases {
        let store = values::ValueStore::with_limit(100);
        let counter = Arc::new(AtomicU64::new(0));
        let put = |sender, seed: u8| {
            let value = lives(seed, 600);
            let id = key_id(&value);
            store.update(id, Version::get(), sender, &counter, |_| Ok(Some(value))).unwrap();
            id
        };
        for (sender, seeds) in [(Address(1), 1..4), (Address(2), 4..5)] {
            for seed in seeds {
                put(sender, seed);
            }
        }
        put(first, 9);
        let id = put(second, 9);
        assert_eq!(store.sender_of(&id), Some(expected), "{second:?} after {first:?}");
    }
}

/// Store a value that ends after `seconds`, or the same one again without a change.
fn put(store: &values::ValueStore, sender: Sender, seed: u8, seconds: i32) -> Result<DhtKeyId> {
    let value = lives(seed, seconds);
    let id = key_id(&value);
    let counter = Arc::new(AtomicU64::new(0));
    store.update(id, Version::get(), sender, &counter, |old| {
        Ok(Some(value).filter(|_| old.is_none()))
    })?;
    Ok(id)
}

/// The first value of a node often arrives before its address is proven. It leaves the share of
/// the unproven senders when the node stores it again, although it has not changed.
#[test]
fn an_unchanged_value_counts_for_a_proven_sender() {
    let store = values::ValueStore::with_limit(100);
    let id = put(&store, Sender::Unproven, 1, 600).unwrap();
    assert_eq!(store.sender_of(&id), Some(Sender::Unproven));
    assert_eq!(put(&store, Sender::Address(1), 1, 600).unwrap(), id);
    assert_eq!(store.sender_of(&id), Some(Sender::Address(1)));
}

#[test]
fn a_sender_with_as_many_values_as_others_loses_its_own() {
    for (sender, other) in [(1, 2), (2, 1)].map(|(a, b)| (Sender::Address(a), Sender::Address(b))) {
        let store = values::ValueStore::with_limit(3);
        // Those of the other sender expire first.
        let others = [1, 2].map(|seed| put(&store, other, seed, 300).unwrap());
        let first = put(&store, sender, 3, 600).unwrap();
        let second = put(&store, sender, 4, 900).unwrap();
        assert_eq!(others.map(|id| store.sender_of(&id)), [Some(other); 2], "{sender:?} stores");
        assert_eq!([first, second].map(|id| store.sender_of(&id)), [None, Some(sender)]);
    }
}

/// Otherwise two senders with nearly as many values could move one to and fro.
#[test]
fn a_value_moves_only_to_a_sender_that_has_less_even_with_it() {
    let (old, new) = (Sender::Address(1), Sender::Address(2));
    for (count, expected) in [(2, old), (3, old), (4, new)] {
        let store = values::ValueStore::with_limit(100);
        let ids: Vec<_> = (0..count).map(|seed| put(&store, old, seed, 600).unwrap()).collect();
        for seed in 100..102 {
            put(&store, new, seed, 600).unwrap();
        }
        put(&store, new, 0, 600).unwrap();
        assert_eq!(store.sender_of(&ids[0]), Some(expected), "{count} values against 2");
    }
}

/// A sender with few values can take over the list of an overlay. If it stores too many then, its
/// own values go before those that more addresses have stored.
#[test]
fn values_from_several_addresses_go_last() {
    // How many addresses store the shared value and those of the flood, and whether it stays. The
    // sender that takes it over counts for it too.
    let cases = [(1, 1, true), (1, 2, false), (2, 2, true), (4, 3, true), (4, 4, false)];
    for (shared_by, flood_by, stays) in cases {
        let store = values::ValueStore::with_limit(60);
        let address = |n: u32| Sender::Address(n);
        // Those that share a value have others too.
        for n in 0..shared_by {
            for seed in 0..3 {
                put(&store, address(n), 200 + 3 * n as u8 + seed, 600).unwrap();
            }
        }
        let shared = put(&store, address(0), 1, 300).unwrap();
        for n in 1..shared_by {
            put(&store, address(n), 1, 300).unwrap();
        }
        let greedy = address(100);
        put(&store, greedy, 1, 300).unwrap();
        let taken = store.sender_of(&shared);
        for seed in 20..120 {
            for n in 0..flood_by {
                let _ = put(&store, address(100 + n), seed, 900);
            }
        }
        // Another sender needs some room, which those with the most values have to make.
        for seed in 130..140 {
            put(&store, address(50), seed, 600).unwrap();
        }
        assert_eq!(taken, Some(greedy));
        let case = format!("shared by {shared_by}, flood by {flood_by}");
        assert_eq!(store.sender_of(&shared).is_some(), stays, "{case}");
    }
}

/// Senders that are not proven, and the same address once more, make no value last.
#[test]
fn only_other_proven_addresses_make_a_value_last() {
    let (one, two) = (Sender::Address(1), Sender::Address(2));
    for (again, stays) in [(one, false), (Sender::Unproven, false), (two, true)] {
        let store = values::ValueStore::with_limit(3);
        let first = put(&store, one, 1, 300).unwrap();
        assert_eq!(put(&store, again, 1, 300).unwrap(), first);
        for seed in 2..5 {
            put(&store, one, seed, 600).unwrap();
        }
        assert_eq!(store.sender_of(&first).is_some(), stays, "{again:?} stores it again");
    }
}

/// More nodes than are asked at a time do not answer, and all are nearer to the value than the one
/// that has it. A query fails after 5 s only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_does_not_answer_delays_a_lookup_for_a_second() {
    let node = dht_at(4302, 211).await;
    let honest = dht_at(4303, 212).await;
    let not_there = dht_at(4304, 213).await;
    let dead: Vec<_> = (214..222).map(key).collect();
    for key in &dead {
        node.add_peer(&signed_node(&not_there, key)).unwrap().unwrap();
    }
    node.add_peer(&honest.get_signed_node().unwrap()).unwrap().unwrap();
    let value_id = |owner: &Arc<dyn KeyOption>| {
        hash(DhtNode::dht_key_from_key_id(owner.id(), "address")).unwrap()
    };
    let owner = (0..200)
        .map(key)
        .find(|owner| {
            let value = value_id(owner);
            let last = table::distance(honest.key().id().data(), &value);
            dead.iter().all(|key| table::distance(key.id().data(), &value) < last)
        })
        .unwrap();
    let store = Store { value: address_value(&owner, 9) };
    honest.process_store(&honest.network, store, Sender::Unproven).unwrap();
    for dht in [&node, &honest] {
        dht.adnl.start_over_udp(vec![dht.clone()]).await.unwrap();
    }
    let mut context =
        AddressSearchContext::with_params(owner.id(), DhtSearchPolicy::FullSearch(5)).unwrap();
    let start = std::time::Instant::now();
    let found = node.find_address(&mut context).await.unwrap();
    let time = start.elapsed();
    for dht in [&node, &honest] {
        dht.adnl.stop().await;
    }
    assert!(found.is_some());
    assert!(time < std::time::Duration::from_secs(4), "{time:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_ends_before_all_dead_nodes_are_asked() {
    let node = dht_at(4305, 223).await;
    let not_there = dht_at(4306, 224).await;
    for seed in 225..240 {
        node.add_peer(&signed_node(&not_there, &key(seed))).unwrap().unwrap();
    }
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    // One after the other, each for a second
    let mut context =
        AddressSearchContext::with_params(key(240).id(), DhtSearchPolicy::FullSearch(1)).unwrap();
    let start = std::time::Instant::now();
    let found = node.find_address(&mut context).await.unwrap();
    let time = start.elapsed();
    node.adnl.stop().await;
    assert!(found.is_none());
    // Those who look for an address wait for 10 s.
    assert!(time < std::time::Duration::from_secs(10), "{time:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_that_no_node_took_is_reported() {
    let node = dht_at(4275, 175).await;
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    let nobody_known = node.store_ip_address(node.key()).await;

    // This one answers no query to store a value.
    let (refuses, answers) = serve(4276, 176).await;
    node.add_peer(&refuses.get_signed_node().unwrap()).unwrap().unwrap();
    let not_confirmed = node.store_ip_address(node.key()).await;
    // Somebody has another address of ours. It was not taken there, but the check finds one.
    *answers.0.lock().unwrap() = Some(address_value(node.key(), 9));
    let other_found = node.store_ip_address(node.key()).await;

    let takes = dht_at(4277, 177).await;
    takes.adnl.start_over_udp(vec![takes.clone()]).await.unwrap();
    node.add_peer(&takes.get_signed_node().unwrap()).unwrap().unwrap();
    let confirmed = node.store_ip_address(node.key()).await;
    for dht in [&node, &refuses, &takes] {
        dht.adnl.stop().await;
    }
    assert!(nobody_known.is_err() && not_confirmed.is_err() && other_found.is_err());
    assert!(confirmed.is_ok(), "{confirmed:?}");
}

/// The node that starts first holds the values of the others, but no other node has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_that_only_this_node_has_is_found() {
    let node = dht_at(4300, 100).await;
    let (other, truth) = serve(4301, 101).await;
    node.adnl.start_over_udp(vec![node.clone()]).await.unwrap();
    let owner = key(102);
    let find = |policy: DhtSearchPolicy| {
        let (node, id) = (node.clone(), owner.id().clone());
        async move {
            let mut context = AddressSearchContext::with_params(&id, policy).unwrap();
            loop {
                let found = node.find_address(&mut context).await.unwrap();
                if found.is_some() || !context.can_iterate() {
                    return found.map(|(address, _, _)| address.port());
                }
            }
        }
    };
    let nobody = find(DhtSearchPolicy::FullSearch(5)).await;
    let own = address_value(&owner, 10);
    let give = |value: DhtValue| {
        node.process_store(&node.network, Store { value }, Sender::Unproven).unwrap();
    };
    give(own.clone());
    let mut found = Vec::new();
    for policy in [DhtSearchPolicy::FullSearch(5), DhtSearchPolicy::FastSearch(1)] {
        found.push(find(policy).await);
    }
    // One that another node has comes first.
    *truth.0.lock().unwrap() = Some(address_value(&owner, 11));
    node.add_peer(&other.get_signed_node().unwrap()).unwrap().unwrap();
    let elsewhere = find(DhtSearchPolicy::FullSearch(5)).await;

    // The same for the nodes of an overlay
    let (_, overlay_id) = overlay(7);
    let now = Version::get();
    *truth.0.lock().unwrap() = None;
    give(overlay_value(7, vec![overlay_node(&overlay_id, 102, now)]));
    let mut context =
        OverlayNodesSearchContext::with_params(&overlay_id, DhtSearchPolicy::FullSearch(5))
            .unwrap();
    let nodes = node.find_overlay_nodes(&mut context).await.unwrap();
    for dht in [&node, &other] {
        dht.adnl.stop().await;
    }
    assert_eq!(nobody, None);
    assert_eq!(found, [Some(10), Some(10)]);
    assert_eq!(elsewhere, Some(11));
    assert_eq!(nodes.len(), 1);
}
