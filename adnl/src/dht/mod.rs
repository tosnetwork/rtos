/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2019-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
#[cfg(feature = "telemetry")]
use crate::adnl::telemetry::Metric;
use crate::{
    adnl::{
        common::{
            hash, hash_boxed, AdnlPeers, CountedObject, Counter, Query, QueryResult, Subscriber,
            TaggedTlObject, Version, Wait,
        },
        node::{AddressCache, AdnlNode, IpAddress},
    },
    declare_counted,
    overlay::{OverlayId, OverlayShortId, OverlayUtils},
    OverlayNodeInfo,
};
use futures::stream::{FuturesUnordered, StreamExt};
use rand::Rng;
use rtos_api::{
    deserialize_boxed, serialize_boxed, serialize_boxed_inplace,
    ton::{
        adnl::AddressList as AddressListBoxed,
        dht::{
            key::Key as DhtKey,
            keydescription::KeyDescription as DhtKeyDescription,
            node::Node,
            nodes::Nodes,
            pong::Pong as DhtPong,
            value::Value as DhtValue,
            valueresult::{ValueFound, ValueNotFound},
            Node as NodeBoxed, Nodes as NodesBoxed, Pong as DhtPongBoxed, Stored, UpdateRule,
            ValueResult as DhtValueResult,
        },
        overlay::{
            node::Node as OverlayNodeV1, nodes::Nodes as OverlayNodesV1,
            nodev2::NodeV2 as OverlayNodeV2, Nodes as OverlayNodesV1Boxed,
        },
        pub_::publickey::Overlay,
        rpc::dht::{
            FindNode, FindValue, GetSignedAddressList, Ping as DhtPing, Query as DhtQuery, Store,
        },
        PublicKey,
    },
    AnyBoxedSerialize, IntoBoxed, Signing, TLObject,
};
use rtos_block::{base64_encode, error, fail, KeyId, KeyOption, Result, UInt256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    convert::TryInto,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, PoisonError, Weak,
    },
    time::Instant,
};

mod lookup;
mod table;
mod values;
use lookup::{DhtIterator, Running, MAX_LOOKUP_TIME};
use table::{NodeTable, NodeWithId};
use values::Sender;

pub const TARGET: &str = "dht";

type DhtKeyId = [u8; 32];

declare_counted!(
    struct NodeObject {
        object: Node,
    }
);

declare_counted!(
    struct ValueObject {
        object: DhtValue,
    }
);

/// What a node that was asked for a value has answered
enum ValueAnswer {
    Found(DhtKeyDescription, TLObject),
    NotFound(Vec<NodeWithId>),
}

/// Goes over the DHT nodes that were known when it started.
pub struct KnownPeersIterator(std::vec::IntoIter<Arc<KeyId>>);

#[derive(Clone)]
pub enum DhtSearchPolicy {
    FastSearch(u8), // Parameter: concurrency level
    FullSearch(u8), // Parameter: concurrency level
}

impl Default for DhtSearchPolicy {
    fn default() -> Self {
        Self::FullSearch(DhtNode::MAX_TASKS)
    }
}

#[cfg(feature = "telemetry")]
struct DhtTelemetry {
    peers: Arc<Metric>,
    values: Arc<Metric>,
}

struct DhtAlloc {
    peers: Arc<AtomicU64>,
    values: Arc<AtomicU64>,
}

pub struct AddressSearchContext {
    iter: Option<DhtIterator>,
    key_id: Arc<DhtKeyId>,
    policy: DhtSearchPolicy,
}

impl AddressSearchContext {
    pub fn with_params(key_id: &Arc<KeyId>, policy: DhtSearchPolicy) -> Result<Self> {
        let ret = Self {
            iter: None,
            key_id: Arc::new(hash(DhtNode::dht_key_from_key_id(key_id, "address"))?),
            policy,
        };
        Ok(ret)
    }

    pub fn can_iterate(&self) -> bool {
        self.iter.is_some()
    }
}

pub struct OverlayNodeResolveContext {
    node: OverlayNodeInfo<OverlayNodeV1, OverlayNodeV2>,
    key: Arc<dyn KeyOption>,
    search: AddressSearchContext,
}

impl OverlayNodeResolveContext {
    pub fn key_id(&self) -> &Arc<KeyId> {
        self.key.id()
    }

    pub fn node(&self) -> &OverlayNodeInfo<OverlayNodeV1, OverlayNodeV2> {
        &self.node
    }

    pub async fn resolve(&mut self, dht: &Arc<DhtNode>) -> Result<Option<IpAddress>> {
        Ok(dht.find_address(&mut self.search).await?.map(|(ip, _, _)| ip))
    }
}

pub struct OverlayNodesResolveContext {
    policy: DhtSearchPolicy,
    search: VecDeque<OverlayNodeResolveContext>,
    stored: AddressCache,
}

impl OverlayNodesResolveContext {
    pub fn with_params(policy: DhtSearchPolicy) -> Self {
        Self {
            policy,
            search: VecDeque::new(),
            stored: AddressCache::with_limit(DhtNode::MAX_PEERS),
        }
    }

    pub fn add_node(
        &mut self,
        node: OverlayNodeInfo<OverlayNodeV1, OverlayNodeV2>,
        key: Arc<dyn KeyOption>,
        store: bool,
    ) -> Result<bool> {
        if store {
            if !self.stored.put(key.id().clone())? {
                return Ok(false);
            }
        } else {
            if self.stored.contains(key.id()) {
                return Ok(false);
            }
        }
        self.search.push_back(OverlayNodeResolveContext {
            node,
            search: AddressSearchContext::with_params(key.id(), self.policy.clone())?,
            key,
        });
        Ok(true)
    }

    pub fn next(&mut self) -> Option<OverlayNodeResolveContext> {
        self.search.pop_front()
    }

    pub fn postpone(&mut self, postponed: &mut VecDeque<OverlayNodeResolveContext>) {
        self.search.append(postponed)
    }
}

pub struct OverlayNodesSearchContext {
    iter: Option<DhtIterator>,
    key_id: Arc<DhtKeyId>,
    resolve: OverlayNodesResolveContext,
}

impl OverlayNodesSearchContext {
    pub fn with_params(overlay_id: &Arc<OverlayShortId>, policy: DhtSearchPolicy) -> Result<Self> {
        let ret = Self {
            iter: None,
            key_id: Arc::new(hash(DhtNode::dht_key_from_key_id(overlay_id, "nodes"))?),
            resolve: OverlayNodesResolveContext::with_params(policy),
        };
        Ok(ret)
    }

    pub fn can_iterate(&self) -> bool {
        self.iter.is_some()
    }
}

struct DhtNetwork {
    nodes: NodeTable,
    node_key: Arc<dyn KeyOption>,
    query_prefix: Vec<u8>,
    storage: values::ValueStore,
    /// The nodes that this node announced itself in overlays, by the key of the list. They are
    /// always in our own list.
    own_overlay_nodes: Mutex<HashMap<DhtKeyId, PublicKey>>,
}

impl DhtNetwork {
    fn search_dht_key(&self, key: &DhtKeyId) -> Option<DhtValue> {
        let now = Version::get();
        self.storage.get(key, now).filter(|value| values::is_usable(value, now))
    }
}

/// DHT Node
pub struct DhtNode {
    this: Weak<Self>,
    adnl: Arc<AdnlNode>,
    /// Second in which the nodes to ping were last looked for
    last_ping_check: AtomicU32,
    /// Peers that are pinged now because they stored a value and their address is not proven
    asked_for_proof: Mutex<VecDeque<Arc<KeyId>>>,
    network: Arc<DhtNetwork>,
    #[cfg(feature = "telemetry")]
    telemetry: DhtTelemetry,
    allocated: DhtAlloc,
}

impl DhtNode {
    const BITS: [u8; 16] = [4, 3, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0];

    const MAX_PEERS: u32 = 65536;
    const MAX_TASKS: u8 = 5;
    const MAX_VALUES: usize = 100_000;
    const MAX_ASKED_FOR_PROOF: usize = 1000;
    /// Seconds that our own values live. They are stored again much more often, but when a store
    /// is full, those that expire first go first.
    const TIMEOUT_VALUE: i32 = 3600;

    /// Nodes that one answer names at most, whatever the query asks for
    const MAX_NODES_IN_ANSWER: u32 = 10;
    /// Nodes that a query for a value asks for
    const NODES_WITHOUT_VALUE: u32 = 6;

    /// Constructor
    pub fn with_adnl_node(adnl: Arc<AdnlNode>, key_tag: usize) -> Result<Arc<Self>> {
        let node_key = adnl.key_by_tag(key_tag)?;
        #[cfg(feature = "telemetry")]
        let telemetry = DhtTelemetry {
            peers: adnl.add_metric("Alloc DHT peers"),
            values: adnl.add_metric("Alloc DHT values"),
        };
        let allocated =
            DhtAlloc { peers: Arc::new(AtomicU64::new(0)), values: Arc::new(AtomicU64::new(0)) };
        let network = Self::create_network(node_key.clone(), &adnl)?;
        let ret = Arc::new_cyclic(|this| Self {
            this: this.clone(),
            adnl,
            last_ping_check: AtomicU32::new(u32::MAX),
            asked_for_proof: Mutex::new(VecDeque::new()),
            network,
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        });
        Ok(ret)
    }

    /// Add a DHT node from the configuration. It is never removed, and lookups always use it.
    pub fn add_peer(&self, peer: &Node) -> Result<Option<Arc<KeyId>>> {
        let (id, node) = match self.check_node(peer) {
            Ok(checked) => checked,
            Err(e) => {
                log::warn!(target: TARGET, "Cannot use DHT node: {e}");
                return Ok(None);
            }
        };
        let (key, adnl_addr, quic_addr) = Self::address_of(peer)?;
        let own_id = self.network.node_key.id();
        if self.adnl.add_peer(own_id, &adnl_addr, quic_addr.as_ref(), &key)?.is_none() {
            return Ok(None);
        }
        self.network.nodes.add_bootstrap(id.clone(), node, self.adnl.elapsed_sec());
        Ok(Some(id))
    }

    /// Fetch address of node (locally) with given key ID
    pub async fn fetch_address(
        &self,
        key_id: &Arc<KeyId>,
    ) -> Result<Option<(IpAddress, Option<IpAddress>, Arc<dyn KeyOption>)>> {
        let key = Self::dht_key_from_key_id(key_id, "address");
        let value = self.network.search_dht_key(&hash(key)?);
        if let Some(value) = value {
            let object = deserialize_boxed(&value.value)?;
            Ok(Some(Self::parse_value_as_address(value.key, object)?))
        } else {
            Ok(None)
        }
    }

    /// Find address of node with given key ID, keeping search context
    pub async fn find_address(
        self: &Arc<Self>,
        ctx_search: &mut AddressSearchContext,
    ) -> Result<Option<(IpAddress, Option<IpAddress>, Arc<dyn KeyOption>)>> {
        let mut addr_list = self
            .find_value_or_own(
                &ctx_search.key_id,
                |object| object.is::<AddressListBoxed>(),
                &ctx_search.policy,
                false,
                &mut ctx_search.iter,
            )
            .await?;
        if let Some((key, addr_list)) = addr_list.pop() {
            Ok(Some(Self::parse_value_as_address(key, addr_list)?))
        } else {
            Ok(None)
        }
    }

    /// Find DHT nodes
    pub async fn find_dht_nodes(&self, dst: &Arc<KeyId>) -> Result<bool> {
        let query = Self::find_node_query(self.network.node_key.id().data());
        let answer = self.query_with_prefix(&self.network, dst, &query).await?;
        let answer: NodesBoxed = if let Some(answer) = answer {
            Query::parse(answer, &query.object)?
        } else {
            return Ok(false);
        };
        self.learn_nodes(answer.only().nodes, Self::MAX_NODES_IN_ANSWER);
        Ok(true)
    }

    /// Get nodes of overlay with given ID, keeping search context
    pub async fn find_overlay_nodes(
        self: &Arc<Self>,
        ctx_search: &mut OverlayNodesSearchContext,
    ) -> Result<Vec<(IpAddress, OverlayNodeInfo<OverlayNodeV1, OverlayNodeV2>)>> {
        let mut ret = Vec::new();
        log::debug!(
            target: TARGET,
            "-------- Overlay nodes search, {}",
            if let Some(iter) = &ctx_search.iter {
                iter.to_string()
            } else {
                "new one".to_string()
            }
        );
        let mut postponed = VecDeque::new();
        loop {
            if ctx_search.resolve.search.is_empty() {
                let mut nodes_lists = self
                    .find_value_or_own(
                        &ctx_search.key_id,
                        |object| object.is::<OverlayNodesV1Boxed>(),
                        &ctx_search.resolve.policy,
                        true,
                        &mut ctx_search.iter,
                    )
                    .await?;
                if nodes_lists.is_empty() {
                    // No more results
                    break;
                }
                while let Some((_, nodes_list)) = nodes_lists.pop() {
                    if let Ok(nodes_list) = nodes_list.downcast::<OverlayNodesV1Boxed>() {
                        let now = Version::get();
                        for node in nodes_list.only().nodes {
                            if !values::is_fresh(&node, now) {
                                continue;
                            }
                            let key: Arc<dyn KeyOption> = (&node.id).try_into()?;
                            let node_v1 = OverlayNodeInfo::V1(node);
                            ctx_search.resolve.add_node(node_v1, key, false)?;
                        }
                    } else {
                        fail!("INTERNAL ERROR: overlay nodes list type mismatch in search")
                    }
                }
                ctx_search.resolve.search.append(&mut postponed);
            }
            let (wait, mut queue_reader) = Wait::new();
            log::debug!(
                target: TARGET,
                "-------- Overlay nodes search, {} ({} suspicious) nodes to resolve",
                ctx_search.resolve.search.len() + postponed.len(),
                postponed.len()
            );
            let limit = match &ctx_search.resolve.policy {
                DhtSearchPolicy::FastSearch(_) => 1,
                DhtSearchPolicy::FullSearch(limit) => *limit,
            };
            while let Some(mut ctx_resolve) = ctx_search.resolve.next() {
                if ctx_search.resolve.stored.contains(ctx_resolve.key_id()) {
                    log::trace!(
                        target: TARGET,
                        "-------- Overlay nodes search, node {} already stored",
                        ctx_resolve.key_id()
                    );
                    continue;
                }
                let dht = self.clone();
                let wait = wait.clone();
                let reqs = wait.request_immediate();
                tokio::spawn(async move {
                    log::trace!(
                        target: TARGET,
                        "-------- Overlay nodes search, try resolve node {}",
                        ctx_resolve.key_id()
                    );
                    match ctx_resolve.resolve(&dht).await {
                        Ok(Some(ip)) => {
                            log::debug!(
                                target: TARGET,
                                "-------- Overlay nodes search, resolved {} IP: {ip}",
                                ctx_resolve.key_id()
                            );
                            wait.respond(Some((Some(ip), ctx_resolve)))
                        }
                        Ok(None) => {
                            log::trace!(
                                target: TARGET,
                                "-------- Overlay nodes search, {} not resolved",
                                ctx_resolve.key_id()
                            );
                            wait.respond(Some((None, ctx_resolve)))
                        }
                        Err(e) => {
                            log::debug!(
                                target: TARGET,
                                "-------- Overlay nodes search, cannot resolve {}: {e}",
                                ctx_resolve.key_id()
                            );
                            wait.respond(Some((None, ctx_resolve)))
                        }
                    }
                });
                if reqs >= limit as usize {
                    break;
                }
            }
            loop {
                match wait.wait(&mut queue_reader, false).await {
                    Some(Some((None, ctx_resolve))) => match &ctx_search.resolve.policy {
                        DhtSearchPolicy::FastSearch(_) => (),
                        DhtSearchPolicy::FullSearch(_) => postponed.push_back(ctx_resolve),
                    },
                    Some(Some((Some(ip), ctx_resolve))) => {
                        if ctx_search.resolve.stored.put(ctx_resolve.key_id().clone())? {
                            ret.push((ip, ctx_resolve.node));
                        }
                    }
                    _ => break,
                }
            }
            log::debug!(
                target: TARGET,
                "-------- Overlay nodes search, so far resolved {} nodes",
                ret.len()
            );
            if !ret.is_empty() {
                // Found some
                break;
            }
            if !ctx_search.can_iterate() {
                // Search is over
                break;
            }
        }
        ctx_search.resolve.postpone(&mut postponed);
        log::debug!(
            target: TARGET,
            "-------- Overlay nodes search, {} nodes yet to resolve",
            ctx_search.resolve.search.len()
        );
        Ok(ret)
    }

    /// Get one after the other the DHT nodes that lookups would use now
    pub fn get_known_peer(&self, iter: &mut Option<KnownPeersIterator>) -> Option<Arc<KeyId>> {
        let iter = iter.get_or_insert_with(|| {
            let mut nodes = self.network.nodes.for_lookup();
            nodes.sort_by_key(|(rank, _)| *rank);
            let ids: Vec<_> = nodes.into_iter().map(|(_, (id, _))| id).collect();
            KnownPeersIterator(ids.into_iter())
        });
        iter.0.next()
    }

    /// Get known DHT nodes
    pub fn get_known_nodes(&self, limit: usize) -> Result<Vec<Node>> {
        if limit == 0 {
            fail!("It is useless to ask for zero known nodes")
        }
        let nodes = self.network.nodes.all().into_iter().take(limit);
        Ok(nodes.map(|(_, node)| node.object.clone()).collect())
    }

    /// Get signed address list
    pub async fn get_signed_address_list(&self, dst: &Arc<KeyId>) -> Result<bool> {
        let query = GetSignedAddressList.into_tl_object().into();
        let answer = self.query_with_prefix(&self.network, dst, &query).await?;
        let answer: NodeBoxed = if let Some(answer) = answer {
            Query::parse(answer, &query.object)?
        } else {
            return Ok(false);
        };
        let (id, node) = self.check_node(&answer.only())?;
        if &id != dst {
            fail!("DHT node {dst} answered with the address of {id}")
        }
        let address = self.proven_address(&id);
        self.network.nodes.add(id, node, address, self.adnl.elapsed_sec());
        Ok(true)
    }

    /// Get signed node
    pub fn get_signed_node(&self) -> Result<Node> {
        self.sign_local_node(&self.network)
    }

    /// Node IP address
    pub fn ip_address(&self) -> &IpAddress {
        self.adnl.ip_address_adnl()
    }

    /// Node key
    pub fn key(&self) -> &Arc<dyn KeyOption> {
        &self.network.node_key
    }

    /// Ping
    pub async fn ping(&self, dst: &Arc<KeyId>) -> Result<bool> {
        let random_id = rand::thread_rng().gen();
        let query = DhtPing { random_id }.into_tl_object().into();
        let answer = self.query(&self.network, dst, &query).await?;
        let answer: DhtPongBoxed = if let Some(answer) = answer {
            Query::parse(answer, &query.object)?
        } else {
            return Ok(false);
        };
        Ok(answer.random_id() == &random_id)
    }

    /// Store own IP address
    pub async fn store_ip_address(self: &Arc<Self>, key: &Arc<dyn KeyOption>) -> Result<bool> {
        log::debug!(target: TARGET, "Storing key ID {}", key.id());
        let addr_list = self.adnl.build_address_list(None)?;
        let addrs = AdnlNode::parse_address_list(&addr_list)?
            .ok_or_else(|| error!("INTERNAL ERROR: cannot parse generated address list"))?;
        let value = serialize_boxed(&addr_list.into_boxed())?;
        let value = Self::sign_value("address", value, key)?;
        let key = Self::dht_key_from_key_id(key.id(), "address");
        let key_id = hash(key.clone())?;
        log::debug!(target: TARGET, "Storing DHT key ID {}", base64_encode(&key_id[..]));
        self.process_store_signed_value(&self.network, key_id, value.clone(), Sender::Own)?;
        self.store_value(
            key,
            value,
            |object| object.is::<AddressListBoxed>(),
            false,
            |mut objects| {
                while let Some((_, object)) = objects.pop() {
                    if let Ok(addr_list) = object.downcast::<AddressListBoxed>() {
                        let addr_list = addr_list.only();
                        if let Some(stored) = AdnlNode::parse_address_list(&addr_list)? {
                            if stored == addrs {
                                log::debug!(target: TARGET, "Checked stored address {stored:?}");
                                return Ok(true);
                            } else {
                                log::warn!(
                                    target: TARGET,
                                    "Found another stored address {stored:?}, expected {addrs:?}"
                                )
                            }
                        } else {
                            log::warn!(
                                target: TARGET,
                                "Found some wrong address list {:?}",
                                addr_list
                            )
                        }
                    } else {
                        fail!("INTERNAL ERROR: address list type mismatch in store")
                    }
                }
                Ok(false)
            },
        )
        .await
    }

    /// Store own overlay node. Returns false if others have a list without it, for example because
    /// their list is full, and an error if no other node took it.
    pub async fn store_overlay_node(
        self: &Arc<Self>,
        overlay_id: &OverlayId,
        node_v1: &OverlayNodeV1,
    ) -> Result<bool> {
        log::debug!(target: TARGET, "Storing overlay node {:?}", node_v1);
        let overlay_id = Overlay { name: overlay_id.to_vec().into() };
        let overlay_short_id = OverlayShortId::from_data(hash(overlay_id.clone())?);
        OverlayUtils::verify_node(&overlay_short_id, node_v1)?;
        let nodes = OverlayNodesV1 { nodes: vec![node_v1.clone()].into() }.into_boxed();
        let key = Self::dht_key_from_key_id(&overlay_short_id, "nodes");
        let value = DhtValue {
            key: DhtKeyDescription {
                id: overlay_id.into_boxed(),
                key: key.clone(),
                signature: Default::default(),
                update_rule: UpdateRule::Dht_UpdateRule_OverlayNodes,
            },
            ttl: Version::get() + Self::TIMEOUT_VALUE,
            signature: Default::default(),
            value: serialize_boxed(&nodes)?.into(),
        };
        self.process_store_overlay_nodes(
            &self.network,
            hash(key.clone())?,
            value.clone(),
            Sender::Own,
        )?;
        self.store_value(
            key,
            value,
            |object| object.is::<OverlayNodesV1Boxed>(),
            true,
            |mut objects| {
                while let Some((_, object)) = objects.pop() {
                    if let Ok(nodes_list) = object.downcast::<OverlayNodesV1Boxed>() {
                        for found_node in nodes_list.only().nodes {
                            if &found_node == node_v1 {
                                log::debug!(target: TARGET, "Checked stored node {:?}", node_v1);
                                return Ok(true);
                            }
                        }
                    } else {
                        fail!("INTERNAL ERROR: overlay nodes list type mismatch in store")
                    }
                }
                Ok(false)
            },
        )
        .await
    }

    /// The key and the addresses of a node
    fn address_of(node: &Node) -> Result<(Arc<dyn KeyOption>, IpAddress, Option<IpAddress>)> {
        let key: Arc<dyn KeyOption> = (&node.id).try_into()?;
        let (adnl_addr, quic_addr) = AdnlNode::parse_address_list(&node.addr_list)?
            .ok_or_else(|| error!("Wrong DHT node address {:?}", node.addr_list))?;
        Ok((key, adnl_addr, quic_addr))
    }

    /// Check that a node signed its record and has an address.
    fn check_node(&self, node: &Node) -> Result<NodeWithId> {
        let (key, _, _) = Self::address_of(node)?;
        node.clone().verify(&key)?;
        let object =
            NodeObject { object: node.clone(), counter: self.allocated.peers.clone().into() };
        #[cfg(feature = "telemetry")]
        self.telemetry.peers.update(self.allocated.peers.load(Ordering::Relaxed));
        Ok((key.id().clone(), Arc::new(object)))
    }

    /// Remember the nodes that an answer names, but not more than were asked for. Returns the good
    /// ones, also those for which the table has no place.
    fn learn_nodes(&self, nodes: impl IntoIterator<Item = Node>, asked: u32) -> Vec<NodeWithId> {
        let mut ret = Vec::new();
        for node in nodes.into_iter().take(asked as usize) {
            match self.check_node(&node) {
                Ok((id, node)) => {
                    let now = self.adnl.elapsed_sec();
                    self.network.nodes.add(id.clone(), node.clone(), None, now);
                    ret.push((id, node));
                }
                Err(e) => log::warn!(target: TARGET, "Bad node in a DHT answer: {e}"),
            }
        }
        ret
    }

    /// Tell ADNL the address of a node before something is sent to it. The peer may be removed
    /// again when it is not used, so that nodes which others name cannot fill the list of peers.
    fn make_reachable(&self, node: &Node) -> Result<()> {
        let (key, adnl_addr, quic_addr) = Self::address_of(node)?;
        let own_id = self.network.node_key.id();
        self.adnl.add_inbound_peer(own_id, &adnl_addr, quic_addr.as_ref(), &key)?;
        Ok(())
    }

    /// Add the node that a query names if it is the sender of the query. Any other node is left
    /// out, or one sender could fill the list. The query is answered in any case.
    fn add_querying_peer(&self, network: &Arc<DhtNetwork>, peer: &Node, sender: &Arc<KeyId>) {
        let add = || -> Result<()> {
            let key: Arc<dyn KeyOption> = (&peer.id).try_into()?;
            if key.id() != sender {
                fail!("it names node {}", key.id())
            }
            network.nodes.contacted(sender, self.adnl.elapsed_sec());
            let known = network.nodes.get(sender);
            if known.is_some_and(|known| known.object.version >= peer.version) {
                return Ok(());
            }
            let (id, node) = self.check_node(peer)?;
            network.nodes.add(id, node, self.proven_address(sender), self.adnl.elapsed_sec());
            Ok(())
        };
        if let Err(e) = add() {
            log::debug!(target: TARGET, "Node in DHT query from {sender} is not added: {e}")
        }
    }

    fn create_network(
        main_key: Arc<dyn KeyOption>,
        adnl: &Arc<AdnlNode>,
    ) -> Result<Arc<DhtNetwork>> {
        let node_key = main_key;
        let local_node = Node {
            id: (&node_key).try_into()?,
            addr_list: adnl.build_address_list(None)?,
            signature: Default::default(),
            version: Version::get(),
        };
        let node = local_node.sign(&node_key)?;
        let mut ret = DhtNetwork {
            nodes: NodeTable::new(*node_key.id().data()),
            node_key,
            query_prefix: Vec::new(),
            storage: values::ValueStore::with_limit(Self::MAX_VALUES),
            own_overlay_nodes: Mutex::new(HashMap::new()),
        };
        let query = DhtQuery { node };
        serialize_boxed_inplace(&mut ret.query_prefix, &query)?;
        Ok(Arc::new(ret))
    }

    fn deserialize_overlay_nodes(value: &[u8]) -> Result<Vec<OverlayNodeV1>> {
        let nodes = deserialize_boxed(value)?
            .downcast::<OverlayNodesV1Boxed>()
            .map_err(|object| error!("Wrong OverlayNodes: {:?}", object))?;
        Ok(nodes.only().nodes)
    }

    fn dht_key_from_key_id(id: &Arc<KeyId>, name: &str) -> DhtKey {
        DhtKey {
            id: UInt256::with_array(*id.data()),
            idx: 0,
            name: name.as_bytes().to_vec().into(),
        }
    }

    async fn find_value(
        self: &Arc<Self>,
        key_id: &Arc<DhtKeyId>,
        check: impl Fn(&TLObject) -> bool + Copy + Send + 'static,
        policy: &DhtSearchPolicy,
        all: bool,
        iter_opt: &mut Option<DhtIterator>,
    ) -> Result<Vec<(DhtKeyDescription, TLObject)>> {
        let iter = iter_opt.get_or_insert_with(|| self.new_lookup(key_id.clone()));
        if iter.key_id() != key_id {
            fail!("INTERNAL ERROR: DHT key mismatch in value search")
        }
        let query: TaggedTlObject = FindValue {
            key: UInt256::from_slice(&key_id[..]),
            k: Self::NODES_WITHOUT_VALUE as i32,
        }
        .into_tl_object()
        .into();
        let query = Arc::new(query);
        log::debug!(target: TARGET, "FindValue, {iter}");
        let (limit, mut to_ask) = match &policy {
            DhtSearchPolicy::FastSearch(limit) => (*limit as usize, *limit as usize),
            DhtSearchPolicy::FullSearch(limit) => (*limit as usize, usize::MAX),
        };
        let enough = if all { limit } else { 1 };
        let mut ret = Vec::new();
        let mut running = Running::default();
        let end = tokio::time::Instant::now() + MAX_LOOKUP_TIME;
        let (sender, mut answers) = tokio::sync::mpsc::unbounded_channel();
        while ret.len() < enough {
            while running.count_fast() < limit && to_ask > 0 {
                let Some(node) = iter.next(running.count()) else { break };
                running.add(&node.0);
                to_ask -= 1;
                let dht = self.clone();
                let (key_id, query, sender) = (key_id.clone(), query.clone(), sender.clone());
                tokio::spawn(async move {
                    let answer = dht.value_query(&node, &query, &key_id, check).await;
                    // Nobody waits any more if the lookup has found enough.
                    sender.send((node, answer)).ok();
                });
            }
            if running.count() == 0 {
                break;
            }
            let (node, answer) = tokio::select! {
                Some(answer) = answers.recv() => answer,
                _ = running.next_slow() => continue,
                _ = tokio::time::sleep_until(end) => break,
            };
            running.remove(&node.0);
            let address = self.proven_address(&node.0);
            match answer {
                Ok(Some(ValueAnswer::Found(key, object))) => {
                    iter.answered(node, address, Vec::new());
                    ret.push((key, object));
                }
                Ok(Some(ValueAnswer::NotFound(named))) => iter.answered(node, address, named),
                Ok(None) => (),
                Err(e) => log::warn!(target: TARGET, "ERROR: {}", e),
            }
        }
        log::debug!(target: TARGET, "FindValue, {} found, {iter}", ret.len());
        if iter.is_finished() {
            iter_opt.take();
        }
        Ok(ret)
    }

    /// Find a value. If no other node has it, the one that is stored here is used. That may be the
    /// only one, since a node that starts first gets the values of the others but has nobody to ask.
    /// Others come first, because a value here may be older than theirs.
    async fn find_value_or_own(
        self: &Arc<Self>,
        key_id: &Arc<DhtKeyId>,
        check: impl Fn(&TLObject) -> bool + Copy + Send + 'static,
        policy: &DhtSearchPolicy,
        all: bool,
        iter_opt: &mut Option<DhtIterator>,
    ) -> Result<Vec<(DhtKeyDescription, TLObject)>> {
        let mut ret = self.find_value(key_id, check, policy, all, iter_opt).await?;
        if ret.is_empty() && iter_opt.is_none() {
            if let Some(value) = self.network.search_dht_key(key_id) {
                let object = deserialize_boxed(&value.value)?;
                if check(&object) {
                    ret.push((value.key, object));
                }
            }
        }
        Ok(ret)
    }

    fn new_lookup(&self, key_id: Arc<DhtKeyId>) -> DhtIterator {
        DhtIterator::new(key_id, self.network.node_key.id(), &self.network.nodes)
    }

    fn find_node_query(key: &DhtKeyId) -> TaggedTlObject {
        let k = Self::MAX_NODES_IN_ANSWER as i32;
        FindNode { key: UInt256::with_array(*key), k }.into_tl_object().into()
    }

    /// Send a value to the nodes nearest to its key. Tells whether any of them took it. After the
    /// time for a lookup it goes to those that were found by then.
    async fn store_on_nearest_nodes(&self, key_id: &Arc<DhtKeyId>, value: &TaggedTlObject) -> bool {
        let mut iter = self.new_lookup(key_id.clone());
        let query = &Self::find_node_query(key_id);
        let (mut lookups, mut stores) = (FuturesUnordered::new(), FuturesUnordered::new());
        let mut chosen = HashSet::new();
        let mut is_stored = false;
        let mut running = Running::default();
        let end = tokio::time::Instant::now() + MAX_LOOKUP_TIME;
        loop {
            let is_late = tokio::time::Instant::now() >= end;
            if is_late {
                lookups.clear();
            }
            while is_late || running.count_fast() < Self::MAX_TASKS as usize {
                let next = if is_late { None } else { iter.next(running.count()) };
                let Some(node) = next else {
                    // The others may be dead, so the value does not wait for their answers.
                    for node in iter.nearest().filter(|(id, _)| chosen.insert(id.clone())) {
                        let node = node.clone();
                        stores.push(async move { self.store_on_node(&node, value).await });
                    }
                    break;
                };
                running.add(&node.0);
                lookups.push(async move {
                    let named = self.nodes_near(&node, query).await;
                    (node, named)
                });
            }
            let (node, answer) = tokio::select! {
                Some(answer) = lookups.next() => answer,
                Some(stored) = stores.next() => {
                    is_stored |= stored;
                    continue;
                }
                _ = running.next_slow(), if !lookups.is_empty() => continue,
                _ = tokio::time::sleep_until(end), if !lookups.is_empty() => continue,
                else => break,
            };
            running.remove(&node.0);
            let address = self.proven_address(&node.0);
            match answer {
                Ok(Some(named)) => iter.answered(node, address, named),
                Ok(None) => (),
                Err(e) => log::warn!(target: TARGET, "FindNode error: {e}"),
            }
        }
        is_stored
    }

    /// The nodes near to a key that a node names, or nothing if it does not answer
    async fn nodes_near(
        &self,
        node: &NodeWithId,
        query: &TaggedTlObject,
    ) -> Result<Option<Vec<NodeWithId>>> {
        let Some(answer) = self.query_node(node, query).await? else { return Ok(None) };
        let nodes: NodesBoxed = Query::parse(answer, &query.object)?;
        Ok(Some(self.learn_nodes(nodes.only().nodes, Self::MAX_NODES_IN_ANSWER)))
    }

    async fn store_on_node(&self, node: &NodeWithId, value: &TaggedTlObject) -> bool {
        match self.query_node(node, value).await {
            Ok(Some(answer)) => match Query::parse::<TLObject, Stored>(answer, &value.object) {
                Ok(_) => true, // Probably stored
                Err(answer) => {
                    log::debug!(target: TARGET, "Improper store reply: {answer:?}");
                    false
                }
            },
            Ok(None) => false, // No reply at all
            Err(e) => {
                log::warn!(target: TARGET, "Store error: {e:?}");
                false
            }
        }
    }

    fn get_affinity(key1: &DhtKeyId, key2: &DhtKeyId) -> u8 {
        let mut ret = 0;
        for i in 0..32 {
            match key1[i] ^ key2[i] {
                0 => ret = u8::saturating_add(ret, 8),
                x => {
                    if (x & 0xF0) == 0 {
                        ret += Self::BITS[(x & 0x0F) as usize] + 4
                    } else {
                        ret += Self::BITS[(x >> 4) as usize]
                    }
                    break;
                }
            }
        }
        ret
    }

    fn parse_value_as_address(
        key: DhtKeyDescription,
        value: TLObject,
    ) -> Result<(IpAddress, Option<IpAddress>, Arc<dyn KeyOption>)> {
        if let Ok(addr_list) = value.downcast::<AddressListBoxed>() {
            let addr_list = addr_list.only();
            let (adnl_addr, quic_addr) = AdnlNode::parse_address_list(&addr_list)?
                .ok_or_else(|| error!("Wrong address list in DHT search"))?;
            let peer_key: Arc<dyn KeyOption> = (&key.id).try_into()?;
            Ok((adnl_addr, quic_addr, peer_key))
        } else {
            fail!("Address list type mismatch in DHT search")
        }
    }

    /// Number of nodes to name in an answer. A negative number reads as unsigned.
    fn nodes_in_answer(asked: i32) -> usize {
        (asked as u32).min(Self::MAX_NODES_IN_ANSWER) as usize
    }

    fn process_find_node(&self, network: &Arc<DhtNetwork>, query: &FindNode) -> Result<Nodes> {
        log::trace!(target: TARGET, "Process FindNode query {:?}", query);
        let limit = Self::nodes_in_answer(query.k);
        let ret = Nodes { nodes: network.nodes.nearest(query.key.as_slice(), limit) };
        log::trace!(target: TARGET, "FindNode result {:?}", ret);
        Ok(ret)
    }

    fn process_find_value(
        &self,
        network: &Arc<DhtNetwork>,
        query: &FindValue,
    ) -> Result<DhtValueResult> {
        log::trace!(target: TARGET, "Process FindValue query {:?}", query);
        let ret = if let Some(value) = network.search_dht_key(query.key.as_slice()) {
            ValueFound { value: value.into_boxed() }.into_boxed()
        } else {
            ValueNotFound {
                nodes: Nodes {
                    nodes: network
                        .nodes
                        .nearest(query.key.as_slice(), Self::nodes_in_answer(query.k)),
                },
            }
            .into_boxed()
        };
        log::trace!(target: TARGET, "FindValue result {:?}", ret);
        Ok(ret)
    }

    fn process_ping(&self, query: &DhtPing) -> Result<DhtPong> {
        Ok(DhtPong { random_id: query.random_id })
    }

    fn process_store(
        &self,
        network: &Arc<DhtNetwork>,
        query: Store,
        sender: Sender,
    ) -> Result<Stored> {
        values::check_from_others(&query.value, Version::get())?;
        let dht_key_id = hash(query.value.key.key.clone())?;
        if !network.nodes.is_near(&dht_key_id) {
            fail!("Other nodes are nearer to the key of a DHT value")
        }
        match query.value.key.update_rule {
            UpdateRule::Dht_UpdateRule_Signature => {
                self.process_store_signed_value(network, dht_key_id, query.value, sender)?
            }
            UpdateRule::Dht_UpdateRule_OverlayNodes => {
                self.process_store_overlay_nodes(network, dht_key_id, query.value, sender)?
            }
            _ => fail!("Unsupported store query {:?}", query),
        };
        Ok(Stored::Dht_Stored)
    }

    fn process_store_overlay_nodes(
        &self,
        network: &Arc<DhtNetwork>,
        dht_key_id: DhtKeyId,
        value: DhtValue,
        sender: Sender,
    ) -> Result<bool> {
        log::trace!(target: TARGET, "Process Store Overlay Nodes {value:?}");
        let now = Version::get();
        values::check(&dht_key_id, &value, now)?;
        let overlay_short_id = OverlayShortId::from_data(*value.key.key.id.as_slice());
        if Self::dht_key_from_key_id(&overlay_short_id, "nodes") != value.key.key {
            fail!("Wrong DHT key for OverlayNodes")
        }
        let nodes = Self::deserialize_overlay_nodes(&value.value)?;
        let own_node = {
            let mut own_nodes =
                network.own_overlay_nodes.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(node) = nodes.first().filter(|_| sender == Sender::Own) {
                own_nodes.insert(dht_key_id, node.id.clone());
            }
            own_nodes.get(&dht_key_id).cloned()
        };
        self.update_value(network, dht_key_id, sender, |old_value| {
            let mut object = value;
            let mut old_nodes = Vec::new();
            if let Some(old_value) = old_value {
                old_nodes = Self::deserialize_overlay_nodes(&old_value.value)?;
                object.ttl = object.ttl.max(old_value.ttl);
            }
            object.value = values::merge_overlay_nodes(old_nodes, nodes, own_node.as_ref(), now)?;
            log::trace!(target: TARGET, "Store Overlay Nodes result {object:?}");
            Ok(Some(object).filter(|object| Some(object) != old_value))
        })
    }

    fn process_store_signed_value(
        &self,
        network: &Arc<DhtNetwork>,
        dht_key_id: DhtKeyId,
        value: DhtValue,
        sender: Sender,
    ) -> Result<bool> {
        values::check(&dht_key_id, &value, Version::get())?;
        self.update_value(network, dht_key_id, sender, |old_value| {
            Ok(Some(value).filter(|value| old_value.is_none_or(|old| old.ttl < value.ttl)))
        })
    }

    fn update_value(
        &self,
        network: &Arc<DhtNetwork>,
        dht_key_id: DhtKeyId,
        sender: Sender,
        change: impl FnOnce(Option<&DhtValue>) -> Result<Option<DhtValue>>,
    ) -> Result<bool> {
        let changed = network.storage.update(
            dht_key_id,
            Version::get(),
            sender,
            &self.allocated.values,
            change,
        )?;
        #[cfg(feature = "telemetry")]
        self.telemetry.values.update(self.allocated.values.load(Ordering::Relaxed));
        Ok(changed)
    }

    async fn query(
        &self,
        network: &Arc<DhtNetwork>,
        dst: &Arc<KeyId>,
        query: &TaggedTlObject,
    ) -> Result<Option<TLObject>> {
        self.query_with(network, dst, None, query).await
    }

    async fn query_with_prefix(
        &self,
        network: &Arc<DhtNetwork>,
        dst: &Arc<KeyId>,
        query: &TaggedTlObject,
    ) -> Result<Option<TLObject>> {
        self.query_with(network, dst, Some(&network.query_prefix[..]), query).await
    }

    async fn query_with(
        &self,
        network: &Arc<DhtNetwork>,
        dst: &Arc<KeyId>,
        prefix: Option<&[u8]>,
        query: &TaggedTlObject,
    ) -> Result<Option<TLObject>> {
        if let Some(node) = network.nodes.get(dst) {
            self.make_reachable(&node.object)?;
        }
        let peers = AdnlPeers::with_keys(network.node_key.id().clone(), dst.clone());
        let result = self.adnl.query_with_prefix(prefix, query, &peers, None).await?;
        if result.is_some() {
            let address = self.proven_address(dst);
            network.nodes.answered(dst, address);
        }
        Ok(result)
    }

    /// Ask a node that a lookup found. The table may have no place for it.
    async fn query_node(
        &self,
        (id, node): &NodeWithId,
        query: &TaggedTlObject,
    ) -> Result<Option<TLObject>> {
        self.make_reachable(&node.object)?;
        self.query(&self.network, id, query).await
    }

    fn sign_key_description(name: &str, key: &Arc<dyn KeyOption>) -> Result<DhtKeyDescription> {
        let key_description = DhtKeyDescription {
            id: key.try_into()?,
            key: Self::dht_key_from_key_id(key.id(), name),
            signature: Default::default(),
            update_rule: UpdateRule::Dht_UpdateRule_Signature,
        };
        key_description.sign(key)
    }

    fn sign_local_node(&self, network: &DhtNetwork) -> Result<Node> {
        let local_node = Node {
            id: (&network.node_key).try_into()?,
            addr_list: self.adnl.build_address_list(None)?,
            signature: Default::default(),
            version: Version::get(),
        };
        local_node.sign(&network.node_key)
    }

    fn sign_value(name: &str, value: Vec<u8>, key: &Arc<dyn KeyOption>) -> Result<DhtValue> {
        let value = DhtValue {
            key: Self::sign_key_description(name, key)?,
            ttl: Version::get() + Self::TIMEOUT_VALUE,
            signature: Default::default(),
            value: value.into(),
        };
        value.sign(key)
    }

    /// Store a value on other nodes. Tells whether they give it back afterwards, and fails if none
    /// of them confirmed that it is stored.
    async fn store_value(
        self: &Arc<Self>,
        key: DhtKey,
        value: DhtValue,
        check_type: impl Fn(&TLObject) -> bool + Copy + Send + 'static,
        check_all: bool,
        check_vals: impl Fn(Vec<(DhtKeyDescription, TLObject)>) -> Result<bool>,
    ) -> Result<bool> {
        let key_id = Arc::new(hash(key)?);
        let query: TaggedTlObject = Store { value }.into_tl_object().into();
        let is_stored = self.store_on_nearest_nodes(&key_id, &query).await;
        let policy = DhtSearchPolicy::FullSearch(Self::MAX_TASKS);
        let found = self.find_value(&key_id, check_type, &policy, check_all, &mut None).await?;
        if check_vals(found)? {
            return Ok(true);
        }
        if !is_stored {
            fail!("No DHT node confirmed that it stored the value")
        }
        Ok(false)
    }

    /// The IP address of a node if it has proven it
    fn proven_address(&self, node: &Arc<KeyId>) -> Option<u32> {
        let peers = AdnlPeers::with_keys(self.network.node_key.id().clone(), node.clone());
        self.adnl.proven_ip_address(&peers).ok().flatten()
    }

    /// Who stores a value here. If the address is not proven, the sender is asked for a proof, so
    /// that its next values count for the address.
    fn sender(&self, peers: &AdnlPeers) -> Result<Sender> {
        if let Some(address) = self.adnl.proven_ip_address(peers)? {
            return Ok(Sender::Address(address));
        }
        self.ask_for_proof(peers.other());
        Ok(Sender::Unproven)
    }

    /// Ping a peer whose address is not proven. The ping may go to somebody who has never sent
    /// anything, so that there is one at a time for each peer. If too many are asked, the one that
    /// waits for the longest time may be asked again, but nobody is left out.
    fn ask_for_proof(&self, peer: &Arc<KeyId>) {
        let Some(dht) = self.this.upgrade() else { return };
        {
            let mut asked = self.asked_for_proof();
            if asked.contains(peer) {
                return;
            }
            if asked.len() >= Self::MAX_ASKED_FOR_PROOF {
                asked.pop_front();
            }
            asked.push_back(peer.clone());
        }
        let peer = peer.clone();
        self.adnl.tasks().spawn_cancelable("DHT proof of address", async move {
            if let Err(e) = dht.ping(&peer).await {
                log::debug!(target: TARGET, "Ping of DHT sender {peer}: {e}")
            }
            dht.asked_for_proof().retain(|asked| asked != &peer);
        });
    }

    fn asked_for_proof(&self) -> MutexGuard<'_, VecDeque<Arc<KeyId>>> {
        self.asked_for_proof.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn try_process_query(
        &self,
        network: &Arc<DhtNetwork>,
        object: TLObject,
        peers: &AdnlPeers,
    ) -> Result<QueryResult> {
        let object = match object.downcast::<DhtPing>() {
            Ok(query) => {
                return QueryResult::consume(
                    self.process_ping(&query)?,
                    #[cfg(feature = "telemetry")]
                    None,
                )
            }
            Err(object) => object,
        };
        let object = match object.downcast::<FindNode>() {
            Ok(query) => {
                return QueryResult::consume(
                    self.process_find_node(&network, &query)?,
                    #[cfg(feature = "telemetry")]
                    None,
                )
            }
            Err(object) => object,
        };
        let object = match object.downcast::<FindValue>() {
            Ok(query) => {
                return QueryResult::consume_boxed(
                    self.process_find_value(&network, &query)?,
                    #[cfg(feature = "telemetry")]
                    None,
                )
            }
            Err(object) => object,
        };
        let object = match object.downcast::<GetSignedAddressList>() {
            Ok(_) => {
                return QueryResult::consume(
                    self.sign_local_node(&network)?,
                    #[cfg(feature = "telemetry")]
                    None,
                )
            }
            Err(object) => object,
        };
        match object.downcast::<Store>() {
            Ok(query) => QueryResult::consume_boxed(
                self.process_store(network, query, self.sender(peers)?)?,
                #[cfg(feature = "telemetry")]
                None,
            ),
            Err(object) => {
                log::warn!(target: TARGET, "Unexpected DHT query {:?}", object);
                Ok(QueryResult::Rejected(object))
            }
        }
    }

    /// Ask a node for a value. Returns nothing if it does not answer.
    async fn value_query(
        &self,
        node: &NodeWithId,
        query: &TaggedTlObject,
        key: &DhtKeyId,
        check: impl Fn(&TLObject) -> bool,
    ) -> Result<Option<ValueAnswer>> {
        let Some(answer) = self.query_node(node, query).await? else {
            return Ok(None);
        };
        let ret = match Query::parse(answer, &query.object)? {
            DhtValueResult::Dht_ValueFound(value) => {
                match self.found_value(value.value.only(), key, check) {
                    Ok(found) => found,
                    Err(e) => {
                        log::warn!(target: TARGET, "Bad DHT value from {}: {e}", node.0);
                        // An answer with a value names no nodes, so ask for them.
                        let named = self.nodes_near(node, &Self::find_node_query(key)).await?;
                        ValueAnswer::NotFound(named.unwrap_or_default())
                    }
                }
            }
            DhtValueResult::Dht_ValueNotFound(nodes) => {
                let named = self.learn_nodes(nodes.nodes.nodes, Self::NODES_WITHOUT_VALUE);
                ValueAnswer::NotFound(named)
            }
        };
        Ok(Some(ret))
    }

    fn found_value(
        &self,
        value: DhtValue,
        key: &DhtKeyId,
        check: impl Fn(&TLObject) -> bool,
    ) -> Result<ValueAnswer> {
        values::check(key, &value, Version::get())?;
        let object = deserialize_boxed(&value.value)?;
        if !check(&object) {
            fail!("improper object {object:?}")
        }
        Ok(ValueAnswer::Found(value.key, object))
    }

    /// Ping the nodes whose time has come. An answer brings the latest record of the node, and
    /// the query tells it about this node.
    fn ping_nodes(&self) {
        let now = self.adnl.elapsed_sec();
        if self.last_ping_check.swap(now, Ordering::Relaxed) == now {
            return;
        }
        let Some(dht) = self.this.upgrade() else { return };
        for (id, _) in self.network.nodes.to_ping(now) {
            let dht = dht.clone();
            self.adnl.tasks().spawn_cancelable("DHT ping", async move {
                if let Err(e) = dht.get_signed_address_list(&id).await {
                    log::debug!(target: TARGET, "Ping of DHT node {id}: {e}")
                }
            });
        }
    }
}

#[async_trait::async_trait]
impl Subscriber for DhtNode {
    async fn poll(&self, _start: &Arc<Instant>) {
        self.ping_nodes();
        #[cfg(feature = "telemetry")]
        {
            self.telemetry.peers.update(self.allocated.peers.load(Ordering::Relaxed));
            self.telemetry.values.update(self.allocated.values.load(Ordering::Relaxed));
        }
    }

    async fn try_consume_query(&self, object: TLObject, peers: &AdnlPeers) -> Result<QueryResult> {
        self.try_process_query(&self.network, object, peers).await
    }

    async fn try_consume_query_bundle(
        &self,
        mut objects: Vec<TLObject>,
        peers: &AdnlPeers,
    ) -> Result<QueryResult> {
        if objects.len() != 2 {
            return Ok(QueryResult::RejectedBundle(objects));
        }
        let other_node = match objects.remove(0).downcast::<DhtQuery>() {
            Ok(query) => query.node,
            Err(object) => {
                objects.insert(0, object);
                return Ok(QueryResult::RejectedBundle(objects));
            }
        };
        self.add_querying_peer(&self.network, &other_node, peers.other());
        let ret = self.try_process_query(&self.network, objects.remove(0), peers).await?;
        if let QueryResult::Rejected(object) = ret {
            fail!("Unexpected DHT query {:?}", object);
        }
        Ok(ret)
    }
}

#[cfg(test)]
#[path = "querying_peer_tests.rs"]
mod querying_peer_tests;
#[cfg(test)]
#[path = "values_tests.rs"]
mod values_tests;
