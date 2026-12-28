// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The DHT nodes that this node knows. Their number is limited, as in the reference node: by the
//! length of the prefix that their key shares with ours they fall into buckets, and each bucket has
//! places for a few active nodes and as many for backup.
//!
//! Anybody can name any number of nodes, so a new node is only a backup. It gets an active place
//! when it has answered us. When it stops to answer, it is not used any more and leaves the place to
//! another node that needs it. Lookups and our answers to others use active nodes. The nodes that
//! the configuration names are kept apart: they are never removed, and each lookup asks them.
//!
//! Keys cost nothing, but addresses do. So nodes count by the IP address that they have proven with
//! an answer, and a few nodes of one address count as much as those of others.
use super::{DhtKeyId, DhtNode, NodeObject};
use rtos_api::ton::dht::node::Node;
use rtos_block::KeyId;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// Active nodes in a bucket at most, and as many for backup
pub(super) const BUCKET_SIZE: usize = 10;
/// A value belongs on this node if fewer active nodes than this are nearer to its key.
const MAX_NEARER_NODES: usize = 2 * BUCKET_SIZE;
/// Seconds between two pings to a node that answers
const PING_INTERVAL: u32 = 60;
/// Seconds after which a node is pinged that is not active but sends us something, and after which
/// one from the configuration that does not answer is pinged again. The latter becomes longer with
/// each ping.
const EARLY_PING: u32 = 5;
/// Seconds between two pings to a node that has not answered for a long time, at most
const MAX_PING_INTERVAL: u32 = 4 * 3600;
/// A node that has not answered more pings than this one after another is not active any more.
const MAX_MISSED_PINGS: u32 = 3;
/// Seconds after which a node that does not answer may lose its place to another one
const REPLACE_AFTER: u32 = 60;
/// Nodes of one IP address that count as much as those of others
const NODES_PER_ADDRESS: usize = 2;
/// Pings that are sent at once at most
const MAX_PINGS_AT_ONCE: usize = 32;

/// How far two keys are from each other. The smaller one is nearer.
pub(super) type Distance = [u8; 32];

pub(super) fn distance(key1: &DhtKeyId, key2: &DhtKeyId) -> Distance {
    std::array::from_fn(|n| key1[n] ^ key2[n])
}

/// In which turn an address gets a place for one more node if it has `count` already
pub(super) fn turn(count: usize) -> usize {
    count / NODES_PER_ADDRESS
}

/// Order nodes so that the IP addresses take turns, each with a few nodes, and leave the order as it
/// is otherwise. Keys cost nothing, but addresses do. So somebody with many keys on one address
/// gets few of the first places if others want them. If all nodes have the same address, nothing
/// changes. Only an address that is proven may be given here: anybody can claim one.
pub(super) fn take_turns<T>(
    nodes: impl IntoIterator<Item = T>,
    address: impl Fn(&T) -> Option<u32>,
) -> Vec<T> {
    let mut before: HashMap<_, usize> = HashMap::new();
    let mut ret: Vec<_> = nodes
        .into_iter()
        .map(|node| {
            let count = before.entry(address(&node)).or_default();
            let turn = turn(*count);
            *count = count.saturating_add(1);
            (turn, node)
        })
        .collect();
    ret.sort_by_key(|(turn, _)| *turn);
    ret.into_iter().map(|(_, node)| node).collect()
}

/// The order in which a lookup asks nodes
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Rank {
    /// Nodes from the configuration. Nobody can choose the keys of these, so that each lookup asks
    /// them, however many others are nearer.
    Configured,
    /// Active nodes, and those that an answer named
    First,
    /// Backup nodes that answer, asked if there are too few of the first
    Backup,
    /// Nodes that miss pings, and backup nodes that never answered, asked if no other node answers.
    /// A dead one costs the time of a query, and one that is alive soon answers our ping.
    Silent,
}

/// A node with its key ID
pub(super) type NodeWithId = (Arc<KeyId>, Arc<NodeObject>);

struct KnownNode {
    id: Arc<KeyId>,
    node: Arc<NodeObject>,
    /// The IP address that the node has proven last
    address: Option<u32>,
    /// Whether the node has answered and has not missed too many pings since
    is_ready: bool,
    failed_from: u32,
    missed_pings: u32,
    ping_interval: u32,
    next_ping: u32,
}

impl KnownNode {
    fn new(id: Arc<KeyId>, node: Arc<NodeObject>, now: u32) -> Self {
        Self {
            id,
            node,
            address: None,
            is_ready: false,
            failed_from: now,
            missed_pings: 0,
            ping_interval: PING_INTERVAL,
            next_ping: now,
        }
    }

    fn update(&mut self, node: Arc<NodeObject>) {
        if self.node.object.version < node.object.version {
            self.node = node
        }
    }

    fn answered(&mut self, address: Option<u32>) {
        self.address = address;
        self.is_ready = true;
        self.missed_pings = 0;
        self.ping_interval = PING_INTERVAL;
    }

    /// The node has sent us something. If it was away for long, its next ping may be hours ahead.
    fn contacted(&mut self, now: u32) {
        if !self.is_ready {
            self.ping_interval = PING_INTERVAL;
            self.next_ping = self.next_ping.min(now.saturating_add(EARLY_PING));
        }
    }

    /// Count a ping that is sent now. It counts as missed until an answer arrives.
    fn ping(&mut self, now: u32) {
        self.missed_pings = self.missed_pings.saturating_add(1);
        if self.missed_pings > MAX_MISSED_PINGS {
            let longer = self.ping_interval.saturating_add(self.ping_interval / 10);
            self.ping_interval = longer.min(MAX_PING_INTERVAL);
            if self.is_ready {
                self.is_ready = false;
                self.address = None;
                self.failed_from = now;
            }
        }
        self.next_ping = now.saturating_add(self.ping_interval);
    }

    fn with_id(&self) -> NodeWithId {
        (self.id.clone(), self.node.clone())
    }
}

#[derive(Default)]
struct Bucket {
    active: Vec<KnownNode>,
    backup: Vec<KnownNode>,
}

impl Bucket {
    /// Put a node into a backup place that is free, or into that of the node which has not
    /// answered for the longest time. For a node with a proven address any that never proved one
    /// gives way, and otherwise one whose address has more nodes here.
    fn add_backup(&mut self, node: KnownNode, now: u32) -> bool {
        if self.backup.len() < BUCKET_SIZE {
            self.backup.push(node);
            return true;
        }
        let replaceable = self.backup.iter_mut().filter(|known| {
            let is_old = known.failed_from.saturating_add(REPLACE_AFTER) < now;
            let is_only_named = known.address.is_none() && node.address.is_some();
            !known.is_ready && (is_old || is_only_named)
        });
        if let Some(known) = replaceable.min_by_key(|known| known.failed_from) {
            *known = node;
            return true;
        }
        if node.address.is_none() {
            return false;
        }
        let known = self.active.iter().chain(&self.backup);
        let last = take_turns(known.chain([&node]), |known| known.address).pop();
        let Some(last) = last.map(|last| last.id.clone()) else { return false };
        match self.backup.iter_mut().find(|known| known.id == last) {
            Some(known) => {
                *known = node;
                true
            }
            None => false,
        }
    }

    /// Active places are for nodes that answer. Those that have one keep it, unless a node of an
    /// address with fewer nodes needs it. A node that does not answer any more is not used from its
    /// active place, but it stays there while no other node needs the place.
    fn move_nodes(&mut self) {
        let is_ready = |node: &KnownNode| node.is_ready;
        let (mut ready, silent): (Vec<_>, Vec<_>) = self.active.drain(..).partition(is_ready);
        let (waiting, others): (Vec<_>, Vec<_>) = self.backup.drain(..).partition(is_ready);
        ready.extend(waiting);
        self.active = take_turns(ready, |node| node.address);
        self.active.extend(silent);
        // Each node had a place before, so there is one for each of the rest.
        self.backup = self.active.split_off(self.active.len().min(BUCKET_SIZE));
        self.backup.extend(others);
    }

    fn nodes_mut(&mut self) -> impl Iterator<Item = &mut KnownNode> {
        self.active.iter_mut().chain(&mut self.backup)
    }
}

pub(super) struct NodeTable(Mutex<Nodes>);

struct Nodes {
    own_id: DhtKeyId,
    buckets: BTreeMap<u8, Bucket>,
    /// Nodes from the configuration
    bootstrap: Vec<KnownNode>,
}

impl NodeTable {
    pub(super) fn new(own_id: DhtKeyId) -> Self {
        Self(Mutex::new(Nodes { own_id, buckets: BTreeMap::new(), bootstrap: Vec::new() }))
    }

    /// Add a node from the configuration.
    pub(super) fn add_bootstrap(&self, id: Arc<KeyId>, node: Arc<NodeObject>, now: u32) {
        let mut nodes = self.lock();
        if let Some(known) = nodes.bootstrap.iter_mut().find(|known| known.id == id) {
            return known.update(node);
        }
        // It has one place only.
        let bucket = nodes.bucket_of(&id);
        bucket.active.retain(|known| known.id != id);
        bucket.backup.retain(|known| known.id != id);
        nodes.bootstrap.push(KnownNode::new(id, node, now));
    }

    /// Add a node that anybody named, or update it. The address is given only if the node has
    /// proven it. Tells whether the node is known now.
    pub(super) fn add(
        &self,
        id: Arc<KeyId>,
        node: Arc<NodeObject>,
        address: Option<u32>,
        now: u32,
    ) -> bool {
        let mut nodes = self.lock();
        if let Some(known) = nodes.find_mut(&id) {
            known.update(node);
            return true;
        }
        if id.data() == &nodes.own_id {
            return false;
        }
        let mut new = KnownNode::new(id.clone(), node, now);
        new.address = address;
        nodes.bucket_of(&id).add_backup(new, now)
    }

    pub(super) fn get(&self, id: &Arc<KeyId>) -> Option<Arc<NodeObject>> {
        self.lock().find_mut(id).map(|known| known.node.clone())
    }

    /// A node has sent us a query.
    pub(super) fn contacted(&self, id: &Arc<KeyId>, now: u32) {
        if let Some(known) = self.lock().find_mut(id) {
            known.contacted(now)
        }
    }

    /// A node has answered a query of ours, and so it has proven its address.
    pub(super) fn answered(&self, id: &Arc<KeyId>, address: Option<u32>) {
        let mut nodes = self.lock();
        if let Some(known) = nodes.find_mut(id) {
            known.answered(address);
            nodes.bucket_of(id).move_nodes();
        }
    }

    /// The nodes to ping now. The caller sends the pings and reports the answers.
    pub(super) fn to_ping(&self, now: u32) -> Vec<NodeWithId> {
        let mut nodes = self.lock();
        let mut ret = Vec::new();
        let Nodes { buckets, bootstrap, .. } = &mut *nodes;
        for node in bootstrap.iter_mut().filter(|node| node.next_ping <= now) {
            node.ping(now);
            // Everybody depends on these, so it is worth to look soon whether they are back.
            let interval = match node.is_ready {
                true => PING_INTERVAL,
                false => EARLY_PING.saturating_mul(node.missed_pings).min(PING_INTERVAL),
            };
            node.next_ping = now.saturating_add(interval);
            ret.push(node.with_id());
        }
        for bucket in buckets.values_mut() {
            for node in bucket.nodes_mut().filter(|node| node.next_ping <= now) {
                if ret.len() >= MAX_PINGS_AT_ONCE {
                    break;
                }
                node.ping(now);
                ret.push(node.with_id());
            }
            bucket.move_nodes();
        }
        ret
    }

    /// The nodes for a lookup, and when to ask them
    pub(super) fn for_lookup(&self) -> Vec<(Rank, NodeWithId)> {
        let nodes = self.lock();
        let active = nodes.buckets.values().flat_map(|bucket| &bucket.active);
        let backup = nodes.buckets.values().flat_map(|bucket| &bucket.backup);
        let configured = nodes.bootstrap.iter().map(|node| (Rank::Configured, node));
        let active = active.map(|node| (Rank::First, node));
        let others =
            backup.map(|node| (if node.is_ready { Rank::Backup } else { Rank::Silent }, node));
        // The last ping may still be on its way.
        let rank = |rank, node: &KnownNode| if node.missed_pings > 1 { Rank::Silent } else { rank };
        configured
            .chain(active)
            .chain(others)
            .map(|(usual, node)| (rank(usual, node), node.with_id()))
            .collect()
    }

    /// The nodes that answer, those nearest to a key first, but the addresses take turns
    pub(super) fn nearest(&self, key: &DhtKeyId, limit: usize) -> Vec<Node> {
        let nodes = self.lock();
        let mut ret: Vec<_> = nodes.ready().collect();
        ret.sort_by_cached_key(|node| distance(node.id.data(), key));
        let ret = take_turns(ret, |node| node.address).into_iter().take(limit);
        ret.map(|node| node.node.object.clone()).collect()
    }

    /// Whether this node is one of those that keep the value with this key. Each address counts
    /// for a few nodes only, so that nobody with one can keep values from the nodes of others.
    pub(super) fn is_near(&self, key: &DhtKeyId) -> bool {
        let nodes = self.lock();
        let own = distance(&nodes.own_id, key);
        let nearer = nodes.ready().filter(|node| distance(node.id.data(), key) < own);
        let mut by_address: HashMap<_, usize> = HashMap::new();
        for node in nearer {
            let count = by_address.entry(node.address).or_default();
            *count = count.saturating_add(1).min(NODES_PER_ADDRESS);
        }
        by_address.values().sum::<usize>() < MAX_NEARER_NODES
    }

    /// All nodes: those from the configuration first, then the active ones, then the others
    pub(super) fn all(&self) -> Vec<NodeWithId> {
        let nodes = self.lock();
        let active = nodes.buckets.values().flat_map(|bucket| &bucket.active);
        let backup = nodes.buckets.values().flat_map(|bucket| &bucket.backup);
        nodes.bootstrap.iter().chain(active).chain(backup).map(KnownNode::with_id).collect()
    }

    fn lock(&self) -> MutexGuard<'_, Nodes> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Nodes {
    fn bucket_of(&mut self, id: &Arc<KeyId>) -> &mut Bucket {
        self.buckets.entry(DhtNode::get_affinity(&self.own_id, id.data())).or_default()
    }

    fn find_mut(&mut self, id: &Arc<KeyId>) -> Option<&mut KnownNode> {
        let bucket = self.buckets.get_mut(&DhtNode::get_affinity(&self.own_id, id.data()));
        let in_bucket = bucket.into_iter().flat_map(|bucket| bucket.nodes_mut());
        self.bootstrap.iter_mut().chain(in_bucket).find(|known| &known.id == id)
    }

    fn ready(&self) -> impl Iterator<Item = &KnownNode> {
        let active = self.buckets.values().flat_map(|bucket| &bucket.active);
        self.bootstrap.iter().chain(active).filter(|node| node.is_ready)
    }
}

#[cfg(test)]
#[path = "table_tests.rs"]
mod tests;
