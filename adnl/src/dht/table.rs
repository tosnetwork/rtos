// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The DHT nodes that this node knows. Their number is limited, as in the reference node: by the
//! length of the prefix that their key shares with ours they fall into buckets, and each bucket has
//! places for a few active nodes and as many for backup.
//!
//! Anybody can name any number of nodes, so a new node is only a backup. It gets an active place
//! when it has answered us. Lookups and our answers to others use active nodes. The nodes that the configuration names are kept apart: they are
//! never removed, and lookups use them always.
use super::{DhtKeyId, DhtNode, NodeObject};
use rtos_api::ton::dht::node::Node;
use rtos_block::KeyId;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// Active nodes in a bucket at most, and as many for backup
pub(super) const BUCKET_SIZE: usize = 10;
/// Seconds after which a node that does not answer may lose its place to another one
const REPLACE_AFTER: u32 = 60;

/// How far two keys are from each other. The smaller one is nearer.
pub(super) type Distance = [u8; 32];

pub(super) fn distance(key1: &DhtKeyId, key2: &DhtKeyId) -> Distance {
    std::array::from_fn(|n| key1[n] ^ key2[n])
}

/// The order in which a lookup asks nodes
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Rank {
    /// Active nodes, nodes from the configuration, and those that an answer named
    First,
    /// Backup nodes that answer, asked if there are too few of the first
    Backup,
    /// Backup nodes that did not answer yet, asked if no other node answers. A dead one costs the
    /// time of a query.
    Silent,
}

/// A node with its key ID
pub(super) type NodeWithId = (Arc<KeyId>, Arc<NodeObject>);

struct KnownNode {
    id: Arc<KeyId>,
    node: Arc<NodeObject>,
    /// Whether the node has answered
    is_ready: bool,
    failed_from: u32,
}

impl KnownNode {
    fn new(id: Arc<KeyId>, node: Arc<NodeObject>, now: u32) -> Self {
        Self { id, node, is_ready: false, failed_from: now }
    }

    fn update(&mut self, node: Arc<NodeObject>) {
        if self.node.object.version < node.object.version {
            self.node = node
        }
    }

    fn answered(&mut self) {
        self.is_ready = true;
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
    /// answered for the longest time.
    fn add_backup(&mut self, node: KnownNode, now: u32) -> bool {
        if self.backup.len() < BUCKET_SIZE {
            self.backup.push(node);
            return true;
        }
        let replaceable = self.backup.iter_mut().filter(|known| {
            !known.is_ready && known.failed_from.saturating_add(REPLACE_AFTER) < now
        });
        match replaceable.min_by_key(|known| known.failed_from) {
            Some(known) => {
                *known = node;
                true
            }
            None => false,
        }
    }

    /// Active places are for nodes that answer. A backup node that does takes a free one.
    fn move_nodes(&mut self) {
        while self.active.len() < BUCKET_SIZE {
            let Some(n) = self.backup.iter().position(|node| node.is_ready) else { break };
            let node = self.backup.swap_remove(n);
            self.active.push(node);
        }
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

    /// Add a node that anybody named, or update it. Tells whether it is known now.
    pub(super) fn add(&self, id: Arc<KeyId>, node: Arc<NodeObject>, now: u32) -> bool {
        let mut nodes = self.lock();
        if let Some(known) = nodes.find_mut(&id) {
            known.update(node);
            return true;
        }
        if id.data() == &nodes.own_id {
            return false;
        }
        nodes.bucket_of(&id).add_backup(KnownNode::new(id, node, now), now)
    }

    pub(super) fn get(&self, id: &Arc<KeyId>) -> Option<Arc<NodeObject>> {
        self.lock().find_mut(id).map(|known| known.node.clone())
    }

    /// A node has answered a query of ours.
    pub(super) fn answered(&self, id: &Arc<KeyId>) {
        let mut nodes = self.lock();
        if let Some(known) = nodes.find_mut(id) {
            known.answered();
            nodes.bucket_of(id).move_nodes();
        }
    }

    /// The nodes for a lookup, and when to ask them
    pub(super) fn for_lookup(&self) -> Vec<(Rank, NodeWithId)> {
        let nodes = self.lock();
        let active = nodes.buckets.values().flat_map(|bucket| &bucket.active);
        let backup = nodes.buckets.values().flat_map(|bucket| &bucket.backup);
        let first = active.chain(&nodes.bootstrap).map(|node| (Rank::First, node.with_id()));
        let others = backup
            .map(|node| (if node.is_ready { Rank::Backup } else { Rank::Silent }, node.with_id()));
        first.chain(others).collect()
    }

    /// The nodes that answer, those nearest to a key first
    pub(super) fn nearest(&self, key: &DhtKeyId, limit: usize) -> Vec<Node> {
        let nodes = self.lock();
        let mut ret: Vec<_> =
            nodes.ready().map(|node| (distance(node.id.data(), key), &node.node)).collect();
        ret.sort_unstable_by_key(|(distance, _)| *distance);
        ret.into_iter().take(limit).map(|(_, node)| node.object.clone()).collect()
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
