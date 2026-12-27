// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The order in which a lookup asks nodes. It starts with nodes that this node knows and goes on to
//! those that the answers name, those nearest to the key first. It ends when the nearest nodes
//! that answer were all asked, so that nodes which do not answer cannot end it early.
use super::{
    table::{distance, Distance, NodeTable, NodeWithId, Rank},
    DhtKeyId,
};
use rtos_block::{base64_encode, KeyId};
use std::{
    collections::{BTreeMap, HashSet},
    fmt::{self, Display, Formatter},
    sync::Arc,
};

/// The nearest nodes that a lookup looks for
const NEAREST_NODES: usize = 10;
/// Nodes that one lookup asks at most, so that others cannot keep it busy without end
const MAX_ASKED_NODES: usize = 50;

pub struct DhtIterator {
    key_id: Arc<DhtKeyId>,
    /// Nodes to ask, in each rank the nearest first
    waiting: BTreeMap<(Rank, Distance), NodeWithId>,
    seen: HashSet<Arc<KeyId>>,
    /// The nearest ones of the nodes that answered
    answered: BTreeMap<Distance, NodeWithId>,
    asked: usize,
    /// Whether silent nodes are asked already
    asks_silent: bool,
}

impl DhtIterator {
    pub(super) fn new(key_id: Arc<DhtKeyId>, own_id: &Arc<KeyId>, nodes: &NodeTable) -> Self {
        let mut ret = Self {
            key_id,
            waiting: BTreeMap::new(),
            seen: HashSet::from([own_id.clone()]),
            answered: BTreeMap::new(),
            asked: 0,
            asks_silent: false,
        };
        for (rank, node) in nodes.for_lookup() {
            ret.add(rank, node);
        }
        ret
    }

    pub(super) fn key_id(&self) -> &Arc<DhtKeyId> {
        &self.key_id
    }

    /// The node to ask next while `running` others are being asked. If there is none, an answer of
    /// those may bring one.
    pub(super) fn next(&mut self, running: usize) -> Option<NodeWithId> {
        if self.is_finished() {
            return None;
        }
        let next = self.waiting.first_entry()?;
        if next.key().0 == Rank::Silent {
            // First it must be certain that no other node answers.
            if running > 0 && !self.asks_silent {
                return None;
            }
            self.asks_silent = true;
        }
        self.asked = self.asked.saturating_add(1);
        Some(next.remove())
    }

    pub(super) fn is_finished(&self) -> bool {
        let Some(((rank, next), _)) = self.waiting.first_key_value() else { return true };
        let farthest = self.answered.last_key_value().map(|(distance, _)| distance);
        let has_enough = self.answered.len() >= NEAREST_NODES;
        self.asked >= MAX_ASKED_NODES
            || match rank {
                Rank::First => has_enough && farthest.is_some_and(|last| last < next),
                Rank::Backup => has_enough,
                Rank::Silent => !self.answered.is_empty(),
            }
    }

    /// A node has answered and named others.
    pub(super) fn answered(&mut self, node: NodeWithId, named: Vec<NodeWithId>) {
        self.answered.insert(distance(node.0.data(), &self.key_id), node);
        if self.answered.len() > NEAREST_NODES {
            self.answered.pop_last();
        }
        for node in named {
            self.add(Rank::First, node);
        }
    }

    /// The nodes nearest to the key that answered
    pub(super) fn nearest(&self) -> impl Iterator<Item = &NodeWithId> {
        self.answered.values()
    }

    fn add(&mut self, rank: Rank, node: NodeWithId) {
        let distance = distance(node.0.data(), &self.key_id);
        let mut is_waiting = |rank| self.waiting.remove(&(rank, distance)).is_some();
        // A node that others name may answer them, even if it has not answered us yet.
        let moves_up =
            rank == Rank::First && (is_waiting(Rank::Backup) || is_waiting(Rank::Silent));
        if self.seen.insert(node.0.clone()) || moves_up {
            self.waiting.insert((rank, distance), node);
        }
    }
}

impl Display for DhtIterator {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(
            f,
            "key {}: {} DHT node(s) asked, {} to ask",
            base64_encode(&self.key_id[..]),
            self.asked,
            self.waiting.len()
        )
    }
}
