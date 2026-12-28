// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The order in which a lookup asks nodes. It starts with nodes that this node knows and goes on to
//! those that the answers name, those nearest to the key first. It ends when the nearest nodes
//! that answer were all asked, so that nodes which do not answer cannot end it early. The IP
//! addresses take turns, those that answer as well as those that name others, so that somebody with
//! many keys on one address cannot end it early either.
use super::{
    table::{distance, take_turns, turn, Distance, NodeTable, NodeWithId, Rank},
    DhtKeyId, DhtNode,
};
use rtos_block::{base64_encode, KeyId};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::{self, Display, Formatter},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

/// The nearest nodes that a lookup looks for
const NEAREST_NODES: usize = 10;
/// Nodes that one lookup asks at most, so that others cannot keep it busy without end
const MAX_ASKED_NODES: usize = 50;

/// Time after which a query that has no answer yet does not keep others from being asked
const SLOW_ANSWER: Duration = Duration::from_secs(1);
/// Time for one lookup at most. Those who wait for an address give up after 10 s.
pub(super) const MAX_LOOKUP_TIME: Duration = Duration::from_secs(8);

/// Who named a node: this node itself or the address of another one
type Source = Option<Option<u32>>;

struct Candidate {
    rank: Rank,
    source: Source,
    /// The address in the record of the node, which may be wrong
    claimed: Option<u32>,
    node: NodeWithId,
}

pub struct DhtIterator {
    key_id: Arc<DhtKeyId>,
    /// Nodes to ask, the nearest first
    waiting: BTreeMap<Distance, Candidate>,
    seen: HashSet<Arc<KeyId>>,
    /// The nodes that answered, with the address to which the query went
    answered: BTreeMap<Distance, (Option<u32>, NodeWithId)>,
    asked: usize,
    asked_from: HashMap<Source, usize>,
    configured: HashSet<Arc<KeyId>>,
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
            asked_from: HashMap::new(),
            configured: HashSet::new(),
            asks_silent: false,
        };
        for (rank, node) in nodes.for_lookup() {
            if rank == Rank::Configured {
                ret.configured.insert(node.0.clone());
            }
            ret.add(rank, None, node);
        }
        ret
    }

    pub(super) fn key_id(&self) -> &Arc<DhtKeyId> {
        &self.key_id
    }

    /// The node to ask next while `running` others are being asked. If there is none, an answer of
    /// those may bring one.
    pub(super) fn next(&mut self, running: usize) -> Option<NodeWithId> {
        let (rank, distance) = self.find_next()?;
        if rank == Rank::Silent {
            // First it must be certain that no other node answers.
            if running > 0 && !self.asks_silent {
                return None;
            }
            self.asks_silent = true;
        }
        self.asked = self.asked.saturating_add(1);
        let next = self.waiting.remove(&distance)?;
        let asked = self.asked_from.entry(next.source).or_default();
        *asked = asked.saturating_add(1);
        Some(next.node)
    }

    pub(super) fn is_finished(&self) -> bool {
        self.find_next().is_none()
    }

    /// The best node to ask, if there is one that could be among the nearest ones or that is to be
    /// asked in any case
    fn find_next(&self) -> Option<(Rank, Distance)> {
        let mut by_address: HashMap<_, Vec<&Distance>> = HashMap::new();
        for (distance, (address, _)) in &self.answered {
            by_address.entry(*address).or_default().push(distance);
        }
        let count = |address: &Option<u32>, is_before: &dyn Fn(&Distance) -> bool| {
            let answered = by_address.get(address);
            turn(answered.map_or(0, |known| known.iter().filter(|known| is_before(known)).count()))
        };
        let last = self.spread().into_iter().nth(NEAREST_NODES - 1);
        let last = last
            .map(|(distance, (address, _))| (count(address, &|known| known < distance), distance));
        let is_useful = |(distance, candidate): &(&Distance, &Candidate)| match candidate.rank {
            Rank::Configured => true,
            _ if self.asked >= MAX_ASKED_NODES => false,
            Rank::Silent => self.answered.is_empty(),
            Rank::First | Rank::Backup => last.is_none_or(|last| {
                (count(&candidate.claimed, &|known| known < *distance), *distance) < last
            }),
        };
        let useful = self.waiting.iter().filter(is_useful);
        let best = useful.min_by_key(|(distance, candidate)| {
            let asked = self.asked_from.get(&candidate.source).copied().unwrap_or_default();
            let answered = count(&candidate.claimed, &|_| true);
            (candidate.rank, turn(asked).saturating_add(answered), *distance)
        });
        best.map(|(distance, candidate)| (candidate.rank, *distance))
    }

    /// A node has answered and named others. The address is that to which the query went.
    pub(super) fn answered(
        &mut self,
        node: NodeWithId,
        address: Option<u32>,
        named: Vec<NodeWithId>,
    ) {
        self.answered.insert(distance(node.0.data(), &self.key_id), (address, node));
        for node in named {
            self.add(Rank::First, Some(address), node);
        }
    }

    /// The nodes that get a value: the nearest ones that answered, as in the reference node, so
    /// that others look for it there, the nearest ones when the addresses take turns, and those
    /// from the configuration
    pub(super) fn nearest(&self) -> impl Iterator<Item = &NodeWithId> {
        let nearest = self.answered.iter().take(NEAREST_NODES);
        let is_configured =
            |(_, node): &(_, &(_, NodeWithId))| self.configured.contains(&node.1 .0);
        let configured = self.answered.iter().filter(is_configured);
        let nodes: BTreeMap<_, _> = nearest
            .chain(self.spread().into_iter().take(NEAREST_NODES))
            .chain(configured)
            .collect();
        nodes.into_values().map(|(_, node)| node)
    }

    fn spread(&self) -> Vec<(&Distance, &(Option<u32>, NodeWithId))> {
        take_turns(&self.answered, |(_, (address, _))| *address)
    }

    fn add(&mut self, rank: Rank, source: Source, node: NodeWithId) {
        let distance = distance(node.0.data(), &self.key_id);
        if self.seen.insert(node.0.clone()) {
            let claimed =
                DhtNode::address_of(&node.1.object).ok().map(|(_, address, _)| address.ip());
            self.waiting.insert(distance, Candidate { rank, source, claimed, node });
        } else if let Some(waiting) = self.waiting.get_mut(&distance) {
            // A node that others name may answer them, even if it has not answered us yet.
            if rank < waiting.rank {
                (waiting.rank, waiting.source) = (rank, source);
            }
        }
    }
}

/// The nodes that are being asked, and since when
#[derive(Default)]
pub(super) struct Running(Vec<(Arc<KeyId>, Instant)>);

impl Running {
    pub(super) fn add(&mut self, node: &Arc<KeyId>) {
        self.0.push((node.clone(), Instant::now()))
    }

    pub(super) fn remove(&mut self, node: &Arc<KeyId>) {
        self.0.retain(|(running, _)| running != node)
    }

    pub(super) fn count(&self) -> usize {
        self.0.len()
    }

    /// Those that may still answer soon
    pub(super) fn count_fast(&self) -> usize {
        self.0.iter().filter(|(_, start)| start.elapsed() < SLOW_ANSWER).count()
    }

    /// Wait until one more of them is slow.
    pub(super) async fn next_slow(&self) {
        match self.0.iter().find(|(_, start)| start.elapsed() < SLOW_ANSWER) {
            Some((_, start)) => tokio::time::sleep_until(*start + SLOW_ANSWER).await,
            None => std::future::pending().await,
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
