// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Which DHT values are accepted. The rules are those of the reference node. They hold for a value
//! that somebody stores here and for one that a lookup returns.
use super::*;
use rand::seq::SliceRandom;
use rtos_api::ton::overlay::MemberCertificate as MemberCertificateBoxed;
use std::{
    collections::{BTreeSet, HashMap},
    sync::{Mutex, MutexGuard, PoisonError},
};

/// Bytes of the content of a value at most
pub(super) const MAX_VALUE_SIZE: usize = 768;
const MAX_KEY_NAME_LENGTH: usize = 127;
const MAX_KEY_INDEX: i32 = 15;
/// Bytes of a whole value that others store here at most. The name of an overlay has no limit of
/// its own.
const MAX_STORED_SIZE: usize = 2048;
/// Seconds that a value from others may live at most: an hour and some difference of the clocks
const MAX_LIFETIME: i32 = 3600 + 60;
/// Addresses that are remembered for a value at most
const MAX_ADDRESSES: usize = 4;
/// Seconds after it was signed that the record of an overlay node is used
const MAX_NODE_AGE: i32 = 600;
/// Seconds that a clock elsewhere may be ahead of ours
const MAX_NODE_AHEAD: i32 = 60;

/// Who stored a value here. The keys of a sender cost nothing, so that it counts by its IP
/// address. All senders whose address is not proven count as one.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) enum Sender {
    Own,
    Unproven,
    Address(u32),
}

/// Values by key, and in the order in which they expire. When there are too many, the sender with
/// the most values loses one: of those that the fewest proven addresses have stored, the one that
/// expires first. So a sender that takes over a value of others and then stores too many loses its
/// own ones first. The values that this node stored itself stay.
pub(super) struct ValueStore(Mutex<Values>);

struct Values {
    by_key: HashMap<DhtKeyId, StoredValue>,
    by_end: BTreeSet<(i32, DhtKeyId)>,
    by_sender: HashMap<Sender, BTreeSet<Place>>,
    /// How many values the senders have, without our own ones
    counts: BTreeSet<(usize, Sender)>,
    limit: usize,
}

struct StoredValue {
    value: ValueObject,
    sender: Sender,
    /// Some of the proven addresses that have stored it
    addresses: Vec<u32>,
}

/// Where a value is among those of its sender: how many addresses have stored it, and when it
/// expires
type Place = (usize, i32, DhtKeyId);

impl StoredValue {
    fn place(&self, key: &DhtKeyId) -> Place {
        (self.addresses.len(), self.value.object.ttl, *key)
    }
}

impl ValueStore {
    pub(super) fn with_limit(limit: usize) -> Self {
        Self(Mutex::new(Values {
            by_key: HashMap::new(),
            by_end: BTreeSet::new(),
            by_sender: HashMap::new(),
            counts: BTreeSet::new(),
            limit,
        }))
    }

    pub(super) fn get(&self, key: &DhtKeyId, now: i32) -> Option<DhtValue> {
        let mut values = self.lock();
        values.remove_expired(now);
        values.by_key.get(key).map(|stored| stored.value.object.clone())
    }

    /// Put the value that `change` makes from the known one, if it makes any. Fails if there is
    /// no room for it.
    pub(super) fn update(
        &self,
        key: DhtKeyId,
        now: i32,
        sender: Sender,
        counter: &Arc<AtomicU64>,
        change: impl FnOnce(Option<&DhtValue>) -> Result<Option<DhtValue>>,
    ) -> Result<bool> {
        let mut values = self.lock();
        values.remove_expired(now);
        let old = values.by_key.get(&key);
        let new = change(old.map(|old| &old.value.object))?;
        let old_sender = old.map(|old| old.sender);
        let mut addresses = old.map_or_else(Vec::new, |old| old.addresses.clone());
        let is_new_address = match sender {
            Sender::Address(ip) if addresses.len() < MAX_ADDRESSES && !addresses.contains(&ip) => {
                addresses.push(ip);
                true
            }
            _ => false,
        };
        let sender = old_sender.map_or(sender, |old| values.sender_to_charge(old, sender));
        let changed = new.is_some();
        let moved = old_sender.is_some_and(|old| old != sender);
        if changed || moved || is_new_address {
            let old = values.remove(&key);
            let value = match new {
                Some(object) => Some(ValueObject { object, counter: counter.clone().into() }),
                None => old.map(|old| old.value),
            };
            if let Some(value) = value {
                values.insert(key, StoredValue { value, sender, addresses });
            }
        }
        values.remove_excess(sender);
        if !values.by_key.contains_key(&key) {
            fail!("No room for another DHT value from {sender:?}")
        }
        Ok(changed)
    }

    fn lock(&self) -> MutexGuard<'_, Values> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub(super) fn set_limit(&self, limit: usize) {
        self.lock().limit = limit
    }

    #[cfg(test)]
    pub(super) fn sender_of(&self, key: &DhtKeyId) -> Option<Sender> {
        self.lock().by_key.get(key).map(|stored| stored.sender)
    }
}

impl Values {
    fn count(&self, sender: Sender) -> usize {
        self.by_sender.get(&sender).map_or(0, |values| values.len())
    }

    /// Who counts for a value when somebody else stores it too. It moves only to a sender that
    /// has less, so that nobody can take over the values of others and then lose them.
    fn sender_to_charge(&self, old: Sender, new: Sender) -> Sender {
        match (old, new) {
            (Sender::Own, _) | (_, Sender::Own) => Sender::Own,
            (Sender::Unproven, _) => new,
            (_, Sender::Unproven) => old,
            _ if self.count(new).saturating_add(1) < self.count(old) => new,
            _ => old,
        }
    }

    fn insert(&mut self, key: DhtKeyId, stored: StoredValue) {
        let (end, sender) = (stored.value.object.ttl, stored.sender);
        let place = stored.place(&key);
        self.change_sender(sender, |values| values.insert(place));
        self.by_end.insert((end, key));
        self.by_key.insert(key, stored);
    }

    fn remove(&mut self, key: &DhtKeyId) -> Option<StoredValue> {
        let stored = self.by_key.remove(key)?;
        let end = stored.value.object.ttl;
        self.by_end.remove(&(end, *key));
        self.change_sender(stored.sender, |values| values.remove(&stored.place(key)));
        Some(stored)
    }

    fn change_sender(&mut self, sender: Sender, change: impl FnOnce(&mut BTreeSet<Place>) -> bool) {
        let values = self.by_sender.entry(sender).or_default();
        let before = values.len();
        change(values);
        let after = values.len();
        if after == 0 {
            self.by_sender.remove(&sender);
        }
        if sender != Sender::Own {
            self.counts.remove(&(before, sender));
            if after > 0 {
                self.counts.insert((after, sender));
            }
        }
    }

    fn remove_expired(&mut self, now: i32) {
        while let Some((_, key)) = self.by_end.first().filter(|(end, _)| *end <= now).copied() {
            self.remove(&key);
        }
    }

    /// If several senders have the most values, the one that stored now loses one.
    fn remove_excess(&mut self, sender: Sender) {
        while self.by_key.len() > self.limit {
            let Some((most, mut largest)) = self.counts.last().copied() else { break };
            if self.counts.contains(&(most, sender)) {
                largest = sender
            }
            let first = self.by_sender.get(&largest).and_then(|values| values.first().copied());
            let Some((.., key)) = first else { break };
            self.remove(&key);
        }
    }
}

/// Further limits for a value that somebody else stores here
pub(super) fn check_from_others(value: &DhtValue, now: i32) -> Result<()> {
    if value.ttl > now.saturating_add(MAX_LIFETIME) {
        fail!("DHT value expires too late, at {}", value.ttl)
    }
    let size = serialize_boxed(&value.clone().into_boxed())?.len();
    if size > MAX_STORED_SIZE {
        fail!("DHT value has {size} bytes with its key")
    }
    Ok(())
}

/// Check that a value belongs under this DHT key ID, comes from the owner of the key and has not
/// expired.
pub(super) fn check(key_id: &DhtKeyId, value: &DhtValue, now: i32) -> Result<()> {
    let key = &value.key.key;
    if key.name.is_empty() || key.name.len() > MAX_KEY_NAME_LENGTH {
        fail!("DHT key name has {} bytes", key.name.len())
    }
    if !(0..=MAX_KEY_INDEX).contains(&key.idx) {
        fail!("DHT key has index {}", key.idx)
    }
    if value.value.len() > MAX_VALUE_SIZE {
        fail!("DHT value has {} bytes", value.value.len())
    }
    if &hash(key.clone())? != key_id {
        fail!("DHT value belongs under another key")
    }
    if &hash_boxed(&value.key.id)? != key.id.as_slice() {
        fail!("DHT value names a key of another owner")
    }
    if value.ttl <= now {
        fail!("DHT value expired at {}", value.ttl)
    }
    match &value.key.update_rule {
        UpdateRule::Dht_UpdateRule_Signature => check_signed(value),
        UpdateRule::Dht_UpdateRule_Anybody => check_from_anybody(value),
        UpdateRule::Dht_UpdateRule_OverlayNodes => check_overlay_nodes(value, now),
    }
}

fn check_signed(value: &DhtValue) -> Result<()> {
    if value.signature.is_empty() || value.key.signature.is_empty() {
        fail!("DHT value is not signed")
    }
    let owner: Arc<dyn KeyOption> = (&value.key.id).try_into()?;
    let mut value = value.clone();
    value.verify(&owner)?;
    value.key.verify(&owner)
}

/// Only a key that cannot sign leaves its value to everybody.
fn check_from_anybody(value: &DhtValue) -> Result<()> {
    if !matches!(value.key.id, PublicKey::Pub_Unenc(_)) {
        fail!("DHT value from anybody has an owner that can sign")
    }
    if !value.signature.is_empty() {
        fail!("DHT value from anybody is signed")
    }
    Ok(())
}

/// Whether the record of an overlay node was signed recently enough to be used.
pub(super) fn is_fresh(node: &OverlayNodeV1, now: i32) -> bool {
    (now.saturating_sub(MAX_NODE_AGE)..=now.saturating_add(MAX_NODE_AHEAD)).contains(&node.version)
}

/// Whether a stored value is worth an answer. A list of overlay nodes lives longer than the records
/// in it. Nobody can use one with old records only, while "not found" names other DHT nodes.
pub(super) fn is_usable(value: &DhtValue, now: i32) -> bool {
    value.key.update_rule != UpdateRule::Dht_UpdateRule_OverlayNodes
        || DhtNode::deserialize_overlay_nodes(&value.value)
            .is_ok_and(|nodes| nodes.iter().any(|node| is_fresh(node, now)))
}

/// Each node in the list signs for itself. Old records do no harm beside a fresh one.
fn check_overlay_nodes(value: &DhtValue, now: i32) -> Result<()> {
    if !matches!(value.key.id, PublicKey::Pub_Overlay(_)) {
        fail!("DHT value with overlay nodes does not belong to an overlay")
    }
    if !value.signature.is_empty() || !value.key.signature.is_empty() {
        fail!("DHT value with overlay nodes is signed")
    }
    let overlay_id = OverlayShortId::from_data(*value.key.key.id.as_slice());
    let nodes = DhtNode::deserialize_overlay_nodes(&value.value)?;
    if nodes.is_empty() {
        fail!("DHT value has no overlay nodes")
    }
    for node in &nodes {
        if !matches!(node.certificate, MemberCertificateBoxed::Overlay_EmptyMemberCertificate) {
            fail!("Public overlay node has a member certificate")
        }
        OverlayUtils::verify_node(&overlay_id, node)?;
    }
    if !nodes.iter().any(|node| is_fresh(node, now)) {
        fail!("DHT value has only old overlay nodes")
    }
    Ok(())
}

/// Put new overlay nodes into the list that is known. The latest record of each node stays unless
/// it is too old. If the list becomes too long, nodes picked at random are left out, but never
/// the one that is `own`.
pub(super) fn merge_overlay_nodes(
    mut nodes: Vec<OverlayNodeV1>,
    new: Vec<OverlayNodeV1>,
    own: Option<&PublicKey>,
    now: i32,
) -> Result<Vec<u8>> {
    for node in new {
        match nodes.iter_mut().find(|known| known.id == node.id) {
            Some(known) if known.version < node.version => *known = node,
            Some(_) => (),
            None => nodes.push(node),
        }
    }
    nodes.retain(|node| is_fresh(node, now));
    loop {
        let list = OverlayNodesV1 { nodes: nodes.clone().into() }.into_boxed();
        let list = serialize_boxed(&list)?;
        if list.len() <= MAX_VALUE_SIZE {
            return Ok(list);
        }
        let others: Vec<_> = (0..nodes.len()).filter(|n| Some(&nodes[*n].id) != own).collect();
        let Some(leave_out) = others.choose(&mut rand::thread_rng()) else {
            fail!("The record of an overlay node has {} bytes", list.len())
        };
        nodes.swap_remove(*leave_out);
    }
}
