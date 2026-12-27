// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Which DHT values are accepted. The rules are those of the reference node. They hold for a value
//! that somebody stores here and for one that a lookup returns.
use super::*;
use rtos_api::ton::overlay::MemberCertificate as MemberCertificateBoxed;

/// Bytes of the content of a value at most
pub(super) const MAX_VALUE_SIZE: usize = 768;
const MAX_KEY_NAME_LENGTH: usize = 127;
const MAX_KEY_INDEX: i32 = 15;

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
        UpdateRule::Dht_UpdateRule_OverlayNodes => check_overlay_nodes(value),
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

/// Each node in the list signs for itself.
fn check_overlay_nodes(value: &DhtValue) -> Result<()> {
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
    Ok(())
}

/// Put new overlay nodes into the list that is known. The latest record of each node stays. If
/// the list becomes too long, nodes picked at random are left out.
pub(super) fn merge_overlay_nodes(
    mut nodes: Vec<OverlayNodeV1>,
    new: Vec<OverlayNodeV1>,
) -> Result<Vec<u8>> {
    for node in new {
        match nodes.iter_mut().find(|known| known.id == node.id) {
            Some(known) if known.version < node.version => *known = node,
            Some(_) => (),
            None => nodes.push(node),
        }
    }
    loop {
        let list = OverlayNodesV1 { nodes: nodes.clone().into() }.into_boxed();
        let list = serialize_boxed(&list)?;
        if list.len() <= MAX_VALUE_SIZE || nodes.is_empty() {
            return Ok(list);
        }
        nodes.swap_remove(rand::thread_rng().gen_range(0..nodes.len()));
    }
}
