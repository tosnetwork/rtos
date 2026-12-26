// SPDX-License-Identifier: GPL-3.0-only

//! The seats of the validator sets, and which of them this node holds.

use super::{Id, Member, MemberPair, MemberSets};
use rtos_block::{ValidatorDescr, ValidatorKey};

#[cfg(test)]
#[path = "tests/test_members.rs"]
mod tests;

/// The seat a descriptor names, or nothing if it names none.
fn seat_of(descriptor: &ValidatorDescr) -> Option<MemberPair> {
    // Only a classical descriptor may leave its transport identity implicit.
    let explicit = descriptor.adnl_addr.as_ref().filter(|address| !address.is_zero());
    let adnl_id: Id = match (explicit, &descriptor.key) {
        (Some(address), _) => *address.as_array(),
        (None, ValidatorKey::Ed25519(key)) => *key.pub_key().id().data(),
        (None, ValidatorKey::Pq(_)) => return None,
    };
    // A descriptor without a stable identity names no seat a record could be
    // for, so it is left out rather than listed under the zero identity.
    let validator_id = descriptor.validator_id().ok().filter(|id| !id.is_zero())?;
    Some(MemberPair { validator_id: *validator_id.as_array(), adnl_id })
}

/// The members of the three sets. The configuration cannot hold an empty next
/// set, so an empty one here means that the next set is not decided.
pub fn member_sets(
    previous: &[ValidatorDescr],
    current: &[ValidatorDescr],
    next: &[ValidatorDescr],
) -> MemberSets {
    let mut unlisted = 0usize;
    // A descriptor that names no seat is counted, so that a list shorter than
    // its set is never taken for the whole set.
    let mut read = |set: &[ValidatorDescr]| {
        let mut members = Vec::with_capacity(set.len());
        for descriptor in set {
            match seat_of(descriptor) {
                Some(pair) => members.push(Member { pair, weight: descriptor.weight }),
                None => unlisted = unlisted.saturating_add(1),
            }
        }
        members
    };
    MemberSets {
        previous: read(previous),
        current: read(current),
        next: (!next.is_empty()).then(|| read(next)),
        unlisted,
    }
}

/// A seat together with the consensus key its descriptor names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyedSeat {
    pub pair: MemberPair,
    pub key_id: Id,
}

/// The seats of post-quantum descriptors. Only those can be this node's: a
/// classical descriptor has no consensus key held in custody.
pub fn keyed_seats(descriptors: &[ValidatorDescr]) -> Vec<KeyedSeat> {
    descriptors
        .iter()
        .filter_map(|descriptor| match &descriptor.key {
            ValidatorKey::Pq(key) => {
                seat_of(descriptor).map(|pair| KeyedSeat { pair, key_id: *key.key_id.as_array() })
            }
            ValidatorKey::Ed25519(_) => None,
        })
        .collect()
}

/// A transport key this node is configured with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalTransport {
    pub adnl_id: Id,
    /// Whether the node has loaded the key, so that it can sign with it.
    pub registered: bool,
}

/// The validator this node is configured for, with what it holds now.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LocalValidator {
    pub validator_id: Id,
    /// The consensus keys usable now; several during a rotation.
    pub key_ids: Vec<Id>,
    pub transports: Vec<LocalTransport>,
}

impl LocalValidator {
    /// The transport key of a seat, if the seat is this node's: it names this
    /// validator, a consensus key the node may use and a transport key it is
    /// configured with. Any two of the three are not enough.
    pub fn transport_of(&self, seat: &KeyedSeat) -> Option<&LocalTransport> {
        if seat.pair.validator_id != self.validator_id || !self.key_ids.contains(&seat.key_id) {
            return None;
        }
        self.transports.iter().find(|transport| transport.adnl_id == seat.pair.adnl_id)
    }
}
