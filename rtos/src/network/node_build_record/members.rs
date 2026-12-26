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
