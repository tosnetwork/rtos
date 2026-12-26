// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use rtos_block::{Ed25519KeyOption, PqConsensusKey, SigPubKey, UInt256, ZeroizingBytes};

fn pq(validator_id: u8, adnl: Option<u8>) -> ValidatorDescr {
    ValidatorDescr::with_key(
        UInt256::from([validator_id; 32]),
        ValidatorKey::Pq(PqConsensusKey::default()),
        10,
        adnl.map(|byte| UInt256::from([byte; 32])),
    )
}

#[test]
fn a_seat_is_the_stable_identity_with_the_transport_key() {
    let key = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
    let own: Id = *key.id().data();
    let classical = |adnl: Option<u8>| {
        ValidatorDescr::with_params(
            SigPubKey::from_bytes(key.pub_key().unwrap()).unwrap(),
            3,
            adnl.map(|byte| UInt256::from([byte; 32])),
        )
    };
    let seat = |validator_id, adnl_id| Some(MemberPair { validator_id, adnl_id });
    assert_eq!(seat_of(&pq(1, Some(101))), seat([1; 32], [101; 32]));
    assert_eq!(seat_of(&classical(Some(7))), seat(own, [7; 32]));
    // A classical descriptor without an address is reached at its own key.
    assert_eq!(seat_of(&classical(None)), seat(own, own));
    assert_eq!(seat_of(&classical(Some(0))), seat(own, own));
    // A post-quantum one without an address, or any without identity, is none.
    assert_eq!(seat_of(&pq(1, None)), None);
    assert_eq!(seat_of(&pq(1, Some(0))), None);
    assert_eq!(seat_of(&pq(0, Some(101))), None);
}

#[test]
fn descriptors_without_a_seat_are_counted_and_an_undecided_set_is_absent() {
    let sets = member_sets(&[pq(1, None)], &[pq(2, Some(2)), pq(0, Some(3))], &[]);
    assert_eq!((sets.previous.len(), sets.current.len(), sets.unlisted), (0, 1, 2));
    assert_eq!(sets.current[0].weight, 10);
    assert!(sets.next.is_none());
    // A decided set that names no seat is not an undecided one.
    let sets = member_sets(&[], &[], &[pq(1, None)]);
    assert_eq!((sets.next, sets.unlisted), (Some(Vec::new()), 1));
}
