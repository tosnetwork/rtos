// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::network::node_build_record::{BuildRecord, Member, MemberPair, CLIENT_RUST};
use rtos_block::KeyId;

const NETWORK: Id = [9; 32];
const NOW: i64 = 1_000_000;

fn member(id: u8) -> Member {
    Member { pair: MemberPair { validator_id: [id; 32], adnl_id: [id + 100; 32] }, weight: 1 }
}

fn sets(current: &[u8]) -> MemberSets {
    MemberSets { current: current.iter().map(|id| member(*id)).collect(), ..Default::default() }
}

fn payload(id: u8) -> [u8; RECORD_SIZE] {
    BuildRecord {
        network: NETWORK,
        validator_id: [id; 32],
        issued_at: NOW as i32,
        client: CLIENT_RUST,
        commit: [0; 20],
        supported_version: 1,
    }
    .encode()
    .unwrap()
}

fn delivery(id: u8, change: impl FnOnce(&mut SimpleBroadcastFacts<'_>)) -> Delivery {
    let source = KeyId::from_data([id + 100; 32]);
    let mut facts = SimpleBroadcastFacts {
        source: &source,
        source_key_ed25519: true,
        signature_length: 64,
        flags: 0,
    };
    change(&mut facts);
    Delivery::new(&facts, &payload(id)).unwrap()
}

#[test]
fn a_record_is_kept_only_once_the_seats_are_known() {
    let mut receiver = BuildRecordReceiver::new(NETWORK);
    assert_eq!(receiver.receive(&delivery(1, |_| ()), NOW), None);
    assert_eq!(receiver.cache().record_count(), 0);
    assert!(receiver.set_members(5, sets(&[1])));
    assert_eq!(receiver.receive(&delivery(1, |_| ()), NOW), Some(Verdict::Accept));
    assert_eq!(receiver.receive(&delivery(2, |_| ()), NOW), Some(Verdict::UnknownMemberPair));
    assert_eq!(receiver.cache().record_count(), 1);
}

#[test]
fn the_entry_of_the_overlay_reaches_the_rules() {
    let mut receiver = BuildRecordReceiver::new(NETWORK);
    receiver.set_members(5, sets(&[1]));
    let cases = [
        (delivery(1, |facts| facts.source_key_ed25519 = false), Verdict::SourceKeyNotEd25519),
        (delivery(1, |facts| facts.signature_length = 63), Verdict::BadSignatureLength),
        (delivery(1, |facts| facts.flags = 1), Verdict::NonzeroFlags),
    ];
    for (delivery, verdict) in cases {
        assert_eq!(receiver.receive(&delivery, NOW), Some(verdict));
    }
    assert_eq!(receiver.cache().record_count(), 0);
}

/// The configurations of two key blocks can be read in the other order. The
/// older one must neither bring back its seats nor drop a record.
#[test]
fn the_sets_of_an_older_key_block_change_nothing() {
    let mut receiver = BuildRecordReceiver::new(NETWORK);
    assert!(receiver.set_members(20, sets(&[2])));
    receiver.receive(&delivery(2, |_| ()), NOW);
    assert!(!receiver.set_members(10, sets(&[1])));
    assert_eq!(receiver.sets_seqno(), Some(20));
    assert_eq!(receiver.cache().current()[0].member, member(2));
    assert_eq!(receiver.cache().record_count(), 1);
    // The same key block is the same configuration, and a later one is taken.
    assert!(receiver.set_members(20, sets(&[2])));
    assert_eq!(receiver.cache().record_count(), 1);
    assert!(receiver.set_members(30, sets(&[1])));
    assert_eq!(receiver.cache().record_count(), 0);
}

#[test]
fn the_cache_is_warm_after_660_seconds_of_receiving_without_a_break() {
    let at = Duration::from_secs;
    let mut receiver = BuildRecordReceiver::new(NETWORK);
    // An overlay without seats is not receiving.
    receiver.observe_reception(Some(1), at(0));
    assert!(!receiver.is_warm(at(100_000)));
    receiver.set_members(5, sets(&[1]));
    receiver.observe_reception(Some(1), at(100));
    // Later observations and key blocks do not restart the time.
    receiver.observe_reception(Some(1), at(400));
    receiver.set_members(6, sets(&[1]));
    assert!(!receiver.is_warm(at(759)));
    assert!(receiver.is_warm(at(760)));
    // A break begins it anew, and so does a replaced overlay.
    receiver.observe_reception(None, at(800));
    assert!(!receiver.is_warm(at(800)));
    receiver.observe_reception(Some(1), at(900));
    assert!(!receiver.is_warm(at(1559)));
    assert!(receiver.is_warm(at(1560)));
    receiver.observe_reception(Some(2), at(1600));
    assert!(!receiver.is_warm(at(2259)));
    assert!(receiver.is_warm(at(2260)));
}
