// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use rtos_block::ShardIdent;

fn block(seqno: u32, data: &[u8]) -> BlockIdExt {
    BlockIdExt::with_params(
        ShardIdent::BASE_WORKCHAIN,
        seqno,
        UInt256::from([seqno as u8; 32]),
        UInt256::calc_file_hash(data),
    )
}

/// A candidate is relayed once per block and session metadata, never for
/// bytes that are not the identified block, and a different catchain seqno
/// or validator set hash is a different candidate, as in the reference key.
#[test]
fn overlay_relay_candidate_claims_bind_bytes_and_metadata() {
    let mut relay = OverlayRelay::new(8);
    let data = b"candidate bytes".to_vec();
    let id = block(5, &data);
    assert!(!relay.claim_candidate(&id, 1, 7, b"other bytes"), "wrong file hash");
    assert!(!relay.claim_candidate(&id, 1, 7, &[]), "empty data");
    assert_eq!(relay.sizes(), (0, 0), "rejected bytes are not remembered");
    assert!(relay.claim_candidate(&id, 1, 7, &data));
    assert!(!relay.claim_candidate(&id, 1, 7, &data), "duplicate");
    assert!(relay.claim_candidate(&id, 2, 7, &data), "another catchain seqno");
    assert!(relay.claim_candidate(&id, 1, 8, &data), "another validator set");
    assert_eq!(relay.sizes(), (3, 0));
}

/// Finality is remembered by exact evidence: another signature set for the
/// same block is relayed, the same one is not.
#[test]
fn overlay_relay_finality_claims_exact_evidence() {
    let mut relay = OverlayRelay::new(8);
    let id = block(9, b"x");
    let first = finality_key(&id, b"signature set one").unwrap();
    let second = finality_key(&id, b"signature set two").unwrap();
    let other_block = finality_key(&block(10, b"x"), b"signature set one").unwrap();
    assert_ne!(first, second);
    assert_ne!(first, other_block);
    assert!(relay.claim_finality(first));
    assert!(relay.finality_seen(&first));
    assert!(!relay.claim_finality(first));
    assert!(relay.claim_finality(second));
    assert!(relay.claim_finality(other_block));
    assert_eq!(relay.sizes(), (0, 3));
}

/// Capacity bound: the oldest claim leaves first, a repeated claim neither
/// refreshes nor duplicates an entry, and a zero capacity relays nothing.
#[test]
fn overlay_relay_evicts_in_first_claim_order() {
    let mut relay = OverlayRelay::new(3);
    let keys: Vec<[u8; 32]> = (0u8..5).map(|i| [i; 32]).collect();
    for key in &keys[..3] {
        assert!(relay.claim_finality(*key));
    }
    // A repeated claim does not refresh key 0.
    assert!(!relay.claim_finality(keys[0]));
    assert!(relay.claim_finality(keys[3]));
    assert!(!relay.finality_seen(&keys[0]), "the first claimed key left first");
    assert!(relay.finality_seen(&keys[1]));
    assert_eq!(relay.sizes(), (0, 3));
    assert!(relay.claim_finality(keys[0]), "an evicted key is relayed again");
    let mut none = OverlayRelay::new(0);
    assert!(!none.claim_finality(keys[4]));
    assert_eq!(OverlayRelay::default().sizes(), (0, 0));
    assert_eq!(OverlayRelay::CAPACITY, 10000);
}

#[test]
fn overlay_relay_public_relay_takes_only_fast_sync_and_custom_sources() {
    assert!(!BroadcastSource::PublicOverlay.feeds_public_relay());
    assert!(BroadcastSource::FastSyncOverlay.feeds_public_relay());
    assert!(BroadcastSource::CustomOverlay.feeds_public_relay());
}

const SOURCES: [BroadcastSource; 3] = [
    BroadcastSource::PublicOverlay,
    BroadcastSource::FastSyncOverlay,
    BroadcastSource::CustomOverlay,
];

/// Every source, flag and overlay combination of the reference candidate
/// ingress: the public relay takes fast-sync and custom candidates only when
/// public rebroadcast is on, the custom relay takes what the source allows
/// when a custom overlay exists, each at most once, and a relay without a
/// target does not claim, so a later offer with a target is still relayed.
#[test]
fn overlay_relay_candidate_matrix_matches_reference_ingress() {
    let data = b"matrix candidate".to_vec();
    let id = block(3, &data);
    let mut cases = 0;
    for public_rebroadcast in [false, true] {
        for has_custom in [false, true] {
            for source in SOURCES {
                for to_custom in [false, true] {
                    let mut relays = ReceiveRelays::default();
                    let expected = RelayTargets {
                        public: public_rebroadcast && source != BroadcastSource::PublicOverlay,
                        custom: to_custom && has_custom,
                    };
                    let first = relays.offer_candidate(
                        public_rebroadcast,
                        has_custom,
                        source,
                        to_custom,
                        &id,
                        1,
                        2,
                        &data,
                    );
                    assert_eq!(
                        first, expected,
                        "{public_rebroadcast} {has_custom} {source:?} {to_custom}"
                    );
                    let again = relays.offer_candidate(
                        public_rebroadcast,
                        has_custom,
                        source,
                        to_custom,
                        &id,
                        1,
                        2,
                        &data,
                    );
                    assert_eq!(again, RelayTargets::default(), "a candidate is relayed once");
                    let later = relays.offer_candidate(
                        true,
                        true,
                        BroadcastSource::CustomOverlay,
                        true,
                        &id,
                        1,
                        2,
                        &data,
                    );
                    assert_eq!(
                        later,
                        RelayTargets { public: !expected.public, custom: !expected.custom },
                        "a relay without a target leaves the candidate unclaimed"
                    );
                    let forged = relays.offer_candidate(
                        true,
                        true,
                        BroadcastSource::FastSyncOverlay,
                        true,
                        &id,
                        9,
                        9,
                        b"forged",
                    );
                    assert_eq!(forged, RelayTargets::default(), "bytes must be the block");
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 24);
}

/// Finality ingress: custom overlays at once, the public overlay only after
/// verification and only for evidence that arrived on a fast-sync or custom
/// overlay while public rebroadcast is on; each target once per evidence.
#[test]
fn overlay_relay_finality_matrix_relays_public_only_after_verification() {
    let id = block(4, b"x");
    let mut cases = 0;
    for public_rebroadcast in [false, true] {
        for has_custom in [false, true] {
            for source in SOURCES {
                for to_custom in [false, true] {
                    let mut relays = ReceiveRelays::default();
                    let key = finality_key(&id, b"evidence").unwrap();
                    let other = finality_key(&id, b"other evidence").unwrap();
                    assert!(
                        !relays.offer_verified_finality(public_rebroadcast, key),
                        "verification before arrival relays nothing"
                    );
                    let first = relays.offer_finality(
                        public_rebroadcast,
                        has_custom,
                        source,
                        to_custom,
                        key,
                    );
                    assert_eq!(
                        first,
                        RelayTargets { public: false, custom: to_custom && has_custom },
                        "{public_rebroadcast} {has_custom} {source:?} {to_custom}"
                    );
                    let again = relays.offer_finality(
                        public_rebroadcast,
                        has_custom,
                        source,
                        to_custom,
                        key,
                    );
                    assert!(!again.custom && !again.public);
                    let expect_public =
                        public_rebroadcast && source != BroadcastSource::PublicOverlay;
                    assert_eq!(
                        relays.offer_verified_finality(public_rebroadcast, key),
                        expect_public
                    );
                    assert!(
                        !relays.offer_verified_finality(public_rebroadcast, key),
                        "verified evidence goes to the public overlay once"
                    );
                    assert!(
                        !relays.offer_verified_finality(public_rebroadcast, other),
                        "only evidence that arrived is relayed"
                    );
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 24);
}
