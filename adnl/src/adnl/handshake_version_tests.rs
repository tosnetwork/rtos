// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! One of 65,536 handshake packets without a version looks as if it had one. It must be read all
//! the same, and so must one that has a version.
use super::*;
use rtos_block::{Ed25519KeyOption, ZeroizingBytes};

fn key(seed: u8) -> Arc<dyn KeyOption> {
    Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[seed; 32]).unwrap()
}

fn packet(data: &[u8], version: Option<u16>) -> Vec<u8> {
    let mut packet = data.to_vec();
    AdnlHandshake::build_packet(&mut packet, &key(1), &key(2), version).unwrap();
    packet
}

fn looks_versioned(packet: &[u8]) -> bool {
    let version = packet[64..68].try_into().unwrap();
    AdnlCryptoUtils::decode_version(&version, &packet[..64], &packet[68..100]).is_some()
}

fn check(data: &[u8], version: Option<u16>) {
    let keys = lockfree::map::Map::new();
    keys.insert(key(2).id().clone(), key(2));
    let mut packet = packet(data, version);
    let (to, found) = AdnlHandshake::parse_packet(&keys, &mut packet, None, true).unwrap();
    assert_eq!((to, found), (Some(key(2).id().clone()), version));
    assert_eq!(packet, data);
}

#[test]
fn a_packet_that_only_looks_versioned_is_read() {
    let data = |n: u32| [&n.to_le_bytes()[..], &[7; 60]].concat();
    let n = (0..2_000_000).find(|n| looks_versioned(&packet(&data(*n), None))).unwrap();
    check(&data(n), None);
    // The other packets
    check(&data(n + 1), None);
    check(&data(n), Some(3));
}
