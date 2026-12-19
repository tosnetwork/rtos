// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The shard block descriptor bounds its proof chain before reading any link.
use super::*;

fn descriptor(links: usize) -> TopBlockDescr {
    let mut tbd = TopBlockDescr::default();
    for _ in 0..links {
        tbd.append_proof(Cell::default());
    }
    tbd
}

fn refusal(tbd: TopBlockDescr) -> String {
    let id = tbd.proof_for().clone();
    match TopBlockDescrStuff::new(tbd, &id, true, false) {
        Ok(_) => panic!("a descriptor of empty links cannot be accepted"),
        Err(error) => error.to_string(),
    }
}

/// A chain one link over `UNREGISTERED_CHAIN_MAX_LEN` is refused for its
/// length, before any link is opened; a chain at the limit gets to the links.
/// The same holds for a descriptor read from bytes, which the proof-chain
/// codec admits up to its own wider bound.
#[test]
fn shard_descriptor_chain_is_bounded_before_links_are_read() {
    let limit = UNREGISTERED_CHAIN_MAX_LEN as usize;
    let over = refusal(descriptor(limit + 1));
    assert!(over.contains("proof-chain is too long"), "{over}");
    assert!(over.contains(&format!("({} > {})", limit + 1, limit)), "{over}");
    let at = refusal(descriptor(limit));
    assert!(!at.contains("too long") && at.contains("error unpacking proof link"), "{at}");

    let bytes = |links| rtos_block::write_boc(&descriptor(links).serialize().unwrap()).unwrap();
    let over = TopBlockDescrStuff::from_bytes(&bytes(limit + 1), true).err().unwrap().to_string();
    assert!(over.contains("proof-chain is too long"), "{over}");
    let at = TopBlockDescrStuff::from_bytes(&bytes(limit), true).err().unwrap().to_string();
    assert!(!at.contains("too long"), "{at}");
}
