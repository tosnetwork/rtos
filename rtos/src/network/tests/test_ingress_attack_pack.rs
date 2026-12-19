// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Resource attacks on the overlay broadcast ingress: extreme signature sets
//! in block broadcasts, and compressed candidates that would expand beyond
//! the block limit, alone and from many sources at once.

use super::*;
use crate::full_node::shard_client::admit_broadcast_signature_count;
use rtos_api::ton::ton_node::signature_set::signatureset::Ordinary as TlOrdinary;
use rtos_block::{write_boc, BuilderData, ShardIdent, UInt256};
use std::time::{Duration, Instant};

fn signatures(count: usize) -> Vec<BlockSignature> {
    (0..count)
        .map(|i| BlockSignature {
            who: UInt256::from_slice(&[(i % 251) as u8; 32]),
            signature: vec![1; 64],
        })
        .collect()
}

fn ordinary(count: usize) -> SignatureSet {
    SignatureSet::TonNode_SignatureSet_Ordinary(TlOrdinary {
        cc_seqno: 1,
        validator_set_hash: 2,
        signatures: signatures(count),
    })
}

#[test]
fn extreme_signature_sets_are_refused_by_count_before_decoding() {
    // The largest set a classical signature dictionary holds is accepted
    // structurally; its signatures are checked later against the subset.
    let NetworkSignatureSet::Classical(set) =
        unpack_signature_set(ordinary(rtos_block::MAX_CLASSICAL_SIGNATURES)).unwrap()
    else {
        panic!("an ordinary set stays classical");
    };
    assert_eq!(
        set.pure_signatures().unwrap().count() as usize,
        rtos_block::MAX_CLASSICAL_SIGNATURES
    );
    // One more is refused.
    assert!(unpack_signature_set(ordinary(rtos_block::MAX_CLASSICAL_SIGNATURES + 1)).is_err());
    // A 16 MiB broadcast holds about 160,000 entries. Before the count check
    // the node built a dictionary of all of them, its 16-bit keys wrapping
    // past 65,536; now it is refused before any entry is decoded.
    let huge = ordinary(160_000);
    let start = Instant::now();
    assert!(unpack_signature_set(huge).is_err());
    let elapsed = start.elapsed();
    println!("EVIDENCE refuse_160000_signatures_us={}", elapsed.as_micros());
    assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
}

#[test]
fn broadcast_signature_count_is_bounded_by_the_subset() {
    let id = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        1,
        UInt256::default(),
        UInt256::default(),
    );
    assert!(admit_broadcast_signature_count(7, 7, &id).is_ok());
    assert!(admit_broadcast_signature_count(0, 7, &id).is_ok());
    // More signatures than signers means a duplicate or an unknown signer.
    assert!(admit_broadcast_signature_count(8, 7, &id).is_err());
    assert!(admit_broadcast_signature_count(rtos_block::MAX_CLASSICAL_SIGNATURES + 1, 4096, &id)
        .is_err());
}

fn candidate(compressed: Vec<u8>, root_hash: UInt256) -> NewBlockCandidateBroadcastCompressed {
    NewBlockCandidateBroadcastCompressed {
        id: BlockIdExt::with_params(ShardIdent::masterchain(), 1, root_hash, UInt256::default()),
        catchain_seqno: 1,
        validator_set_hash: 2,
        collator_signature: BlockSignature { who: UInt256::default(), signature: vec![0; 64] },
        compressed,
    }
}

/// A compressed candidate that would expand past `MAX_BLOCK_SIZE` is refused
/// from its LZ4 headers, before its output is allocated, also when many
/// sources send it at once; honest candidates are accepted afterwards.
#[test]
fn candidates_that_expand_past_the_block_limit_are_refused_before_expansion() {
    let bomb = lz4_compress(vec![0u8; MAX_BLOCK_SIZE + 1], false).unwrap();
    println!("EVIDENCE candidate_bomb_compressed_bytes={}", bomb.len());
    assert!(bomb.len() < 32 << 10);
    let error = decompress_and_check_candidate_data(&candidate(bomb.clone(), UInt256::default()))
        .unwrap_err()
        .to_string();
    assert!(error.contains("expands beyond"), "{error}");

    let mut builder = BuilderData::new();
    builder.append_raw(&[0xab; 64], 512).unwrap();
    let cell = builder.into_cell().unwrap();
    let honest_boc = write_boc(&cell).unwrap();
    let honest = candidate(lz4_compress(&honest_boc, false).unwrap(), cell.repr_hash().clone());

    const SOURCES: usize = 64;
    let start = Instant::now();
    let handles: Vec<_> = (0..SOURCES)
        .map(|_| {
            let bomb = candidate(bomb.clone(), UInt256::default());
            std::thread::spawn(move || decompress_and_check_candidate_data(&bomb).is_err())
        })
        .collect();
    assert!(handles.into_iter().all(|h| h.join().unwrap()));
    println!("EVIDENCE candidate_bombs_{SOURCES}_sources_ms={}", start.elapsed().as_millis());
    // Recovery: honest candidates decode after the refusals.
    for _ in 0..SOURCES {
        assert!(!decompress_and_check_candidate_data(&honest).unwrap().is_empty());
    }
}
