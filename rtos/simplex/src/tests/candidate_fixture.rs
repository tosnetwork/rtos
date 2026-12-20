// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Candidate payloads in the only shape a Simplex receiver accepts: a
//! compressed `validatorSession.Candidate` over BOC data. Tests that only
//! need distinct bytes wrap them into a BOC first.
use rtos_api::{ton::validator_session::candidate::CompressedCandidate, IntoBoxed};
use rtos_block::{BocFlags, BocWriter, BuilderData, Cell, UInt256};

/// A BOC of a cell chain carrying `bytes`, written the way the candidate
/// decoder writes block data, so it decodes to itself.
pub(crate) fn bytes_boc(bytes: &[u8]) -> Vec<u8> {
    let mut level: Vec<Cell> =
        if bytes.is_empty() { vec![&[][..]] } else { bytes.chunks(127).collect() }
            .into_iter()
            .map(|chunk: &[u8]| {
                let mut builder = BuilderData::new();
                builder.append_raw(chunk, chunk.len() * 8).unwrap();
                builder.into_cell().unwrap()
            })
            .collect();
    // A shallow tree of up to four references per cell keeps large payloads
    // far below the cell depth limit.
    while level.len() > 1 {
        level = level
            .chunks(4)
            .map(|children| {
                let mut builder = BuilderData::new();
                for child in children {
                    builder.checked_append_reference(child.clone()).unwrap();
                }
                builder.into_cell().unwrap()
            })
            .collect();
    }
    let mut boc = Vec::new();
    BocWriter::with_flags(level, BocFlags::all()).unwrap().write(&mut boc).unwrap();
    boc
}

/// The block and collated data the decoder yields for these BOCs.
pub(crate) fn decoded(block_boc: &[u8], collated_boc: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (compressed, size) =
        consensus_common::compression::compress_candidate_data(block_boc, collated_boc).unwrap();
    consensus_common::compression::decompress_candidate_data(&compressed, false, size, 5).unwrap()
}

/// A compressed `validatorSession.Candidate` over these BOCs.
pub(crate) fn compressed_candidate(
    round: i32,
    root_hash: UInt256,
    block_boc: &[u8],
    collated_boc: &[u8],
) -> Vec<u8> {
    let (data, size) =
        consensus_common::compression::compress_candidate_data(block_boc, collated_boc).unwrap();
    consensus_common::serialize_tl_boxed_object!(&CompressedCandidate {
        src: UInt256::default(),
        round,
        root_hash,
        data,
        decompressed_size: size as i32,
    }
    .into_boxed())
}
