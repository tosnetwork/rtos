// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Each crafted payload fault carries exactly its declared defect: the
//! receiver's candidate decoder refuses it with the reference node's reason,
//! within the session limits, and the two controls decode to the honest
//! candidate's identity.
use super::*;
use crate::utils::{compute_candidate_id_hash, extract_block_info_from_candidate};
use rtos_block::{write_boc, Block, BuilderData, Serializable, ShardIdent};

/// Each payload fault and the reason RTOS refuses it with. The reference
/// node refuses each with the same check (its texts are in the fixture).
const PAYLOAD_FAULTS: [(WireFault, &str); 12] = [
    (WireFault::Lz4DeclaredOverLimit, "invalid decompressed candidate size"),
    (WireFault::Lz4DeclaredNegative, "invalid decompressed candidate size"),
    (WireFault::Lz4Bomb, "LZ4 block expands beyond"),
    (WireFault::Lz4BombAtLimit, "LZ4 block expands beyond"),
    (WireFault::Lz4SizeMismatch, "ecompressed size mismatch"),
    (WireFault::Lz4Truncated, "LZ4"),
    (WireFault::Lz4NotBoc, "BOC"),
    (WireFault::CompressedOverLimit, "compressed candidate data is too big"),
    (WireFault::BocV2DeclaredOverLimit, "BOC decompression failed: invalid decompressed size"),
    (WireFault::BocV2Bomb, "LZ4 block expands beyond"),
    (WireFault::BocV2UnknownAlgorithm, "compression algorithm"),
    (WireFault::Uncompressed, "Received decompressed tl object, while compression_enabled=true"),
];

/// Small limits keep the bombs small; they still expand far past the limits.
fn limits() -> CandidateLimits {
    CandidateLimits::session(64 << 10, 64 << 10)
}

fn honest() -> CandidateData {
    let block = Block::default();
    let block_boc = write_boc(&block.serialize().unwrap()).unwrap();
    let collated = write_boc(&BuilderData::new().into_cell().unwrap()).unwrap();
    let (compressed, size) =
        consensus_common::compression::compress_candidate_data(&block_boc, &collated).unwrap();
    let inner = CompressedCandidate {
        src: UInt256::default(),
        round: 7,
        root_hash: block.serialize().unwrap().repr_hash().clone(),
        data: compressed,
        decompressed_size: size as i32,
    };
    CandidateData::Consensus_Block(rtos_api::ton::consensus::candidatedata::Block {
        slot: 12,
        parent: CandidateParent::Consensus_CandidateWithoutParents,
        candidate: consensus_common::serialize_tl_boxed_object!(&inner.into_boxed()),
        signature: vec![1, 2, 3],
    })
}

fn material() -> Material {
    Material::of(&honest(), &ShardIdent::masterchain(), limits(), 5).unwrap()
}

fn identity(payload: &[u8]) -> UInt256 {
    let info = extract_block_info_from_candidate(payload, &ShardIdent::masterchain(), limits(), 5)
        .unwrap()
        .unwrap();
    compute_candidate_id_hash(
        crate::block::SlotIndex::new(12),
        Some(&info.block_id),
        Some(&info.collated_file_hash),
        None,
    )
}

#[test]
fn every_payload_fault_is_refused_with_the_reference_reason() {
    let material = material();
    for (fault, reason) in PAYLOAD_FAULTS {
        assert!(!fault.is_control());
        assert!(fault.fec(1 << 20).unwrap().is_none());
        let payload = material.payload(fault, limits().payload).unwrap();
        let refused =
            extract_block_info_from_candidate(&payload, &ShardIdent::masterchain(), limits(), 5)
                .err()
                .unwrap_or_else(|| panic!("{fault:?} was accepted"))
                .to_string();
        assert!(refused.contains(reason), "{fault:?}: {refused}");
    }
}

#[test]
fn the_controls_decode_to_the_honest_identity() {
    let CandidateData::Consensus_Block(block) = honest() else { unreachable!() };
    let expected = identity(&block.candidate);
    let material = material();
    for fault in [WireFault::CandidateValid, WireFault::BocV2Valid] {
        assert!(fault.is_control());
        let payload = material.payload(fault, limits().payload).unwrap();
        assert_eq!(identity(&payload), expected, "{fault:?}");
    }
    // The second carrier really is the second carrier.
    let v2 = material.payload(WireFault::BocV2Valid, limits().payload).unwrap();
    let parsed: rtos_api::ton::validator_session::Candidate =
        consensus_common::utils::deserialize_tl_boxed_object(&v2).unwrap();
    assert!(matches!(
        parsed,
        rtos_api::ton::validator_session::Candidate::ValidatorSession_CompressedCandidateV2(_)
    ));
}

/// The bombs really expand past the limit, and the declared sizes sit where
/// their names say: a refusal is never an accident of a broken payload.
#[test]
fn bombs_and_declared_sizes_carry_their_defect() {
    let material = material();
    let limit = limits().payload;
    let decode = |fault| -> rtos_api::ton::validator_session::Candidate {
        consensus_common::utils::deserialize_tl_boxed_object(
            &material.payload(fault, limit).unwrap(),
        )
        .unwrap()
    };
    use rtos_api::ton::validator_session::Candidate as Tl;
    let Tl::ValidatorSession_CompressedCandidate(bomb) = decode(WireFault::Lz4BombAtLimit) else {
        panic!("first carrier expected")
    };
    assert_eq!(bomb.decompressed_size as usize, limit);
    let expanded = rtos_block::lz4_block_output_len(&bomb.data, usize::MAX).unwrap();
    assert!(expanded >= 64 * limit, "a bomb expands to 64 times the limit");
    assert!(bomb.data.len() < limit, "while its stream fits the limit");
    let Tl::ValidatorSession_CompressedCandidate(over) = decode(WireFault::Lz4DeclaredOverLimit)
    else {
        panic!("first carrier expected")
    };
    assert_eq!(over.decompressed_size as usize, limit + 1);
    assert_eq!(over.data, material.compressed, "only the declared size differs");
    let Tl::ValidatorSession_CompressedCandidate(long) = decode(WireFault::CompressedOverLimit)
    else {
        panic!("first carrier expected")
    };
    assert_eq!(long.data.len(), limit + 1);
    let Tl::ValidatorSession_CompressedCandidateV2(v2) = decode(WireFault::BocV2Bomb) else {
        panic!("second carrier expected")
    };
    assert_eq!(v2.data[0], CompressionAlgorithm::ImprovedStructureLZ4 as u8);
    assert_eq!(u32::from_be_bytes(v2.data[1..5].try_into().unwrap()) as usize, limit);
    assert!(rtos_block::lz4_block_output_len(&v2.data[5..], usize::MAX).unwrap() >= 64 * limit);
    assert!(v2.data.len() < limit);
}

#[test]
fn fec_faults_map_to_crafted_broadcasts() {
    let limit = 3 << 20;
    assert_eq!(WireFault::FecValid.fec(limit).unwrap(), Some(FecFault::Valid));
    assert_eq!(
        WireFault::FecDataSizeOverLimit.fec(limit).unwrap(),
        Some(FecFault::DeclaredDataSize(limit as i32 + 1))
    );
    assert_eq!(
        WireFault::FecNegativeDataSize.fec(limit).unwrap(),
        Some(FecFault::DeclaredDataSize(-1))
    );
    assert!(WireFault::FecDataSizeOverLimit.fec(i32::MAX as usize).is_err());
    assert!(WireFault::FecValid.is_control());
    assert!(!WireFault::FecCorruptSymbols.is_control());
    assert!(material().payload(WireFault::FecValid, limits().payload).is_err());
}

#[test]
fn an_empty_candidate_carries_no_material() {
    let empty = CandidateData::Consensus_Empty(Default::default());
    assert!(Material::of(&empty, &ShardIdent::masterchain(), limits(), 5).is_err());
    assert!(matches!(parent_of(&empty), CandidateParent::Consensus_CandidateParent(_)));
}

/// The decoded block and collated data each meet their own limit, as the
/// reference `Candidate::deserialize` checks them, not only their sum.
#[test]
fn block_and_collated_data_meet_their_own_limits() {
    let CandidateData::Consensus_Block(block) = honest() else { unreachable!() };
    let shard = ShardIdent::masterchain();
    let info = extract_block_info_from_candidate(&block.candidate, &shard, limits(), 5)
        .unwrap()
        .unwrap();
    let (data, collated) = (info.data.len(), info.collated_data.len());
    let exact = CandidateLimits { payload: 1 << 20, block: data, collated, combined: None };
    assert!(extract_block_info_from_candidate(&block.candidate, &shard, exact, 5).is_ok());
    for tight in [
        CandidateLimits { block: data - 1, ..exact },
        CandidateLimits { collated: collated - 1, ..exact },
    ] {
        // Their sum stays far inside the payload limit.
        assert!(data + collated < tight.payload);
        let refused = extract_block_info_from_candidate(&block.candidate, &shard, tight, 5)
            .err()
            .unwrap()
            .to_string();
        assert!(refused.contains("Too big candidate broadcast"), "{refused}");
    }
}
