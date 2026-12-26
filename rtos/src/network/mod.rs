/*
 * RTOS project modifications (2026-10-10): project and crate naming; explicit target wire profile integration; owned consumer readiness and authenticated finality recovery.
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
pub mod catchain_client;
pub mod control;
pub mod custom_overlay_client;
pub mod fast_sync_overlay_client;
pub mod full_node_overlay_client;
pub mod full_node_overlays;
pub mod full_node_service;
pub(crate) mod heavy_request_pacer;
mod lite_frame;
pub mod liteserver;
pub mod neighbours;
pub mod node_build_record;
pub mod node_network;
pub mod overlay_client;
pub mod overlay_relay;
mod reference_tl;
pub mod shard_overlay_certificates;
#[cfg(feature = "telemetry")]
pub mod telemetry;

#[cfg(test)]
use rtos_api::WireProfile;
use rtos_api::{
    pq_finality::PqNetworkSignatureSet,
    serialize_boxed,
    ton::{
        ton_node::{
            blocksignature::BlockSignature,
            broadcast::{
                NewBlockCandidateBroadcast, NewBlockCandidateBroadcastCompressed,
                NewBlockCandidateBroadcastCompressedV2,
            },
            SignatureSet,
        },
        Bool,
    },
};
use rtos_block::{
    boc_compression::boc_decompress, fail, lz4_compress, lz4_decompress, read_boc, BlockIdExt,
    BlockSignatures, BlockSignaturesPure, BlockSignaturesSimplex, BlockSignaturesVariant, BocFlags,
    BocWriter, Cell, CryptoSignature, CryptoSignaturePair, Lz4DecompressMode, Result, UInt256,
    ValidatorBaseInfo,
};

pub const MAX_COMPRESSED_SIZE: usize = 16 << 20; // 16 MB

/// Whether `broadcast` is one of the block or shard-block broadcasts the
/// reference full-node schema no longer has (tosNode.blockBroadcast, its two
/// compressed forms and tosNode.newShardBlockBroadcast). The reference fetch
/// of such bytes fails, so every overlay drops the broadcast before any
/// handler runs: no permission check, relay, cache or block processing.
pub(crate) fn removed_from_reference_schema(
    broadcast: &rtos_api::ton::ton_node::Broadcast,
) -> bool {
    use rtos_api::ton::ton_node::Broadcast;
    matches!(
        broadcast,
        Broadcast::TonNode_BlockBroadcast(_)
            | Broadcast::TonNode_BlockBroadcastCompressed(_)
            | Broadcast::TonNode_BlockBroadcastCompressedV2(_)
            | Broadcast::TonNode_NewShardBlockBroadcast(_)
    )
}

// This constant is used in a small number of places in the cpp code, despite its name.
// It may conflict with limits in the network configuration.
pub const MAX_BLOCK_SIZE: usize = 4 << 20; // 4 MB.

/// Decompressed V2 block broadcast data.
///
/// Contains signatures as `BlockSignaturesVariant` which supports both
/// ordinary (catchain) and simplex signature schemes.
#[derive(Clone, Debug)]
pub enum NetworkSignatureSet {
    Classical(BlockSignaturesVariant),
    PostQuantum(PqNetworkSignatureSet),
}

pub struct BlockBroadcastV2 {
    pub id: BlockIdExt,
    pub signatures: NetworkSignatureSet,
    pub proof: Vec<u8>,
    pub data: Vec<u8>,
}

#[cfg(test)]
fn pack_block_signatures(signatures: &BlockSignatures) -> Result<Vec<BlockSignature>> {
    use rtos_block::{Deserializable, HashmapType};
    let mut packed_signatures = vec![];
    signatures.pure_signatures.signatures().iterate_slices(|ref mut _key, ref mut slice| {
        let sign = CryptoSignaturePair::construct_from(slice)?;
        packed_signatures.push(BlockSignature {
            who: UInt256::with_array(*sign.node_id_short.as_slice()),
            signature: sign.sign.as_bytes().to_vec(),
        });
        Ok(true)
    })?;
    Ok(packed_signatures)
}

/// Pack pure signatures into TL BlockSignature vector
#[cfg(test)]
fn pack_pure_signatures(pure_signatures: &BlockSignaturesPure) -> Result<Vec<BlockSignature>> {
    use rtos_block::{Deserializable, HashmapType};
    let mut packed = vec![];
    pure_signatures.signatures().iterate_slices(|ref mut _key, ref mut slice| {
        let sign = CryptoSignaturePair::construct_from(slice)?;
        packed.push(BlockSignature {
            who: UInt256::with_array(*sign.node_id_short.as_slice()),
            signature: sign.sign.as_bytes().to_vec(),
        });
        Ok(true)
    })?;
    Ok(packed)
}

/// Unpack TL BlockSignature vector into BlockSignaturesPure
///
/// A set larger than a classical signature dictionary can hold is refused
/// before any entry is decoded, so a broadcast cannot make the node build an
/// arbitrarily large set before its signatures are checked.
fn unpack_pure_signatures(signatures: &[BlockSignature]) -> Result<BlockSignaturesPure> {
    if signatures.len() > rtos_block::MAX_CLASSICAL_SIGNATURES {
        fail!(
            "a broadcast carries {} signatures, more than {}",
            signatures.len(),
            rtos_block::MAX_CLASSICAL_SIGNATURES
        )
    }
    let mut pure = BlockSignaturesPure::default();
    for sig in signatures {
        let crypto_sig = CryptoSignature::from_bytes(&sig.signature)?;
        pure.add_sigpair(CryptoSignaturePair::with_params(sig.who.clone(), crypto_sig));
    }
    Ok(pure)
}

/// Pack BlockSignaturesVariant into a TL SignatureSet.
#[cfg(test)]
pub(crate) fn pack_signature_set(signatures: &BlockSignaturesVariant) -> Result<SignatureSet> {
    use rtos_api::{
        ton::ton_node::signature_set::signatureset::{
            Ordinary as TlOrdinary, Simplex as TlSimplex,
        },
        Deserializer,
    };
    use std::io::Cursor;
    match signatures {
        BlockSignaturesVariant::SimplexPq(signatures) => {
            Ok(SignatureSet::TonNode_SignatureSet_SimplexPq(
                PqNetworkSignatureSet::from_final_fields(signatures)?.to_node(),
            ))
        }
        BlockSignaturesVariant::Ordinary(sigs) => {
            let packed = pack_block_signatures(sigs)?;
            Ok(SignatureSet::TonNode_SignatureSet_Ordinary(TlOrdinary {
                cc_seqno: sigs.validator_info.catchain_seqno as i32,
                validator_set_hash: sigs.validator_info.validator_list_hash_short as i32,
                signatures: packed,
            }))
        }
        BlockSignaturesVariant::Simplex(sigs) => {
            let packed = pack_pure_signatures(&sigs.pure_signatures)?;
            // Serialize candidate_data Cell to bytes for TL
            let candidate_bytes = sigs.candidate_data_bytes()?;
            // Parse the candidate_data bytes back to TL CandidateHashData
            let candidate = Deserializer::new(&mut Cursor::new(&candidate_bytes))
                .read_boxed::<rtos_api::ton::consensus::CandidateHashData>()?;
            Ok(SignatureSet::TonNode_SignatureSet_Simplex(TlSimplex {
                final_: if sigs.is_final { Bool::BoolTrue } else { Bool::BoolFalse },
                cc_seqno: sigs.validator_info.catchain_seqno as i32,
                validator_set_hash: sigs.validator_info.validator_list_hash_short as i32,
                signatures: packed,
                session_id: sigs.session_id.clone(),
                slot: sigs.slot as i32,
                candidate,
            }))
        }
    }
}

/// Unpack TL SignatureSet into BlockSignaturesVariant
pub(crate) fn unpack_signature_set(sig_set: SignatureSet) -> Result<NetworkSignatureSet> {
    let classical = match sig_set {
        SignatureSet::TonNode_SignatureSet_SimplexPq(signatures) => {
            return Ok(NetworkSignatureSet::PostQuantum(PqNetworkSignatureSet::from_node(
                signatures,
            )?));
        }
        SignatureSet::TonNode_SignatureSet_Ordinary(sigs) => {
            let validator_info = ValidatorBaseInfo::with_params(
                sigs.validator_set_hash as u32,
                sigs.cc_seqno as u32,
            );
            let pure_signatures = unpack_pure_signatures(&sigs.signatures)?;
            BlockSignaturesVariant::Ordinary(BlockSignatures::with_params(
                validator_info,
                pure_signatures,
            ))
        }
        SignatureSet::TonNode_SignatureSet_Simplex(sigs) => {
            let validator_info = ValidatorBaseInfo::with_params(
                sigs.validator_set_hash as u32,
                sigs.cc_seqno as u32,
            );
            let pure_signatures = unpack_pure_signatures(&sigs.signatures)?;
            let is_final = matches!(sigs.final_, Bool::BoolTrue);
            // Serialize TL candidate back to bytes for BlockSignaturesSimplex
            let candidate =
                BlockSignaturesSimplex::bytes_to_cell_tree(&serialize_boxed(&sigs.candidate)?)?;
            let simplex_sigs = BlockSignaturesSimplex::with_params(
                validator_info,
                pure_signatures,
                sigs.session_id.clone(),
                sigs.slot as u32,
                candidate,
                is_final,
            );
            BlockSignaturesVariant::Simplex(simplex_sigs)
        }
    };
    Ok(NetworkSignatureSet::Classical(classical))
}

/// Whether the last applied masterchain block is under 20 minutes old. The
/// broadcast listeners no longer pause on it; tests use it to check that a
/// fixture's chain time makes the node count as synced.
#[cfg(test)]
pub(crate) fn check_sync_for_listen_bcasts(
    engine: &dyn crate::engine_traits::EngineOperations,
) -> bool {
    if let Ok(Some(id)) = engine.load_last_applied_mc_block_id() {
        if let Ok(Some(handle)) = engine.load_block_handle(&id) {
            return handle.gen_utime() + 20 * 60 > engine.now();
        }
    }
    false
}

#[allow(dead_code)]
fn build_block_candidate_broadcast_compressed(
    id: BlockIdExt,
    cc_seqno: u32,
    validator_set_hash: u32,
    block_root: &Cell,
) -> Result<NewBlockCandidateBroadcastCompressed> {
    let mut boc = Vec::new();
    BocWriter::with_flags([block_root.clone()], BocFlags::Crc32)?.write(&mut boc)?;

    let compressed = lz4_compress(boc, false)?;

    Ok(NewBlockCandidateBroadcastCompressed {
        id,
        catchain_seqno: cc_seqno as i32,
        validator_set_hash: validator_set_hash as i32,
        // In original cpp code it is zero too
        collator_signature: BlockSignature { who: UInt256::ZERO, signature: vec![] },
        compressed,
    })
}

/// Decompress V2 candidate broadcast. Mirrors C++
/// `deserialize_block_candidate_broadcast(tonNode_newBlockCandidateBroadcastCompressedV2&)`
/// in `full-node-serializer.cpp`: the compressed payload carries a leading
/// algorithm byte (handled by `boc_decompress`), unlike V1 which is plain LZ4.
pub(crate) fn decompress_and_check_candidate_data_v2(
    broadcast: &NewBlockCandidateBroadcastCompressedV2,
) -> Result<Vec<u8>> {
    if broadcast.compressed.len() > MAX_COMPRESSED_SIZE {
        fail!("Invalid BlockCandidateBroadcastCompressedV2: compressed size exceeds limit");
    }

    let mut roots = boc_decompress(&broadcast.compressed, MAX_COMPRESSED_SIZE)?;
    if roots.len() != 1 {
        fail!("Invalid BlockCandidateBroadcastCompressedV2: expected 1 root, got {}", roots.len());
    }
    let block_root = roots.remove(0);
    if *broadcast.id.root_hash() != *block_root.repr_hash() {
        fail!("Invalid BlockCandidateBroadcastCompressedV2: root hash mismatch");
    }

    let mut canonical_boc = Vec::new();
    BocWriter::with_flags([block_root], BocFlags::all())?.write(&mut canonical_boc)?;
    if canonical_boc.len() > MAX_BLOCK_SIZE {
        fail!("Invalid BlockCandidateBroadcastCompressedV2: decompressed size exceeds limit");
    }
    Ok(canonical_boc)
}

fn decompress_and_check_candidate_data(
    broadcast: &NewBlockCandidateBroadcastCompressed,
) -> Result<Vec<u8>> {
    if broadcast.compressed.len() > MAX_COMPRESSED_SIZE {
        fail!("Invalid BlockCandidateBroadcastCompressed: compressed size exceeds limit");
    }

    // The block's expansion is read from its LZ4 headers first, so a
    // candidate that would expand beyond the block limit is refused before
    // any output is allocated.
    let decompressed = lz4_decompress(
        &broadcast.compressed,
        Lz4DecompressMode::WithMaxSize(MAX_BLOCK_SIZE as i32),
    )?;
    if decompressed.len() > MAX_BLOCK_SIZE {
        fail!("Invalid BlockCandidateBroadcastCompressed: decompressed size exceeds limit");
    }

    let mut roots = read_boc(&decompressed)?.roots;
    if roots.len() != 1 {
        fail!("Invalid BlockCandidateBroadcastCompressed: expected 1 root, got {}", roots.len());
    }
    let block_root = roots.remove(0);
    if *broadcast.id.root_hash() != *block_root.repr_hash() {
        fail!("Invalid BlockCandidateBroadcastCompressed: root hash mismatch");
    }

    let mut canonical_boc = Vec::new();
    BocWriter::with_flags([block_root], BocFlags::all())?.write(&mut canonical_boc)?;
    Ok(canonical_boc)
}

fn check_block_candidate_data(broadcast: &NewBlockCandidateBroadcast) -> Result<()> {
    if broadcast.data.len() > MAX_BLOCK_SIZE {
        fail!("Invalid BlockCandidateBroadcast: data size exceeds limit");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_broadcast_faults;

#[cfg(test)]
#[path = "tests/test_reference_broadcast_schema.rs"]
mod test_reference_broadcast_schema;

#[cfg(test)]
#[path = "tests/test_ingress_attack_pack.rs"]
mod ingress_attack_pack_tests;
