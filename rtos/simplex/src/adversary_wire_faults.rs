// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Isolated-test-only wire faults for the adversary controller.
//!
//! A `wire_faults` command withholds the member's next leader windows and
//! sends, in place of each own candidate, one defective broadcast for that
//! slot, so that every receiver meets each defect in a slot whose leader it
//! is, before any honest broadcast for it. Two carriers are used:
//!
//! - FEC faults: the honest candidate bytes as a crafted two-step FEC
//!   broadcast with one defective dimension or corrupted symbols (built only
//!   with `wire-fault-injection`);
//! - payload faults: an ordinary candidate broadcast whose compressed
//!   `validatorSession.Candidate` is defective: declared sizes outside the
//!   limits, decompression bombs, malformed or non-BOC data, an uncompressed
//!   candidate, or the second compressed carrier.
//!
//! Two controls go the same ways and must be accepted: the honest candidate
//! sent as raw bytes, and the honest candidate re-compressed with the second
//! carrier. Nothing here is compiled into production builds.
use crate::utils::{extract_block_info_from_candidate, CandidateLimits};
use rtos_api::{
    ton::{
        consensus::{CandidateData, CandidateParent},
        validator_session::candidate::{
            Candidate as PlainCandidate, CompressedCandidate, CompressedCandidateV2,
        },
    },
    IntoBoxed,
};
use rtos_block::{
    boc_compression::{boc_compress, CompressionAlgorithm},
    error, fail, lz4_compress, read_single_root_boc, BocReader, Result, UInt256,
};
use serde::{Deserialize, Serialize};

/// The largest number of faults one command may carry.
pub(crate) const MAX_WIRE_FAULTS: usize = 64;

/// The decompressed size of a bomb: 64 times the limit it attacks, so a
/// receiver that expanded it would show the allocation in its peak memory,
/// while the LZ4 stream itself stays well inside the limit.
fn bomb_size(limit: usize) -> usize {
    limit.saturating_mul(64)
}

/// One defective broadcast, sent in one withheld own slot.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WireFault {
    /// Control: the honest candidate as a crafted, well-formed FEC broadcast.
    FecValid,
    /// Every symbol byte flipped before signing; the data hash refuses it.
    FecCorruptSymbols,
    /// A part as large as the data.
    FecPartNotSmallerThanData,
    /// Empty parts.
    FecEmptyPart,
    /// Symbol ids from the member count up.
    FecSeqnoOutOfRange,
    /// A declared size one byte short of the payload.
    FecTruncatedDataSize,
    /// More source symbols than one RaptorQ block holds.
    FecTooManySymbols,
    /// A declared size one byte over the authorized broadcast size.
    FecDataSizeOverLimit,
    /// A negative declared size.
    FecNegativeDataSize,
    /// Control: the honest candidate bytes through the raw broadcast path.
    CandidateValid,
    /// Control: the honest roots re-compressed with the second carrier.
    BocV2Valid,
    /// A declared LZ4 size one byte over the payload limit.
    Lz4DeclaredOverLimit,
    /// A negative declared LZ4 size.
    Lz4DeclaredNegative,
    /// The honest declared size over an LZ4 stream expanding far past the limit.
    Lz4Bomb,
    /// The largest valid declared size over an LZ4 stream expanding past it.
    Lz4BombAtLimit,
    /// The honest stream declaring one byte more than it expands to.
    Lz4SizeMismatch,
    /// The honest stream cut in half.
    Lz4Truncated,
    /// A valid LZ4 stream of bytes that are not a BOC.
    Lz4NotBoc,
    /// Compressed data one byte longer than the payload limit.
    CompressedOverLimit,
    /// The second carrier declaring one byte over the payload limit.
    BocV2DeclaredOverLimit,
    /// The second carrier at the limit over an LZ4 stream expanding past it.
    BocV2Bomb,
    /// The second carrier naming an unknown compression algorithm.
    BocV2UnknownAlgorithm,
    /// An uncompressed candidate, which Simplex never accepts.
    Uncompressed,
}

/// The crafted FEC broadcast a fault needs, independent of the overlay crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FecFault {
    Valid,
    CorruptSymbols,
    PartNotSmallerThanData,
    EmptyPart,
    SeqnoOutOfRange,
    TruncatedDataSize,
    TooManySymbols,
    DeclaredDataSize(i32),
}

impl WireFault {
    /// The crafted FEC broadcast of an FEC fault; `broadcast_limit` is the
    /// authorized broadcast size of the session overlay.
    pub(crate) fn fec(self, broadcast_limit: usize) -> Result<Option<FecFault>> {
        Ok(Some(match self {
            Self::FecValid => FecFault::Valid,
            Self::FecCorruptSymbols => FecFault::CorruptSymbols,
            Self::FecPartNotSmallerThanData => FecFault::PartNotSmallerThanData,
            Self::FecEmptyPart => FecFault::EmptyPart,
            Self::FecSeqnoOutOfRange => FecFault::SeqnoOutOfRange,
            Self::FecTruncatedDataSize => FecFault::TruncatedDataSize,
            Self::FecTooManySymbols => FecFault::TooManySymbols,
            Self::FecDataSizeOverLimit => FecFault::DeclaredDataSize(i32::try_from(
                broadcast_limit.checked_add(1).ok_or_else(|| error!("limit overflow"))?,
            )?),
            Self::FecNegativeDataSize => FecFault::DeclaredDataSize(-1),
            Self::CandidateValid
            | Self::BocV2Valid
            | Self::Lz4DeclaredOverLimit
            | Self::Lz4DeclaredNegative
            | Self::Lz4Bomb
            | Self::Lz4BombAtLimit
            | Self::Lz4SizeMismatch
            | Self::Lz4Truncated
            | Self::Lz4NotBoc
            | Self::CompressedOverLimit
            | Self::BocV2DeclaredOverLimit
            | Self::BocV2Bomb
            | Self::BocV2UnknownAlgorithm
            | Self::Uncompressed => return Ok(None),
        }))
    }

    /// Whether every receiver must accept the broadcast.
    pub(crate) fn is_control(self) -> bool {
        matches!(self, Self::FecValid | Self::CandidateValid | Self::BocV2Valid)
    }
}

/// The honest block a window's faults are built from.
#[derive(Clone)]
pub(crate) struct Material {
    pub(crate) round: i32,
    pub(crate) root_hash: UInt256,
    pub(crate) data: Vec<u8>,
    pub(crate) collated_data: Vec<u8>,
    /// The honest `compressedCandidate` stream and its declared size.
    pub(crate) compressed: Vec<u8>,
    pub(crate) decompressed_size: usize,
}

impl Material {
    /// The block of an own ordinary candidate.
    pub(crate) fn of(
        candidate: &CandidateData,
        shard: &rtos_block::ShardIdent,
        limits: CandidateLimits,
        proto_version: u32,
    ) -> Result<Self> {
        let CandidateData::Consensus_Block(block) = candidate else {
            fail!("an empty candidate carries no block to build faults from");
        };
        let info =
            extract_block_info_from_candidate(&block.candidate, shard, limits, proto_version)?
                .ok_or_else(|| error!("the candidate carries no block"))?;
        let (compressed, decompressed_size) =
            consensus_common::compression::compress_candidate_data(
                &info.data,
                &info.collated_data,
            )?;
        Ok(Self {
            round: i32::try_from(info.block_id.seq_no)?,
            root_hash: info.block_id.root_hash.clone(),
            data: info.data,
            collated_data: info.collated_data,
            compressed,
            decompressed_size,
        })
    }

    fn compressed(&self, decompressed_size: i32, data: Vec<u8>) -> Vec<u8> {
        consensus_common::serialize_tl_boxed_object!(&CompressedCandidate {
            src: UInt256::default(),
            round: self.round,
            root_hash: self.root_hash.clone(),
            decompressed_size,
            data,
        }
        .into_boxed())
    }

    fn compressed_v2(&self, data: Vec<u8>) -> Vec<u8> {
        consensus_common::serialize_tl_boxed_object!(&CompressedCandidateV2 {
            src: UInt256::default(),
            round: self.round,
            root_hash: self.root_hash.clone(),
            data,
        }
        .into_boxed())
    }

    /// The honest roots, block first, then the collated data.
    fn roots(&self) -> Result<Vec<rtos_block::Cell>> {
        let mut roots = vec![read_single_root_boc(&self.data)?];
        if !self.collated_data.is_empty() {
            roots.extend(BocReader::new().read(&self.collated_data)?.roots);
        }
        Ok(roots)
    }

    /// The `validatorSession.Candidate` bytes of a payload fault; `limit` is
    /// the session's decompression limit.
    pub(crate) fn payload(&self, fault: WireFault, limit: usize) -> Result<Vec<u8>> {
        let declared = i32::try_from(self.decompressed_size)?;
        let at_limit = i32::try_from(limit)?;
        let over_limit = at_limit.checked_add(1).ok_or_else(|| error!("limit overflow"))?;
        Ok(match fault {
            WireFault::CandidateValid => self.compressed(declared, self.compressed.clone()),
            WireFault::BocV2Valid => self.compressed_v2(boc_compress(
                self.roots()?,
                CompressionAlgorithm::ImprovedStructureLZ4,
            )?),
            WireFault::Lz4DeclaredOverLimit => self.compressed(over_limit, self.compressed.clone()),
            WireFault::Lz4DeclaredNegative => self.compressed(-1, self.compressed.clone()),
            WireFault::Lz4Bomb => {
                self.compressed(declared, lz4_compress(vec![0u8; bomb_size(limit)], false)?)
            }
            WireFault::Lz4BombAtLimit => {
                self.compressed(at_limit, lz4_compress(vec![0u8; bomb_size(limit)], false)?)
            }
            WireFault::Lz4SizeMismatch => self.compressed(
                declared.checked_add(1).ok_or_else(|| error!("size overflow"))?,
                self.compressed.clone(),
            ),
            WireFault::Lz4Truncated => {
                let half = self.compressed.len() / 2;
                self.compressed(declared, self.compressed[..half].to_vec())
            }
            WireFault::Lz4NotBoc => {
                let text: Vec<u8> =
                    (0..self.decompressed_size).map(|i| (i.wrapping_mul(131) >> 3) as u8).collect();
                self.compressed(declared, lz4_compress(&text, false)?)
            }
            WireFault::CompressedOverLimit => {
                let mut data = self.compressed.clone();
                data.resize(limit.checked_add(1).ok_or_else(|| error!("limit overflow"))?, 0);
                self.compressed(declared, data)
            }
            WireFault::BocV2DeclaredOverLimit => {
                let mut data = vec![CompressionAlgorithm::ImprovedStructureLZ4 as u8];
                data.extend_from_slice(&over_limit.to_be_bytes());
                data.extend(lz4_compress(vec![0u8; 64], false)?);
                self.compressed_v2(data)
            }
            WireFault::BocV2Bomb => {
                let mut data = vec![CompressionAlgorithm::ImprovedStructureLZ4 as u8];
                data.extend_from_slice(&at_limit.to_be_bytes());
                data.extend(lz4_compress(vec![0u8; bomb_size(limit)], false)?);
                self.compressed_v2(data)
            }
            WireFault::BocV2UnknownAlgorithm => {
                let mut data = vec![0x7f];
                data.extend_from_slice(&self.compressed);
                self.compressed_v2(data)
            }
            WireFault::Uncompressed => {
                consensus_common::serialize_tl_boxed_object!(&PlainCandidate {
                    src: UInt256::default(),
                    round: self.round,
                    root_hash: self.root_hash.clone(),
                    data: self.data.clone(),
                    collated_data: self.collated_data.clone(),
                }
                .into_boxed())
            }
            WireFault::FecValid
            | WireFault::FecCorruptSymbols
            | WireFault::FecPartNotSmallerThanData
            | WireFault::FecEmptyPart
            | WireFault::FecSeqnoOutOfRange
            | WireFault::FecTruncatedDataSize
            | WireFault::FecTooManySymbols
            | WireFault::FecDataSizeOverLimit
            | WireFault::FecNegativeDataSize => fail!("{fault:?} is not a payload fault"),
        })
    }
}

/// The parent a crafted candidate for an own slot names: the honest one's.
pub(crate) fn parent_of(candidate: &CandidateData) -> CandidateParent {
    match candidate {
        CandidateData::Consensus_Block(block) => block.parent.clone(),
        CandidateData::Consensus_Empty(empty) => CandidateParent::Consensus_CandidateParent(
            rtos_api::ton::consensus::candidateparent::CandidateParent { id: empty.parent.clone() },
        ),
    }
}

#[cfg(test)]
#[path = "tests/test_adversary_wire_faults.rs"]
mod tests;
