// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The consensus signature algorithm whitelist and the one classification of
//! refused consensus signature inputs.
//!
//! Every consumer of consensus keys and signatures (validator descriptors,
//! the governing suite policy, block signature carriers, network signature
//! sets, the verifier and the signer) refuses an input in one of three
//! classes, whatever words its message uses:
//!
//! - an algorithm that is not implemented here, or that the governing policy
//!   does not admit, is an unaccepted algorithm;
//! - an accepted algorithm with a wrong parameter (a public-key or signature
//!   width, or a key identity the key does not derive) has wrong parameters;
//! - input that the verifier cannot judge (a message or context beyond its
//!   bounds, or a failed backend) is unverifiable. It is never a valid or an
//!   invalid signature.
//!
//! A mathematically invalid signature is a verdict, not a refusal class.

use crate::{
    consensus_public_key_bytes, consensus_signature_bytes, consensus_suite_bit,
    derive_consensus_key_id, PqBlockSignatureReasonCode, Result, UInt256, MLDSA44_ALGORITHM_ID,
    MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID,
};

/// Every consensus signature algorithm this node implements. Being listed
/// does not admit an algorithm to a validator set; the governing policy does.
pub const CONSENSUS_ALGORITHM_WHITELIST: [u16; 3] =
    [MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID];

/// Whether `algorithm_id` is an implemented consensus signature algorithm.
pub fn consensus_algorithm_implemented(algorithm_id: u16) -> bool {
    CONSENSUS_ALGORITHM_WHITELIST.contains(&algorithm_id)
}

/// The class of a refused consensus signature input.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ConsensusRefusal {
    /// Not implemented here, or not admitted by the governing suite policy.
    UnacceptedAlgorithm,
    /// An accepted algorithm with a wrong key width, signature width or key identity.
    WrongParameters,
    /// Input the verifier cannot judge: beyond its bounds, or a failed backend.
    Unverifiable,
}

impl ConsensusRefusal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnacceptedAlgorithm => "unaccepted_algorithm",
            Self::WrongParameters => "wrong_parameters",
            Self::Unverifiable => "unverifiable",
        }
    }
}

/// A refused consensus signature input. Its message is the consumer's own
/// wording, kept unchanged; the class is the shared meaning.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct ConsensusInputRefused {
    pub class: ConsensusRefusal,
    pub message: String,
}

/// Refuse a consensus signature input as `class`.
pub fn refuse_consensus_input<T>(class: ConsensusRefusal, message: impl Into<String>) -> Result<T> {
    Err(ConsensusInputRefused { class, message: message.into() }.into())
}

/// The class of a refusal raised by any consensus key or signature consumer,
/// or `None` for an error that is not such a refusal.
pub fn consensus_refusal(error: &crate::Error) -> Option<ConsensusRefusal> {
    if let Some(refused) = error.downcast_ref::<ConsensusInputRefused>() {
        return Some(refused.class);
    }
    crate::pq_block_signature_reason_code(error).and_then(PqBlockSignatureReasonCode::refusal)
}

/// Admit `algorithm_id` under the governing suite mask `suites`.
pub fn admit_consensus_algorithm(algorithm_id: u16, suites: u8) -> Result<()> {
    let bit = consensus_suite_bit(algorithm_id);
    if !consensus_algorithm_implemented(algorithm_id) || bit == 0 || suites & bit == 0 {
        return refuse_consensus_input(
            ConsensusRefusal::UnacceptedAlgorithm,
            format!("consensus suite {algorithm_id} is not admitted"),
        );
    }
    Ok(())
}

/// Check a consensus public key and its declared identity.
pub fn check_consensus_public_key(
    algorithm_id: u16,
    public_key: &[u8],
    key_id: &UInt256,
) -> Result<()> {
    let Some(width) = consensus_public_key_bytes(algorithm_id) else {
        return refuse_consensus_input(
            ConsensusRefusal::UnacceptedAlgorithm,
            "unknown consensus suite or wrong public-key length",
        );
    };
    if public_key.len() != width {
        return refuse_consensus_input(
            ConsensusRefusal::WrongParameters,
            "unknown consensus suite or wrong public-key length",
        );
    }
    if &derive_consensus_key_id(algorithm_id, public_key) != key_id {
        return refuse_consensus_input(
            ConsensusRefusal::WrongParameters,
            "declared key identity is not the one the public key derives",
        );
    }
    Ok(())
}

/// Check the width of a consensus signature of `algorithm_id`. The messages
/// are the caller's, since several consumers report these refusals in words
/// other implementations compare.
pub fn check_consensus_signature_width(
    algorithm_id: u16,
    width: usize,
    unaccepted: &str,
    wrong_width: &str,
) -> Result<()> {
    let Some(expected) = consensus_signature_bytes(algorithm_id) else {
        return refuse_consensus_input(ConsensusRefusal::UnacceptedAlgorithm, unaccepted);
    };
    if width != expected {
        return refuse_consensus_input(ConsensusRefusal::WrongParameters, wrong_width);
    }
    Ok(())
}

impl PqBlockSignatureReasonCode {
    /// The refusal class of a carrier rejection that concerns the algorithm
    /// or its parameters; structural carrier rejections have none.
    pub const fn refusal(self) -> Option<ConsensusRefusal> {
        match self {
            Self::UnsupportedAlgorithm => Some(ConsensusRefusal::UnacceptedAlgorithm),
            Self::SignatureLength | Self::ValidatorAlgorithmMismatch => {
                Some(ConsensusRefusal::WrongParameters)
            }
            Self::DuplicateValidatorId
            | Self::NoncanonicalPqbytes
            | Self::DictionaryIndex
            | Self::DictionaryMissingEntry
            | Self::DictionaryExtraEntry
            | Self::NoncanonicalDictionary
            | Self::CandidateOversize
            | Self::CandidateNoncanonicalChunk
            | Self::CandidateNonByteAligned
            | Self::CandidateMultipleRefs
            | Self::CandidateChainLength
            | Self::CandidateTrailingRef
            | Self::CandidateTl
            | Self::SignerCount
            | Self::UnknownValidatorId
            | Self::WeightMismatch
            | Self::UnsupportedCarrier
            | Self::CarrierOversize => None,
        }
    }
}

#[cfg(test)]
#[path = "tests/test_consensus_algorithm.rs"]
mod tests;
