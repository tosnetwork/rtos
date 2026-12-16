// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-or-later

use super::{
    control_error, ControlQuerySubscriber, DataSource, ERROR_CODE_GENERIC, ERROR_CODE_NOTREADY,
};
use adnl::common::QueryResult;
use num_bigint::BigUint;
use rtos_api::{ton::engine::validator::proposalvote::ProposalVote, IntoBoxed};
use rtos_block::{
    consensus_signature_bytes, error, pq_bytes::pack_pq_bytes, BocFlags, BocWriter, BuilderData,
    Deserializable, IBitstring, Result, UInt256, ValidatorSet,
};
use rtos_pq_consensus::{pq_signer_for_set, ConsensusSignature, Error};
use rtos_pq_crypto::elector::{complaint_vote_preimage, config_vote_preimage};

pub(super) enum VoteKind {
    Proposal,
    Complaint { election_id: u32 },
}

fn parse_vote_subject(text: &[u8]) -> std::result::Result<UInt256, &'static str> {
    const NOT_NUMBER: &str = "the hash to vote on is not a number";
    const RANGE: &str = "the hash to vote on is negative or does not fit in 256 bits";
    let (digits, radix, max_digits) =
        if text.len() > 2 && (text.starts_with(b"0x") || text.starts_with(b"0X")) {
            (&text[2..], 16, 65)
        } else {
            (text, 10, 79)
        };
    if digits.is_empty() {
        return Err("the hash to vote on is empty");
    }
    let negative = digits.starts_with(b"-");
    let digits = if negative { &digits[1..] } else { digits };
    if digits.is_empty()
        || !digits.iter().all(|byte| {
            if radix == 16 {
                byte.is_ascii_hexdigit()
            } else {
                byte.is_ascii_digit()
            }
        })
    {
        return Err(NOT_NUMBER);
    }

    // Ignore leading zeroes before parsing, keeping native syntax without growing
    // the numeric allocation with the request length.
    let Some(nonzero) = digits.iter().position(|byte| *byte != b'0') else {
        return Ok(UInt256::ZERO);
    };
    let digits = &digits[nonzero..];
    if digits.len() > max_digits {
        return Err(NOT_NUMBER);
    }
    let value = BigUint::parse_bytes(digits, radix).ok_or(NOT_NUMBER)?;
    if value.bits() >= 259 {
        // Native BigInt256 has five balanced base-2^52 digits. Failure
        // to normalize that representation precedes the unsigned export.
        let one = BigUint::from(1u8);
        let base = &one << 52usize;
        let all_places = ((&one << 260usize) - &one) / (base - &one);
        let digit_limit = (&one << 51usize) - u8::from(!negative);
        if value > all_places * digit_limit {
            return Err(NOT_NUMBER);
        }
    }
    if negative || value.bits() > 256 {
        return Err(RANGE);
    }
    let bytes = value.to_bytes_be();
    let mut subject = [0; 32];
    subject[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(UInt256::with_array(subject))
}

fn vote_body(
    kind: VoteKind,
    now: u32,
    index: u16,
    subject: &UInt256,
    signature: ConsensusSignature,
) -> Result<Vec<u8>> {
    let expected = consensus_signature_bytes(signature.algorithm_id)
        .filter(|expected| *expected == signature.bytes.len())
        .ok_or_else(|| error!("validator vote signature does not match its consensus algorithm"))?;
    let low = u32::from_be_bytes(subject.as_array()[28..].try_into().unwrap());
    let query_id = (u64::from(now) << 32) | u64::from(low);
    let mut body = BuilderData::new();
    let operation = match kind {
        VoteKind::Proposal => 0x5051_766f,
        VoteKind::Complaint { .. } => 0x5051_636f,
    };
    body.append_u32(operation)?;
    body.append_u64(query_id)?;
    body.append_u16(index)?;
    if let VoteKind::Complaint { election_id } = kind {
        body.append_u32(election_id)?;
    }
    body.append_raw(subject.as_slice(), 256)?;
    body.checked_append_reference(pack_pq_bytes(&signature.bytes, expected)?)?;
    let mut serialized = Vec::new();
    BocWriter::with_flags([body.into_cell()?], BocFlags::Crc32)?.write(&mut serialized)?;
    Ok(serialized)
}

impl ControlQuerySubscriber {
    pub(super) async fn authorize_governance_vote(
        &self,
        kind: VoteKind,
        subject: &[u8],
    ) -> Result<QueryResult> {
        let DataSource::Engine(engine) = &self.data_source else {
            return control_error(ERROR_CODE_NOTREADY, "not started");
        };
        // The control subscriber is constructed with a keyring, including during boot.
        if !engine.is_boot_complete() {
            return control_error(ERROR_CODE_NOTREADY, "not started");
        }
        let Ok(state) = engine.load_last_applied_mc_state().await else {
            return control_error(ERROR_CODE_NOTREADY, "this node cannot vote: not started");
        };
        let Some(custody) = engine.pq_consensus_custody().filter(|custody| !custody.is_empty())
        else {
            return control_error(
                ERROR_CODE_NOTREADY,
                "this node cannot vote: no post-quantum consensus key is custodied",
            );
        };
        let config = match state.config_params() {
            Ok(config) => config,
            Err(error) => {
                return control_error(
                    ERROR_CODE_GENERIC,
                    format!(
                        "this node cannot vote: masterchain configuration is unavailable: {error}"
                    ),
                );
            }
        };
        let stored_set = match config.raw_config_cell(34) {
            Ok(Some(cell)) => cell,
            Ok(None) => {
                return control_error(
                    ERROR_CODE_NOTREADY,
                    "this node cannot vote: no validator set is stored in the configuration",
                );
            }
            Err(error) => {
                return control_error(
                    ERROR_CODE_GENERIC,
                    format!(
                        "this node cannot vote: masterchain configuration is unavailable: {error}"
                    ),
                );
            }
        };
        // Decode the ordered descriptors from the very same cell that supplies the hash.
        let set_id = stored_set.repr_hash().clone();
        let set = match ValidatorSet::construct_from_full_cell(stored_set) {
            Ok(set) => set,
            Err(error) => {
                return control_error(
                    ERROR_CODE_GENERIC,
                    format!("this node cannot vote: current set: {error}"),
                )
            }
        };
        let validator = custody.validator_id();
        let now = engine.pq_custody_now();
        let member = match custody.read(|custody| pq_signer_for_set(set.list(), validator, custody, now)) {
            Ok(member) => member,
            Err(Error::UnheldSetKey(key_id)) => return control_error(
                ERROR_CODE_NOTREADY,
                format!(
                    "this node cannot vote: current set: the set records consensus key {} for this validator, which this node does not hold unexpired",
                    hex::encode_upper(key_id),
                ),
            ),
            Err(error) => return control_error(
                ERROR_CODE_NOTREADY, format!("this node cannot vote: current set: {error}")
            ),
        };
        let subject = match parse_vote_subject(subject) {
            Ok(subject) => subject,
            Err(error) => return control_error(ERROR_CODE_GENERIC, error),
        };
        let Ok(index) = u16::try_from(member.index) else {
            return control_error(
                ERROR_CODE_GENERIC,
                "this node's index in the validator set does not fit in 16 bits",
            );
        };
        let global_id = state.state()?.global_id();
        let signature = match kind {
            VoteKind::Proposal => member.signer.sign_config_vote(&config_vote_preimage(
                global_id,
                set_id.as_array(),
                validator.as_array(),
                index,
                subject.as_array(),
            )),
            VoteKind::Complaint { election_id } => {
                member.signer.sign_election(&complaint_vote_preimage(
                    global_id,
                    set_id.as_array(),
                    validator.as_array(),
                    index,
                    election_id,
                    subject.as_array(),
                ))
            }
        };
        let Ok(signature) = signature else {
            return control_error(
                ERROR_CODE_GENERIC,
                "the post-quantum consensus key could not sign this vote",
            );
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs() as u32);
        let body = match vote_body(kind, now, index, &subject, signature) {
            Ok(body) => body,
            Err(error) => return control_error(ERROR_CODE_GENERIC, error.to_string()),
        };
        QueryResult::consume_boxed(
            ProposalVote { perm_key: validator.clone(), to_send: body.into() }.into_boxed(),
            #[cfg(feature = "telemetry")]
            None,
        )
    }
}
