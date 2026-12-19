// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Single-point tamper matrix over real post-quantum target-chain proofs.
//!
//! The fixtures are masterchain proofs copied byte for byte from the public
//! archive packages of the historical PQ testnet (global ID 2, v16): key
//! block 246589, its successor key block 539493, and the two ordinary blocks
//! that follow it. Each row changes exactly one thing in a real certificate,
//! encodes it to the bytes a peer would send, and runs those bytes through
//! the production verifiers: the raw successor check against the previous key
//! block proof, and the bounded bootstrap authority used by cold recovery.
//! Every row must be refused with the reason that locates the change, while
//! the untouched inputs are accepted by both paths.
use super::{BlockProofStuff, BootstrapAuthority};
use crate::history_read_budget::{HistoryReadBudget, HistoryReadLimits};
use rtos_block::{
    pq_bytes::pack_pq_bytes, BlockIdExt, BlockProof, BlockSignaturesSimplexPq,
    BlockSignaturesVariant, BuilderData, Cell, HashmapE, IBitstring, Serializable, ShardIdent,
    SliceData, UInt256,
};

const FIXTURES: &str = "src/tests/static/epoch6_pq_proofs";

/// (seqno, root hash, file hash) of each fixture, from the archive entry names.
const IDS: [(u32, &str, &str); 4] = [
    (
        246589,
        "28DB7E3F209A1410221FCDC204784107ADB78238C0CBEA10DB071CB54C3D5F36",
        "38E0BC6FB0E3347B23DA22F61BBB8610EC85B9AAEEF7B85942205E036ACAAFFA",
    ),
    (
        539493,
        "60EBCAFC727AEF752B0ABA35921ADA106E51F79725E2DAE0EE0B1FB9ADC27FD4",
        "8E03531CB3D1B2220799F44BFBE819BE3AC86549D2CF19399AD2AAB6B4D7D470",
    ),
    (
        539494,
        "30E55DEBFF7484BAEE55A82EC28D58DD2C68AC82A5D37F3E0157D46B2C791CE1",
        "78128CC3490E4A47BA8B03A2B15EB316FA215880BABF1D895818A90AA4A88EF0",
    ),
    (
        539495,
        "CE98B90977A2BFDDE49111823878D306EFAA8976C60F0DDC93362BA513864D2E",
        "218ACC0616EF3183ADB2A17B209A5391217A22FD92D6DC21DAE8C03160036358",
    ),
];
const OLD_KEY: usize = 0;
const KEY: usize = 1;
const TARGET: usize = 2;
const NEXT: usize = 3;

fn id(index: usize) -> BlockIdExt {
    let (seqno, root, file) = IDS[index];
    BlockIdExt::with_params(
        ShardIdent::masterchain(),
        seqno,
        UInt256::from_slice(&hex::decode(root).unwrap()),
        UInt256::from_slice(&hex::decode(file).unwrap()),
    )
}

fn bytes(index: usize) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/proof__{}", IDS[index].0)).unwrap()
}

fn proof(index: usize) -> BlockProofStuff {
    BlockProofStuff::deserialize(&id(index), bytes(index), false).unwrap()
}

fn carrier(proof: &BlockProof) -> &BlockSignaturesSimplexPq {
    match &proof.signatures {
        Some(BlockSignaturesVariant::SimplexPq(carrier)) => carrier,
        other => panic!("fixture is not a PQ certificate: {other:?}"),
    }
}

fn carrier_mut(proof: &mut BlockProof) -> &mut BlockSignaturesSimplexPq {
    match &mut proof.signatures {
        Some(BlockSignaturesVariant::SimplexPq(carrier)) => carrier,
        other => panic!("fixture is not a PQ certificate: {other:?}"),
    }
}

/// Encodes a carrier as it appears on the wire without the encoder's own
/// refusals, so a peer's malformed certificate reaches the decoder.
fn raw_carrier(carrier: &BlockSignaturesSimplexPq) -> Cell {
    let mut dictionary = HashmapE::with_bit_len(16);
    for (index, signature) in carrier.signatures.iter().enumerate() {
        let mut entry = BuilderData::new();
        signature.validator_id.write_to(&mut entry).unwrap();
        signature.algorithm_id.write_to(&mut entry).unwrap();
        let body = pack_pq_bytes(&signature.signature, signature.signature.len()).unwrap();
        entry.checked_append_reference(body).unwrap();
        let key = SliceData::load_builder((index as u16).write_to_new_cell().unwrap()).unwrap();
        dictionary.set_builder(key, &entry).unwrap();
    }
    let mut cell = BuilderData::new();
    cell.append_u8(0x13).unwrap();
    carrier.validator_info.write_to(&mut cell).unwrap();
    carrier.sig_count.write_to(&mut cell).unwrap();
    carrier.sig_weight.write_to(&mut cell).unwrap();
    dictionary.write_to(&mut cell).unwrap();
    carrier.session_id.write_to(&mut cell).unwrap();
    carrier.slot.write_to(&mut cell).unwrap();
    cell.checked_append_reference(carrier.candidate_data.clone()).unwrap();
    cell.into_cell().unwrap()
}

fn raw_proof(proof: &BlockProof, carrier: Option<Cell>) -> Vec<u8> {
    let mut cell = BuilderData::new();
    cell.append_u8(0xC3).unwrap();
    proof.proof_for.write_to(&mut cell).unwrap();
    cell.checked_append_reference(proof.root.clone()).unwrap();
    match carrier {
        Some(carrier) => {
            cell.append_bit_one().unwrap();
            cell.checked_append_reference(carrier).unwrap();
        }
        None => {
            cell.append_bit_zero().unwrap();
        }
    }
    rtos_block::write_boc(&cell.into_cell().unwrap()).unwrap()
}

/// What a peer sends for one row: proof bytes claimed for a block, and the
/// governing key block proof and checkpoint the verifier holds.
struct Input {
    claimed: BlockIdExt,
    bytes: Vec<u8>,
    governing: BlockProofStuff,
    pin: BlockIdExt,
}

impl Input {
    fn target() -> Self {
        Self { claimed: id(TARGET), bytes: bytes(TARGET), governing: proof(KEY), pin: id(KEY) }
    }
    fn with_carrier(edit: impl FnOnce(&mut BlockSignaturesSimplexPq)) -> Self {
        let mut tampered = proof(TARGET).proof.clone();
        edit(carrier_mut(&mut tampered));
        let carrier = raw_carrier(carrier(&tampered));
        Self { bytes: raw_proof(&tampered, Some(carrier)), ..Self::target() }
    }
}

/// Production raw successor check: decode the bytes for the claimed block,
/// then verify them against the previous key block proof.
fn raw_path(input: &Input) -> Result<(), String> {
    let proof = BlockProofStuff::deserialize(&input.claimed, input.bytes.clone(), false)
        .map_err(|e| format!("decode: {e:#}"))?;
    proof.check_with_prev_key_block_proof(&input.governing).map_err(|e| format!("{e:#}"))
}

/// Production bounded bootstrap path: trust the checkpoint pin, then
/// authenticate the bytes as its successor under a history read budget.
fn bounded_path(input: &Input) -> Result<(), String> {
    let budget = HistoryReadBudget::new(HistoryReadLimits::default());
    let authority = BootstrapAuthority::from_checkpoint(&input.pin, input.governing.clone())
        .map_err(|e| format!("anchor: {e:#}"))?;
    let proof =
        BlockProofStuff::deserialize_bounded(&input.claimed, input.bytes.clone(), false, &budget)
            .map_err(|e| format!("decode: {e:#}"))?;
    authority
        .authenticate_block_with_budget(&input.claimed, proof, Some(&budget))
        .map(|_| ())
        .map_err(|e| format!("{e:#}"))
}

/// One matrix row: both production paths must refuse, each with a reason
/// naming the changed field.
fn refused(row: &str, input: &Input, raw_reason: &str, bounded_reason: &str) {
    let baseline = Input::target();
    assert!(
        input.bytes != baseline.bytes
            || input.claimed != baseline.claimed
            || input.governing.data() != baseline.governing.data()
            || input.pin != baseline.pin,
        "{row}: the row did not change the input"
    );
    for (path, outcome, reason) in
        [("raw", raw_path(input), raw_reason), ("bounded", bounded_path(input), bounded_reason)]
    {
        match outcome {
            Ok(()) => panic!("{row} [{path}]: tampered input was accepted"),
            Err(error) => {
                println!("TAMPER {row} [{path}] refused: {error}");
                assert!(error.contains(reason), "{row} [{path}]: expected {reason:?}, got {error}");
            }
        }
    }
}

fn accepted(row: &str, input: &Input) {
    raw_path(input).unwrap_or_else(|e| panic!("{row} [raw] refused: {e}"));
    bounded_path(input).unwrap_or_else(|e| panic!("{row} [bounded] refused: {e}"));
    println!("ACCEPT {row} [raw, bounded]");
}

#[test]
fn real_target_chain_certificates_are_accepted_untouched() {
    // The governing key block itself is a real successor of the earlier key block.
    let key =
        Input { claimed: id(KEY), bytes: bytes(KEY), governing: proof(OLD_KEY), pin: id(OLD_KEY) };
    accepted("key block 539493 under key block 246589", &key);
    accepted("block 539494 under key block 539493", &Input::target());
    let next = Input { claimed: id(NEXT), bytes: bytes(NEXT), ..Input::target() };
    accepted("block 539495 under key block 539493", &next);
    // Advancing the authority runs the key-block qualification as well.
    let authority = BootstrapAuthority::from_checkpoint(&id(OLD_KEY), proof(OLD_KEY)).unwrap();
    let advanced = authority.advance_key_block(&id(KEY), proof(KEY)).unwrap();
    advanced.authenticate_block(&id(TARGET), proof(TARGET)).unwrap();
    // The fixture really is a multi-signer PQ certificate.
    let real = proof(TARGET);
    let carrier = carrier(&real.proof);
    assert!(carrier.signatures.len() >= 2, "{}", carrier.signatures.len());
    assert_eq!(carrier.sig_count as usize, carrier.signatures.len());
    // Re-encoding without changes reproduces the archived bytes, so every
    // row below differs from the real input only in the field it changes.
    assert_eq!(raw_proof(&real.proof, Some(raw_carrier(carrier))), bytes(TARGET));
}

#[test]
fn real_target_chain_single_point_tamper_matrix_is_refused() {
    let real = proof(TARGET);
    let signers = carrier(&real.proof).signatures.len();

    // Role: a final certificate cannot be read as an approval, and a signer
    // outside the governing subset holds no voting role.
    // The context is built as the production check builds it: governing
    // config and global ID from the key block, coordinates from the target.
    let (key_block, _) = proof(KEY).virtualize_block().unwrap();
    let (block, _) = real.virtualize_block().unwrap();
    let info = block.read_info().unwrap();
    let context = rtos_api::pq_finality::PqVerificationContext::from_governing_config(
        key_block.global_id(),
        &proof(KEY).get_config_params().unwrap(),
        id(TARGET),
        info.vert_seq_no(),
        info.prev_key_block_seqno(),
        carrier(&real.proof).validator_info.catchain_seqno,
    )
    .unwrap();
    assert_eq!(key_block.global_id(), 2, "the fixtures are the global ID 2 chain");
    assert_eq!(info.prev_key_block_seqno(), IDS[KEY].0);
    context.verify_final(carrier(&real.proof)).unwrap();
    let approval =
        rtos_api::pq_finality::PqApproval::from_notarization_fields(carrier(&real.proof).clone())
            .unwrap();
    let error = context.verify_approval(&approval).unwrap_err().to_string();
    println!("TAMPER role final-as-approval [context] refused: {error}");
    assert!(error.contains("masterchain requires final votes"), "{error}");
    refused(
        "role non-member signer",
        &Input::with_carrier(|c| c.signatures[0].validator_id = UInt256::from([0x5a; 32])),
        "unknown validator_id",
        "unknown validator_id",
    );
    refused(
        "role signer algorithm",
        &Input::with_carrier(|c| {
            c.signatures[0].algorithm_id = if c.signatures[0].algorithm_id == 1 { 2 } else { 1 }
        }),
        "[unsupported_algorithm]",
        "[unsupported_algorithm]",
    );

    // Signature: one flipped byte, in the first and in the last signer (every
    // signer is verified, including weight past the quorum), and a truncation.
    refused(
        "signature first signer byte",
        &Input::with_carrier(|c| c.signatures[0].signature[17] ^= 1),
        "invalid PQ Simplex signature",
        "invalid PQ Simplex signature",
    );
    refused(
        "signature last signer byte",
        &Input::with_carrier(|c| c.signatures[signers - 1].signature[0] ^= 0x80),
        "invalid PQ Simplex signature",
        "invalid PQ Simplex signature",
    );
    refused(
        "signature truncated",
        &Input::with_carrier(|c| {
            c.signatures[0].signature.pop();
        }),
        "[signature_length]",
        "[signature_length]",
    );

    // Signer order: each signature stays bound to its signer, so rotating the
    // signatures across signers is refused.
    refused(
        "order signatures rotated across signers",
        &Input::with_carrier(|c| {
            let first = c.signatures[0].signature.clone();
            for index in 1..signers {
                c.signatures[index - 1].signature = c.signatures[index].signature.clone();
            }
            c.signatures[signers - 1].signature = first;
        }),
        "invalid PQ Simplex signature",
        "invalid PQ Simplex signature",
    );

    // Weight: declared weight off by one either way, a signer dropped with its
    // weight, a duplicated signer, and a count that disagrees with the entries.
    refused(
        "weight declared plus one",
        &Input::with_carrier(|c| c.sig_weight += 1),
        "signature weight mismatch",
        "signature weight mismatch",
    );
    refused(
        "weight declared minus one",
        &Input::with_carrier(|c| c.sig_weight -= 1),
        "signature weight mismatch",
        "signature weight mismatch",
    );
    refused(
        "weight duplicated signer",
        &Input::with_carrier(|c| {
            c.signatures[1] = c.signatures[0].clone();
        }),
        "duplicate validator_id",
        "duplicate validator_id",
    );
    refused(
        "weight count disagrees with entries",
        &Input::with_carrier(|c| c.sig_count += 1),
        "dictionary missing entry",
        "dictionary missing entry",
    );

    // Session and context: every coordinate the signatures commit to.
    refused(
        "session id",
        &Input::with_carrier(|c| {
            let mut session = c.session_id.as_slice().to_vec();
            session[0] ^= 1;
            c.session_id = UInt256::from_slice(&session);
        }),
        "PQ carried session differs from governing expected session",
        "PQ carried session differs from governing expected session",
    );
    refused(
        "context slot",
        &Input::with_carrier(|c| c.slot += 1),
        "invalid PQ Simplex signature",
        "invalid PQ Simplex signature",
    );
    refused(
        "context subset hash",
        &Input::with_carrier(|c| c.validator_info.validator_list_hash_short ^= 1),
        "PQ validator subset hash mismatch",
        "PQ validator subset hash mismatch",
    );
    refused(
        "context catchain seqno",
        &Input::with_carrier(|c| c.validator_info.catchain_seqno += 1),
        "PQ validator subset hash mismatch",
        "PQ validator subset hash mismatch",
    );
    let next = proof(NEXT);
    refused(
        "context candidate of another block",
        &Input::with_carrier(|c| c.candidate_data = carrier(&next.proof).candidate_data.clone()),
        "PQ candidate block id mismatch",
        "PQ candidate block id mismatch",
    );

    // Anchor: the wrong governing key block, a forged checkpoint pin, and a
    // governing proof claimed for another key block.
    refused(
        "anchor governing key block from an earlier epoch",
        &Input { governing: proof(OLD_KEY), pin: id(OLD_KEY), ..Input::target() },
        "declares different previous key block seqno",
        "declares different previous key block seqno",
    );
    let mut forged_pin = id(KEY);
    forged_pin.file_hash = UInt256::from([0x11; 32]);
    let forged = Input { pin: forged_pin, ..Input::target() };
    let error = bounded_path(&forged).unwrap_err();
    println!("TAMPER anchor forged checkpoint pin [bounded] refused: {error}");
    assert!(
        error.contains("anchor: Checkpoint proof differs from the explicitly pinned"),
        "{error}"
    );
    let mut renamed = proof(KEY).proof.clone();
    renamed.proof_for.root_hash = UInt256::from([0x22; 32]);
    let renamed = BlockProofStuff::new(renamed, false).unwrap();
    refused(
        "anchor governing proof claimed for another key block",
        &Input { pin: renamed.id().clone(), governing: renamed, ..Input::target() },
        "merkle proof has invalid virtual hash",
        "anchor: Invalid data: merkle proof has invalid virtual hash",
    );

    // Block swap: another block's proof under this identity, its certificate
    // grafted onto this block, and its Merkle root under this certificate.
    refused(
        "block swap proof bytes of the next block",
        &Input { bytes: bytes(NEXT), ..Input::target() },
        "proof for another block",
        "Bounded proof identity/type mismatch",
    );
    let mut grafted = real.proof.clone();
    grafted.signatures = next.proof.signatures.clone();
    refused(
        "block swap certificate of the next block",
        &Input {
            bytes: raw_proof(&grafted, Some(raw_carrier(carrier(&grafted)))),
            ..Input::target()
        },
        "PQ candidate block id mismatch",
        "PQ candidate block id mismatch",
    );
    let mut rerooted = real.proof.clone();
    rerooted.root = next.proof.root.clone();
    refused(
        "block swap Merkle root of the next block",
        &Input {
            bytes: raw_proof(&rerooted, Some(raw_carrier(carrier(&rerooted)))),
            ..Input::target()
        },
        "merkle proof has invalid virtual hash",
        "merkle proof has invalid virtual hash",
    );

    // Certificate removed or downgraded.
    refused(
        "certificate removed",
        &Input { bytes: raw_proof(&real.proof, None), ..Input::target() },
        "doesn't have signatures to check",
        "doesn't have signatures to check",
    );
}

/// Not a tamper: the certificate does not commit to the order of its
/// entries, as in the reference implementation, so a permutation of whole
/// signer entries verifies. Its signatures and weight are unchanged.
#[test]
fn real_target_chain_entry_permutation_is_not_a_change_of_signers() {
    let input = Input::with_carrier(|c| c.signatures.reverse());
    assert_ne!(input.bytes, bytes(TARGET));
    accepted("order whole entries permuted", &input);
}
