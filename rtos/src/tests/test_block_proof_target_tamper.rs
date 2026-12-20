// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Single-point tamper matrix over real post-quantum target-chain proofs.
//!
//! Two corpora of masterchain proofs, each a key block, its successor key
//! block and the two ordinary blocks that follow that one:
//! - the local TOS network (global ID 3, v17), the acceptance target: proofs
//!   served by its native validators over the full-node overlay and stored
//!   byte for byte in the archive packages of a node synced from it;
//! - the historical PQ testnet (global ID 2, v16): proofs copied byte for byte
//!   from its public archive packages.
//!
//! Each row changes exactly one thing in a real certificate, encodes it to the
//! bytes a peer would send, and runs those bytes through the production
//! verifiers: the raw successor check against the previous key block proof,
//! and the bounded bootstrap authority used by cold recovery. Every row must
//! be refused with the reason that locates the change, while the untouched
//! inputs are accepted by both paths.
use super::{BlockProofStuff, BootstrapAuthority};
use crate::history_read_budget::{HistoryReadBudget, HistoryReadLimits};
use rtos_block::{
    pq_bytes::pack_pq_bytes, BlockIdExt, BlockProof, BlockSignaturesSimplexPq,
    BlockSignaturesVariant, BuilderData, Cell, HashmapE, IBitstring, Serializable, ShardIdent,
    SliceData, UInt256,
};

pub(crate) struct Corpus {
    pub(crate) name: &'static str,
    pub(crate) dir: &'static str,
    pub(crate) global_id: i32,
    /// (seqno, root hash, file hash) of each fixture, from the archive entry
    /// names: the earlier key block, the governing key block, the target
    /// block and the block after it.
    pub(crate) ids: [(u32, &'static str, &'static str); 4],
}

pub(crate) const LOCAL: Corpus = Corpus {
    name: "local",
    dir: "src/tests/static/local_pq_proofs",
    global_id: 3,
    ids: [
        (
            1137668,
            "2AE2C89C48FD8179B977087A321CD4F91DA827E3EEC56C9AE9C162D84035EF99",
            "A39665D3562619588A3148EC0D0A7C7BD406366656E69E2A683A73871FFB3CA5",
        ),
        (
            1137818,
            "309927312B81EC58953279D8F2ED51EDF25D525CE6EDE60182993E28C2303801",
            "0C5CA8C13D2739C7E13AC8A3A5EB9A1CD92E7DA166FE7401547A9FF538D1D7BC",
        ),
        (
            1137819,
            "C75FE7EEF20C24BA8ABEE930F708977681B20E8DF9DAD5CAD6EF4D5C973686B0",
            "37D73C1B6BF01ACF338FF48002DD979A262CDE97B70AAE3945754C349D5C6A84",
        ),
        (
            1137820,
            "DA1E9B6FD274F56C2B44235B3411E93A74482245EA75514B25266BDBF2EDEC64",
            "7951FF993CF679BF511D651EFE26AF043943548EF77739E9D183D7F03D1586EE",
        ),
    ],
};

const EPOCH6: Corpus = Corpus {
    name: "epoch-6",
    dir: "src/tests/static/epoch6_pq_proofs",
    global_id: 2,
    ids: [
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
    ],
};

const CORPORA: [&Corpus; 2] = [&LOCAL, &EPOCH6];

const OLD_KEY: usize = 0;
pub(crate) const KEY: usize = 1;
const TARGET: usize = 2;
const NEXT: usize = 3;

impl Corpus {
    pub(crate) fn id(&self, index: usize) -> BlockIdExt {
        let (seqno, root, file) = self.ids[index];
        BlockIdExt::with_params(
            ShardIdent::masterchain(),
            seqno,
            UInt256::from_slice(&hex::decode(root).unwrap()),
            UInt256::from_slice(&hex::decode(file).unwrap()),
        )
    }

    pub(crate) fn bytes(&self, index: usize) -> Vec<u8> {
        std::fs::read(format!("{}/proof__{}", self.dir, self.ids[index].0)).unwrap()
    }

    pub(crate) fn proof(&self, index: usize) -> BlockProofStuff {
        BlockProofStuff::deserialize(&self.id(index), self.bytes(index), false).unwrap()
    }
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
    fn target(c: &Corpus) -> Self {
        Self {
            claimed: c.id(TARGET),
            bytes: c.bytes(TARGET),
            governing: c.proof(KEY),
            pin: c.id(KEY),
        }
    }
    fn with_carrier(c: &Corpus, edit: impl FnOnce(&mut BlockSignaturesSimplexPq)) -> Self {
        let mut tampered = c.proof(TARGET).proof.clone();
        edit(carrier_mut(&mut tampered));
        let carrier = raw_carrier(carrier(&tampered));
        Self { bytes: raw_proof(&tampered, Some(carrier)), ..Self::target(c) }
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
fn refused(c: &Corpus, row: &str, input: &Input, raw_reason: &str, bounded_reason: &str) {
    let baseline = Input::target(c);
    assert!(
        input.bytes != baseline.bytes
            || input.claimed != baseline.claimed
            || input.governing.data() != baseline.governing.data()
            || input.pin != baseline.pin,
        "{} {row}: the row did not change the input",
        c.name
    );
    for (path, outcome, reason) in
        [("raw", raw_path(input), raw_reason), ("bounded", bounded_path(input), bounded_reason)]
    {
        match outcome {
            Ok(()) => panic!("{} {row} [{path}]: tampered input was accepted", c.name),
            Err(error) => {
                println!("TAMPER {} {row} [{path}] refused: {error}", c.name);
                assert!(
                    error.contains(reason),
                    "{} {row} [{path}]: expected {reason:?}, got {error}",
                    c.name
                );
            }
        }
    }
}

fn accepted(c: &Corpus, row: &str, input: &Input) {
    raw_path(input).unwrap_or_else(|e| panic!("{} {row} [raw] refused: {e}", c.name));
    bounded_path(input).unwrap_or_else(|e| panic!("{} {row} [bounded] refused: {e}", c.name));
    println!("ACCEPT {} {row} [raw, bounded]", c.name);
}

#[test]
fn real_target_chain_certificates_are_accepted_untouched() {
    for c in CORPORA {
        // The governing key block itself is a real successor of the earlier key block.
        let key = Input {
            claimed: c.id(KEY),
            bytes: c.bytes(KEY),
            governing: c.proof(OLD_KEY),
            pin: c.id(OLD_KEY),
        };
        accepted(c, "governing key block under the earlier key block", &key);
        accepted(c, "target block under the governing key block", &Input::target(c));
        let next = Input { claimed: c.id(NEXT), bytes: c.bytes(NEXT), ..Input::target(c) };
        accepted(c, "next block under the governing key block", &next);
        // Advancing the authority runs the key-block qualification as well.
        let authority =
            BootstrapAuthority::from_checkpoint(&c.id(OLD_KEY), c.proof(OLD_KEY)).unwrap();
        let advanced = authority.advance_key_block(&c.id(KEY), c.proof(KEY)).unwrap();
        advanced.authenticate_block(&c.id(TARGET), c.proof(TARGET)).unwrap();
        // The fixture really is a multi-signer PQ certificate.
        let real = c.proof(TARGET);
        let carrier = carrier(&real.proof);
        assert!(carrier.signatures.len() >= 2, "{}: {}", c.name, carrier.signatures.len());
        assert_eq!(carrier.sig_count as usize, carrier.signatures.len());
        // Re-encoding without changes reproduces the archived bytes, so every
        // row below differs from the real input only in the field it changes.
        assert_eq!(
            raw_proof(&real.proof, Some(raw_carrier(carrier))),
            c.bytes(TARGET),
            "{}",
            c.name
        );
    }
}

#[test]
fn real_target_chain_single_point_tamper_matrix_is_refused() {
    for c in CORPORA {
        tamper_matrix(c);
    }
}

/// Index of a signer whose suite has the most signers.
fn signers_of_largest_suite(algorithms: &[u16]) -> usize {
    (0..algorithms.len())
        .max_by_key(|index| algorithms.iter().filter(|a| **a == algorithms[*index]).count())
        .unwrap()
}

fn tamper_matrix(c: &Corpus) {
    let real = c.proof(TARGET);
    let signers = carrier(&real.proof).signatures.len();

    // Role: a final certificate cannot be read as an approval, and a signer
    // outside the governing subset holds no voting role.
    // The context is built as the production check builds it: governing
    // config and global ID from the key block, coordinates from the target.
    let (key_block, _) = c.proof(KEY).virtualize_block().unwrap();
    let (block, _) = real.virtualize_block().unwrap();
    let info = block.read_info().unwrap();
    let context = rtos_api::pq_finality::PqVerificationContext::from_governing_config(
        key_block.global_id(),
        &c.proof(KEY).get_config_params().unwrap(),
        c.id(TARGET),
        info.vert_seq_no(),
        info.prev_key_block_seqno(),
        carrier(&real.proof).validator_info.catchain_seqno,
    )
    .unwrap();
    assert_eq!(key_block.global_id(), c.global_id, "{}: the fixture chain", c.name);
    assert_eq!(info.prev_key_block_seqno(), c.ids[KEY].0);
    context.verify_final(carrier(&real.proof)).unwrap();
    let approval =
        rtos_api::pq_finality::PqApproval::from_notarization_fields(carrier(&real.proof).clone())
            .unwrap();
    let error = context.verify_approval(&approval).unwrap_err().to_string();
    println!("TAMPER {} role final-as-approval [context] refused: {error}", c.name);
    assert!(error.contains("masterchain requires final votes"), "{error}");
    refused(
        c,
        "role non-member signer",
        &Input::with_carrier(c, |cert| cert.signatures[0].validator_id = UInt256::from([0x5a; 32])),
        "unknown validator_id",
        "unknown validator_id",
    );
    refused(
        c,
        "role signer algorithm",
        &Input::with_carrier(c, |cert| {
            cert.signatures[0].algorithm_id =
                if cert.signatures[0].algorithm_id == 1 { 2 } else { 1 }
        }),
        "[unsupported_algorithm]",
        "[unsupported_algorithm]",
    );

    // Signature: one flipped byte, in the first and in the last signer (every
    // signer is verified, including weight past the quorum), and a truncation.
    refused(
        c,
        "signature first signer byte",
        &Input::with_carrier(c, |cert| cert.signatures[0].signature[17] ^= 1),
        "invalid PQ Simplex signature",
        "invalid PQ Simplex signature",
    );
    refused(
        c,
        "signature last signer byte",
        &Input::with_carrier(c, |cert| cert.signatures[signers - 1].signature[0] ^= 0x80),
        "invalid PQ Simplex signature",
        "invalid PQ Simplex signature",
    );
    refused(
        c,
        "signature truncated",
        &Input::with_carrier(c, |cert| {
            cert.signatures[0].signature.pop();
        }),
        "[signature_length]",
        "[signature_length]",
    );

    // Signer order: each signature stays bound to its signer, so rotating the
    // signatures across signers of one suite is refused by the signature
    // check. A signature moved to a signer of another suite has the wrong
    // length for that suite and is refused before verification.
    let algorithms: Vec<u16> =
        carrier(&real.proof).signatures.iter().map(|pair| pair.algorithm_id).collect();
    let largest = algorithms[signers_of_largest_suite(&algorithms)];
    let same_suite: Vec<usize> =
        (0..signers).filter(|index| algorithms[*index] == largest).collect();
    if same_suite.len() >= 2 {
        refused(
            c,
            "order signatures rotated across signers of one suite",
            &Input::with_carrier(c, |cert| {
                let first = cert.signatures[same_suite[0]].signature.clone();
                for pair in same_suite.windows(2) {
                    cert.signatures[pair[0]].signature = cert.signatures[pair[1]].signature.clone();
                }
                cert.signatures[same_suite[same_suite.len() - 1]].signature = first;
            }),
            "invalid PQ Simplex signature",
            "invalid PQ Simplex signature",
        );
    }
    if let Some(other) = (1..signers).find(|index| algorithms[*index] != algorithms[0]) {
        refused(
            c,
            "order signatures swapped across suites",
            &Input::with_carrier(c, |cert| {
                let first = cert.signatures[0].signature.clone();
                cert.signatures[0].signature = cert.signatures[other].signature.clone();
                cert.signatures[other].signature = first;
            }),
            "pq-bytes: oversize",
            "pq-bytes: oversize",
        );
        refused(
            c,
            "order signatures swapped across signers with their suites",
            &Input::with_carrier(c, |cert| {
                let first = (cert.signatures[0].algorithm_id, cert.signatures[0].signature.clone());
                cert.signatures[0].algorithm_id = cert.signatures[other].algorithm_id;
                cert.signatures[0].signature = cert.signatures[other].signature.clone();
                (cert.signatures[other].algorithm_id, cert.signatures[other].signature) = first;
            }),
            "[validator_algorithm_mismatch]",
            "[validator_algorithm_mismatch]",
        );
    }
    // Every corpus exercises at least one of the order rows above.
    assert!(
        same_suite.len() >= 2 || algorithms.iter().any(|a| *a != algorithms[0]),
        "{}: {algorithms:?}",
        c.name
    );

    // Weight: declared weight off by one either way, a duplicated signer, and
    // a count that disagrees with the entries.
    refused(
        c,
        "weight declared plus one",
        &Input::with_carrier(c, |cert| cert.sig_weight += 1),
        "signature weight mismatch",
        "signature weight mismatch",
    );
    refused(
        c,
        "weight declared minus one",
        &Input::with_carrier(c, |cert| cert.sig_weight -= 1),
        "signature weight mismatch",
        "signature weight mismatch",
    );
    refused(
        c,
        "weight duplicated signer",
        &Input::with_carrier(c, |cert| {
            cert.signatures[1] = cert.signatures[0].clone();
        }),
        "duplicate validator_id",
        "duplicate validator_id",
    );
    // A consistent carrier of one signer: count, declared weight and entries
    // agree, and every kept signature verifies, but the verified weight is
    // below the final quorum. The corpus committee has equal weights, so one
    // signer carries the declared weight divided by the signer count.
    let declared = carrier(&real.proof).sig_weight;
    let count = carrier(&real.proof).sig_count as u64;
    assert!(count >= 2 && declared % count == 0, "{}: equal-weight corpus expected", c.name);
    refused(
        c,
        "weight one consistent signer below quorum",
        &Input::with_carrier(c, |cert| {
            cert.signatures.truncate(1);
            cert.sig_count = 1;
            cert.sig_weight = declared / count;
        }),
        "PQ insufficient verified weight",
        "PQ insufficient verified weight",
    );
    refused(
        c,
        "weight count disagrees with entries",
        &Input::with_carrier(c, |cert| cert.sig_count += 1),
        "dictionary missing entry",
        "dictionary missing entry",
    );

    // Session and context: every coordinate the signatures commit to.
    refused(
        c,
        "session id",
        &Input::with_carrier(c, |cert| {
            let mut session = cert.session_id.as_slice().to_vec();
            session[0] ^= 1;
            cert.session_id = UInt256::from_slice(&session);
        }),
        "PQ carried session differs from governing expected session",
        "PQ carried session differs from governing expected session",
    );
    refused(
        c,
        "context slot",
        &Input::with_carrier(c, |cert| cert.slot += 1),
        "invalid PQ Simplex signature",
        "invalid PQ Simplex signature",
    );
    refused(
        c,
        "context subset hash",
        &Input::with_carrier(c, |cert| cert.validator_info.validator_list_hash_short ^= 1),
        "PQ validator subset hash mismatch",
        "PQ validator subset hash mismatch",
    );
    refused(
        c,
        "context catchain seqno",
        &Input::with_carrier(c, |cert| cert.validator_info.catchain_seqno += 1),
        "PQ validator subset hash mismatch",
        "PQ validator subset hash mismatch",
    );
    let next = c.proof(NEXT);
    refused(
        c,
        "context candidate of another block",
        &Input::with_carrier(c, |cert| {
            cert.candidate_data = carrier(&next.proof).candidate_data.clone()
        }),
        "PQ candidate block id mismatch",
        "PQ candidate block id mismatch",
    );

    // Anchor: the wrong governing key block, a forged checkpoint pin, and a
    // governing proof claimed for another key block.
    refused(
        c,
        "anchor governing key block from an earlier epoch",
        &Input { governing: c.proof(OLD_KEY), pin: c.id(OLD_KEY), ..Input::target(c) },
        "declares different previous key block seqno",
        "declares different previous key block seqno",
    );
    let mut forged_pin = c.id(KEY);
    forged_pin.file_hash = UInt256::from([0x11; 32]);
    let forged = Input { pin: forged_pin, ..Input::target(c) };
    let error = bounded_path(&forged).unwrap_err();
    println!("TAMPER {} anchor forged checkpoint pin [bounded] refused: {error}", c.name);
    assert!(
        error.contains("anchor: Checkpoint proof differs from the explicitly pinned"),
        "{error}"
    );
    let mut renamed = c.proof(KEY).proof.clone();
    renamed.proof_for.root_hash = UInt256::from([0x22; 32]);
    let renamed = BlockProofStuff::new(renamed, false).unwrap();
    refused(
        c,
        "anchor governing proof claimed for another key block",
        &Input { pin: renamed.id().clone(), governing: renamed, ..Input::target(c) },
        "merkle proof has invalid virtual hash",
        "anchor: Invalid data: merkle proof has invalid virtual hash",
    );

    // Block swap: another block's proof under this identity, its certificate
    // grafted onto this block, and its Merkle root under this certificate.
    refused(
        c,
        "block swap proof bytes of the next block",
        &Input { bytes: c.bytes(NEXT), ..Input::target(c) },
        "proof for another block",
        "Bounded proof identity/type mismatch",
    );
    let mut grafted = real.proof.clone();
    grafted.signatures = next.proof.signatures.clone();
    refused(
        c,
        "block swap certificate of the next block",
        &Input {
            bytes: raw_proof(&grafted, Some(raw_carrier(carrier(&grafted)))),
            ..Input::target(c)
        },
        "PQ candidate block id mismatch",
        "PQ candidate block id mismatch",
    );
    let mut rerooted = real.proof.clone();
    rerooted.root = next.proof.root.clone();
    refused(
        c,
        "block swap Merkle root of the next block",
        &Input {
            bytes: raw_proof(&rerooted, Some(raw_carrier(carrier(&rerooted)))),
            ..Input::target(c)
        },
        "merkle proof has invalid virtual hash",
        "merkle proof has invalid virtual hash",
    );

    // Certificate removed or downgraded.
    refused(
        c,
        "certificate removed",
        &Input { bytes: raw_proof(&real.proof, None), ..Input::target(c) },
        "doesn't have signatures to check",
        "doesn't have signatures to check",
    );
}

/// Not a tamper: the certificate does not commit to the order of its
/// entries, as in the reference implementation, so a permutation of whole
/// signer entries verifies. Its signatures and weight are unchanged.
#[test]
fn real_target_chain_entry_permutation_is_not_a_change_of_signers() {
    for c in CORPORA {
        let input = Input::with_carrier(c, |cert| cert.signatures.reverse());
        assert_ne!(input.bytes, c.bytes(TARGET));
        accepted(c, "order whole entries permuted", &input);
    }
}
