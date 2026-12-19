// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Quorum reject matrix over every certificate role and committee shape.
//!
//! Each row is one committee (equal, skewed and elector-scale weights) and
//! one role: the Notarize, Finalize and Skip wire certificates verified both
//! by the live session path (`Certificate::<Vote>::from_tl` over the session
//! description) and by `Certificate::<Vote>::from_authenticated_runtime`,
//! which must agree, and the Final and
//! Approval block signature carriers verified by the session's PQ context.
//! For every subset of signers the verdict must equal the at-least-two-thirds
//! predicate `3 * signed >= 2 * total`, computed here independently of the
//! code under test. Every malformed variant (duplicate or out-of-range
//! signer, one bad signature, a signature for another role, slot or block,
//! and a certificate carried into a rotated session or committee) must be
//! refused, as the reference certificate and carrier checks refuse it.
use crate::{
    authenticated_fixture::runtime_with_committee,
    certificate::Certificate,
    session_description::SessionDescription,
    simplex_state::Vote,
    utils::{create_data_to_sign, serialize_unsigned_vote},
};
use consensus_common::session_runtime::AuthenticatedSessionRuntime;
use rtos_api::{
    pq_finality::PqApproval,
    ton::consensus::{
        candidatehashdata::CandidateHashDataOrdinary,
        candidateid::CandidateId,
        simplex::{
            certificate::Certificate as TlCertificate,
            unsignedvote::{FinalizeVote, NotarizeVote, SkipVote},
            votesignature::VoteSignature,
            votesignatureset::VoteSignatureSet,
            Certificate as CertificateBoxed, UnsignedVote,
        },
        CandidateParent,
    },
    IntoBoxed,
};
use rtos_block::{
    write_boc, Block, BlockIdExt, BlockInfo, BlockSignaturesSimplex, BlockSignaturesSimplexPq,
    Ed25519KeyOption, PqBlockSignaturePair, Serializable, ShardIdent, UInt256, ValidatorDescr,
    ZeroizingBytes,
};
use rtos_pq_consensus::ConsensusKeyStore;
use std::sync::Arc;

const SLOT: u32 = 3;

struct Committee {
    stores: Vec<ConsensusKeyStore>,
    members: Vec<ValidatorDescr>,
}

/// A committee with one deterministic ML-DSA key per weight. `tag` keeps the
/// keys, validator ids and transport addresses of two committees apart.
fn make_committee(tag: u8, weights: &[u64]) -> Committee {
    let mut stores = Vec::new();
    let mut members = Vec::new();
    for (index, weight) in weights.iter().enumerate() {
        let mut seed = [tag; 32];
        seed[1] = index as u8;
        let store = ConsensusKeyStore::from_seed(&seed, 0).unwrap();
        let mut id = [tag; 32];
        id[1] = index as u8;
        let mut adnl = [tag ^ 0x80; 32];
        adnl[1] = index as u8;
        members.push(ValidatorDescr::with_pq_params(
            UInt256::from(id),
            store.consensus_key().clone(),
            *weight,
            UInt256::from(adnl),
        ));
        stores.push(store);
    }
    Committee { stores, members }
}

/// The predicate the reference applies, written out independently.
fn expect_quorum(signed: u64, total: u64) -> bool {
    total != 0 && u128::from(signed) * 3 >= u128::from(total) * 2
}

fn subsets(n: usize) -> impl Iterator<Item = Vec<usize>> {
    (0u32..(1 << n)).map(move |mask| (0..n).filter(|i| mask & (1 << i) != 0).collect())
}

fn weight_of(committee: &Committee, signers: &[usize]) -> u64 {
    signers.iter().map(|&i| committee.members[i].weight).sum()
}

fn total_of(committee: &Committee) -> u64 {
    committee.members.iter().map(|member| member.weight).sum()
}

/// One smallest-index subset that reaches quorum, and is no longer a quorum
/// without its lightest signer.
fn minimal_quorum(committee: &Committee) -> Vec<usize> {
    let total = total_of(committee);
    subsets(committee.members.len())
        .filter(|signers| expect_quorum(weight_of(committee, signers), total))
        .find(|signers| {
            let lightest = signers.iter().map(|&i| committee.members[i].weight).min().unwrap();
            !expect_quorum(weight_of(committee, signers) - lightest, total)
        })
        .unwrap()
}

// ---------------------------------------------------------------------------
// Wire certificates: Notarize, Finalize, Skip
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Role {
    Notarize,
    Finalize,
    Skip,
}
const ROLES: [Role; 3] = [Role::Notarize, Role::Finalize, Role::Skip];

fn unsigned(role: Role, slot: u32, hash: &UInt256) -> UnsignedVote {
    let id = CandidateId { slot: slot as i32, hash: hash.clone() }.into_boxed();
    match role {
        Role::Notarize => NotarizeVote { id }.into_boxed(),
        Role::Finalize => FinalizeVote { id }.into_boxed(),
        Role::Skip => SkipVote { slot: slot as i32 }.into_boxed(),
    }
}

fn sign(store: &ConsensusKeyStore, session: &UInt256, vote: &UnsignedVote) -> Vec<u8> {
    let bytes = create_data_to_sign(session, &serialize_unsigned_vote(vote));
    store.sign_consensus(&bytes).unwrap().bytes.to_vec()
}

/// Every member's signature over `vote` in `session`.
fn sign_all(committee: &Committee, session: &UInt256, vote: &UnsignedVote) -> Vec<Vec<u8>> {
    committee.stores.iter().map(|store| sign(store, session, vote)).collect()
}

fn certificate(vote: &UnsignedVote, signatures: &[(i32, Vec<u8>)]) -> CertificateBoxed {
    let votes: Vec<_> = signatures
        .iter()
        .map(|(who, signature)| {
            VoteSignature { who: *who, signature: signature.clone() }.into_boxed()
        })
        .collect();
    TlCertificate { vote: vote.clone(), signatures: VoteSignatureSet { votes }.into_boxed() }
        .into_boxed()
}

fn pick(signatures: &[Vec<u8>], signers: &[usize]) -> Vec<(i32, Vec<u8>)> {
    signers.iter().map(|&i| (i as i32, signatures[i].clone())).collect()
}

/// The live session's description of `runtime`, as an observer would hold it.
fn live_description(runtime: &AuthenticatedSessionRuntime) -> SessionDescription {
    let nodes = runtime
        .committee()
        .iter()
        .map(crate::SimplexSessionNode::from_descriptor)
        .collect::<rtos_block::Result<Vec<_>>>()
        .unwrap();
    let options = crate::SessionOptions {
        protocol: runtime.protocol(),
        proto_version: runtime.carrier_version(),
        wire_profile: runtime.wire_profile(),
        slots_per_leader_window: runtime.slots_per_leader_window(),
        ..Default::default()
    };
    SessionDescription::new_with_runtime(
        &options,
        runtime.session_id().clone(),
        1,
        &nodes,
        Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x71; 32]).unwrap(),
        runtime.shard(),
        std::time::SystemTime::now(),
        None,
        Some(runtime),
    )
    .unwrap()
    .bind_pq_session(runtime.catchain_seqno())
    .unwrap()
}

/// Both certificate entries must agree: the live path through the session
/// description (receiver, controller and startup recovery) and the source
/// history path through the authenticated runtime.
fn accepts(runtime: &AuthenticatedSessionRuntime, certificate: &CertificateBoxed) -> bool {
    let history =
        Certificate::<Vote>::from_authenticated_runtime(certificate, runtime, &|| Ok(())).is_ok();
    let description = live_description(runtime);
    let live =
        Certificate::<Vote>::from_tl(certificate, &description, runtime.session_id()).is_ok();
    assert_eq!(live, history, "live and history certificate verdicts differ");
    history
}

fn wire_matrix(name: &str, weights: &[u64]) -> usize {
    let committee = make_committee(0x31, weights);
    let rotated_members = make_committee(0x52, weights);
    let runtime = runtime_with_committee(committee.members.clone(), ShardIdent::masterchain(), 7);
    let next_session =
        runtime_with_committee(committee.members.clone(), ShardIdent::masterchain(), 8);
    let other_committee =
        runtime_with_committee(rotated_members.members.clone(), ShardIdent::masterchain(), 7);
    assert_ne!(runtime.session_id(), next_session.session_id());
    let session = runtime.session_id().clone();
    let total = total_of(&committee);
    let n = weights.len();
    let hash = UInt256::from([0x42; 32]);
    let minimal = minimal_quorum(&committee);
    let mut rows = 0;

    for role in ROLES {
        let vote = unsigned(role, SLOT, &hash);
        let signatures = sign_all(&committee, &session, &vote);
        let context = |case: &str| format!("{name} {role:?}: {case}");

        // Every subset, in index order and reversed: the verdict is the predicate.
        for signers in subsets(n) {
            let expected = expect_quorum(weight_of(&committee, &signers), total);
            let mut reversed = signers.clone();
            reversed.reverse();
            for order in [&signers, &reversed] {
                let cert = certificate(&vote, &pick(&signatures, order));
                assert_eq!(
                    accepts(&runtime, &cert),
                    expected,
                    "{}",
                    context(&format!("{order:?}"))
                );
                rows += 1;
            }
        }
        let accepted = pick(&signatures, &minimal);
        assert!(accepts(&runtime, &certificate(&vote, &accepted)), "{}", context("minimal"));

        // A repeated signer counts once at most: the certificate is refused.
        let mut duplicate = accepted.clone();
        duplicate.push(accepted[0].clone());
        assert!(!accepts(&runtime, &certificate(&vote, &duplicate)), "{}", context("duplicate"));

        // Out-of-range and negative indexes, and more entries than members.
        let everyone = pick(&signatures, &(0..n).collect::<Vec<_>>());
        for who in [n as i32, i32::MAX, -1] {
            let mut bad = everyone.clone();
            bad.push((who, signatures[0].clone()));
            assert!(
                !accepts(&runtime, &certificate(&vote, &bad)),
                "{}",
                context(&format!("index {who}"))
            );
        }

        // One bad signature refuses the whole certificate, however much
        // valid weight remains beside it.
        for position in 0..n {
            let mut corrupted = everyone.clone();
            corrupted[position].1[0] ^= 1;
            assert!(
                !accepts(&runtime, &certificate(&vote, &corrupted)),
                "{}",
                context(&format!("corrupted signer {position}"))
            );
            let mut empty = everyone.clone();
            empty[position].1.clear();
            assert!(
                !accepts(&runtime, &certificate(&vote, &empty)),
                "{}",
                context(&format!("empty signature {position}"))
            );
        }

        // Signatures over another role, slot or block carry no weight here.
        for other in ROLES.into_iter().filter(|other| *other != role) {
            let foreign = sign_all(&committee, &session, &unsigned(other, SLOT, &hash));
            let cert = certificate(&vote, &pick(&foreign, &(0..n).collect::<Vec<_>>()));
            assert!(!accepts(&runtime, &cert), "{}", context(&format!("signed as {other:?}")));
        }
        let other_slot = sign_all(&committee, &session, &unsigned(role, SLOT + 1, &hash));
        let cert = certificate(&vote, &pick(&other_slot, &(0..n).collect::<Vec<_>>()));
        assert!(!accepts(&runtime, &cert), "{}", context("signed for another slot"));
        if role != Role::Skip {
            let other_block =
                sign_all(&committee, &session, &unsigned(role, SLOT, &UInt256::from([0x43; 32])));
            let cert = certificate(&vote, &pick(&other_block, &(0..n).collect::<Vec<_>>()));
            assert!(!accepts(&runtime, &cert), "{}", context("signed for another block"));
        }

        // Rotation: the same signatures do not count in the next session of
        // the same committee, nor for another committee of equal weights.
        let full = certificate(&vote, &everyone);
        assert!(accepts(&runtime, &full), "{}", context("full set"));
        assert!(!accepts(&next_session, &full), "{}", context("next session"));
        assert!(!accepts(&other_committee, &full), "{}", context("other committee"));
        let next_signatures = sign_all(&committee, next_session.session_id(), &vote);
        let next = certificate(&vote, &pick(&next_signatures, &(0..n).collect::<Vec<_>>()));
        assert!(accepts(&next_session, &next), "{}", context("own next session"));
        assert!(!accepts(&runtime, &next), "{}", context("next session's certificate"));
    }
    rows
}

// ---------------------------------------------------------------------------
// Block signature carriers: Final and Approval
// ---------------------------------------------------------------------------

/// A block of `runtime`'s shard and the candidate hash data naming it.
fn candidate(runtime: &AuthenticatedSessionRuntime) -> (BlockIdExt, Vec<u8>, UInt256) {
    let mut block = Block::default();
    block.set_global_id(runtime.pin().global_id);
    let mut info = BlockInfo::default();
    info.set_seq_no(1).unwrap();
    info.set_shard(runtime.shard().clone());
    block.write_info(&info).unwrap();
    let cell = block.serialize().unwrap();
    let data = write_boc(&cell).unwrap();
    let block_id = BlockIdExt::with_params(
        runtime.shard().clone(),
        1,
        cell.repr_hash().clone(),
        UInt256::calc_file_hash(&data),
    );
    let candidate = CandidateHashDataOrdinary {
        block: block_id.clone(),
        collated_file_hash: UInt256::default(),
        parent: CandidateParent::Consensus_CandidateWithoutParents,
    }
    .into_boxed();
    let bytes = rtos_api::serialize_boxed(&candidate).unwrap();
    let hash = UInt256::calc_file_hash(&bytes);
    (block_id, bytes, hash)
}

fn carrier(
    runtime: &AuthenticatedSessionRuntime,
    committee: &Committee,
    candidate_bytes: &[u8],
    signatures: &[Vec<u8>],
    signers: &[usize],
) -> BlockSignaturesSimplexPq {
    let pairs: Vec<_> = signers
        .iter()
        .map(|&i| PqBlockSignaturePair {
            validator_id: committee.members[i].validator_id().unwrap(),
            algorithm_id: 1,
            signature: signatures[i].clone(),
        })
        .collect();
    BlockSignaturesSimplexPq {
        validator_info: runtime.pq_context().unwrap().validator_info(),
        sig_count: pairs.len() as u32,
        sig_weight: weight_of(committee, signers),
        signatures: pairs,
        session_id: runtime.session_id().clone(),
        slot: SLOT,
        candidate_data: BlockSignaturesSimplex::bytes_to_cell_tree(candidate_bytes).unwrap(),
    }
}

/// Final on `runtime`'s shard, or Approval when `is_final` is false.
fn carrier_accepts(
    runtime: &AuthenticatedSessionRuntime,
    block_id: &BlockIdExt,
    carrier: BlockSignaturesSimplexPq,
    is_final: bool,
) -> bool {
    let Ok(verifier) = runtime.pq_context().unwrap().for_block(block_id.clone()) else {
        return false;
    };
    if is_final {
        verifier.verify_final(&carrier).is_ok()
    } else {
        match PqApproval::from_notarization_fields(carrier) {
            Ok(approval) => verifier.verify_approval(&approval).is_ok(),
            Err(_) => false,
        }
    }
}

fn carrier_matrix(name: &str, weights: &[u64], is_final: bool) -> usize {
    let shard = if is_final { ShardIdent::masterchain() } else { ShardIdent::full(0) };
    let committee = make_committee(0x33, weights);
    let rotated_members = make_committee(0x54, weights);
    let runtime: Arc<_> = runtime_with_committee(committee.members.clone(), shard.clone(), 7);
    let next_session = runtime_with_committee(committee.members.clone(), shard.clone(), 8);
    let other_committee = runtime_with_committee(rotated_members.members.clone(), shard, 7);
    let (block_id, bytes, hash) = candidate(&runtime);
    let role = if is_final { Role::Finalize } else { Role::Notarize };
    let vote = unsigned(role, SLOT, &hash);
    let signatures = sign_all(&committee, runtime.session_id(), &vote);
    let total = total_of(&committee);
    let n = weights.len();
    let everyone: Vec<_> = (0..n).collect();
    let context = |case: &str| format!("{name} carrier final={is_final}: {case}");
    let mut rows = 0;

    for signers in subsets(n).filter(|signers| !signers.is_empty()) {
        let expected = expect_quorum(weight_of(&committee, &signers), total);
        let built = carrier(&runtime, &committee, &bytes, &signatures, &signers);
        assert_eq!(
            carrier_accepts(&runtime, &block_id, built, is_final),
            expected,
            "{}",
            context(&format!("{signers:?}"))
        );
        rows += 1;
    }

    // A carrier whose declared count or weight disagrees with its signers.
    let mut wrong_weight = carrier(&runtime, &committee, &bytes, &signatures, &everyone);
    wrong_weight.sig_weight += 1;
    assert!(!carrier_accepts(&runtime, &block_id, wrong_weight, is_final), "{}", context("weight"));
    let mut wrong_count = carrier(&runtime, &committee, &bytes, &signatures, &everyone);
    wrong_count.sig_count += 1;
    assert!(!carrier_accepts(&runtime, &block_id, wrong_count, is_final), "{}", context("count"));

    // A repeated signer, an unknown signer and one bad signature.
    let mut duplicate = carrier(&runtime, &committee, &bytes, &signatures, &everyone);
    duplicate.signatures.push(duplicate.signatures[0].clone());
    duplicate.sig_count += 1;
    duplicate.sig_weight += committee.members[0].weight;
    assert!(!carrier_accepts(&runtime, &block_id, duplicate, is_final), "{}", context("duplicate"));
    let mut unknown = carrier(&runtime, &committee, &bytes, &signatures, &everyone);
    unknown.signatures[0].validator_id = UInt256::from([0xEE; 32]);
    assert!(!carrier_accepts(&runtime, &block_id, unknown, is_final), "{}", context("unknown"));
    for position in 0..n {
        let mut corrupted = carrier(&runtime, &committee, &bytes, &signatures, &everyone);
        corrupted.signatures[position].signature[0] ^= 1;
        assert!(
            !carrier_accepts(&runtime, &block_id, corrupted, is_final),
            "{}",
            context(&format!("corrupted signer {position}"))
        );
    }

    // Final and Approval votes are not interchangeable.
    let other_role = if is_final { Role::Notarize } else { Role::Finalize };
    let foreign = sign_all(&committee, runtime.session_id(), &unsigned(other_role, SLOT, &hash));
    let built = carrier(&runtime, &committee, &bytes, &foreign, &everyone);
    assert!(!carrier_accepts(&runtime, &block_id, built, is_final), "{}", context("other role"));
    if is_final {
        // Masterchain accepts only Final votes, even from the whole committee.
        let notarized = carrier(&runtime, &committee, &bytes, &foreign, &everyone);
        assert!(
            !carrier_accepts(&runtime, &block_id, notarized, false),
            "{}",
            context("masterchain approval")
        );
    }

    // Rotation: a carrier binds its session, catchain seqno and committee.
    let full = carrier(&runtime, &committee, &bytes, &signatures, &everyone);
    assert!(carrier_accepts(&runtime, &block_id, full.clone(), is_final), "{}", context("full"));
    assert!(
        !carrier_accepts(&next_session, &block_id, full.clone(), is_final),
        "{}",
        context("next session")
    );
    assert!(
        !carrier_accepts(&other_committee, &block_id, full, is_final),
        "{}",
        context("other committee")
    );
    rows
}

// ---------------------------------------------------------------------------
// Committee shapes
// ---------------------------------------------------------------------------

const ELECTOR_SCALE: u64 = 1 << 60;

fn shapes() -> Vec<(&'static str, Vec<u64>)> {
    vec![
        ("single", vec![1]),
        ("pair", vec![1, 1]),
        ("three equal", vec![1, 1, 1]),
        ("four equal", vec![1, 1, 1, 1]),
        ("seven equal", vec![1; 7]),
        // Total 6, threshold 4: the heavy member and any one other suffice,
        // the three light members together do not.
        ("one heavy", vec![1, 1, 1, 3]),
        // Total 9, threshold 6: the dominant member alone is one short.
        ("dominant", vec![5, 1, 1, 1, 1]),
        // A member above one third (7 of 20) blocks quorum by abstaining.
        ("blocking third", vec![7, 4, 3, 3, 3]),
        // Elector-scale weights whose total is not a multiple of three.
        ("elector scale", vec![ELECTOR_SCALE, ELECTOR_SCALE - 1, (ELECTOR_SCALE >> 1) + 3, 12_345]),
    ]
}

#[test]
fn wire_certificate_quorum_matrix_for_every_role_and_committee() {
    let mut rows = 0;
    for (name, weights) in shapes() {
        rows += wire_matrix(name, &weights);
    }
    // Two orders of every subset, for three roles, over all shapes.
    let expected: usize =
        shapes().iter().map(|(_, weights)| 2 * 3 * (1usize << weights.len())).sum();
    assert_eq!(rows, expected);
}

#[test]
fn final_carrier_quorum_matrix_for_every_committee() {
    let mut rows = 0;
    for (name, weights) in shapes() {
        rows += carrier_matrix(name, &weights, true);
    }
    let expected: usize = shapes().iter().map(|(_, weights)| (1usize << weights.len()) - 1).sum();
    assert_eq!(rows, expected);
}

#[test]
fn approval_carrier_quorum_matrix_for_every_committee() {
    let mut rows = 0;
    for (name, weights) in shapes() {
        rows += carrier_matrix(name, &weights, false);
    }
    let expected: usize = shapes().iter().map(|(_, weights)| (1usize << weights.len()) - 1).sum();
    assert_eq!(rows, expected);
}

#[test]
fn quorum_shapes_have_the_documented_boundaries() {
    // Pin the boundary claims the shapes above rely on, so a changed shape
    // cannot silently stop exercising them.
    let check = |weights: &[u64], signers: &[usize], quorum: bool| {
        let committee = make_committee(0x35, weights);
        assert_eq!(
            expect_quorum(weight_of(&committee, signers), total_of(&committee)),
            quorum,
            "{weights:?} {signers:?}"
        );
    };
    check(&[1, 1, 1], &[0, 1], true);
    check(&[1, 1, 1, 1], &[0, 1], false);
    check(&[1, 1, 1, 1], &[0, 1, 2], true);
    check(&[1, 1, 1, 3], &[3, 0], true);
    check(&[1, 1, 1, 3], &[0, 1, 2], false);
    check(&[5, 1, 1, 1, 1], &[0], false);
    check(&[5, 1, 1, 1, 1], &[0, 1], true);
    check(&[7, 4, 3, 3, 3], &[1, 2, 3, 4], false);
    assert!(rtos_block::has_quorum(14, 21) && !rtos_block::has_quorum(13, 21));
}
