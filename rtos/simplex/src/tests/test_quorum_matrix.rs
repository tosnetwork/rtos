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

// ---------------------------------------------------------------------------
// Native differential: the reference verifier's verdict on the same bytes
// ---------------------------------------------------------------------------
//
// `data/certificate-quorum-native.json` holds wire certificates built from
// the matrix above and the verdict `Certificate<Vote>::from_tl` of the pinned
// reference gives each (ci/conformance/simplex_certificate_reference.py).
// Signing is hedged, so the fixture keeps the signature bytes; each case
// names its committee, vote and signature entries, and the SHA-256 of the
// certificate bytes the reference judged. The replay rebuilds exactly those
// bytes, checks the digest, and requires the Rust verdict to equal the
// reference verdict.

use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const NATIVE_FIXTURE: &str = include_str!("data/certificate-quorum-native.json");

/// Shapes whose foreign-slot, foreign-block and next-session signatures are
/// also judged by the reference; the other shapes reuse the shared pool only.
const NATIVE_FOREIGN_SHAPES: [&str; 3] = ["four equal", "blocking third", "elector scale"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct NativeMember {
    algorithm_id: u16,
    public_key: String,
    key_id: String,
    weight: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct NativeCommittee {
    tag: u8,
    weights: Vec<u64>,
    catchain_seqno: u32,
    session: String,
    members: Vec<NativeMember>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct NativeEntry {
    who: i32,
    signature: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mutation: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct NativeCase {
    name: String,
    committee: String,
    role: String,
    slot: u32,
    hash: u8,
    signatures: Vec<NativeEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    certificate_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    native: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
struct NativeFixture {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference_commit: Option<String>,
    committees: BTreeMap<String, NativeCommittee>,
    signatures: Vec<String>,
    cases: Vec<NativeCase>,
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Notarize => "notarize",
        Role::Finalize => "finalize",
        Role::Skip => "skip",
    }
}

fn role_from_name(name: &str) -> Role {
    match name {
        "notarize" => Role::Notarize,
        "finalize" => Role::Finalize,
        "skip" => Role::Skip,
        other => panic!("unknown role {other}"),
    }
}

fn native_committee(tag: u8, weights: &[u64], catchain_seqno: u32) -> NativeCommittee {
    let committee = make_committee(tag, weights);
    let runtime = runtime_with_committee(
        committee.members.clone(),
        ShardIdent::masterchain(),
        catchain_seqno,
    );
    let members = committee
        .stores
        .iter()
        .zip(weights)
        .map(|(store, weight)| {
            let key = store.consensus_key();
            NativeMember {
                algorithm_id: key.algorithm_id,
                public_key: hex::encode(&key.public_key),
                key_id: hex::encode(key.key_id.as_slice()),
                weight: *weight,
            }
        })
        .collect();
    NativeCommittee {
        tag,
        weights: weights.to_vec(),
        catchain_seqno,
        session: hex::encode(runtime.session_id().as_slice()),
        members,
    }
}

/// Collects signatures into the shared pool and cases into the fixture.
struct NativeBuilder {
    fixture: NativeFixture,
}

impl NativeBuilder {
    fn pool(&mut self, signatures: &[Vec<u8>]) -> Vec<usize> {
        signatures
            .iter()
            .map(|signature| {
                self.fixture
                    .signatures
                    .push(base64::engine::general_purpose::STANDARD.encode(signature));
                self.fixture.signatures.len() - 1
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn case(
        &mut self,
        name: String,
        committee: &str,
        role: Role,
        slot: u32,
        hash: u8,
        signatures: Vec<NativeEntry>,
    ) {
        self.fixture.cases.push(NativeCase {
            name: name.replace(' ', "-"),
            committee: committee.to_owned(),
            role: role_name(role).to_owned(),
            slot,
            hash,
            signatures,
            certificate_sha256: None,
            native: None,
        });
    }
}

fn entries(pool: &[usize], signers: &[usize]) -> Vec<NativeEntry> {
    signers
        .iter()
        .map(|&i| NativeEntry { who: i as i32, signature: pool[i], mutation: None })
        .collect()
}

/// The cases the reference judges: every subset in both orders, and every
/// malformed and rotated variant of the wire matrix.
fn native_cases() -> NativeFixture {
    let mut builder = NativeBuilder {
        fixture: NativeFixture {
            reference_commit: None,
            committees: BTreeMap::new(),
            signatures: Vec::new(),
            cases: Vec::new(),
        },
    };
    for (name, weights) in shapes() {
        let base = name.to_owned();
        let next = format!("{name}/next session");
        let other = format!("{name}/other committee");
        builder.fixture.committees.insert(base.clone(), native_committee(0x31, &weights, 7));
        builder.fixture.committees.insert(next.clone(), native_committee(0x31, &weights, 8));
        builder.fixture.committees.insert(other.clone(), native_committee(0x52, &weights, 7));
        let committee = make_committee(0x31, &weights);
        let session =
            UInt256::from_slice(&hex::decode(&builder.fixture.committees[&base].session).unwrap());
        let next_session =
            UInt256::from_slice(&hex::decode(&builder.fixture.committees[&next].session).unwrap());
        let n = weights.len();
        let everyone: Vec<usize> = (0..n).collect();
        let minimal = minimal_quorum(&committee);
        let hash = UInt256::from([0x42; 32]);

        let mut own = BTreeMap::new();
        for role in ROLES {
            let signatures = sign_all(&committee, &session, &unsigned(role, SLOT, &hash));
            own.insert(role_name(role), builder.pool(&signatures));
        }
        for role in ROLES {
            let pool = own[role_name(role)].clone();
            let label = |case: &str| format!("{name}/{}/{case}", role_name(role));
            for signers in subsets(n) {
                let mut reversed = signers.clone();
                reversed.reverse();
                for (order, tag) in [(&signers, "asc"), (&reversed, "desc")] {
                    let set: Vec<String> = order.iter().map(|i| i.to_string()).collect();
                    builder.case(
                        label(&format!("subset-{tag}-[{}]", set.join(","))),
                        &base,
                        role,
                        SLOT,
                        0x42,
                        entries(&pool, order),
                    );
                }
            }
            let mut duplicate = entries(&pool, &minimal);
            duplicate.push(duplicate[0].clone());
            builder.case(label("duplicate"), &base, role, SLOT, 0x42, duplicate);
            for who in [n as i32, i32::MAX, -1] {
                let mut bad = entries(&pool, &everyone);
                bad.push(NativeEntry { who, signature: pool[0], mutation: None });
                builder.case(label(&format!("index-{who}")), &base, role, SLOT, 0x42, bad);
            }
            for position in 0..n {
                for mutation in ["flip0", "empty"] {
                    let mut bad = entries(&pool, &everyone);
                    bad[position].mutation = Some(mutation.to_owned());
                    builder.case(
                        label(&format!("{mutation}-{position}")),
                        &base,
                        role,
                        SLOT,
                        0x42,
                        bad,
                    );
                }
            }
            for foreign in ROLES.into_iter().filter(|other| *other != role) {
                let signed = entries(&own[role_name(foreign)], &everyone);
                builder.case(
                    label(&format!("signed-as-{}", role_name(foreign))),
                    &base,
                    role,
                    SLOT,
                    0x42,
                    signed,
                );
            }
            builder.case(
                label("full/next-session"),
                &next,
                role,
                SLOT,
                0x42,
                entries(&pool, &everyone),
            );
            builder.case(
                label("full/other-committee"),
                &other,
                role,
                SLOT,
                0x42,
                entries(&pool, &everyone),
            );

            if NATIVE_FOREIGN_SHAPES.contains(&name) {
                let other_slot = sign_all(&committee, &session, &unsigned(role, SLOT + 1, &hash));
                let other_slot = builder.pool(&other_slot);
                builder.case(
                    label("signed-for-another-slot"),
                    &base,
                    role,
                    SLOT,
                    0x42,
                    entries(&other_slot, &everyone),
                );
                if role != Role::Skip {
                    let other_block = sign_all(
                        &committee,
                        &session,
                        &unsigned(role, SLOT, &UInt256::from([0x43; 32])),
                    );
                    let other_block = builder.pool(&other_block);
                    builder.case(
                        label("signed-for-another-block"),
                        &base,
                        role,
                        SLOT,
                        0x42,
                        entries(&other_block, &everyone),
                    );
                }
                let next_signatures =
                    sign_all(&committee, &next_session, &unsigned(role, SLOT, &hash));
                let next_signatures = builder.pool(&next_signatures);
                builder.case(
                    label("own-next-session"),
                    &next,
                    role,
                    SLOT,
                    0x42,
                    entries(&next_signatures, &everyone),
                );
                builder.case(
                    label("next-session-certificate"),
                    &base,
                    role,
                    SLOT,
                    0x42,
                    entries(&next_signatures, &everyone),
                );
            }
        }
    }
    builder.fixture
}

/// The wire certificate a case names, exactly as the reference received it.
fn materialize(fixture: &NativeFixture, case: &NativeCase) -> CertificateBoxed {
    let vote = unsigned(role_from_name(&case.role), case.slot, &UInt256::from([case.hash; 32]));
    let signatures: Vec<(i32, Vec<u8>)> = case
        .signatures
        .iter()
        .map(|entry| {
            let mut signature = base64::engine::general_purpose::STANDARD
                .decode(&fixture.signatures[entry.signature])
                .unwrap();
            match entry.mutation.as_deref() {
                None => {}
                Some("flip0") => signature[0] ^= 1,
                Some("empty") => signature.clear(),
                Some(other) => panic!("unknown mutation {other}"),
            }
            (entry.who, signature)
        })
        .collect();
    certificate(&vote, &signatures)
}

/// Writes the cases and the reference probe input when
/// `RTOS_NATIVE_CERTIFICATE_CASES` names a new directory. Run by
/// ci/conformance/simplex_certificate_reference.py.
#[test]
#[ignore]
fn generate_native_certificate_cases() {
    let Some(dir) = std::env::var_os("RTOS_NATIVE_CERTIFICATE_CASES") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir(&dir).unwrap();
    let fixture = native_cases();
    let mut input = String::new();
    for case in &fixture.cases {
        let committee = &fixture.committees[&case.committee];
        let bytes = rtos_api::serialize_boxed(&materialize(&fixture, case)).unwrap();
        input.push_str(&format!("case {}\nsession {}\n", case.name, committee.session));
        for member in &committee.members {
            input.push_str(&format!(
                "member {} {} {} {}\n",
                member.algorithm_id, member.public_key, member.key_id, member.weight
            ));
        }
        input.push_str(&format!("cert {}\nend\n", hex::encode(bytes)));
    }
    std::fs::write(dir.join("probe-input.txt"), input).unwrap();
    std::fs::write(dir.join("cases.json"), serde_json::to_string_pretty(&fixture).unwrap())
        .unwrap();
}

#[test]
fn wire_certificate_verdicts_match_the_reference_verifier() {
    let fixture: NativeFixture = serde_json::from_str(NATIVE_FIXTURE).unwrap();
    assert_eq!(
        fixture.reference_commit.as_deref(),
        Some(include_str!("../../../../ci/conformance/VECTOR_REFERENCE").trim())
    );
    // Every committee is the one the matrix builds: same keys, same session.
    let mut runtimes = BTreeMap::new();
    for (name, committee) in &fixture.committees {
        let rebuilt = native_committee(committee.tag, &committee.weights, committee.catchain_seqno);
        assert_eq!(&rebuilt, committee, "committee {name}");
        let members = make_committee(committee.tag, &committee.weights).members;
        runtimes.insert(
            name.clone(),
            runtime_with_committee(members, ShardIdent::masterchain(), committee.catchain_seqno),
        );
    }
    let (mut accepted, mut refused) = (0usize, 0usize);
    for case in &fixture.cases {
        let certificate = materialize(&fixture, case);
        let bytes = rtos_api::serialize_boxed(&certificate).unwrap();
        assert_eq!(
            Some(hex::encode(rtos_block::sha256_digest(&bytes))),
            case.certificate_sha256,
            "{}: bytes differ from those the reference judged",
            case.name
        );
        let native = match case.native.as_deref() {
            Some("accept") => true,
            Some(verdict) if verdict.starts_with("refuse") => false,
            other => panic!("{}: no reference verdict ({other:?})", case.name),
        };
        assert_eq!(
            accepts(&runtimes[&case.committee], &certificate),
            native,
            "{}: Rust verdict differs from the reference ({:?})",
            case.name,
            case.native
        );
        if native {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    // The fixture covers the whole case list the matrix defines, in order.
    let names: Vec<String> = fixture.cases.iter().map(|case| case.name.clone()).collect();
    let expected: Vec<String> = native_cases().cases.into_iter().map(|case| case.name).collect();
    assert_eq!(names, expected, "fixture case list differs from the matrix");
    assert!(accepted > 0 && refused > 0, "accepted {accepted} refused {refused}");
}
