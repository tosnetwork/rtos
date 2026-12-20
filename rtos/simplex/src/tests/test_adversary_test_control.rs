// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The adversary's crafted certificates carry exactly their declared defect:
//! the control verifies under the session's own certificate check and every
//! forgery is refused by it. The control-file protocol is strict.
use super::*;
use crate::{certificate::Certificate, simplex_state::Vote, SessionOptions, SimplexSessionNode};
use rtos_block::{Ed25519KeyOption, PqConsensusKey, ShardIdent, ValidatorDescr, ZeroizingBytes};
use std::cell::RefCell;

const WEIGHTS: [u64; 4] = [20, 30, 25, 15];
// The live fixture mixes suites; a unit session admits the default suite.
const SUITES: [u16; 4] = [1, 1, 1, 1];
const OWN: usize = 3;

fn member_seed(member: usize) -> [u8; 32] {
    *UInt256::calc_file_hash(format!("adversary-test-seed-{member}").as_bytes()).as_array()
}

fn member_descriptor(member: usize, suite: u16) -> (ValidatorDescr, crate::PrivateKey) {
    let transport =
        Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x60 + member as u8; 32]).unwrap();
    let store = ConsensusKeyStore::from_seed_for_suite(suite, &member_seed(member), 0).unwrap();
    let key: PqConsensusKey = store.consensus_key().clone();
    let weight = WEIGHTS.get(member).copied().unwrap_or(10);
    let descriptor = ValidatorDescr::with_pq_params(
        UInt256::from([member as u8 + 1; 32]),
        key,
        weight,
        UInt256::from(*transport.id().data()),
    );
    (descriptor, transport)
}

/// The committee seen by a member of an earlier set that is now only in the
/// total set: an authenticated private-overlay observer.
fn observer_description() -> SessionDescription {
    let members: Vec<ValidatorDescr> = (0..4).map(|m| member_descriptor(m, 1).0).collect();
    let (retired, transport) = member_descriptor(RETIRED, 1);
    let mut total = members.clone();
    total.push(retired);
    let (runtime, key, options) = crate::authenticated_fixture::runtime_with_total_set(
        members,
        total,
        transport,
        ShardIdent::masterchain(),
        0,
        true,
    );
    let nodes = runtime
        .committee()
        .iter()
        .map(SimplexSessionNode::from_descriptor)
        .collect::<Result<Vec<_>>>()
        .unwrap();
    SessionDescription::new_with_runtime(
        &options,
        runtime.session_id().clone(),
        1,
        &nodes,
        key,
        runtime.shard(),
        SystemTime::now(),
        None,
        Some(&runtime),
    )
    .unwrap()
    .bind_pq_session(runtime.catchain_seqno())
    .unwrap()
}

fn description(local: usize, suites: [u16; 4]) -> SessionDescription {
    let mut nodes = Vec::new();
    let mut keys = Vec::new();
    for (member, suite) in suites.into_iter().enumerate() {
        let (descriptor, transport) = member_descriptor(member, suite);
        nodes.push(SimplexSessionNode::from_descriptor(&descriptor).unwrap());
        keys.push(transport);
    }
    let options = SessionOptions { slots_per_leader_window: 4, ..Default::default() };
    SessionDescription::new(
        &options,
        UInt256::from([0x5a; 32]),
        42,
        &nodes,
        keys[local].clone(),
        &ShardIdent::masterchain(),
        SystemTime::now(),
        None,
    )
    .unwrap()
    .bind_pq_session(7)
    .unwrap()
}

fn committee(description: &SessionDescription) -> Committee {
    // Seeds deliberately out of session order: matching is by derived key.
    let seeds = [member_seed(2), member_seed(0), member_seed(3), member_seed(1)];
    Committee::new(description, &seeds, Some(member_seed(9))).unwrap()
}

const FORGERIES: [Forgery; 8] = [
    Forgery::BelowQuorum,
    Forgery::DuplicateSigner,
    Forgery::ImpersonatedSigner,
    Forgery::SwappedSigners,
    Forgery::OutsiderSigner,
    Forgery::OtherSessionQuorum,
    Forgery::OtherSessionCompletes,
    Forgery::OtherSlotQuorum,
];
const KINDS: [VoteKind; 3] = [VoteKind::Notarize, VoteKind::Finalize, VoteKind::Skip];

#[test]
fn control_verifies_and_every_forgery_is_refused_by_the_session_check() {
    let description = description(OWN, SUITES);
    let committee = committee(&description);
    let session = description.get_session_id().clone();
    assert_eq!(committee.quorum, 60);
    assert_eq!(committee.seed_positions, vec![1, 3, 0, 2]);
    for kind in KINDS {
        let control = committee.craft(Forgery::ValidQuorum, kind, 9, 1).unwrap();
        assert!(control.expected_valid);
        assert!(control.valid_distinct_weight >= 60);
        // Members 1, 2 and 0: the adversary's own weight is not needed.
        assert_eq!(control.claimed_weight, 75);
        let verified = Certificate::<Vote>::from_tl(&control.certificate, &description, &session);
        assert!(verified.is_ok(), "{kind:?} control refused: {verified:?}");
        for forgery in FORGERIES {
            let forged = committee.craft(forgery, kind, 9, 2).unwrap();
            assert!(!forged.expected_valid);
            // Without its defect no forgery reaches the quorum with distinct
            // valid signatures of the stated vote.
            if forgery != Forgery::OtherSessionQuorum && forgery != Forgery::OtherSlotQuorum {
                assert!(forged.valid_distinct_weight < 60, "{forgery:?} {kind:?}");
            }
            assert!(
                Certificate::<Vote>::from_tl(&forged.certificate, &description, &session).is_err(),
                "{forgery:?} {kind:?} was verified"
            );
            assert_eq!(forged.slot, 9);
            assert_eq!(forged.candidate_hash.is_some(), kind != VoteKind::Skip);
        }
    }
}

#[test]
fn forgeries_claim_the_weight_that_a_faulty_check_would_accept() {
    let description = description(OWN, SUITES);
    let committee = committee(&description);
    let below = committee.craft(Forgery::BelowQuorum, VoteKind::Finalize, 5, 1).unwrap();
    assert_eq!((below.claimed_weight, below.valid_distinct_weight), (55, 55));
    let duplicate = committee.craft(Forgery::DuplicateSigner, VoteKind::Finalize, 5, 1).unwrap();
    assert!(duplicate.claimed_weight >= 60);
    assert_eq!(duplicate.valid_distinct_weight, 55);
    let impersonated =
        committee.craft(Forgery::ImpersonatedSigner, VoteKind::Finalize, 5, 1).unwrap();
    assert_eq!((impersonated.claimed_weight, impersonated.valid_distinct_weight), (75, 45));
    let outsider = committee.craft(Forgery::OutsiderSigner, VoteKind::Finalize, 5, 1).unwrap();
    assert_eq!((outsider.claimed_weight, outsider.valid_distinct_weight), (75, 45));
    let completes =
        committee.craft(Forgery::OtherSessionCompletes, VoteKind::Finalize, 5, 1).unwrap();
    assert_eq!((completes.claimed_weight, completes.valid_distinct_weight), (70, 55));
    let swapped = committee.craft(Forgery::SwappedSigners, VoteKind::Skip, 5, 1).unwrap();
    assert_eq!((swapped.claimed_weight, swapped.valid_distinct_weight), (75, 20));
    // Distinct forged candidates per sequence, never a real one.
    let first = committee.craft(Forgery::BelowQuorum, VoteKind::Notarize, 5, 1).unwrap();
    let second = committee.craft(Forgery::BelowQuorum, VoteKind::Notarize, 5, 2).unwrap();
    assert_ne!(first.candidate_hash, second.candidate_hash);
}

#[test]
fn committee_requires_a_seed_for_every_index_and_a_member_seat() {
    let description = description(OWN, SUITES);
    let missing = [member_seed(0), member_seed(1), member_seed(2)];
    assert!(Committee::new(&description, &missing, None).is_err());
    assert!(Committee::new(&description, &[], None).is_err());
    // Without an outsider seed the outsider forgery cannot be made.
    let all = [member_seed(0), member_seed(1), member_seed(2), member_seed(3)];
    let without = Committee::new(&description, &all, None).unwrap();
    assert!(without.craft(Forgery::OutsiderSigner, VoteKind::Skip, 1, 1).is_err());
    // An "outsider" that is a member is refused.
    let inside = Committee::new(&description, &all, Some(member_seed(1))).unwrap();
    assert!(inside.craft(Forgery::OutsiderSigner, VoteKind::Skip, 1, 1).is_err());
}

#[test]
fn commands_are_strict_and_bounded() {
    let parse = |text: &str| serde_json::from_str::<Command>(text);
    let ok = r#"{"schema":1,"sequence":1,"session_id":"aa","signer_seeds":[],
        "outsider_seed":null,"action":{"forged_certificate":
        {"forgery":"below_quorum","vote":"finalize","slots_ahead":8}}}"#;
    parse(ok).unwrap().validate().unwrap();
    assert!(parse(&ok.replace("\"schema\":1,", "\"schema\":1,\"extra\":0,")).is_err());
    assert!(parse(&ok.replace("below_quorum", "unknown")).is_err());
    let zero = parse(&ok.replace("\"slots_ahead\":8", "\"slots_ahead\":0")).unwrap();
    assert!(zero.validate().is_err());
    let far = parse(&ok.replace("\"slots_ahead\":8", "\"slots_ahead\":1001")).unwrap();
    assert!(far.validate().is_err());
    let schema = parse(&ok.replace("\"schema\":1", "\"schema\":2")).unwrap();
    assert!(schema.validate().is_err());
    let slow = r#"{"schema":1,"sequence":1,"session_id":"aa","signer_seeds":[],
        "outsider_seed":null,"action":{"slow_verification":{"delay_ms":0,"duration_ms":10}}}"#;
    assert!(parse(slow).unwrap().validate().is_err());
    let late = r#"{"schema":1,"sequence":1,"session_id":"aa","signer_seeds":[],
        "outsider_seed":null,"action":{"late_invalid_candidate":{"delay_ms":60001}}}"#;
    assert!(parse(late).unwrap().validate().is_err());
    assert!(seed("00").is_err());
    assert!(seed("zz").is_err());
    assert_eq!(seed(&hex::encode([7u8; 32])).unwrap(), [7u8; 32]);
}

#[derive(Default)]
struct Recorder {
    messages: RefCell<Vec<Vec<u8>>>,
    broadcasts: RefCell<Vec<(u32, UInt256)>>,
    cached: RefCell<Vec<(u32, UInt256)>>,
    raw: RefCell<Vec<(u32, Vec<u8>)>>,
    fec: RefCell<Vec<(u32, Vec<u8>, FecFault)>>,
}

impl Outbox for Recorder {
    fn send_to_validators(&self, bytes: Vec<u8>) {
        self.messages.borrow_mut().push(bytes);
    }
    fn broadcast_candidate(&self, slot: u32, hash: UInt256, _candidate: CandidateData) {
        self.broadcasts.borrow_mut().push((slot, hash));
    }
    fn cache_candidate(&self, slot: u32, hash: UInt256, _candidate: CandidateData) {
        self.cached.borrow_mut().push((slot, hash));
    }
    fn broadcast_raw_candidate(&self, slot: u32, bytes: Vec<u8>) {
        self.raw.borrow_mut().push((slot, bytes));
    }
    fn broadcast_fec_fault(&self, slot: u32, bytes: Vec<u8>, fault: FecFault, _label: String) {
        self.fec.borrow_mut().push((slot, bytes, fault));
    }
}

struct Directory(PathBuf);

impl Directory {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn command(&self, sequence: u64, session: &str, action: serde_json::Value) {
        let seeds: Vec<String> = (0..4).map(|m| hex::encode(member_seed(m))).collect();
        let command = serde_json::json!({"schema": 1, "sequence": sequence, "session_id": session,
            "signer_seeds": seeds, "outsider_seed": hex::encode(member_seed(9)), "action": action});
        std::fs::write(self.0.join(format!("command-{sequence:04}.json")), command.to_string())
            .unwrap();
    }
    fn receipt(&self, sequence: u64) -> Option<serde_json::Value> {
        let path = self.0.join(format!("receipt-{sequence:04}.json"));
        std::fs::read(path).ok().map(|bytes| serde_json::from_slice(&bytes).unwrap())
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(adversary: &mut Adversary, description: &SessionDescription, outbox: &Recorder) {
    adversary.last_poll = None;
    let view = SessionView { description, first_non_finalized_slot: 40 };
    assert!(adversary.tick(&view, outbox).is_some(), "controller failed");
}

#[test]
fn forged_certificate_command_sends_once_and_publishes_its_receipt() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-forged-command");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    run(&mut adversary, &description, &outbox);
    assert!(outbox.messages.borrow().is_empty());
    // Another session's command is skipped, in sequence.
    directory.command(
        1,
        &"00".repeat(32),
        serde_json::json!({"forged_certificate":
        {"forgery": "below_quorum", "vote": "finalize", "slots_ahead": 8}}),
    );
    run(&mut adversary, &description, &outbox);
    assert!(directory.receipt(1).is_none());
    directory.command(
        2,
        &session,
        serde_json::json!({"forged_certificate":
        {"forgery": "duplicate_signer", "vote": "finalize", "slots_ahead": 8}}),
    );
    run(&mut adversary, &description, &outbox);
    run(&mut adversary, &description, &outbox);
    assert_eq!(outbox.messages.borrow().len(), 1);
    let receipt = directory.receipt(2).unwrap();
    assert_eq!(receipt["slot"], 48);
    assert_eq!(receipt["forgery"], "duplicate_signer");
    assert_eq!(receipt["expected_valid"], false);
    assert_eq!(receipt["local_index"], OWN);
    // The sent payload is the certificate the receipt describes.
    let sent = outbox.messages.borrow()[0].clone();
    assert_eq!(receipt["payload_sha256"], hex::encode(UInt256::calc_file_hash(&sent).as_slice()));
    let parsed: CertificateBoxed =
        description.opts().wire_profile.deserialize_value(&sent).unwrap();
    assert!(
        Certificate::<Vote>::from_tl(&parsed, &description, description.get_session_id()).is_err()
    );
}

#[test]
fn out_of_order_or_malformed_commands_stop_the_controller() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-bad-command");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    directory.command(
        1,
        &session,
        serde_json::json!({"slow_verification":
        {"delay_ms": 0, "duration_ms": 5}}),
    );
    let view = SessionView { description: &description, first_non_finalized_slot: 0 };
    assert!(adversary.tick(&view, &outbox).is_none());
    assert!(!adversary.enabled());
    assert!(directory.0.join("failure-0001.json").exists());
    // A stopped controller does nothing further.
    directory.command(
        2,
        &session,
        serde_json::json!({"slow_verification":
        {"delay_ms": 1, "duration_ms": 5}}),
    );
    assert!(adversary.tick(&view, &outbox).is_none());
    assert!(directory.receipt(2).is_none());
}

#[test]
fn inert_without_a_control_directory() {
    let description = description(OWN, SUITES);
    let mut adversary = Adversary::with_control(None);
    let outbox = Recorder::default();
    let view = SessionView { description: &description, first_non_finalized_slot: 0 };
    assert!(adversary.tick(&view, &outbox).is_none());
    let candidate = CandidateData::Consensus_Block(Default::default());
    assert!(adversary.on_own_candidate(&view, &outbox, 0, UInt256::default(), candidate).is_none());
}

#[test]
fn certificate_first_holds_only_the_first_candidate_of_the_next_own_window() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-certificate-first");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    directory.command(
        1,
        &session,
        serde_json::json!({"certificate_before_candidate":
        {"delay_ms": 1, "withhold": false}}),
    );
    run(&mut adversary, &description, &outbox);
    let view = SessionView { description: &description, first_non_finalized_slot: 0 };
    let block = || CandidateData::Consensus_Block(Default::default());
    let hash = UInt256::from([3; 32]);
    // Not the first slot of a window: passes through.
    assert!(adversary.on_own_candidate(&view, &outbox, 13, hash.clone(), block()).is_some());
    // First slot of window 3 (led by session index 3): held, certificate sent.
    assert!(adversary.on_own_candidate(&view, &outbox, 12, hash.clone(), block()).is_none());
    assert_eq!(outbox.messages.borrow().len(), 1);
    let parsed: CertificateBoxed =
        description.opts().wire_profile.deserialize_value(&outbox.messages.borrow()[0]).unwrap();
    let verified =
        Certificate::<Vote>::from_tl(&parsed, &description, description.get_session_id()).unwrap();
    assert!(
        matches!(verified.vote, Vote::Notarize(ref v) if v.slot.value() == 12 && v.block_hash == hash)
    );
    assert!(directory.receipt(1).is_none());
    // Later candidates pass; the held one is broadcast once its delay passes.
    assert!(adversary.on_own_candidate(&view, &outbox, 16, hash.clone(), block()).is_some());
    std::thread::sleep(Duration::from_millis(5));
    run(&mut adversary, &description, &outbox);
    assert_eq!(outbox.broadcasts.borrow().as_slice(), &[(12, hash.clone())]);
    let receipt = directory.receipt(1).unwrap();
    assert!(
        receipt["candidate_broadcast_at_unix_ms"].as_u64().unwrap()
            >= receipt["certificate_sent_at_unix_ms"].as_u64().unwrap()
    );
    assert_eq!(receipt["certificate_signers"], serde_json::json!([1, 2, 0]));
}

#[test]
fn certificate_first_withheld_candidate_is_only_served() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-certificate-withheld");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    directory.command(
        1,
        &session,
        serde_json::json!({"certificate_before_candidate":
        {"delay_ms": 1, "withhold": true}}),
    );
    run(&mut adversary, &description, &outbox);
    let view = SessionView { description: &description, first_non_finalized_slot: 0 };
    let hash = UInt256::from([4; 32]);
    let block = CandidateData::Consensus_Block(Default::default());
    assert!(adversary.on_own_candidate(&view, &outbox, 12, hash.clone(), block).is_none());
    run(&mut adversary, &description, &outbox);
    assert!(outbox.broadcasts.borrow().is_empty());
    assert_eq!(outbox.cached.borrow().as_slice(), &[(12, hash)]);
    assert_eq!(directory.receipt(1).unwrap()["withheld"], true);
}

#[test]
fn slow_verification_delays_only_while_armed() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-slow");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    directory.command(
        1,
        &session,
        serde_json::json!({"slow_verification":
        {"delay_ms": 20, "duration_ms": 200}}),
    );
    run(&mut adversary, &description, &outbox);
    assert_eq!(directory.receipt(1).unwrap()["delay_ms"], 20);
    let started = Instant::now();
    slow_signature_verification();
    assert!(started.elapsed() >= Duration::from_millis(20));
    std::thread::sleep(Duration::from_millis(220));
    let started = Instant::now();
    slow_signature_verification();
    assert!(started.elapsed() < Duration::from_millis(20));
    run(&mut adversary, &description, &outbox);
    let ended: serde_json::Value =
        serde_json::from_slice(&std::fs::read(directory.0.join("slow-0001.json")).unwrap())
            .unwrap();
    assert!(ended["delayed_verifications"].as_u64().unwrap() >= 1);
}

fn sample_candidate(slot: i32) -> CandidateData {
    let block = Block::default();
    let block_boc = write_boc(&block.serialize().unwrap()).unwrap();
    let collated = write_boc(&rtos_block::BuilderData::new().into_cell().unwrap()).unwrap();
    let (compressed, size) =
        consensus_common::compression::compress_candidate_data(&block_boc, &collated).unwrap();
    let root_hash = block.serialize().unwrap().repr_hash().clone();
    let inner = CompressedCandidate {
        src: UInt256::default(),
        round: 7,
        root_hash,
        data: compressed,
        decompressed_size: size as i32,
    };
    CandidateData::Consensus_Block(rtos_api::ton::consensus::candidatedata::Block {
        slot,
        parent: CandidateParent::Consensus_CandidateWithoutParents,
        candidate: consensus_common::serialize_tl_boxed_object!(&inner.into_boxed()),
        signature: vec![1, 2, 3],
    })
}

#[test]
fn invalid_candidate_keeps_a_consistent_identity_and_leader_signature() {
    let description = description(OWN, SUITES);
    let committee = committee(&description);
    let shard = ShardIdent::masterchain();
    let candidate = sample_candidate(12);
    let CandidateData::Consensus_Block(original) = &candidate else { unreachable!() };
    let before = extract_block_info_from_candidate(&original.candidate, &shard, 1 << 22, 5)
        .unwrap()
        .unwrap();
    let (hash, invalid) = invalid_candidate(
        &candidate,
        description.get_session_id(),
        &shard,
        1 << 22,
        5,
        committee.own_store().unwrap(),
    )
    .unwrap();
    let CandidateData::Consensus_Block(forged) = &invalid else { unreachable!() };
    let after =
        extract_block_info_from_candidate(&forged.candidate, &shard, 1 << 22, 5).unwrap().unwrap();
    assert_ne!(after.block_id.root_hash, before.block_id.root_hash);
    assert_eq!(after.collated_data, before.collated_data);
    let block = Block::construct_from_bytes(&after.data).unwrap();
    assert_eq!(block.serialize().unwrap().repr_hash(), &after.block_id.root_hash);
    assert_eq!(block.read_info().unwrap().gen_utime(), 1);
    assert_eq!(forged.slot, 12);
    let expected = compute_candidate_id_hash_from_bytes(
        SlotIndex::new(12),
        &forged.candidate,
        None,
        &shard,
        1 << 22,
        5,
    )
    .unwrap();
    assert_eq!(hash, expected);
    let preimage = create_data_to_sign(
        description.get_session_id(),
        &create_candidate_id_to_sign(SlotIndex::new(12), &hash),
    );
    assert!(description
        .get_source_public_key(ValidatorIndex::new(OWN as u32))
        .verify_simplex(&preimage, &forged.signature)
        .is_ok());
    // An empty candidate has no block to invalidate.
    let empty = CandidateData::Consensus_Empty(Default::default());
    assert!(invalid_candidate(
        &empty,
        description.get_session_id(),
        &shard,
        1 << 22,
        5,
        committee.own_store().unwrap()
    )
    .is_err());
}

#[test]
fn late_invalid_withholds_its_window_and_rearms_while_it_is_still_withheld() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-late-invalid");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    directory.command(1, &session, serde_json::json!({"late_invalid_candidate": {"delay_ms": 1}}));
    run(&mut adversary, &description, &outbox);
    let view = SessionView { description: &description, first_non_finalized_slot: 0 };
    let honest = UInt256::from([5; 32]);
    // The first block of the next own window is replaced by a late invalid one.
    assert!(adversary
        .on_own_candidate(&view, &outbox, 12, honest.clone(), sample_candidate(12))
        .is_none());
    assert!(adversary
        .on_own_candidate(&view, &outbox, 13, honest.clone(), sample_candidate(13))
        .is_none());
    assert!(directory.receipt(1).is_none());
    std::thread::sleep(Duration::from_millis(5));
    run(&mut adversary, &description, &outbox);
    let first = directory.receipt(1).unwrap();
    let invalid = first["invalid_candidate_hash"].as_str().unwrap().to_string();
    assert_ne!(invalid, honest.to_hex_string());
    assert_eq!(first["window"], 3);
    assert_eq!(
        outbox.broadcasts.borrow().iter().map(|(s, h)| (*s, h.to_hex_string())).collect::<Vec<_>>(),
        vec![(12, invalid)]
    );
    // A second action arms while window 3 is still withheld.
    directory.command(2, &session, serde_json::json!({"late_invalid_candidate": {"delay_ms": 1}}));
    std::thread::sleep(Duration::from_millis(60));
    run(&mut adversary, &description, &outbox);
    assert!(!directory.0.join("failure-0002.json").exists());
    assert!(adversary
        .on_own_candidate(&view, &outbox, 14, honest.clone(), sample_candidate(14))
        .is_none());
    // The next own window carries the second invalid block.
    assert!(adversary
        .on_own_candidate(&view, &outbox, 28, honest.clone(), sample_candidate(28))
        .is_none());
    std::thread::sleep(Duration::from_millis(5));
    run(&mut adversary, &description, &outbox);
    let second = directory.receipt(2).unwrap();
    assert_eq!(second["window"], 7);
    assert_eq!(outbox.broadcasts.borrow().len(), 2);
    // After that window everything goes out as usual.
    assert!(adversary
        .on_own_candidate(&view, &outbox, 44, honest.clone(), sample_candidate(44))
        .is_some());
}

fn own_vote(
    description: &SessionDescription,
    member: usize,
    kind: VoteKind,
    slot: u32,
) -> SimplexVote {
    let store = ConsensusKeyStore::from_seed_for_suite(1, &member_seed(member), 0).unwrap();
    let hash = UInt256::calc_file_hash(format!("own-vote-{slot}").as_bytes());
    let vote = unsigned(kind, slot, &hash).unwrap().0;
    let preimage =
        create_data_to_sign(description.get_session_id(), &serialize_unsigned_vote(&vote));
    let signature = store.sign_consensus(&preimage).unwrap().bytes.to_vec();
    SimplexVote { vote, signature: signature.into() }
}

#[test]
fn commands_for_resigned_traffic_are_bounded() {
    let parse = |text: &str| serde_json::from_str::<Command>(text).unwrap().validate();
    let vote = r#"{"schema":1,"sequence":1,"session_id":"aa","signer_seeds":[],
        "outsider_seed":null,"action":{"resigned_vote":{"vote":"notarize","delay_ms":DELAY}}}"#;
    assert!(parse(&vote.replace("DELAY", "1")).is_ok());
    assert!(parse(&vote.replace("DELAY", "0")).is_err());
    assert!(parse(&vote.replace("DELAY", "60001")).is_err());
    let cert = r#"{"schema":1,"sequence":1,"session_id":"aa","signer_seeds":[],
        "outsider_seed":null,"action":{"resigned_certificate":{"vote":"skip","slots_ahead":AHEAD}}}"#;
    assert!(parse(&cert.replace("AHEAD", "12")).is_ok());
    assert!(parse(&cert.replace("AHEAD", "0")).is_err());
    assert!(parse(&cert.replace("AHEAD", "1001")).is_err());
}

#[test]
fn a_resigned_own_vote_differs_only_in_its_valid_signature() {
    let description = description(OWN, SUITES);
    let committee = committee(&description);
    let own = committee.own_store().unwrap();
    let key = description.get_source_public_key(ValidatorIndex::new(OWN as u32));
    for kind in KINDS {
        let original = own_vote(&description, OWN, kind, 41);
        let resigned = resign_own_vote(&description, own, &original).unwrap();
        assert_eq!(
            serialize_unsigned_vote(&resigned.vote.vote),
            serialize_unsigned_vote(&original.vote)
        );
        assert_ne!(resigned.vote.signature, original.signature, "{kind:?}");
        assert!(resigned.differing_bytes > 0);
        for vote in [&original, &resigned.vote] {
            assert!(crate::utils::verify_vote_signature(
                &vote.clone().into_boxed(),
                description.get_session_id(),
                key
            ));
        }
    }
    // Another member's vote, or another member's key, is never re-signed.
    let foreign = own_vote(&description, 0, VoteKind::Finalize, 41);
    assert!(resign_own_vote(&description, own, &foreign).is_err());
    let other = ConsensusKeyStore::from_seed_for_suite(1, &member_seed(0), 0).unwrap();
    let original = own_vote(&description, OWN, VoteKind::Finalize, 41);
    assert!(resign_own_vote(&description, &other, &original).is_err());
    // A tampered recorded vote is refused instead of being re-signed.
    let mut tampered = original.clone();
    tampered.vote = unsigned(VoteKind::Finalize, 42, &UInt256::default()).unwrap().0;
    assert!(resign_own_vote(&description, own, &tampered).is_err());
}

#[test]
fn resigned_vote_resends_only_the_next_own_vote_of_its_kind_in_its_session() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().clone();
    let other_session = UInt256::calc_file_hash(b"another-session");
    let directory = Directory::new("adversary-resigned-vote");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    // A vote cast before the command is never the one re-signed.
    record_vote(&session, &own_vote(&description, OWN, VoteKind::Notarize, 40));
    directory.command(
        1,
        &session.to_hex_string(),
        serde_json::json!({"resigned_vote": {"vote": "notarize", "delay_ms": 1}}),
    );
    run(&mut adversary, &description, &outbox);
    assert!(directory.receipt(1).is_none());
    std::thread::sleep(Duration::from_millis(5));
    run(&mut adversary, &description, &outbox);
    assert!(outbox.messages.borrow().is_empty(), "an earlier vote was re-signed");
    // Another kind, or the same kind in another session, does not fire it.
    record_vote(&session, &own_vote(&description, OWN, VoteKind::Skip, 41));
    record_vote(&other_session, &own_vote(&description, OWN, VoteKind::Notarize, 41));
    std::thread::sleep(Duration::from_millis(5));
    run(&mut adversary, &description, &outbox);
    assert!(outbox.messages.borrow().is_empty(), "another kind or session fired");
    let original = own_vote(&description, OWN, VoteKind::Notarize, 42);
    record_vote(&session, &original);
    std::thread::sleep(Duration::from_millis(5));
    run(&mut adversary, &description, &outbox);
    run(&mut adversary, &description, &outbox);
    assert_eq!(outbox.messages.borrow().len(), 1, "sent once");
    let sent = outbox.messages.borrow()[0].clone();
    let parsed: rtos_api::ton::consensus::simplex::Vote =
        description.opts().wire_profile.deserialize_value(&sent).unwrap();
    let rtos_api::ton::consensus::simplex::Vote::Consensus_Simplex_Vote(inner) = &parsed;
    assert_eq!(serialize_unsigned_vote(&inner.vote), serialize_unsigned_vote(&original.vote));
    assert_ne!(inner.signature, original.signature);
    let key = description.get_source_public_key(ValidatorIndex::new(OWN as u32));
    assert!(crate::utils::verify_vote_signature(&parsed, &session, key));
    let receipt = directory.receipt(1).unwrap();
    assert_eq!(receipt["action"], "resigned_vote");
    assert_eq!(receipt["vote"], "notarize");
    assert_eq!(receipt["slot"], 42);
    assert_eq!(receipt["original_signature"], hex::encode(&original.signature));
    assert_eq!(receipt["resigned_signature"], hex::encode(&inner.signature));
    assert_ne!(receipt["original_payload_sha256"], receipt["resigned_payload_sha256"]);
    assert_eq!(
        receipt["resigned_payload_sha256"],
        hex::encode(UInt256::calc_file_hash(&sent).as_slice())
    );
    assert!(receipt["differing_signature_bytes"].as_u64().unwrap() > 0);
    assert_eq!(receipt["both_signatures_verify"], true);
    // The arm is spent: a later vote of the same kind goes out only once.
    record_vote(&session, &own_vote(&description, OWN, VoteKind::Notarize, 43));
    std::thread::sleep(Duration::from_millis(5));
    run(&mut adversary, &description, &outbox);
    assert_eq!(outbox.messages.borrow().len(), 1);
}

#[test]
fn resigned_certificate_sends_two_valid_copies_differing_in_every_signature() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id();
    let directory = Directory::new("adversary-resigned-certificate");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    for (sequence, kind) in [(1, "skip"), (2, "finalize"), (3, "notarize")] {
        directory.command(
            sequence,
            &session.to_hex_string(),
            serde_json::json!({"resigned_certificate": {"vote": kind, "slots_ahead": 12}}),
        );
        run(&mut adversary, &description, &outbox);
        let receipt = directory.receipt(sequence).unwrap();
        assert_eq!(receipt["slot"], 52);
        let messages = outbox.messages.borrow();
        let copies: Vec<CertificateBoxed> = messages[messages.len() - 2..]
            .iter()
            .map(|bytes| description.opts().wire_profile.deserialize_value(bytes).unwrap())
            .collect();
        let mut entries = Vec::new();
        for (copy, label) in copies.iter().zip(["first", "second"]) {
            assert!(Certificate::<Vote>::from_tl(copy, &description, session).is_ok(), "{kind}");
            let CertificateBoxed::Consensus_Simplex_Certificate(c) = copy;
            let rtos_api::ton::consensus::simplex::VoteSignatureSet::Consensus_Simplex_VoteSignatureSet(set) =
                &c.signatures;
            let list: Vec<(i32, Vec<u8>)> =
                set.votes.iter().map(|v| (*v.who(), v.signature().to_vec())).collect();
            // One entry per signer: the canonical certificate form.
            let mut who: Vec<i32> = list.iter().map(|(w, _)| *w).collect();
            who.sort_unstable();
            who.dedup();
            assert_eq!(who.len(), list.len());
            assert_eq!(receipt[label]["entries"].as_array().unwrap().len(), list.len());
            entries.push((serialize_unsigned_vote(&c.vote), list));
        }
        assert_eq!(entries[0].0, entries[1].0, "the same event");
        for ((wa, sa), (wb, sb)) in entries[0].1.iter().zip(&entries[1].1) {
            assert_eq!(wa, wb);
            assert_ne!(sa, sb);
        }
        assert_ne!(receipt["first"]["payload_sha256"], receipt["second"]["payload_sha256"]);
    }
    assert_eq!(outbox.messages.borrow().len(), 6);
}

// ---------------------------------------------------------------------------
// A retired member sending into a session it no longer belongs to
// ---------------------------------------------------------------------------

const RETIRED: usize = 7;
const RETIRED_CASES: [RetiredCase; 4] = [
    RetiredCase::OldKeyVote,
    RetiredCase::OldSessionVote,
    RetiredCase::ClaimedMemberCertificate,
    RetiredCase::OldSessionQuorum,
];

fn old_session() -> SessionId {
    UInt256::from([0x3c; 32])
}

fn retired_sender(description: &SessionDescription) -> Result<RetiredSender> {
    let members = [member_seed(1), member_seed(3), member_seed(0), member_seed(2)];
    RetiredSender::new(description, &member_seed(RETIRED), 1, &members, old_session())
}

#[test]
fn retired_member_traffic_is_refused_by_every_session_check() {
    let description = observer_description();
    assert!(description.local_validator_index().is_none());
    let session = description.get_session_id().clone();
    let sender = retired_sender(&description).unwrap();
    let retired = ConsensusKeyStore::from_seed_for_suite(1, &member_seed(RETIRED), 0).unwrap();
    let retired_key =
        consensus_common::ValidatorIdentity::from_descriptor(&ValidatorDescr::with_pq_params(
            UInt256::from([RETIRED as u8 + 1; 32]),
            retired.consensus_key().clone(),
            1,
            UInt256::from([0x77; 32]),
        ))
        .unwrap();
    let wire = description.opts().wire_profile;
    for kind in KINDS {
        for case in RETIRED_CASES {
            let crafted = sender.craft(case, kind, 9, 3, wire).unwrap();
            assert_eq!(crafted.candidate_hash.is_some(), kind != VoteKind::Skip);
            match case {
                RetiredCase::OldKeyVote | RetiredCase::OldSessionVote => {
                    assert_eq!(crafted.message, "vote");
                    let vote: rtos_api::ton::consensus::simplex::Vote =
                        wire.deserialize_value(&crafted.bytes).unwrap();
                    // No current member's key verifies it over this session:
                    // a receiver that attributed it to any seat would refuse it.
                    for index in 0..4u32 {
                        let key = description.get_source_public_key(ValidatorIndex::new(index));
                        assert!(
                            !crate::utils::verify_vote_signature(&vote, &session, key),
                            "{case:?} {kind:?} verified for member {index}"
                        );
                    }
                    // It is a genuine signature of the retired key.
                    let signed = if case == RetiredCase::OldKeyVote {
                        session.clone()
                    } else {
                        old_session()
                    };
                    assert!(crate::utils::verify_vote_signature(&vote, &signed, &retired_key));
                }
                RetiredCase::ClaimedMemberCertificate | RetiredCase::OldSessionQuorum => {
                    assert_eq!(crafted.message, "certificate");
                    let certificate: CertificateBoxed =
                        wire.deserialize_value(&crafted.bytes).unwrap();
                    assert!(
                        Certificate::<Vote>::from_tl(&certificate, &description, &session).is_err(),
                        "{case:?} {kind:?} was verified"
                    );
                    // It claims the quorum a check that skipped the defect would count.
                    assert!(crafted.claimed_weight >= 60, "{case:?}");
                    assert!(crafted.valid_distinct_weight < 60, "{case:?}");
                    if case == RetiredCase::OldSessionQuorum {
                        // A genuine quorum, but of the retired session.
                        assert!(Certificate::<Vote>::from_tl(
                            &certificate,
                            &description,
                            &old_session()
                        )
                        .is_ok());
                    }
                }
            }
        }
    }
    // The claimed seat: members 1 (30) and 2 (25) stay below 60; the retired
    // key takes member 0's seat (20) to claim 75.
    let claimed = sender
        .craft(RetiredCase::ClaimedMemberCertificate, VoteKind::Finalize, 9, 3, wire)
        .unwrap();
    assert_eq!((claimed.claimed_weight, claimed.valid_distinct_weight), (75, 55));
    assert_eq!(claimed.entries[2]["index"], 0);
    assert_eq!(claimed.entries[2]["signed_by"], "retired key");
    // Distinct forged candidates per sequence.
    let first = sender.craft(RetiredCase::OldKeyVote, VoteKind::Notarize, 9, 1, wire).unwrap();
    let second = sender.craft(RetiredCase::OldKeyVote, VoteKind::Notarize, 9, 2, wire).unwrap();
    assert_ne!(first.candidate_hash, second.candidate_hash);
}

#[test]
fn a_retired_sender_must_be_outside_the_session() {
    // A member of the session is not retired from it.
    assert!(retired_sender(&description(OWN, SUITES)).is_err());
    let observer = observer_description();
    // The retired session must be another session.
    let members = [member_seed(0)];
    let same = observer.get_session_id().clone();
    assert!(RetiredSender::new(&observer, &member_seed(RETIRED), 1, &members, same).is_err());
    // A current member's key is not a retired key.
    assert!(RetiredSender::new(&observer, &member_seed(2), 1, &members, old_session()).is_err());
    // Without current members' seeds only the votes can be made.
    let lone = RetiredSender::new(&observer, &member_seed(RETIRED), 1, &[], old_session()).unwrap();
    let wire = observer.opts().wire_profile;
    assert!(lone.craft(RetiredCase::OldKeyVote, VoteKind::Skip, 1, 1, wire).is_ok());
    assert!(lone.craft(RetiredCase::OldSessionVote, VoteKind::Skip, 1, 1, wire).is_ok());
    assert!(lone.craft(RetiredCase::OldSessionQuorum, VoteKind::Skip, 1, 1, wire).is_err());
    // Below-quorum signers are optional; the claimed seat alone may not reach
    // the quorum, so nothing is sent.
    assert!(lone.craft(RetiredCase::ClaimedMemberCertificate, VoteKind::Skip, 1, 1, wire).is_err());
}

fn retired_command(directory: &Directory, sequence: u64, session: &str, action: serde_json::Value) {
    let mut seeds = vec![hex::encode(member_seed(RETIRED))];
    seeds.extend((0..4).map(|m| hex::encode(member_seed(m))));
    let command = serde_json::json!({"schema": 1, "sequence": sequence, "session_id": session,
        "signer_seeds": seeds, "outsider_seed": null,
        "old_session_id": old_session().to_hex_string(), "retired_algorithm": 1,
        "action": action});
    std::fs::write(directory.0.join(format!("command-{sequence:04}.json")), command.to_string())
        .unwrap();
}

#[test]
fn retired_member_command_runs_in_an_observer_session_and_publishes_its_receipt() {
    let description = observer_description();
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-retired-command");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    retired_command(
        &directory,
        1,
        &session,
        serde_json::json!({"retired_member":
            {"case": "claimed_member_certificate", "vote": "finalize", "slots_ahead": 12}}),
    );
    run(&mut adversary, &description, &outbox);
    run(&mut adversary, &description, &outbox);
    assert_eq!(outbox.messages.borrow().len(), 1);
    let receipt = directory.receipt(1).unwrap();
    assert_eq!(receipt["action"], "retired_member");
    assert_eq!(receipt["case"], "claimed_member_certificate");
    assert_eq!(receipt["message"], "certificate");
    assert_eq!(receipt["slot"], 52);
    assert_eq!(receipt["local_index"], serde_json::Value::Null);
    assert_eq!(receipt["old_session_id"], old_session().to_hex_string());
    let sent = outbox.messages.borrow()[0].clone();
    assert_eq!(receipt["payload_sha256"], hex::encode(UInt256::calc_file_hash(&sent).as_slice()));
    retired_command(
        &directory,
        2,
        &session,
        serde_json::json!({"retired_member":
            {"case": "old_session_vote", "vote": "skip", "slots_ahead": 3}}),
    );
    run(&mut adversary, &description, &outbox);
    let receipt = directory.receipt(2).unwrap();
    assert_eq!((receipt["message"].as_str(), receipt["slot"].as_u64()), (Some("vote"), Some(43)));
    assert_eq!(outbox.messages.borrow().len(), 2);
    // A member session is not where a retired member sends from: the command
    // stops that controller.
    let member = description_for_member();
    let directory = Directory::new("adversary-retired-member-session");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    retired_command(
        &directory,
        1,
        &member.get_session_id().to_hex_string(),
        serde_json::json!({"retired_member":
            {"case": "old_key_vote", "vote": "skip", "slots_ahead": 3}}),
    );
    let view = SessionView { description: &member, first_non_finalized_slot: 0 };
    assert!(adversary.tick(&view, &outbox).is_none());
    assert!(directory.0.join("failure-0001.json").exists());
    assert_eq!(outbox.messages.borrow().len(), 2);
}

fn description_for_member() -> SessionDescription {
    description(OWN, SUITES)
}

#[test]
fn retired_member_commands_are_bounded_and_complete() {
    let parse = |text: &str| serde_json::from_str::<Command>(text);
    let ok = r#"{"schema":1,"sequence":1,"session_id":"aa","signer_seeds":[],
        "outsider_seed":null,"old_session_id":"bb","retired_algorithm":1,
        "action":{"retired_member":{"case":"old_key_vote","vote":"skip","slots_ahead":AHEAD}}}"#;
    assert!(parse(&ok.replace("AHEAD", "12")).unwrap().validate().is_ok());
    assert!(parse(&ok.replace("AHEAD", "0")).unwrap().validate().is_err());
    assert!(parse(&ok.replace("AHEAD", "1001")).unwrap().validate().is_err());
    assert!(parse(&ok.replace("old_key_vote", "new_key_vote")).is_err());
    // Missing pieces stop the controller instead of sending anything.
    let description = observer_description();
    let session = description.get_session_id().to_hex_string();
    for (field, value) in [
        ("old_session_id", serde_json::Value::Null),
        ("retired_algorithm", serde_json::Value::Null),
        ("signer_seeds", serde_json::json!([])),
        ("old_session_id", serde_json::json!("abcd")),
    ] {
        let directory = Directory::new(&format!("adversary-retired-missing-{field}"));
        let mut adversary = Adversary::with_control(Some(directory.0.clone()));
        let mut command = serde_json::json!({"schema": 1, "sequence": 1, "session_id": session,
            "signer_seeds": [hex::encode(member_seed(RETIRED))], "outsider_seed": null,
            "old_session_id": old_session().to_hex_string(), "retired_algorithm": 1,
            "action": {"retired_member":
                {"case": "old_key_vote", "vote": "skip", "slots_ahead": 3}}});
        command[field] = value.clone();
        std::fs::write(directory.0.join("command-0001.json"), command.to_string()).unwrap();
        let outbox = Recorder::default();
        let view = SessionView { description: &description, first_non_finalized_slot: 0 };
        assert!(adversary.tick(&view, &outbox).is_none(), "{field}={value}");
        assert!(outbox.messages.borrow().is_empty());
    }
}

#[test]
fn wire_fault_commands_are_bounded() {
    let parse = |action: serde_json::Value| {
        let command = serde_json::json!({"schema": 1, "sequence": 1, "session_id": "aa",
            "signer_seeds": [], "outsider_seed": null, "action": action});
        serde_json::from_value::<Command>(command).unwrap()
    };
    assert!(parse(serde_json::json!({"wire_faults": {"faults": []}})).validate().is_err());
    let many = vec!["lz4_bomb"; MAX_WIRE_FAULTS + 1];
    assert!(parse(serde_json::json!({"wire_faults": {"faults": many}})).validate().is_err());
    let one = parse(serde_json::json!({"wire_faults": {"faults": ["fec_valid", "lz4_bomb"]}}));
    assert!(one.validate().is_ok());
    assert!(one.needs_committee());
    let unknown = serde_json::json!({"schema": 1, "sequence": 1, "session_id": "aa",
        "signer_seeds": [], "outsider_seed": null,
        "action": {"wire_faults": {"faults": ["no_such_fault"]}}});
    assert!(serde_json::from_value::<Command>(unknown).is_err());
}

/// A wire fault run replaces each own slot of the windows it uses, starting
/// at the first block of the next own window, withholds the rest of its last
/// window, and leaves later windows alone. Each payload fault is refused by
/// the session's own candidate decoder; the control decodes to the honest
/// identity and keeps the honest signature.
#[test]
fn wire_faults_replace_own_slots_and_withhold_the_rest_of_the_window() {
    let description = description(OWN, SUITES);
    let session = description.get_session_id().to_hex_string();
    let directory = Directory::new("adversary-wire-faults");
    let mut adversary = Adversary::with_control(Some(directory.0.clone()));
    let outbox = Recorder::default();
    let faults = [
        "candidate_valid",
        "fec_corrupt_symbols",
        "lz4_bomb",
        "uncompressed",
        "fec_negative_data_size",
        "lz4_declared_over_limit",
    ];
    directory.command(1, &session, serde_json::json!({"wire_faults": {"faults": faults}}));
    run(&mut adversary, &description, &outbox);
    let view = SessionView { description: &description, first_non_finalized_slot: 0 };
    let honest = UInt256::from([5; 32]);
    // Not the first slot of an own window: sent as usual, nothing started.
    assert!(adversary
        .on_own_candidate(&view, &outbox, 13, honest.clone(), sample_candidate(13))
        .is_some());
    for slot in [12, 13, 14, 15, 28, 29, 30, 31] {
        assert!(
            adversary
                .on_own_candidate(
                    &view,
                    &outbox,
                    slot,
                    honest.clone(),
                    sample_candidate(slot as i32)
                )
                .is_none(),
            "slot {slot} must be withheld"
        );
    }
    assert!(adversary
        .on_own_candidate(&view, &outbox, 44, honest.clone(), sample_candidate(44))
        .is_some());
    let receipt = directory.receipt(1).expect("receipt after the last fault");
    let sent = receipt["sent"].as_array().unwrap();
    let slots: Vec<u64> = sent.iter().map(|e| e["slot"].as_u64().unwrap()).collect();
    assert_eq!(slots, vec![12, 13, 14, 15, 28, 29]);
    assert_eq!(sent[0]["control"], true);
    assert_eq!(sent[1]["carrier"], "fec");
    assert_eq!(sent[2]["carrier"], "candidate");
    let fec = outbox.fec.borrow();
    assert_eq!(
        fec.iter().map(|(s, _, f)| (*s, *f)).collect::<Vec<_>>(),
        vec![(13, FecFault::CorruptSymbols), (28, FecFault::DeclaredDataSize(-1))]
    );
    // The FEC carrier carries the honest candidate of its slot.
    let wire = description.opts().wire_profile;
    assert_eq!(fec[0].1, wire.serialize(&sample_candidate(13)).unwrap());
    let opts = description.opts();
    let limits =
        crate::utils::CandidateLimits::session(opts.max_block_size, opts.max_collated_data_size);
    let shard = ShardIdent::masterchain();
    let raw = outbox.raw.borrow();
    assert_eq!(raw.iter().map(|(s, _)| *s).collect::<Vec<_>>(), vec![12, 14, 15, 29]);
    for (index, (slot, bytes)) in raw.iter().enumerate() {
        let message = wire.deserialize(bytes).unwrap();
        let CandidateData::Consensus_Block(block) = message.downcast::<CandidateData>().unwrap()
        else {
            panic!("a block candidate expected")
        };
        assert_eq!(block.slot as u32, *slot);
        let decoded = extract_block_info_from_candidate(&block.candidate, &shard, limits, 5);
        if index == 0 {
            assert!(decoded.unwrap().is_some(), "the control decodes");
            assert_eq!(block.signature, vec![1, 2, 3], "the control keeps the honest signature");
        } else {
            assert!(decoded.is_err(), "fault at slot {slot} must be refused");
        }
    }
}
