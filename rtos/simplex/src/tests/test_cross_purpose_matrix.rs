// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Cross-purpose replay matrix.
//!
//! One validator signs once for each of the seven purposes its keys serve,
//! each through its production signer:
//!
//! | Purpose | Signer | Key |
//! |---|---|---|
//! | candidate | `SigningCoordinator::candidate` on an empty candidate (custody, `TOS-CONSENSUS-SIMPLEX-v1`) | ML-DSA consensus key |
//! | vote | `SigningCoordinator::vote` on a notarize vote | ML-DSA consensus key |
//! | finality | `SigningCoordinator::vote` on a finalize vote | ML-DSA consensus key |
//! | election | `ConsensusKeyStore::sign_election` over the elector stake preimage | ML-DSA consensus key |
//! | config-vote | `ConsensusKeyStore::sign_config_vote` over the configuration vote preimage | ML-DSA consensus key |
//! | wallet | Ed25519 over a wallet message body's cell hash | Ed25519 key |
//! | transport | `Signing::sign` of a `dht.node` record | the same Ed25519 key |
//!
//! The consensus purposes share one ML-DSA key, and wallet and transport
//! share one Ed25519 key: the worst case of key reuse an operator could make.
//! Every signature is then presented to every purpose's production verifier,
//! twice: over that verifier's own honest message, and over the exact bytes
//! the signature was made for, decoded as that verifier's input where its
//! format allows. A cell refuses when neither attempt verifies, and the test
//! proves which domain separation refuses it:
//!
//! - key type: the verifier needs another key and signature type;
//! - ML-DSA context: the same key and bytes verify only under the signer's
//!   FIPS 204 context, and the verifier fixes another;
//! - TL constructor: same key and context, but the signed bytes do not decode
//!   as the verifier's TL structure (its constructor differs);
//! - message structure: same Ed25519 key, but the signed bytes are not the
//!   verifier's message form (a 32-byte cell hash or a `dht.node` record).
use super::*;
use crate::{
    authenticated_fixture::{runtime_with_members_at_key, TestDirectory},
    simplex_state::{FinalizeVote, NotarizeVote},
};
use consensus_common::session_runtime::AuthenticatedSessionRuntime;
use rtos_api::{
    ton::{
        consensus::{
            simplex::{unsignedvote, UnsignedVote},
            CandidateId as CandidateIdBoxed, DataToSign as DataToSignBoxed,
        },
        dht::node::Node,
    },
    Signing,
};
use rtos_block::{
    BuilderData, Cell, Ed25519KeyOption, IBitstring, KeyOption, PqConsensusKey, SliceData,
    ZeroizingBytes,
};
use rtos_pq_consensus::{
    ConsensusKeyStore, PqConsensusCustody, CONFIG_VOTE_CONTEXT, ELECTION_CONTEXT,
};
use rtos_pq_crypto::{elector, SIMPLEX_CONTEXT};
use rtos_vm::{
    executor::{gas::gas_state::Gas, Engine},
    stack::{integer::IntegerData, savelist::SaveList, Stack, StackItem},
};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    Candidate,
    VoteP,
    Finality,
    Election,
    ConfigVote,
    Wallet,
    Transport,
}
use Purpose::*;
impl Purpose {
    fn name(self) -> &'static str {
        match self {
            Candidate => "candidate",
            VoteP => "vote",
            Finality => "finality",
            Election => "election",
            ConfigVote => "config-vote",
            Wallet => "wallet",
            Transport => "transport",
        }
    }
}
const PURPOSES: [Purpose; 7] =
    [Candidate, VoteP, Finality, Election, ConfigVote, Wallet, Transport];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Layer {
    Accepted,
    KeyType,
    MldsaContext,
    TlConstructor,
    MessageStructure,
}
use Layer::*;

/// The pinned matrix: row is the signed purpose, column the verifier.
const EXPECTED: [[Layer; 7]; 7] = [
    // candidate, vote, finality, election, config-vote, wallet, transport
    [Accepted, TlConstructor, TlConstructor, MldsaContext, MldsaContext, KeyType, KeyType],
    [TlConstructor, Accepted, TlConstructor, MldsaContext, MldsaContext, KeyType, KeyType],
    [TlConstructor, TlConstructor, Accepted, MldsaContext, MldsaContext, KeyType, KeyType],
    [MldsaContext, MldsaContext, MldsaContext, Accepted, MldsaContext, KeyType, KeyType],
    [MldsaContext, MldsaContext, MldsaContext, MldsaContext, Accepted, KeyType, KeyType],
    [KeyType, KeyType, KeyType, KeyType, KeyType, Accepted, MessageStructure],
    [KeyType, KeyType, KeyType, KeyType, KeyType, MessageStructure, Accepted],
];

const VALIDATOR: [u8; 32] = [2; 32];
const GLOBAL_ID: i32 = -239;
const MLDSA44_SIGNATURE_BYTES: usize = 2420;
const ED25519_SIGNATURE_BYTES: usize = 64;

struct World {
    runtime: Arc<AuthenticatedSessionRuntime>,
    identity: ValidatorIdentity,
    pq_key: PqConsensusKey,
    store: Arc<ConsensusKeyStore>,
    ed25519: Arc<dyn KeyOption>,
    slot: u32,
    candidate_hash: UInt256,
    candidate_tl: Vec<u8>,
    wallet_hash: UInt256,
    node: Node,
    signatures: Vec<Vec<u8>>,
    messages: Vec<Vec<u8>>,
}

fn session_preimage(runtime: &AuthenticatedSessionRuntime, inner: &[u8]) -> Vec<u8> {
    utils::create_data_to_sign(runtime.session_id(), inner)
}
fn stake() -> Vec<u8> {
    elector::stake_preimage(GLOBAL_ID, 1_700_000_000, 196_608, &[0x11; 32], &[0x12; 32])
}
fn config_vote() -> Vec<u8> {
    elector::config_vote_preimage(GLOBAL_ID, &[0x21; 32], &VALIDATOR, 1, &[0x22; 32])
}
fn wallet_body() -> Cell {
    let mut body = BuilderData::new();
    for word in [698_983_191u32, 1_700_000_600, 7] {
        body.append_u32(word).unwrap();
    }
    body.into_cell().unwrap()
}
/// A byte string as the VM reads it: a chain of cells of at most 127 bytes.
fn bytes_cell(bytes: &[u8]) -> Cell {
    let mut next: Option<Cell> = None;
    let chunks: Vec<&[u8]> = bytes.chunks(127).collect();
    for chunk in chunks.into_iter().rev() {
        let mut builder = BuilderData::new();
        builder.append_raw(chunk, chunk.len() * 8).unwrap();
        if let Some(cell) = next.take() {
            builder.checked_append_reference(cell).unwrap();
        }
        next = Some(builder.into_cell().unwrap());
    }
    next.unwrap_or_else(|| BuilderData::new().into_cell().unwrap())
}
/// Run one VM instruction over `stack`; `true` only for a clean exit with a
/// true flag. Any VM exception refuses.
fn run_vm(opcode: &[u8], stack: Stack) -> bool {
    let code =
        BuilderData::with_raw(opcode.to_vec(), opcode.len() * 8).unwrap().into_cell().unwrap();
    let Ok(mut engine) = Engine::with_capabilities(0).setup_checked(
        code,
        SaveList::new(),
        stack,
        Gas::test_with_limit(10_000_000),
        vec![],
    ) else {
        return false;
    };
    engine.set_block_version(16);
    match engine.execute() {
        Ok(0) => {
            engine.stack().get(0).ok().and_then(|item| item.as_integer_value(-1i64..=0i64).ok())
                == Some(-1)
        }
        _ => false,
    }
}
/// `PQCHECKSIG_MLDSA44` as an on-chain contract runs it with its context.
fn vm_mldsa44(message: &[u8], context: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
    let mut stack = Stack::new();
    for bytes in [message, context, signature, public_key] {
        stack.push(StackItem::Cell(bytes_cell(bytes)));
    }
    run_vm(&[0xf9, 0x31, 0x00], stack)
}
/// `CHKSIGNU` as a wallet contract runs it over its body hash.
fn vm_chksignu(hash: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
    let mut stack = Stack::new();
    stack.push(StackItem::integer(IntegerData::from_unsigned_bytes_be(hash)));
    let signature = &signature[..signature.len().min(127)];
    stack.push(StackItem::Slice(SliceData::load_cell(bytes_cell(signature)).unwrap()));
    stack.push(StackItem::integer(IntegerData::from_unsigned_bytes_be(public_key)));
    run_vm(&[0xf9, 0x10], stack)
}
fn decode_exact<T: rtos_api::BoxedDeserialize>(bytes: &[u8]) -> Option<T> {
    let mut input = std::io::Cursor::new(bytes);
    let value = rtos_api::Deserializer::new(&mut input).read_boxed::<T>().ok()?;
    (input.position() as usize == bytes.len()).then_some(value)
}
/// The inner data of a `consensus.dataToSign` for this session.
fn session_data(world: &World, bytes: &[u8]) -> Option<Vec<u8>> {
    let DataToSignBoxed::Consensus_DataToSign(data) = decode_exact::<DataToSignBoxed>(bytes)?;
    (&data.session_id == world.runtime.session_id()).then(|| data.data.to_vec())
}

impl World {
    fn new(directory: &TestDirectory) -> Self {
        let store = Arc::new(ConsensusKeyStore::from_seed(&[0x5c; 32], 0).unwrap());
        let mut custody = PqConsensusCustody::default();
        custody.install(UInt256::from(VALIDATOR), store.clone(), 0, 0).unwrap();
        let (mut nodes, keys) = crate::pq_fixture::members();
        nodes[1] =
            crate::SimplexSessionNode::from_descriptor(&super::tests::custody_descriptor(&store))
                .unwrap();
        let members = nodes.iter().map(|node| node.descriptor.clone().unwrap()).collect();
        let runtime = runtime_with_members_at_key(
            members,
            keys[1].clone(),
            ShardIdent::masterchain(),
            0,
            true,
        )
        .0;
        let identity = ValidatorIdentity::from_descriptor(&runtime.committee()[1]).unwrap();
        let db =
            crate::database::SimplexDb::open(&directory.path().join("ns"), "production").unwrap();
        let coordinator = SessionSigner::from_custody_match(
            &custody,
            &UInt256::from(VALIDATOR),
            &runtime.committee()[1],
            1,
        )
        .unwrap()
        .open(&runtime, db.clone())
        .unwrap();

        // A slot this validator (index 1) leads: the first slot of window n + 1.
        let window = runtime.slots_per_leader_window();
        let leader_slot = window * (runtime.committee().len() as u32 + 1);
        let unsigned = rtos_api::ton::consensus::candidatedata::Empty {
            slot: leader_slot as i32,
            parent: rtos_api::ton::consensus::candidateid::CandidateId {
                slot: leader_slot as i32 - 1,
                hash: UInt256::from([5; 32]),
            }
            .into_boxed(),
            block: crate::pq_fixture::block_id("empty"),
            signature: vec![].into(),
        }
        .into_boxed();
        let candidate = coordinator.candidate(unsigned).unwrap();
        let rtos_api::ton::consensus::CandidateData::Consensus_Empty(empty) = &candidate else {
            panic!("an empty candidate");
        };
        let slot = empty.slot as u32;
        let parent = (SlotIndex::new(*empty.parent.slot() as u32), empty.parent.hash());
        let candidate_hash = utils::compute_candidate_id_hash_empty(&empty.block, parent);
        let candidate_tl = utils::build_candidate_hash_data_bytes_empty(&empty.block, parent);
        assert_eq!(UInt256::calc_file_hash(&candidate_tl), candidate_hash);
        let candidate_signature = empty.signature.to_vec();
        let candidate_message = session_preimage(
            &runtime,
            &utils::create_candidate_id_to_sign(SlotIndex::new(slot), &candidate_hash),
        );

        // Vote and finality: notarize and finalize votes for that candidate.
        let vote = |vote: Vote| {
            let signed = coordinator.vote(&vote).unwrap();
            let message = session_preimage(&runtime, &utils::serialize_unsigned_vote(&signed.vote));
            (signed.signature.to_vec(), message)
        };
        let (vote_signature, vote_message) = vote(Vote::Notarize(NotarizeVote {
            slot: SlotIndex::new(slot),
            block_hash: candidate_hash.clone(),
        }));
        let (finality_signature, finality_message) = vote(Vote::Finalize(FinalizeVote {
            slot: SlotIndex::new(slot),
            block_hash: candidate_hash.clone(),
        }));
        drop(coordinator);
        db.close(None).unwrap();
        drop(db);

        let election_signature = store.sign_election(&stake()).unwrap().bytes;
        let config_signature = store.sign_config_vote(&config_vote()).unwrap().bytes;

        let ed25519 = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x5d; 32]).unwrap();
        let body = wallet_body();
        let wallet_hash = body.repr_hash();
        let wallet_signature = ed25519.sign(wallet_hash.as_slice()).unwrap();
        let address_list = rtos_api::ton::adnl::addresslist::AddressList {
            addrs: vec![rtos_api::ton::adnl::address::address::Udp { ip: 0x7f000001, port: 30303 }
                .into_boxed()],
            version: 1_700_000_000,
            reinit_date: 1_700_000_000,
            priority: 0,
            expire_at: 0,
        };
        let node = Node {
            id: (&ed25519).try_into().unwrap(),
            addr_list: address_list,
            version: 1_700_000_000,
            signature: vec![].into(),
        };
        let transport_message = rtos_api::serialize_boxed(&node.clone().into_boxed()).unwrap();
        let transport_signature = node.clone().sign(&ed25519).unwrap().signature.to_vec();

        let pq_key = store.consensus_key().clone();
        Self {
            runtime,
            identity,
            pq_key,
            store,
            ed25519,
            slot,
            candidate_hash,
            candidate_tl,
            wallet_hash: wallet_hash.clone(),
            node,
            signatures: vec![
                candidate_signature,
                vote_signature,
                finality_signature,
                election_signature,
                config_signature,
                wallet_signature,
                transport_signature,
            ],
            messages: vec![
                candidate_message,
                vote_message,
                finality_message,
                stake(),
                config_vote(),
                wallet_hash.as_slice().to_vec(),
                transport_message,
            ],
        }
    }
    fn index(purpose: Purpose) -> usize {
        PURPOSES.iter().position(|p| *p == purpose).unwrap()
    }
    fn signature(&self, purpose: Purpose) -> &[u8] {
        &self.signatures[Self::index(purpose)]
    }
    fn message(&self, purpose: Purpose) -> &[u8] {
        &self.messages[Self::index(purpose)]
    }
    fn ed25519_public(&self) -> Vec<u8> {
        self.ed25519.pub_key().unwrap().to_vec()
    }

    /// The verifier's own input decoded from `bytes`, where its format allows
    /// one; `None` when the bytes are not that verifier's message form.
    fn decodes_as(&self, verifier: Purpose, bytes: &[u8]) -> bool {
        match verifier {
            Candidate => session_data(self, bytes)
                .and_then(|data| decode_exact::<CandidateIdBoxed>(&data))
                .is_some(),
            VoteP => session_data(self, bytes)
                .and_then(|data| decode_exact::<UnsignedVote>(&data))
                .is_some_and(|vote| {
                    !matches!(vote, UnsignedVote::Consensus_Simplex_FinalizeVote(_))
                }),
            Finality => session_data(self, bytes)
                .and_then(|data| decode_exact::<UnsignedVote>(&data))
                .is_some_and(|vote| {
                    matches!(vote, UnsignedVote::Consensus_Simplex_FinalizeVote(_))
                }),
            // The contract hands any byte string to the instruction.
            Election | ConfigVote => true,
            Wallet => bytes.len() == 32,
            Transport => decode_exact::<rtos_api::ton::dht::Node>(bytes).is_some(),
        }
    }

    /// The production verifier of `verifier` over `signature`: over its own
    /// honest message when `claimed` is `None`, otherwise over `claimed`
    /// decoded as its input.
    fn verifies(&self, verifier: Purpose, signature: &[u8], claimed: Option<&[u8]>) -> bool {
        if let Some(bytes) = claimed {
            if !self.decodes_as(verifier, bytes) {
                return false;
            }
        }
        let session = self.runtime.session_id();
        match verifier {
            Candidate => {
                let (slot, hash) = match claimed {
                    None => (self.slot, self.candidate_hash.clone()),
                    Some(bytes) => {
                        let data = session_data(self, bytes).unwrap();
                        let CandidateIdBoxed::Consensus_CandidateId(id) =
                            decode_exact::<CandidateIdBoxed>(&data).unwrap();
                        if id.slot < 0 {
                            return false;
                        }
                        (id.slot as u32, id.hash.clone())
                    }
                };
                utils::check_candidate_signature(
                    session,
                    SlotIndex::new(slot),
                    &hash,
                    signature,
                    &self.identity,
                )
            }
            VoteP => {
                let unsigned = match claimed {
                    None => unsignedvote::NotarizeVote {
                        id: rtos_api::ton::consensus::candidateid::CandidateId {
                            slot: self.slot as i32,
                            hash: self.candidate_hash.clone(),
                        }
                        .into_boxed(),
                    }
                    .into_boxed(),
                    Some(bytes) => {
                        decode_exact::<UnsignedVote>(&session_data(self, bytes).unwrap()).unwrap()
                    }
                };
                let vote =
                    simplex::vote::Vote { vote: unsigned, signature: signature.to_vec().into() }
                        .into_boxed();
                utils::verify_vote_signature(&vote, session, &self.identity)
            }
            Finality => {
                let message = match claimed {
                    None => {
                        rtos_api::pq_finality::build_simplex_vote_data(
                            session,
                            self.slot,
                            &self.candidate_tl,
                            true,
                        )
                        .unwrap()
                        .data_to_sign
                    }
                    Some(bytes) => bytes.to_vec(),
                };
                rtos_api::pq_finality::verify_simplex_signature(&self.pq_key, &message, signature)
                    .is_ok()
            }
            Election => vm_mldsa44(
                claimed.map_or_else(stake, <[u8]>::to_vec).as_slice(),
                ELECTION_CONTEXT,
                signature,
                &self.pq_key.public_key,
            ),
            ConfigVote => vm_mldsa44(
                claimed.map_or_else(config_vote, <[u8]>::to_vec).as_slice(),
                CONFIG_VOTE_CONTEXT,
                signature,
                &self.pq_key.public_key,
            ),
            Wallet => vm_chksignu(
                claimed.unwrap_or(self.wallet_hash.as_slice()),
                signature,
                &self.ed25519_public(),
            ),
            Transport => {
                let mut node = match claimed {
                    None => self.node.clone(),
                    Some(bytes) => {
                        let rtos_api::ton::dht::Node::Dht_Node(node) =
                            decode_exact::<rtos_api::ton::dht::Node>(bytes).unwrap();
                        node
                    }
                };
                node.signature = signature.to_vec().into();
                let Ok(key) = Arc::<dyn KeyOption>::try_from(&node.id) else {
                    return false;
                };
                node.verify(&key).is_ok()
            }
        }
    }
}

fn context(purpose: Purpose) -> Option<&'static [u8]> {
    match purpose {
        Candidate | VoteP | Finality => Some(SIMPLEX_CONTEXT),
        Election => Some(ELECTION_CONTEXT),
        ConfigVote => Some(CONFIG_VOTE_CONTEXT),
        Wallet | Transport => None,
    }
}
fn signature_bytes(purpose: Purpose) -> usize {
    if context(purpose).is_some() {
        MLDSA44_SIGNATURE_BYTES
    } else {
        ED25519_SIGNATURE_BYTES
    }
}

/// Prove that `layer` is what refuses `signed` at `verifier`.
fn prove_layer(world: &World, signed: Purpose, verifier: Purpose, layer: Layer) {
    let signature = world.signature(signed);
    let message = world.message(signed);
    let cell = format!("{signed:?} -> {verifier:?}");
    // The signature is genuine for its own message.
    match context(signed) {
        Some(own) => assert_eq!(
            rtos_pq_crypto::verify(message, own, signature, &world.pq_key.public_key),
            Ok(true),
            "{cell}"
        ),
        None => assert!(
            rtos_block::ed25519_verify(&world.ed25519_public(), message, signature).is_ok(),
            "{cell}"
        ),
    }
    match layer {
        Accepted => {}
        KeyType => {
            assert_eq!(signature.len(), signature_bytes(signed), "{cell}");
            assert_ne!(signature_bytes(signed), signature_bytes(verifier), "{cell}");
        }
        MldsaContext => {
            let (own, theirs) = (context(signed).unwrap(), context(verifier).unwrap());
            assert_ne!(own, theirs, "{cell}");
            // The very bytes that were signed fail under the verifier's context.
            assert_eq!(
                rtos_pq_crypto::verify(message, theirs, signature, &world.pq_key.public_key),
                Ok(false),
                "{cell}"
            );
        }
        TlConstructor => {
            assert_eq!(context(signed), context(verifier), "{cell}: one key and context");
            assert!(!world.decodes_as(verifier, message), "{cell}: decodes as the verifier's TL");
        }
        MessageStructure => {
            assert_eq!(context(signed), None, "{cell}");
            assert_eq!(context(verifier), None, "{cell}");
            assert!(!world.decodes_as(verifier, message), "{cell}: is the verifier's message form");
        }
    }
}

#[test]
fn every_purpose_refuses_every_other_purpose_signature() {
    let directory = TestDirectory::new();
    let world = World::new(&directory);
    assert_eq!(world.store.consensus_signatures_produced(), 3, "candidate, vote, finality");
    let mut table = String::from("signed \\ verifier | candidate | vote | finality | election | config-vote | wallet | transport\n");
    for (row, signed) in PURPOSES.into_iter().enumerate() {
        let mut line = signed.name().to_string();
        for (column, verifier) in PURPOSES.into_iter().enumerate() {
            let signature = world.signature(signed);
            let honest = world.verifies(verifier, signature, None);
            let replayed = world.verifies(verifier, signature, Some(world.message(signed)));
            let expected = EXPECTED[row][column];
            let accepted = honest || replayed;
            assert_eq!(
                accepted,
                expected == Accepted,
                "{signed:?} signature at the {verifier:?} verifier (honest {honest}, replayed {replayed})"
            );
            if expected == Accepted {
                assert!(honest && replayed, "{signed:?} verifies at its own verifier both ways");
            }
            prove_layer(&world, signed, verifier, expected);
            line.push_str(&format!(" | {expected:?}"));
        }
        table.push_str(&line);
        table.push('\n');
    }
    println!("CROSS_PURPOSE_MATRIX\n{table}");
}

/// The matrix detects a missing separation: a verifier that ignored its
/// context, or one that read a finalize vote as a notarize vote, accepts.
#[test]
fn the_matrix_sees_a_missing_separation() {
    let directory = TestDirectory::new();
    let world = World::new(&directory);
    // Without the ML-DSA context, the election signature verifies as a
    // configuration vote over the bytes it was made for.
    let signature = world.signature(Election);
    assert!(!vm_mldsa44(
        world.message(Election),
        CONFIG_VOTE_CONTEXT,
        signature,
        &world.pq_key.public_key
    ));
    assert!(vm_mldsa44(
        world.message(Election),
        ELECTION_CONTEXT,
        signature,
        &world.pq_key.public_key
    ));
    // Without the constructor check, the finality signature verifies over
    // its bytes under the Simplex context.
    let signature = world.signature(Finality);
    assert!(world.identity.verify_simplex(world.message(Finality), signature).is_ok());
    assert!(!world.decodes_as(VoteP, world.message(Finality)));
    // With one Ed25519 key, the wallet signature verifies over its raw bytes.
    assert!(rtos_block::ed25519_verify(
        &world.ed25519_public(),
        world.message(Wallet),
        world.signature(Wallet)
    )
    .is_ok());
    assert!(!world.decodes_as(Transport, world.message(Wallet)));
}
