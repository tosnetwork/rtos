// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Isolated-test-only adversary controls for one live committee member.
//!
//! A mixed-network fixture points `RTOS_TEST_ADVERSARY_CONTROL` at a directory
//! it owns and writes numbered command files there (`command-0001.json`, ...).
//! The session (masterchain or workchain) whose identity a command names executes it once,
//! in sequence order, and publishes `receipt-NNNN.json` beside it. The member
//! keeps running its honest protocol; a command only adds crafted traffic on
//! the member's own authenticated overlay, or holds back its own candidates:
//!
//! - `forged_certificate`: one certificate with exactly one defect (below the
//!   weighted quorum, a repeated signer, a signature by another key under a
//!   member's index, swapped signers, an outsider's key, signatures over
//!   another session or slot), or a fully valid control, sent to every other
//!   validator for a slot ahead of finality.
//! - `certificate_before_candidate`: for the member's next leader window, a
//!   valid notarization certificate of its own first candidate is sent before
//!   the candidate, which is broadcast after a delay or never (then it is only
//!   served to candidate requests).
//! - `late_invalid_candidate`: the member's next leader window is withheld and
//!   a leader-signed candidate whose block body is invalid is broadcast for
//!   its first slot after a delay.
//! - `slow_verification`: every peer signature verification in this process
//!   sleeps for a fixed time while the injection lasts.
//! - `resigned_vote`: the member's next own vote of one kind in the session is
//!   broadcast once more, unchanged except for a fresh randomized signature
//!   over the same event. Receivers must treat it as the vote they already
//!   hold: no second weight, no equivocation.
//! - `resigned_certificate`: one valid quorum certificate is sent twice, the
//!   second copy with every signature freshly made over the same event.
//! - `retired_member`: run by a session in which this node is only an
//!   observer, because it was a member of an earlier set and no longer is.
//!   It sends that session's validators a vote signed by its retired key, a
//!   vote over the session it belonged to, or a certificate in which the
//!   retired key claims a current member's index (see [`RetiredCase`]).
//! - `wire_faults`: the member's next leader windows are withheld and each own
//!   slot carries one defective broadcast instead (see `adversary_wire_faults`):
//!   corrupted or misdimensioned two-step FEC parts, or a compressed candidate
//!   with a decompression bomb, an out-of-limit declared size or malformed
//!   data. Controls sent the same ways must be accepted.
//!
//! Signing as other members uses the public deterministic test seeds the
//! fixture passes in the command; each seed is matched to a session index by
//! its derived consensus key. Nothing here is compiled into production builds.
use crate::{
    adversary_wire_faults::{parent_of, FecFault, Material, WireFault, MAX_WIRE_FAULTS},
    block::{SlotIndex, ValidatorIndex},
    session_description::SessionDescription,
    utils::{
        compute_candidate_id_hash_from_bytes, create_candidate_id_to_sign, create_data_to_sign,
        extract_block_info_from_candidate, serialize_unsigned_vote,
    },
    SessionId,
};
use rtos_api::{
    ton::{
        consensus::{
            candidatedata::Block as TlBlockCandidate,
            candidateid::CandidateId,
            simplex::{
                certificate::Certificate as TlCertificate,
                unsignedvote::{FinalizeVote, NotarizeVote, SkipVote},
                vote::Vote as SimplexVote,
                votesignature::VoteSignature,
                votesignatureset::VoteSignatureSet,
                Certificate as CertificateBoxed, UnsignedVote,
            },
            CandidateData, CandidateParent,
        },
        validator_session::{
            candidate::{Candidate as PlainCandidate, CompressedCandidate},
            Candidate,
        },
    },
    IntoBoxed,
};
use rtos_block::{
    error, fail, read_single_root_boc, write_boc, Block, Deserializable, Result, Serializable,
    UInt256,
};
use rtos_pq_consensus::ConsensusKeyStore;
use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex, OnceLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const CONTROL: &str = "RTOS_TEST_ADVERSARY_CONTROL";
const MAX_COMMAND: u64 = 16 * 1024;
const POLL_PERIOD: Duration = Duration::from_millis(50);
const RESIGN_POLL_PERIOD: Duration = Duration::from_millis(5);
const MAX_DELAY_MS: u64 = 60_000;
const MAX_SLOTS_AHEAD: u32 = 1_000;
const OTHER_SESSION_TAG: &[u8] = b"rtos-adversary-other-session";
const FAKE_CANDIDATE_TAG: &[u8] = b"rtos-adversary-candidate";

// ---------------------------------------------------------------------------
// Slow signature verification (process-wide)
// ---------------------------------------------------------------------------

static SLOW_UNTIL_UNIX_MS: AtomicU64 = AtomicU64::new(0);
static SLOW_DELAY_MS: AtomicU64 = AtomicU64::new(0);
static SLOW_DELAYED: AtomicU64 = AtomicU64::new(0);

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Called before every peer signature verification. While an injection is
/// armed the calling thread sleeps for the configured delay; the outcome of
/// the verification itself is never changed.
pub(crate) fn slow_signature_verification() {
    let until = SLOW_UNTIL_UNIX_MS.load(Ordering::Relaxed);
    if until == 0 || unix_ms() >= until {
        return;
    }
    let delay = SLOW_DELAY_MS.load(Ordering::Relaxed);
    if delay == 0 {
        return;
    }
    SLOW_DELAYED.fetch_add(1, Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(delay));
}

fn arm_slow_verification(delay_ms: u64, until_unix_ms: u64) -> u64 {
    let before = SLOW_DELAYED.load(Ordering::Relaxed);
    SLOW_DELAY_MS.store(delay_ms, Ordering::Relaxed);
    SLOW_UNTIL_UNIX_MS.store(until_unix_ms, Ordering::Relaxed);
    before
}

// ---------------------------------------------------------------------------
// Own votes, as this member cast them (process-wide)
// ---------------------------------------------------------------------------

/// The most recent own votes kept for a `resigned_vote` command.
const MAX_RECORDED_VOTES: usize = 512;

/// One vote this member signed and broadcast, with the exact bytes it sent.
#[derive(Clone)]
pub(crate) struct RecordedVote {
    pub(crate) session_id: SessionId,
    pub(crate) vote: SimplexVote,
    pub(crate) recorded_at: Instant,
    pub(crate) recorded_at_unix_ms: u64,
}

static OWN_VOTES: Mutex<VecDeque<RecordedVote>> = Mutex::new(VecDeque::new());

fn control_configured() -> bool {
    static CONFIGURED: OnceLock<bool> = OnceLock::new();
    *CONFIGURED.get_or_init(|| std::env::var_os(CONTROL).is_some())
}

/// Called with each vote this member casts (not with standstill replays).
/// Inert unless an adversary control directory is configured.
pub(crate) fn record_own_vote(session_id: &SessionId, vote: &SimplexVote) {
    if control_configured() {
        record_vote(session_id, vote);
    }
}

fn record_vote(session_id: &SessionId, vote: &SimplexVote) {
    let Ok(mut votes) = OWN_VOTES.lock() else {
        return;
    };
    if votes.len() >= MAX_RECORDED_VOTES {
        votes.pop_front();
    }
    votes.push_back(RecordedVote {
        session_id: session_id.clone(),
        vote: vote.clone(),
        recorded_at: Instant::now(),
        recorded_at_unix_ms: unix_ms(),
    });
}

fn vote_kind(vote: &UnsignedVote) -> VoteKind {
    match vote {
        UnsignedVote::Consensus_Simplex_NotarizeVote(_) => VoteKind::Notarize,
        UnsignedVote::Consensus_Simplex_FinalizeVote(_) => VoteKind::Finalize,
        UnsignedVote::Consensus_Simplex_SkipVote(_) => VoteKind::Skip,
    }
}

fn vote_target(vote: &UnsignedVote) -> (i32, Option<UInt256>) {
    match vote {
        UnsignedVote::Consensus_Simplex_NotarizeVote(v) => {
            (*v.id.slot(), Some(v.id.hash().clone()))
        }
        UnsignedVote::Consensus_Simplex_FinalizeVote(v) => {
            (*v.id.slot(), Some(v.id.hash().clone()))
        }
        UnsignedVote::Consensus_Simplex_SkipVote(v) => (v.slot, None),
    }
}

/// The newest own vote of `kind` in `session` recorded at or after `since`.
fn newest_own_vote(session: &SessionId, kind: VoteKind, since: Instant) -> Option<RecordedVote> {
    let votes = OWN_VOTES.lock().ok()?;
    votes
        .iter()
        .rev()
        .find(|v| {
            &v.session_id == session && v.recorded_at >= since && vote_kind(&v.vote.vote) == kind
        })
        .cloned()
}

fn differing_bytes(a: &[u8], b: &[u8]) -> usize {
    let common = a.iter().zip(b).filter(|(x, y)| x != y).count();
    common.saturating_add(a.len().abs_diff(b.len()))
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum VoteKind {
    Notarize,
    Finalize,
    Skip,
}

/// The single defect a crafted certificate carries, or none for the control.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Forgery {
    /// Distinct valid signatures reaching the weighted quorum.
    ValidQuorum,
    /// Distinct valid signatures whose weight stays below the quorum.
    BelowQuorum,
    /// The below-quorum set padded with repeats of one signer until a count
    /// that ignored duplicates would reach the quorum.
    DuplicateSigner,
    /// A quorum where the heaviest member's entry carries a valid signature
    /// by this member's key: the member is impersonated.
    ImpersonatedSigner,
    /// A quorum whose first two signatures are swapped between indexes.
    SwappedSigners,
    /// A quorum where the heaviest member's entry is signed by a key outside
    /// the committee.
    OutsiderSigner,
    /// A quorum of signatures over another session identity.
    OtherSessionQuorum,
    /// The below-quorum set plus this member's signature over another session,
    /// which alone would complete the claimed weight.
    OtherSessionCompletes,
    /// A quorum of signatures over the next slot.
    OtherSlotQuorum,
}

#[derive(Deserialize, Debug)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    ForgedCertificate { forgery: Forgery, vote: VoteKind, slots_ahead: u32 },
    CertificateBeforeCandidate { delay_ms: u64, withhold: bool },
    LateInvalidCandidate { delay_ms: u64 },
    SlowVerification { delay_ms: u64, duration_ms: u64 },
    ResignedVote { vote: VoteKind, delay_ms: u64 },
    ResignedCertificate { vote: VoteKind, slots_ahead: u32 },
    RetiredMember { case: RetiredCase, vote: VoteKind, slots_ahead: u32 },
    WireFaults { faults: Vec<WireFault> },
}

// No Debug: the command carries signing seeds.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    schema: u32,
    sequence: u64,
    session_id: String,
    /// Hex consensus seeds of the public test identities this member may sign as.
    signer_seeds: Vec<String>,
    /// Hex seed of a key outside the committee.
    outsider_seed: Option<String>,
    /// `retired_member` only: hex identity of the session the retired member
    /// belonged to.
    #[serde(default)]
    old_session_id: Option<String>,
    /// `retired_member` only: suite of the retired member's own key, whose
    /// seed is the first entry of `signer_seeds`.
    #[serde(default)]
    retired_algorithm: Option<u16>,
    action: Action,
}

fn seed(hex_seed: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_seed).map_err(|e| error!("adversary seed is not hex: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| error!("adversary seed must be 32 bytes"))
}

impl Command {
    fn validate(&self) -> Result<()> {
        if self.schema != 1 {
            fail!("unknown adversary command schema {}", self.schema);
        }
        match &self.action {
            Action::ForgedCertificate { slots_ahead, .. }
            | Action::ResignedCertificate { slots_ahead, .. }
            | Action::RetiredMember { slots_ahead, .. } => {
                if *slots_ahead == 0 || *slots_ahead > MAX_SLOTS_AHEAD {
                    fail!("forged certificate slot offset must be within 1..={MAX_SLOTS_AHEAD}");
                }
            }
            Action::CertificateBeforeCandidate { delay_ms, .. }
            | Action::LateInvalidCandidate { delay_ms }
            | Action::ResignedVote { delay_ms, .. } => {
                if *delay_ms == 0 || *delay_ms > MAX_DELAY_MS {
                    fail!("adversary delay must be within 1..={MAX_DELAY_MS} ms");
                }
            }
            Action::WireFaults { faults } => {
                if faults.is_empty() || faults.len() > MAX_WIRE_FAULTS {
                    fail!("a wire fault command carries 1..={MAX_WIRE_FAULTS} faults");
                }
                let fec = faults.iter().any(|fault| fault.fec(0).ok().flatten().is_some());
                if fec && !cfg!(any(test, feature = "wire-fault-injection")) {
                    fail!("this build cannot send FEC faults: wire-fault-injection is off");
                }
            }
            Action::SlowVerification { delay_ms, duration_ms } => {
                if *delay_ms == 0 || *delay_ms > 10_000 {
                    fail!("slow verification delay must be within 1..=10000 ms");
                }
                if *duration_ms == 0 || *duration_ms > MAX_DELAY_MS {
                    fail!("slow verification duration must be within 1..={MAX_DELAY_MS} ms");
                }
            }
        }
        Ok(())
    }

    fn needs_committee(&self) -> bool {
        !matches!(self.action, Action::SlowVerification { .. } | Action::RetiredMember { .. })
    }
}

// ---------------------------------------------------------------------------
// The committee this member can sign for
// ---------------------------------------------------------------------------

/// Session-indexed signers recovered from public test seeds.
pub(crate) struct Committee {
    session_id: SessionId,
    weights: Vec<u64>,
    quorum: u64,
    own: usize,
    signers: Vec<ConsensusKeyStore>,
    /// Position of each index's seed in the command's seed list.
    seed_positions: Vec<usize>,
    algorithms: Vec<u16>,
    outsider: Option<[u8; 32]>,
}

/// One crafted certificate and what each of its entries claims.
pub(crate) struct Crafted {
    pub(crate) certificate: CertificateBoxed,
    pub(crate) slot: u32,
    pub(crate) candidate_hash: Option<UInt256>,
    pub(crate) entries: Vec<serde_json::Value>,
    pub(crate) claimed_weight: u64,
    pub(crate) valid_distinct_weight: u64,
    pub(crate) expected_valid: bool,
}

fn unsigned(kind: VoteKind, slot: u32, hash: &UInt256) -> Result<UInt256Vote> {
    let slot = i32::try_from(slot).map_err(|_| error!("slot exceeds the wire range"))?;
    let id = CandidateId { slot, hash: hash.clone() }.into_boxed();
    Ok(UInt256Vote(match kind {
        VoteKind::Notarize => NotarizeVote { id }.into_boxed(),
        VoteKind::Finalize => FinalizeVote { id }.into_boxed(),
        VoteKind::Skip => SkipVote { slot }.into_boxed(),
    }))
}

/// A TL unsigned vote (named wrapper to keep signatures readable).
struct UInt256Vote(UnsignedVote);

impl Committee {
    pub(crate) fn new(
        description: &SessionDescription,
        seeds: &[[u8; 32]],
        outsider: Option<[u8; 32]>,
    ) -> Result<Self> {
        let total = description.get_total_nodes();
        if total == 0 {
            fail!("adversary committee is empty");
        }
        let own = description
            .local_validator_index()
            .ok_or_else(|| error!("adversary requires a committee member"))?
            .value() as usize;
        let mut weights = Vec::with_capacity(total);
        let mut signers = Vec::with_capacity(total);
        let mut seed_positions = Vec::with_capacity(total);
        let mut algorithms = Vec::with_capacity(total);
        for index in 0..total {
            let index32 = u32::try_from(index)?;
            let key = description
                .get_source_public_key(ValidatorIndex::new(index32))
                .pq_key()
                .ok_or_else(|| error!("adversary requires post-quantum session keys"))?;
            let mut found = None;
            for (position, candidate) in seeds.iter().enumerate() {
                let store = ConsensusKeyStore::from_seed_for_suite(key.algorithm_id, candidate, 0)
                    .map_err(|e| error!("public test seed derivation failed: {e}"))?;
                if store.consensus_key() == key {
                    found = Some((position, store));
                    break;
                }
            }
            let (position, store) =
                found.ok_or_else(|| error!("no supplied seed signs for session index {index}"))?;
            weights.push(description.get_node_weight(ValidatorIndex::new(index32)));
            signers.push(store);
            seed_positions.push(position);
            algorithms.push(key.algorithm_id);
        }
        let mut total_weight = 0u64;
        for weight in &weights {
            total_weight =
                total_weight.checked_add(*weight).ok_or_else(|| error!("weight overflow"))?;
        }
        if total_weight == 0 {
            fail!("adversary committee has zero weight");
        }
        Ok(Self {
            session_id: description.get_session_id().clone(),
            weights,
            quorum: description.get_threshold_66(),
            own,
            signers,
            seed_positions,
            algorithms,
            outsider,
        })
    }

    fn sign_with(
        store: &ConsensusKeyStore,
        session: &SessionId,
        vote: &UInt256Vote,
    ) -> Result<Vec<u8>> {
        let bytes = create_data_to_sign(session, &serialize_unsigned_vote(&vote.0));
        Ok(store
            .sign_consensus(&bytes)
            .map_err(|e| error!("adversary signing failed: {e}"))?
            .bytes
            .to_vec())
    }

    fn sign(&self, index: usize, session: &SessionId, vote: &UInt256Vote) -> Result<Vec<u8>> {
        let store = self.signers.get(index).ok_or_else(|| error!("no signer for {index}"))?;
        Self::sign_with(store, session, vote)
    }

    fn other_session(&self) -> SessionId {
        let mut preimage = self.session_id.as_slice().to_vec();
        preimage.extend_from_slice(OTHER_SESSION_TAG);
        UInt256::calc_file_hash(&preimage)
    }

    /// Other members by descending weight (index breaks ties).
    fn others_by_weight(&self) -> Vec<usize> {
        let mut others: Vec<usize> = (0..self.weights.len()).filter(|i| *i != self.own).collect();
        others.sort_by(|a, b| self.weights[*b].cmp(&self.weights[*a]).then(a.cmp(b)));
        others
    }

    fn weight_of(&self, indexes: &[usize]) -> Result<u64> {
        let mut sum = 0u64;
        for index in indexes {
            let weight = self.weights.get(*index).ok_or_else(|| error!("bad index {index}"))?;
            sum = sum.checked_add(*weight).ok_or_else(|| error!("weight overflow"))?;
        }
        Ok(sum)
    }

    /// The smallest heaviest-first set of other members reaching the quorum,
    /// completed with this member only when the others cannot reach it.
    fn quorum_set(&self) -> Result<Vec<usize>> {
        let mut set = Vec::new();
        let mut weight = 0u64;
        for index in self.others_by_weight().into_iter().chain(std::iter::once(self.own)) {
            if weight >= self.quorum {
                break;
            }
            set.push(index);
            weight = weight.checked_add(self.weights[index]).ok_or_else(|| error!("overflow"))?;
        }
        if weight < self.quorum {
            fail!("the whole committee cannot reach its quorum");
        }
        Ok(set)
    }

    /// The heaviest set of other members whose weight stays below the quorum.
    fn below_set(&self) -> Result<Vec<usize>> {
        let mut set = Vec::new();
        let mut weight = 0u64;
        for index in self.others_by_weight() {
            let next = weight.checked_add(self.weights[index]).ok_or_else(|| error!("overflow"))?;
            if next < self.quorum {
                set.push(index);
                weight = next;
            }
        }
        if set.is_empty() {
            fail!("no other member stays below the quorum alone");
        }
        Ok(set)
    }

    fn entry(index: usize, signature: Vec<u8>) -> Result<(i32, Vec<u8>)> {
        Ok((i32::try_from(index)?, signature))
    }

    fn describe(&self, index: usize, signer: &str, session: &str, slot: u32) -> serde_json::Value {
        serde_json::json!({
            "index": index,
            "claimed_seed_position": self.seed_positions.get(index),
            "signed_by": signer,
            "signed_session": session,
            "signed_slot": slot,
        })
    }

    pub(crate) fn craft(
        &self,
        forgery: Forgery,
        kind: VoteKind,
        slot: u32,
        sequence: u64,
    ) -> Result<Crafted> {
        let hash = match kind {
            VoteKind::Skip => UInt256::default(),
            VoteKind::Notarize | VoteKind::Finalize => {
                let mut preimage = FAKE_CANDIDATE_TAG.to_vec();
                preimage.extend_from_slice(&sequence.to_be_bytes());
                UInt256::calc_file_hash(&preimage)
            }
        };
        let vote = unsigned(kind, slot, &hash)?;
        let session = self.session_id.clone();
        let mut entries = Vec::new();
        let mut described = Vec::new();
        let mut valid = Vec::new();
        let honest = |c: &Self,
                      set: &[usize],
                      e: &mut Vec<(i32, Vec<u8>)>,
                      d: &mut Vec<serde_json::Value>,
                      v: &mut Vec<usize>|
         -> Result<()> {
            for index in set {
                e.push(Self::entry(*index, c.sign(*index, &session, &vote)?)?);
                d.push(c.describe(*index, "own index key", "session", slot));
                v.push(*index);
            }
            Ok(())
        };
        match forgery {
            Forgery::ValidQuorum => {
                let set = self.quorum_set()?;
                honest(self, &set, &mut entries, &mut described, &mut valid)?;
            }
            Forgery::BelowQuorum => {
                let set = self.below_set()?;
                honest(self, &set, &mut entries, &mut described, &mut valid)?;
            }
            Forgery::DuplicateSigner => {
                let set = self.below_set()?;
                honest(self, &set, &mut entries, &mut described, &mut valid)?;
                let last = *set.last().ok_or_else(|| error!("empty below-quorum set"))?;
                let mut naive = self.weight_of(&set)?;
                let mut repeats = 0usize;
                while naive < self.quorum {
                    if repeats >= self.weights.len() {
                        fail!("repeats cannot reach the quorum");
                    }
                    entries.push(Self::entry(last, self.sign(last, &session, &vote)?)?);
                    described.push(self.describe(last, "repeated own index key", "session", slot));
                    naive =
                        naive.checked_add(self.weights[last]).ok_or_else(|| error!("overflow"))?;
                    repeats = repeats.checked_add(1).ok_or_else(|| error!("overflow"))?;
                }
            }
            Forgery::ImpersonatedSigner | Forgery::OutsiderSigner => {
                let set = self.quorum_set()?;
                let victim = *set.first().ok_or_else(|| error!("empty quorum set"))?;
                if victim == self.own {
                    fail!("this member cannot impersonate itself");
                }
                for index in &set {
                    if *index != victim {
                        entries.push(Self::entry(*index, self.sign(*index, &session, &vote)?)?);
                        described.push(self.describe(*index, "own index key", "session", slot));
                        valid.push(*index);
                        continue;
                    }
                    if forgery == Forgery::ImpersonatedSigner {
                        entries.push(Self::entry(victim, self.sign(self.own, &session, &vote)?)?);
                        described.push(self.describe(
                            victim,
                            "adversary member key",
                            "session",
                            slot,
                        ));
                    } else {
                        let outsider_seed =
                            self.outsider.ok_or_else(|| error!("no outsider seed supplied"))?;
                        let algorithm = *self
                            .algorithms
                            .get(victim)
                            .ok_or_else(|| error!("no algorithm for {victim}"))?;
                        let outsider =
                            ConsensusKeyStore::from_seed_for_suite(algorithm, &outsider_seed, 0)
                                .map_err(|e| error!("outsider derivation failed: {e}"))?;
                        if self
                            .signers
                            .iter()
                            .any(|s| s.consensus_key() == outsider.consensus_key())
                        {
                            fail!("the outsider seed belongs to the committee");
                        }
                        entries.push(Self::entry(
                            victim,
                            Self::sign_with(&outsider, &session, &vote)?,
                        )?);
                        described.push(self.describe(victim, "outsider key", "session", slot));
                    }
                }
            }
            Forgery::SwappedSigners => {
                let set = self.quorum_set()?;
                if set.len() < 2 {
                    fail!("swapping needs two signers");
                }
                let mut signatures = Vec::new();
                for index in &set {
                    signatures.push(self.sign(*index, &session, &vote)?);
                }
                signatures.swap(0, 1);
                for (position, (index, signature)) in set.iter().zip(signatures).enumerate() {
                    let signer = match position {
                        0 => set[1],
                        1 => set[0],
                        _ => *index,
                    };
                    entries.push(Self::entry(*index, signature)?);
                    described.push(self.describe(
                        *index,
                        &format!("index {signer} key"),
                        "session",
                        slot,
                    ));
                    if signer == *index {
                        valid.push(*index);
                    }
                }
            }
            Forgery::OtherSessionQuorum => {
                let set = self.quorum_set()?;
                let other = self.other_session();
                for index in &set {
                    entries.push(Self::entry(*index, self.sign(*index, &other, &vote)?)?);
                    described.push(self.describe(*index, "own index key", "other session", slot));
                }
            }
            Forgery::OtherSessionCompletes => {
                let set = self.below_set()?;
                honest(self, &set, &mut entries, &mut described, &mut valid)?;
                let other = self.other_session();
                entries.push(Self::entry(self.own, self.sign(self.own, &other, &vote)?)?);
                described.push(self.describe(self.own, "own index key", "other session", slot));
            }
            Forgery::OtherSlotQuorum => {
                let set = self.quorum_set()?;
                let next = slot.checked_add(1).ok_or_else(|| error!("slot overflow"))?;
                let other_vote = unsigned(kind, next, &hash)?;
                for index in &set {
                    entries.push(Self::entry(*index, self.sign(*index, &session, &other_vote)?)?);
                    described.push(self.describe(*index, "own index key", "session", next));
                }
            }
        }
        let mut claimed_weight = 0u64;
        for (index, _) in &entries {
            let index = usize::try_from(*index)?;
            claimed_weight = claimed_weight
                .checked_add(self.weights[index])
                .ok_or_else(|| error!("weight overflow"))?;
        }
        valid.sort_unstable();
        valid.dedup();
        let valid_distinct_weight = self.weight_of(&valid)?;
        let votes = entries
            .into_iter()
            .map(|(who, signature)| VoteSignature { who, signature }.into_boxed())
            .collect();
        let certificate =
            TlCertificate { vote: vote.0, signatures: VoteSignatureSet { votes }.into_boxed() }
                .into_boxed();
        Ok(Crafted {
            certificate,
            slot,
            candidate_hash: (kind != VoteKind::Skip).then_some(hash),
            entries: described,
            claimed_weight,
            valid_distinct_weight,
            expected_valid: forgery == Forgery::ValidQuorum,
        })
    }

    /// A notarization certificate of `hash` at `slot` from the quorum set.
    fn notarization(&self, slot: u32, hash: &UInt256) -> Result<(CertificateBoxed, Vec<usize>)> {
        let vote = unsigned(VoteKind::Notarize, slot, hash)?;
        let set = self.quorum_set()?;
        let mut votes = Vec::new();
        for index in &set {
            let (who, signature) =
                Self::entry(*index, self.sign(*index, &self.session_id, &vote)?)?;
            votes.push(VoteSignature { who, signature }.into_boxed());
        }
        Ok((
            TlCertificate { vote: vote.0, signatures: VoteSignatureSet { votes }.into_boxed() }
                .into_boxed(),
            set,
        ))
    }

    fn own_store(&self) -> Result<&ConsensusKeyStore> {
        self.signers.get(self.own).ok_or_else(|| error!("no own signer"))
    }
}

// ---------------------------------------------------------------------------
// Invalid candidates
// ---------------------------------------------------------------------------

/// The same candidate with a block body that no validator accepts: the
/// block's generation time moves by one second, so its state update no longer
/// matches the state the block claims. The block root, file hash and
/// candidate identity are recomputed and the candidate is signed by `leader`,
/// so the carrier, identity and signature checks all pass and only block
/// validation can refuse it.
pub(crate) fn invalid_candidate(
    candidate: &CandidateData,
    session_id: &SessionId,
    shard: &rtos_block::ShardIdent,
    max_size: usize,
    proto_version: u32,
    leader: &ConsensusKeyStore,
) -> Result<(UInt256, CandidateData)> {
    let CandidateData::Consensus_Block(original) = candidate else {
        fail!("an empty candidate has no block body to invalidate");
    };
    let info =
        extract_block_info_from_candidate(&original.candidate, shard, max_size, proto_version)?
            .ok_or_else(|| error!("candidate carries no block"))?;
    let inner: Candidate =
        consensus_common::utils::deserialize_tl_boxed_object(&original.candidate.to_vec())?;
    let root = read_single_root_boc(&info.data)?;
    let mut block = Block::construct_from_cell(root)?;
    let mut block_info = block.read_info()?;
    let shifted =
        block_info.gen_utime().checked_add(1).ok_or_else(|| error!("block time overflow"))?;
    block_info.set_gen_utime(shifted);
    block.write_info(&block_info)?;
    let cell = block.serialize()?;
    let root_hash = cell.repr_hash().clone();
    let data = write_boc(&cell)?;
    let bytes = match inner {
        Candidate::ValidatorSession_Candidate(c) => {
            let rebuilt = PlainCandidate {
                src: c.src,
                round: c.round,
                root_hash,
                data,
                collated_data: info.collated_data,
            };
            consensus_common::serialize_tl_boxed_object!(&rebuilt.into_boxed())
        }
        Candidate::ValidatorSession_CompressedCandidate(c) => {
            let (compressed, decompressed_size) =
                consensus_common::compression::compress_candidate_data(&data, &info.collated_data)?;
            let rebuilt = CompressedCandidate {
                src: c.src,
                round: c.round,
                root_hash,
                data: compressed,
                decompressed_size: i32::try_from(decompressed_size)?,
            };
            consensus_common::serialize_tl_boxed_object!(&rebuilt.into_boxed())
        }
        Candidate::ValidatorSession_CompressedCandidateV2(_) => {
            fail!("the second compressed candidate carrier is not used by Simplex sessions")
        }
    };
    let slot = u32::try_from(original.slot).map_err(|_| error!("negative candidate slot"))?;
    let parent = match &original.parent {
        CandidateParent::Consensus_CandidateParent(p) => {
            let parent_slot =
                u32::try_from(*p.id.slot()).map_err(|_| error!("negative parent slot"))?;
            Some((SlotIndex::new(parent_slot), p.id.hash()))
        }
        CandidateParent::Consensus_CandidateWithoutParents => None,
    };
    let hash = compute_candidate_id_hash_from_bytes(
        SlotIndex::new(slot),
        &bytes,
        parent,
        shard,
        max_size,
        proto_version,
    )?;
    let preimage =
        create_data_to_sign(session_id, &create_candidate_id_to_sign(SlotIndex::new(slot), &hash));
    let signature = leader
        .sign_consensus(&preimage)
        .map_err(|e| error!("leader signing failed: {e}"))?
        .bytes
        .to_vec();
    let mut forged = original.clone();
    forged.candidate = bytes;
    forged.signature = signature;
    Ok((hash, CandidateData::Consensus_Block(forged)))
}

// ---------------------------------------------------------------------------
// The per-session controller
// ---------------------------------------------------------------------------

/// Where crafted traffic leaves the member.
pub(crate) trait Outbox {
    /// One message to every other validator of the session.
    fn send_to_validators(&self, bytes: Vec<u8>);
    /// The ordinary candidate broadcast (which also serves later requests).
    fn broadcast_candidate(&self, slot: u32, hash: UInt256, candidate: CandidateData);
    /// Serve a candidate to requests without broadcasting it.
    fn cache_candidate(&self, slot: u32, hash: UInt256, candidate: CandidateData);
    /// Serialized candidate bytes broadcast for `slot` as they are.
    fn broadcast_raw_candidate(&self, slot: u32, bytes: Vec<u8>);
    /// Candidate bytes for `slot` as one crafted two-step FEC broadcast.
    fn broadcast_fec_fault(&self, slot: u32, bytes: Vec<u8>, fault: FecFault, label: String);
}

/// What the controller needs from the running session.
pub(crate) struct SessionView<'a> {
    pub(crate) description: &'a SessionDescription,
    pub(crate) first_non_finalized_slot: u32,
}

enum Armed {
    CertificateFirst {
        sequence: u64,
        delay: Duration,
        withhold: bool,
        committee: Committee,
    },
    LateInvalid {
        sequence: u64,
        delay: Duration,
        committee: Committee,
        window: Option<u32>,
        receipt: serde_json::Value,
    },
    WireFaults(Box<WireFaultsArm>),
}

/// An armed `wire_faults` command: the faults still to send and the window
/// they are being sent in.
struct WireFaultsArm {
    sequence: u64,
    queue: VecDeque<WireFault>,
    committee: Committee,
    window: Option<u32>,
    material: Option<Material>,
    receipt: serde_json::Value,
}

struct Pending {
    due: Instant,
    sequence: u64,
    slot: u32,
    hash: UInt256,
    candidate: CandidateData,
    receipt: serde_json::Value,
}

struct SlowWatch {
    sequence: u64,
    until_unix_ms: u64,
    delayed_before: u64,
}

/// An armed `resigned_vote`: the next own vote of `kind` cast after
/// `armed_at` goes out again `delay` later with a fresh signature.
struct ResignArm {
    sequence: u64,
    kind: VoteKind,
    delay: Duration,
    armed_at: Instant,
    committee: Committee,
    receipt: serde_json::Value,
}

/// The same signed event with a fresh randomized signature by the member's
/// own key: identical unsigned vote, different signature bytes, and both
/// signatures verify under the member's session key.
pub(crate) struct Resigned {
    pub(crate) vote: SimplexVote,
    pub(crate) differing_bytes: usize,
}

pub(crate) fn resign_own_vote(
    description: &SessionDescription,
    own: &ConsensusKeyStore,
    original: &SimplexVote,
) -> Result<Resigned> {
    let index = description
        .local_validator_index()
        .ok_or_else(|| error!("only a committee member re-signs its own vote"))?;
    let key = description.get_source_public_key(index);
    if key.pq_key() != Some(own.consensus_key()) {
        fail!("the supplied seed does not sign as this member");
    }
    let session = description.get_session_id();
    let preimage = create_data_to_sign(session, &serialize_unsigned_vote(&original.vote));
    if key.verify_simplex(&preimage, &original.signature).is_err() {
        fail!("the recorded own vote does not verify under the member's key");
    }
    // A randomized signer: a repeat matching the original bytes is retried once.
    for _ in 0..2 {
        let signature = own
            .sign_consensus(&preimage)
            .map_err(|e| error!("adversary signing failed: {e}"))?
            .bytes
            .to_vec();
        if signature == original.signature.as_slice() {
            continue;
        }
        if key.verify_simplex(&preimage, &signature).is_err() {
            fail!("the fresh signature does not verify under the member's key");
        }
        let differing = differing_bytes(&original.signature, &signature);
        return Ok(Resigned {
            vote: SimplexVote { vote: original.vote.clone(), signature: signature.into() },
            differing_bytes: differing,
        });
    }
    fail!("the signer repeated the original signature bytes")
}

pub(crate) struct Adversary {
    control: Option<PathBuf>,
    next_sequence: u64,
    last_poll: Option<Instant>,
    armed: Option<Armed>,
    /// A leader window still withheld by an executed late-invalid action,
    /// kept apart so a new candidate action can be armed meanwhile.
    withholding: Option<u32>,
    pending: Vec<Pending>,
    slow: Option<SlowWatch>,
    resign: Option<ResignArm>,
    failed: bool,
}

fn json_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

impl Adversary {
    pub(crate) fn from_environment() -> Self {
        Self::with_control(std::env::var_os(CONTROL).map(PathBuf::from))
    }

    pub(crate) fn with_control(control: Option<PathBuf>) -> Self {
        Self {
            control,
            next_sequence: 1,
            last_poll: None,
            armed: None,
            withholding: None,
            pending: Vec::new(),
            slow: None,
            resign: None,
            failed: false,
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.control.is_some() && !self.failed
    }

    /// Run due work and the next command, if any. Returns when to call again.
    pub(crate) fn tick(&mut self, view: &SessionView, outbox: &dyn Outbox) -> Option<Duration> {
        let control = match &self.control {
            Some(control) if !self.failed => control.clone(),
            _ => return None,
        };
        if let Err(error) = self.tick_inner(&control, view, outbox) {
            // A malformed control stops this controller; the node keeps running
            // honestly and the fixture sees the failure receipt.
            log::error!("ADVERSARY_TEST: control failed: {error}");
            let _ = write_new(
                &control.join(format!("failure-{:04}.json", self.next_sequence)),
                serde_json::json!({"sequence": self.next_sequence, "error": error.to_string(),
                    "pid": std::process::id()})
                .to_string()
                .as_bytes(),
            );
            self.failed = true;
            return None;
        }
        let now = Instant::now();
        let mut wake = POLL_PERIOD;
        for pending in &self.pending {
            wake = wake.min(pending.due.saturating_duration_since(now));
        }
        if self.resign.is_some() {
            // An own vote can be cast at any moment; look for it promptly.
            wake = wake.min(RESIGN_POLL_PERIOD);
        }
        Some(wake)
    }

    /// Broadcast the armed re-signed copy once its own vote has been cast and
    /// the delay has passed.
    fn resign_due(
        &mut self,
        control: &Path,
        view: &SessionView,
        outbox: &dyn Outbox,
    ) -> Result<()> {
        let Some(arm) = &self.resign else {
            return Ok(());
        };
        let session = view.description.get_session_id();
        let Some(original) = newest_own_vote(session, arm.kind, arm.armed_at) else {
            return Ok(());
        };
        if original.recorded_at.elapsed() < arm.delay {
            return Ok(());
        }
        let Some(arm) = self.resign.take() else {
            return Ok(());
        };
        let resigned =
            resign_own_vote(view.description, arm.committee.own_store()?, &original.vote)?;
        let wire = view.description.opts().wire_profile;
        let original_bytes = wire.serialize(&original.vote.clone().into_boxed())?;
        let resigned_bytes = wire.serialize(&resigned.vote.clone().into_boxed())?;
        outbox.send_to_validators(resigned_bytes.clone());
        let (slot, hash) = vote_target(&original.vote.vote);
        let unsigned = serialize_unsigned_vote(&original.vote.vote);
        let mut receipt = arm.receipt;
        receipt["action"] = serde_json::json!("resigned_vote");
        receipt["vote"] = serde_json::to_value(arm.kind)?;
        receipt["slot"] = serde_json::json!(slot);
        receipt["candidate_hash"] = serde_json::json!(hash.map(|h| h.to_hex_string()));
        receipt["unsigned_vote_sha256"] =
            serde_json::json!(json_hex(UInt256::calc_file_hash(&unsigned).as_slice()));
        receipt["original_signature"] = serde_json::json!(json_hex(&original.vote.signature));
        receipt["resigned_signature"] = serde_json::json!(json_hex(&resigned.vote.signature));
        receipt["signature_bytes"] = serde_json::json!(original.vote.signature.len());
        receipt["differing_signature_bytes"] = serde_json::json!(resigned.differing_bytes);
        receipt["original_payload_sha256"] =
            serde_json::json!(json_hex(UInt256::calc_file_hash(&original_bytes).as_slice()));
        receipt["resigned_payload_sha256"] =
            serde_json::json!(json_hex(UInt256::calc_file_hash(&resigned_bytes).as_slice()));
        receipt["both_signatures_verify"] = serde_json::json!(true);
        receipt["original_cast_at_unix_ms"] = serde_json::json!(original.recorded_at_unix_ms);
        receipt["first_non_finalized_slot"] = serde_json::json!(view.first_non_finalized_slot);
        receipt["sent_at_unix_ms"] = serde_json::json!(unix_ms());
        log::warn!(
            "ADVERSARY_TEST: sequence={} re-signed own {:?} vote slot={slot} resent with {} \
             differing signature bytes",
            arm.sequence,
            arm.kind,
            resigned.differing_bytes
        );
        write_receipt(control, arm.sequence, &receipt)
    }

    fn tick_inner(
        &mut self,
        control: &Path,
        view: &SessionView,
        outbox: &dyn Outbox,
    ) -> Result<()> {
        let now = Instant::now();
        let mut index = 0;
        while index < self.pending.len() {
            if self.pending[index].due > now {
                index += 1;
                continue;
            }
            let pending = self.pending.swap_remove(index);
            outbox.broadcast_candidate(pending.slot, pending.hash.clone(), pending.candidate);
            let mut receipt = pending.receipt;
            receipt["candidate_broadcast_at_unix_ms"] = serde_json::json!(unix_ms());
            log::warn!(
                "ADVERSARY_TEST: sequence={} delayed candidate broadcast slot={} hash={}",
                pending.sequence,
                pending.slot,
                pending.hash.to_hex_string()
            );
            write_receipt(control, pending.sequence, &receipt)?;
        }
        if let Some(watch) = &self.slow {
            if unix_ms() >= watch.until_unix_ms {
                let delayed =
                    SLOW_DELAYED.load(Ordering::Relaxed).saturating_sub(watch.delayed_before);
                write_new(
                    &control.join(format!("slow-{:04}.json", watch.sequence)),
                    serde_json::json!({"sequence": watch.sequence, "delayed_verifications": delayed,
                        "ended_at_unix_ms": unix_ms(), "pid": std::process::id()})
                    .to_string()
                    .as_bytes(),
                )?;
                log::warn!(
                    "ADVERSARY_TEST: slow verification ended after {delayed} delayed checks"
                );
                self.slow = None;
            }
        }
        self.resign_due(control, view, outbox)?;
        if self.last_poll.is_some_and(|last| now.duration_since(last) < POLL_PERIOD) {
            return Ok(());
        }
        self.last_poll = Some(now);
        require_directory(control)?;
        let path = control.join(format!("command-{:04}.json", self.next_sequence));
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok(());
        }
        let bytes = bounded(&path)?;
        let command: Command = serde_json::from_slice(&bytes)?;
        if command.sequence != self.next_sequence {
            fail!("adversary command sequence {} out of order", command.sequence);
        }
        let next = self.next_sequence.checked_add(1).ok_or_else(|| error!("sequence overflow"))?;
        if command.session_id != view.description.get_session_id().to_hex_string() {
            self.next_sequence = next;
            return Ok(());
        }
        command.validate()?;
        self.execute(control, command, view, outbox)?;
        self.next_sequence = next;
        Ok(())
    }

    fn execute(
        &mut self,
        control: &Path,
        command: Command,
        view: &SessionView,
        outbox: &dyn Outbox,
    ) -> Result<()> {
        if let Action::RetiredMember { case, vote, slots_ahead } = &command.action {
            return execute_retired(control, &command, *case, *vote, *slots_ahead, view, outbox);
        }
        let committee = if command.needs_committee() {
            let seeds = command.signer_seeds.iter().map(|s| seed(s)).collect::<Result<Vec<_>>>()?;
            let outsider = command.outsider_seed.as_deref().map(seed).transpose()?;
            Some(Committee::new(view.description, &seeds, outsider)?)
        } else {
            None
        };
        let sequence = command.sequence;
        let base = serde_json::json!({
            "schema": 1,
            "sequence": sequence,
            "session_id": command.session_id,
            "pid": std::process::id(),
            "local_index": view.description.local_validator_index().map(|i| i.value()),
            "accepted_at_unix_ms": unix_ms(),
        });
        match (command.action, committee) {
            (Action::ForgedCertificate { forgery, vote, slots_ahead }, Some(committee)) => {
                let slot = view
                    .first_non_finalized_slot
                    .checked_add(slots_ahead)
                    .ok_or_else(|| error!("slot overflow"))?;
                let crafted = committee.craft(forgery, vote, slot, sequence)?;
                let bytes = view.description.opts().wire_profile.serialize(&crafted.certificate)?;
                let payload_sha256 = json_hex(UInt256::calc_file_hash(&bytes).as_slice());
                outbox.send_to_validators(bytes);
                let mut receipt = base;
                receipt["action"] = serde_json::json!("forged_certificate");
                receipt["forgery"] = serde_json::to_value(forgery)?;
                receipt["vote"] = serde_json::to_value(vote)?;
                receipt["slot"] = serde_json::json!(crafted.slot);
                receipt["first_non_finalized_slot"] =
                    serde_json::json!(view.first_non_finalized_slot);
                receipt["candidate_hash"] =
                    serde_json::json!(crafted.candidate_hash.map(|h| h.to_hex_string()));
                receipt["entries"] = serde_json::json!(crafted.entries);
                receipt["claimed_weight"] = serde_json::json!(crafted.claimed_weight);
                receipt["valid_distinct_weight"] = serde_json::json!(crafted.valid_distinct_weight);
                receipt["quorum_weight"] = serde_json::json!(committee.quorum);
                receipt["expected_valid"] = serde_json::json!(crafted.expected_valid);
                receipt["payload_sha256"] = serde_json::json!(payload_sha256);
                receipt["sent_at_unix_ms"] = serde_json::json!(unix_ms());
                log::warn!(
                    "ADVERSARY_TEST: sequence={sequence} sent {forgery:?} {vote:?} certificate slot={slot}"
                );
                write_receipt(control, sequence, &receipt)
            }
            (Action::CertificateBeforeCandidate { delay_ms, withhold }, Some(committee)) => {
                self.retire_executed();
                if self.armed.is_some() {
                    fail!("an adversary candidate action is already armed");
                }
                log::warn!(
                    "ADVERSARY_TEST: sequence={sequence} armed certificate-before-candidate"
                );
                self.armed = Some(Armed::CertificateFirst {
                    sequence,
                    delay: Duration::from_millis(delay_ms),
                    withhold,
                    committee,
                });
                Ok(())
            }
            (Action::LateInvalidCandidate { delay_ms }, Some(committee)) => {
                self.retire_executed();
                if self.armed.is_some() {
                    fail!("an adversary candidate action is already armed");
                }
                log::warn!("ADVERSARY_TEST: sequence={sequence} armed late invalid candidate");
                self.armed = Some(Armed::LateInvalid {
                    sequence,
                    delay: Duration::from_millis(delay_ms),
                    committee,
                    window: None,
                    receipt: base,
                });
                Ok(())
            }
            (Action::WireFaults { faults }, Some(committee)) => {
                self.retire_executed();
                if self.armed.is_some() {
                    fail!("an adversary candidate action is already armed");
                }
                committee.own_store()?;
                let mut receipt = base;
                receipt["action"] = serde_json::json!("wire_faults");
                receipt["faults"] = serde_json::to_value(&faults)?;
                receipt["sent"] = serde_json::json!([]);
                log::warn!(
                    "ADVERSARY_TEST: sequence={sequence} armed {} wire faults",
                    faults.len()
                );
                self.armed = Some(Armed::WireFaults(Box::new(WireFaultsArm {
                    sequence,
                    queue: faults.into_iter().collect(),
                    committee,
                    window: None,
                    material: None,
                    receipt,
                })));
                Ok(())
            }
            (Action::SlowVerification { delay_ms, duration_ms }, None) => {
                let until = unix_ms().checked_add(duration_ms).ok_or_else(|| error!("overflow"))?;
                let before = arm_slow_verification(delay_ms, until);
                self.slow =
                    Some(SlowWatch { sequence, until_unix_ms: until, delayed_before: before });
                let mut receipt = base;
                receipt["action"] = serde_json::json!("slow_verification");
                receipt["delay_ms"] = serde_json::json!(delay_ms);
                receipt["until_unix_ms"] = serde_json::json!(until);
                log::warn!(
                    "ADVERSARY_TEST: sequence={sequence} slow verification {delay_ms} ms for {duration_ms} ms"
                );
                write_receipt(control, sequence, &receipt)
            }
            (Action::ResignedVote { vote, delay_ms }, Some(committee)) => {
                if self.resign.is_some() {
                    fail!("a resigned-vote action is already armed");
                }
                // The own key must be the member's session key before arming.
                committee.own_store()?;
                log::warn!("ADVERSARY_TEST: sequence={sequence} armed resigned {vote:?} vote");
                self.resign = Some(ResignArm {
                    sequence,
                    kind: vote,
                    delay: Duration::from_millis(delay_ms),
                    armed_at: Instant::now(),
                    committee,
                    receipt: base,
                });
                Ok(())
            }
            (Action::ResignedCertificate { vote, slots_ahead }, Some(committee)) => {
                let slot = view
                    .first_non_finalized_slot
                    .checked_add(slots_ahead)
                    .ok_or_else(|| error!("slot overflow"))?;
                let wire = view.description.opts().wire_profile;
                // Two independent signings of the same valid quorum: the same
                // event, signers and order, every signature freshly randomized.
                let first = committee.craft(Forgery::ValidQuorum, vote, slot, sequence)?;
                let second = committee.craft(Forgery::ValidQuorum, vote, slot, sequence)?;
                let entries = |crafted: &Crafted| -> Result<Vec<(i32, Vec<u8>)>> {
                    let CertificateBoxed::Consensus_Simplex_Certificate(c) = &crafted.certificate;
                    let rtos_api::ton::consensus::simplex::VoteSignatureSet::Consensus_Simplex_VoteSignatureSet(set) =
                        &c.signatures;
                    Ok(set.votes.iter().map(|v| (*v.who(), v.signature().to_vec())).collect())
                };
                let (a, b) = (entries(&first)?, entries(&second)?);
                if a.len() != b.len()
                    || a.iter().zip(&b).any(|((wa, sa), (wb, sb))| wa != wb || sa == sb)
                {
                    fail!("the re-signed certificate does not differ in every signature only");
                }
                let first_bytes = wire.serialize(&first.certificate)?;
                let second_bytes = wire.serialize(&second.certificate)?;
                outbox.send_to_validators(first_bytes.clone());
                let first_sent = unix_ms();
                outbox.send_to_validators(second_bytes.clone());
                let second_sent = unix_ms();
                let describe = |list: &[(i32, Vec<u8>)]| -> Vec<serde_json::Value> {
                    list.iter()
                        .map(|(who, signature)| {
                            serde_json::json!({"index": who, "signature": json_hex(signature)})
                        })
                        .collect()
                };
                let differing: Vec<usize> =
                    a.iter().zip(&b).map(|((_, sa), (_, sb))| differing_bytes(sa, sb)).collect();
                let mut receipt = base;
                receipt["action"] = serde_json::json!("resigned_certificate");
                receipt["vote"] = serde_json::to_value(vote)?;
                receipt["slot"] = serde_json::json!(slot);
                receipt["first_non_finalized_slot"] =
                    serde_json::json!(view.first_non_finalized_slot);
                receipt["candidate_hash"] =
                    serde_json::json!(first.candidate_hash.map(|h| h.to_hex_string()));
                receipt["signers"] =
                    serde_json::json!(a.iter().map(|(who, _)| *who).collect::<Vec<_>>());
                receipt["claimed_weight"] = serde_json::json!(first.claimed_weight);
                receipt["quorum_weight"] = serde_json::json!(committee.quorum);
                receipt["first"] = serde_json::json!({
                    "payload_sha256": json_hex(UInt256::calc_file_hash(&first_bytes).as_slice()),
                    "entries": describe(&a), "sent_at_unix_ms": first_sent});
                receipt["second"] = serde_json::json!({
                    "payload_sha256": json_hex(UInt256::calc_file_hash(&second_bytes).as_slice()),
                    "entries": describe(&b), "sent_at_unix_ms": second_sent});
                receipt["differing_signature_bytes"] = serde_json::json!(differing);
                receipt["sent_at_unix_ms"] = serde_json::json!(first_sent);
                log::warn!(
                    "ADVERSARY_TEST: sequence={sequence} sent {vote:?} certificate slot={slot} \
                     twice with fresh signatures"
                );
                write_receipt(control, sequence, &receipt)
            }
            _ => fail!("adversary command lacks the signers its action needs"),
        }
    }

    /// An executed late-invalid action keeps only its withheld window.
    fn retire_executed(&mut self) {
        if let Some(Armed::LateInvalid { window: Some(window), .. }) = &self.armed {
            self.withholding = Some(*window);
            self.armed = None;
        }
    }

    /// Called with each own sealed candidate instead of broadcasting it.
    /// Returns the candidate when it is to be broadcast now, as usual.
    pub(crate) fn on_own_candidate(
        &mut self,
        control_view: &SessionView,
        outbox: &dyn Outbox,
        slot: u32,
        hash: UInt256,
        candidate: CandidateData,
    ) -> Option<(u32, UInt256, CandidateData)> {
        let control = self.control.clone()?;
        if self.failed || (self.armed.is_none() && self.withholding.is_none()) {
            return Some((slot, hash, candidate));
        }
        match self.hold(&control, control_view, outbox, slot, &hash, &candidate) {
            Ok(true) => None,
            Ok(false) => Some((slot, hash, candidate)),
            Err(error) => {
                log::error!("ADVERSARY_TEST: candidate action failed: {error}");
                let _ = write_new(
                    &control.join(format!("failure-candidate-{slot}.json")),
                    serde_json::json!({"slot": slot, "error": error.to_string(),
                        "pid": std::process::id()})
                    .to_string()
                    .as_bytes(),
                );
                self.armed = None;
                self.failed = true;
                Some((slot, hash, candidate))
            }
        }
    }

    fn hold(
        &mut self,
        control: &Path,
        view: &SessionView,
        outbox: &dyn Outbox,
        slot: u32,
        hash: &UInt256,
        candidate: &CandidateData,
    ) -> Result<bool> {
        let description = view.description;
        let spw = description.opts().slots_per_leader_window;
        if spw == 0 {
            fail!("zero slots per leader window");
        }
        let window = slot / spw;
        let first_in_window = slot.is_multiple_of(spw);
        let is_block = matches!(candidate, CandidateData::Consensus_Block(_));
        if let Some(held) = self.withholding {
            if held == window {
                return Ok(true);
            }
            self.withholding = None;
        }
        match self.armed.take() {
            None => Ok(false),
            Some(Armed::WireFaults(arm)) => {
                self.wire_fault(control, view, outbox, *arm, (slot, window), hash, candidate)
            }
            Some(Armed::CertificateFirst { sequence, delay, withhold, committee }) => {
                if !first_in_window || !is_block {
                    self.armed =
                        Some(Armed::CertificateFirst { sequence, delay, withhold, committee });
                    return Ok(false);
                }
                let (certificate, signers) = committee.notarization(slot, hash)?;
                let bytes = description.opts().wire_profile.serialize(&certificate)?;
                let certificate_sha256 = json_hex(UInt256::calc_file_hash(&bytes).as_slice());
                outbox.send_to_validators(bytes);
                let sent = unix_ms();
                let receipt = serde_json::json!({
                    "schema": 1,
                    "sequence": sequence,
                    "action": "certificate_before_candidate",
                    "session_id": description.get_session_id().to_hex_string(),
                    "pid": std::process::id(),
                    "local_index": description.local_validator_index().map(|i| i.value()),
                    "slot": slot,
                    "window": window,
                    "candidate_hash": hash.to_hex_string(),
                    "certificate_signers": signers,
                    "certificate_sha256": certificate_sha256,
                    "certificate_sent_at_unix_ms": sent,
                    "delay_ms": u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                    "withheld": withhold,
                });
                log::warn!(
                    "ADVERSARY_TEST: sequence={sequence} notarization certificate sent before candidate slot={slot} hash={}",
                    hash.to_hex_string()
                );
                if withhold {
                    outbox.cache_candidate(slot, hash.clone(), candidate.clone());
                    write_receipt(control, sequence, &receipt)?;
                } else {
                    self.pending.push(Pending {
                        due: Instant::now() + delay,
                        sequence,
                        slot,
                        hash: hash.clone(),
                        candidate: candidate.clone(),
                        receipt,
                    });
                }
                Ok(true)
            }
            Some(Armed::LateInvalid {
                sequence,
                delay,
                committee,
                window: armed_window,
                mut receipt,
            }) => {
                match armed_window {
                    Some(held) if held == window => {
                        // The rest of the withheld window is never broadcast.
                        if let Some(list) = receipt["withheld_slots"].as_array_mut() {
                            list.push(
                                serde_json::json!({"slot": slot, "hash": hash.to_hex_string()}),
                            );
                        }
                        self.armed = Some(Armed::LateInvalid {
                            sequence,
                            delay,
                            committee,
                            window: armed_window,
                            receipt,
                        });
                        Ok(true)
                    }
                    Some(_) => {
                        // The withheld window is over: this candidate goes out as usual.
                        Ok(false)
                    }
                    None if !first_in_window || !is_block => {
                        self.armed = Some(Armed::LateInvalid {
                            sequence,
                            delay,
                            committee,
                            window: None,
                            receipt,
                        });
                        Ok(false)
                    }
                    None => {
                        let max_size = description
                            .opts()
                            .max_block_size
                            .saturating_add(description.opts().max_collated_data_size)
                            .saturating_add(1024);
                        let (invalid_hash, invalid) = invalid_candidate(
                            candidate,
                            description.get_session_id(),
                            description.get_shard(),
                            max_size,
                            description.opts().proto_version,
                            committee.own_store()?,
                        )?;
                        receipt["action"] = serde_json::json!("late_invalid_candidate");
                        receipt["slot"] = serde_json::json!(slot);
                        receipt["window"] = serde_json::json!(window);
                        receipt["honest_candidate_hash"] = serde_json::json!(hash.to_hex_string());
                        receipt["invalid_candidate_hash"] =
                            serde_json::json!(invalid_hash.to_hex_string());
                        receipt["withheld_at_unix_ms"] = serde_json::json!(unix_ms());
                        receipt["delay_ms"] =
                            serde_json::json!(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX));
                        receipt["withheld_slots"] =
                            serde_json::json!([{"slot": slot, "hash": hash.to_hex_string()}]);
                        log::warn!(
                            "ADVERSARY_TEST: sequence={sequence} withheld window {window}; invalid candidate slot={slot} hash={} due in {} ms",
                            invalid_hash.to_hex_string(),
                            delay.as_millis()
                        );
                        self.pending.push(Pending {
                            due: Instant::now() + delay,
                            sequence,
                            slot,
                            hash: invalid_hash,
                            candidate: invalid,
                            receipt: receipt.clone(),
                        });
                        self.armed = Some(Armed::LateInvalid {
                            sequence,
                            delay,
                            committee,
                            window: Some(window),
                            receipt,
                        });
                        Ok(true)
                    }
                }
            }
        }
    }
}

impl Adversary {
    /// Send the next wire fault in place of an own candidate for `slot`.
    /// A fault run starts at the first slot of an own window holding a block,
    /// and withholds every own slot of each window it uses.
    fn wire_fault(
        &mut self,
        control: &Path,
        view: &SessionView,
        outbox: &dyn Outbox,
        mut arm: WireFaultsArm,
        (slot, window): (u32, u32),
        hash: &UInt256,
        candidate: &CandidateData,
    ) -> Result<bool> {
        let description = view.description;
        let spw = description.opts().slots_per_leader_window;
        let opts = description.opts();
        let limits = crate::utils::CandidateLimits::session(
            opts.max_block_size,
            opts.max_collated_data_size,
        );
        // The authorized broadcast size of the session overlay (C++
        // `private-overlay.cpp`): block plus collated data plus 1 MiB.
        let broadcast_limit =
            opts.max_block_size.saturating_add(opts.max_collated_data_size).saturating_add(1 << 20);
        if arm.window != Some(window) {
            let starts = slot.is_multiple_of(spw.max(1))
                && matches!(candidate, CandidateData::Consensus_Block(_));
            if !starts {
                self.armed = Some(Armed::WireFaults(Box::new(arm)));
                return Ok(false);
            }
            arm.window = Some(window);
        }
        // Payloads are built from this slot's own block; an empty own
        // candidate later in the window reuses the last block.
        if matches!(candidate, CandidateData::Consensus_Block(_)) {
            arm.material =
                Some(Material::of(candidate, description.get_shard(), limits, opts.proto_version)?);
        }
        let Some(fault) = arm.queue.pop_front() else {
            fail!("an armed wire fault run has no fault left");
        };
        let wire = opts.wire_profile;
        let label = format!("sequence={} slot={slot} fault={fault:?}", arm.sequence);
        let mut entry = serde_json::json!({
            "slot": slot,
            "window": window,
            "fault": fault,
            "control": fault.is_control(),
            "honest_candidate_hash": hash.to_hex_string(),
        });
        if let Some(fec) = fault.fec(broadcast_limit)? {
            let bytes = wire.serialize(candidate)?;
            entry["carrier"] = serde_json::json!("fec");
            entry["fec"] = serde_json::json!(format!("{fec:?}"));
            entry["payload_sha256"] =
                serde_json::json!(json_hex(UInt256::calc_file_hash(&bytes).as_slice()));
            entry["payload_size"] = serde_json::json!(bytes.len());
            entry["broadcast_limit"] = serde_json::json!(broadcast_limit);
            outbox.broadcast_fec_fault(slot, bytes, fec, label);
        } else {
            let material =
                arm.material.as_ref().ok_or_else(|| error!("a fault run has no material"))?;
            let inner = material.payload(fault, limits.payload)?;
            let signature = if fault.is_control() {
                // The control keeps the honest candidate's identity and signature.
                let CandidateData::Consensus_Block(block) = candidate else {
                    fail!("control {fault:?} needs an own block in slot {slot}");
                };
                block.signature.to_vec()
            } else {
                let fake = UInt256::calc_file_hash(&inner);
                let preimage = create_data_to_sign(
                    description.get_session_id(),
                    &create_candidate_id_to_sign(SlotIndex::new(slot), &fake),
                );
                arm.committee
                    .own_store()?
                    .sign_consensus(&preimage)
                    .map_err(|e| error!("adversary signing failed: {e}"))?
                    .bytes
                    .to_vec()
            };
            let crafted = TlBlockCandidate {
                slot: i32::try_from(slot)?,
                candidate: inner.clone(),
                parent: parent_of(candidate),
                signature: signature.into(),
            }
            .into_boxed();
            let bytes = wire.serialize(&crafted)?;
            entry["carrier"] = serde_json::json!("candidate");
            entry["candidate_size"] = serde_json::json!(inner.len());
            entry["payload_sha256"] =
                serde_json::json!(json_hex(UInt256::calc_file_hash(&bytes).as_slice()));
            entry["payload_size"] = serde_json::json!(bytes.len());
            entry["decompression_limit"] = serde_json::json!(limits.payload);
            outbox.broadcast_raw_candidate(slot, bytes);
        }
        entry["sent_at_unix_ms"] = serde_json::json!(unix_ms());
        log::warn!("ADVERSARY_TEST: {} sent wire fault {fault:?} slot={slot}", arm.sequence);
        if let Some(list) = arm.receipt["sent"].as_array_mut() {
            list.push(entry);
        }
        if arm.queue.is_empty() {
            arm.receipt["completed_at_unix_ms"] = serde_json::json!(unix_ms());
            write_receipt(control, arm.sequence, &arm.receipt)?;
            // The rest of the last window stays withheld.
            self.withholding = Some(window);
        } else {
            self.armed = Some(Armed::WireFaults(Box::new(arm)));
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// A retired member's traffic into a session it no longer belongs to
// ---------------------------------------------------------------------------

/// What a member of an earlier set, outside this session's committee, sends
/// to the session's validators. Every case must be refused: the sender holds
/// no index here and its retired key signs for no current member.
#[derive(Deserialize, Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RetiredCase {
    /// A vote for one of this session's slots, signed by the retired key over
    /// this session.
    OldKeyVote,
    /// The same vote signed by the retired key over the session the member
    /// belonged to.
    OldSessionVote,
    /// Valid signatures of current members below the quorum, completed by the
    /// retired key's signature under the index of a current member: the
    /// retired key claims a seat it does not hold.
    ClaimedMemberCertificate,
    /// A quorum of current members' own keys, signed over the session the
    /// retired member belonged to.
    OldSessionQuorum,
}

/// One crafted retired-member message and what it claims.
pub(crate) struct RetiredCrafted {
    pub(crate) bytes: Vec<u8>,
    pub(crate) message: &'static str,
    pub(crate) candidate_hash: Option<UInt256>,
    pub(crate) entries: Vec<serde_json::Value>,
    pub(crate) claimed_weight: u64,
    pub(crate) valid_distinct_weight: u64,
}

/// The retired key and the current members this observer can sign as.
pub(crate) struct RetiredSender {
    session_id: SessionId,
    old_session_id: SessionId,
    retired: ConsensusKeyStore,
    weights: Vec<u64>,
    quorum: u64,
    /// The store of each current member whose public test seed was supplied.
    members: Vec<Option<ConsensusKeyStore>>,
}

impl RetiredSender {
    pub(crate) fn new(
        description: &SessionDescription,
        retired_seed: &[u8; 32],
        retired_algorithm: u16,
        member_seeds: &[[u8; 32]],
        old_session_id: SessionId,
    ) -> Result<Self> {
        if let Some(index) = description.local_validator_index() {
            fail!("a retired member holds no index in the session it sends to, not {index}");
        }
        let session_id = description.get_session_id().clone();
        if old_session_id == session_id {
            fail!("the retired session must differ from the receiving session");
        }
        let total = description.get_total_nodes();
        if total == 0 {
            fail!("the receiving session has no committee");
        }
        let retired = ConsensusKeyStore::from_seed_for_suite(retired_algorithm, retired_seed, 0)
            .map_err(|e| error!("retired key derivation failed: {e}"))?;
        let mut weights = Vec::with_capacity(total);
        let mut members = Vec::with_capacity(total);
        for index in 0..total {
            let index32 = u32::try_from(index)?;
            let key = description
                .get_source_public_key(ValidatorIndex::new(index32))
                .pq_key()
                .ok_or_else(|| error!("retired traffic requires post-quantum session keys"))?;
            if key.public_key == retired.consensus_key().public_key {
                fail!("the retired key is the key of current member {index}");
            }
            let mut found = None;
            for candidate in member_seeds {
                let store = ConsensusKeyStore::from_seed_for_suite(key.algorithm_id, candidate, 0)
                    .map_err(|e| error!("public test seed derivation failed: {e}"))?;
                if store.consensus_key() == key {
                    found = Some(store);
                    break;
                }
            }
            weights.push(description.get_node_weight(ValidatorIndex::new(index32)));
            members.push(found);
        }
        Ok(Self {
            session_id,
            old_session_id,
            retired,
            weights,
            quorum: description.get_threshold_66(),
            members,
        })
    }

    /// The retired key's public key digest, for the fixture's record.
    pub(crate) fn retired_key_sha256(&self) -> String {
        json_hex(UInt256::calc_file_hash(&self.retired.consensus_key().public_key).as_slice())
    }

    /// Seeded members by descending weight (index breaks ties).
    fn seeded_by_weight(&self) -> Vec<usize> {
        let mut seeded: Vec<usize> = (0..self.members.len())
            .filter(|index| self.members.get(*index).is_some_and(|m| m.is_some()))
            .collect();
        seeded.sort_by(|a, b| self.weights[*b].cmp(&self.weights[*a]).then(a.cmp(b)));
        seeded
    }

    fn weight(&self, index: usize) -> Result<u64> {
        self.weights.get(index).copied().ok_or_else(|| error!("bad index {index}"))
    }

    fn member_sign(
        &self,
        index: usize,
        session: &SessionId,
        vote: &UInt256Vote,
    ) -> Result<Vec<u8>> {
        let store = self
            .members
            .get(index)
            .and_then(Option::as_ref)
            .ok_or_else(|| error!("no seed for current member {index}"))?;
        Committee::sign_with(store, session, vote)
    }

    fn describe(index: usize, signer: &str, session: &str, slot: u32) -> serde_json::Value {
        serde_json::json!({
            "index": index,
            "signed_by": signer,
            "signed_session": session,
            "signed_slot": slot,
        })
    }

    pub(crate) fn craft(
        &self,
        case: RetiredCase,
        kind: VoteKind,
        slot: u32,
        sequence: u64,
        wire: rtos_api::WireProfile,
    ) -> Result<RetiredCrafted> {
        let hash = match kind {
            VoteKind::Skip => UInt256::default(),
            VoteKind::Notarize | VoteKind::Finalize => {
                let mut preimage = FAKE_CANDIDATE_TAG.to_vec();
                preimage.extend_from_slice(b"-retired-");
                preimage.extend_from_slice(&sequence.to_be_bytes());
                UInt256::calc_file_hash(&preimage)
            }
        };
        let vote = unsigned(kind, slot, &hash)?;
        let candidate_hash = (kind != VoteKind::Skip).then(|| hash.clone());
        match case {
            RetiredCase::OldKeyVote | RetiredCase::OldSessionVote => {
                let (session, label) = if case == RetiredCase::OldKeyVote {
                    (&self.session_id, "session")
                } else {
                    (&self.old_session_id, "retired session")
                };
                let signature = Committee::sign_with(&self.retired, session, &vote)?;
                let signed = SimplexVote { vote: vote.0, signature };
                Ok(RetiredCrafted {
                    bytes: wire.serialize(&signed.into_boxed())?,
                    message: "vote",
                    candidate_hash,
                    entries: vec![serde_json::json!({
                        "signed_by": "retired key",
                        "signed_session": label,
                        "signed_slot": slot,
                    })],
                    claimed_weight: 0,
                    valid_distinct_weight: 0,
                })
            }
            RetiredCase::ClaimedMemberCertificate => {
                let mut entries = Vec::new();
                let mut described = Vec::new();
                let mut weight = 0u64;
                let mut used = Vec::new();
                for index in self.seeded_by_weight() {
                    let next = weight
                        .checked_add(self.weight(index)?)
                        .ok_or_else(|| error!("weight overflow"))?;
                    if next < self.quorum {
                        entries.push(Committee::entry(
                            index,
                            self.member_sign(index, &self.session_id, &vote)?,
                        )?);
                        described.push(Self::describe(index, "own index key", "session", slot));
                        weight = next;
                        used.push(index);
                    }
                }
                let valid = weight;
                // The seat the retired key claims: the heaviest current member
                // left out whose weight completes the quorum.
                let mut seats: Vec<usize> =
                    (0..self.weights.len()).filter(|index| !used.contains(index)).collect();
                seats.sort_by(|a, b| self.weights[*b].cmp(&self.weights[*a]).then(a.cmp(b)));
                let mut claimed = None;
                for seat in seats {
                    let total = valid
                        .checked_add(self.weight(seat)?)
                        .ok_or_else(|| error!("weight overflow"))?;
                    if total >= self.quorum {
                        claimed = Some((seat, total));
                        break;
                    }
                }
                let (seat, total) =
                    claimed.ok_or_else(|| error!("no current seat completes the quorum"))?;
                entries.push(Committee::entry(
                    seat,
                    Committee::sign_with(&self.retired, &self.session_id, &vote)?,
                )?);
                described.push(Self::describe(seat, "retired key", "session", slot));
                Ok(RetiredCrafted {
                    bytes: wire.serialize(&Self::certificate(vote, entries))?,
                    message: "certificate",
                    candidate_hash,
                    entries: described,
                    claimed_weight: total,
                    valid_distinct_weight: valid,
                })
            }
            RetiredCase::OldSessionQuorum => {
                let mut entries = Vec::new();
                let mut described = Vec::new();
                let mut weight = 0u64;
                for index in self.seeded_by_weight() {
                    if weight >= self.quorum {
                        break;
                    }
                    entries.push(Committee::entry(
                        index,
                        self.member_sign(index, &self.old_session_id, &vote)?,
                    )?);
                    described.push(Self::describe(index, "own index key", "retired session", slot));
                    weight = weight
                        .checked_add(self.weight(index)?)
                        .ok_or_else(|| error!("weight overflow"))?;
                }
                if weight < self.quorum {
                    fail!("the supplied seeds cannot reach the quorum");
                }
                Ok(RetiredCrafted {
                    bytes: wire.serialize(&Self::certificate(vote, entries))?,
                    message: "certificate",
                    candidate_hash,
                    entries: described,
                    claimed_weight: weight,
                    valid_distinct_weight: 0,
                })
            }
        }
    }

    fn certificate(vote: UInt256Vote, entries: Vec<(i32, Vec<u8>)>) -> CertificateBoxed {
        let votes = entries
            .into_iter()
            .map(|(who, signature)| VoteSignature { who, signature }.into_boxed())
            .collect();
        TlCertificate { vote: vote.0, signatures: VoteSignatureSet { votes }.into_boxed() }
            .into_boxed()
    }
}

fn execute_retired(
    control: &Path,
    command: &Command,
    case: RetiredCase,
    kind: VoteKind,
    slots_ahead: u32,
    view: &SessionView,
    outbox: &dyn Outbox,
) -> Result<()> {
    let (retired_seed, member_seeds) = command
        .signer_seeds
        .split_first()
        .ok_or_else(|| error!("retired traffic needs the retired member's seed first"))?;
    let retired_seed = seed(retired_seed)?;
    let member_seeds = member_seeds.iter().map(|s| seed(s)).collect::<Result<Vec<_>>>()?;
    let algorithm =
        command.retired_algorithm.ok_or_else(|| error!("retired traffic needs its key suite"))?;
    let old_hex = command
        .old_session_id
        .as_deref()
        .ok_or_else(|| error!("retired traffic needs the retired session"))?;
    let old_bytes = hex::decode(old_hex).map_err(|e| error!("retired session is not hex: {e}"))?;
    let old = <[u8; 32]>::try_from(old_bytes.as_slice())
        .map_err(|_| error!("retired session must be 32 bytes"))?;
    let sender =
        RetiredSender::new(view.description, &retired_seed, algorithm, &member_seeds, old.into())?;
    let slot = view
        .first_non_finalized_slot
        .checked_add(slots_ahead)
        .ok_or_else(|| error!("slot overflow"))?;
    let crafted =
        sender.craft(case, kind, slot, command.sequence, view.description.opts().wire_profile)?;
    let payload_sha256 = json_hex(UInt256::calc_file_hash(&crafted.bytes).as_slice());
    outbox.send_to_validators(crafted.bytes);
    let receipt = serde_json::json!({
        "schema": 1,
        "sequence": command.sequence,
        "action": "retired_member",
        "case": case,
        "vote": kind,
        "message": crafted.message,
        "session_id": command.session_id,
        "old_session_id": old_hex,
        "pid": std::process::id(),
        "local_index": serde_json::Value::Null,
        "retired_key_sha256": sender.retired_key_sha256(),
        "slot": slot,
        "first_non_finalized_slot": view.first_non_finalized_slot,
        "candidate_hash": crafted.candidate_hash.map(|h| h.to_hex_string()),
        "entries": crafted.entries,
        "claimed_weight": crafted.claimed_weight,
        "valid_distinct_weight": crafted.valid_distinct_weight,
        "quorum_weight": sender.quorum,
        "payload_sha256": payload_sha256,
        "sent_at_unix_ms": unix_ms(),
    });
    log::warn!(
        "ADVERSARY_TEST: sequence={} retired member sent {case:?} {kind:?} {} slot={slot}",
        command.sequence,
        crafted.message
    );
    write_receipt(control, command.sequence, &receipt)
}

// ---------------------------------------------------------------------------
// Control files
// ---------------------------------------------------------------------------

fn require_directory(control: &Path) -> Result<()> {
    if !control.is_absolute()
        || control.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || !std::fs::symlink_metadata(control)?.file_type().is_dir()
    {
        fail!("adversary control requires a canonical owned directory");
    }
    Ok(())
}

fn bounded(path: &Path) -> Result<Vec<u8>> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_COMMAND {
        fail!("invalid adversary command file type or size");
    }
    let mut bytes = Vec::new();
    File::open(path)?.take(MAX_COMMAND + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_COMMAND {
        fail!("adversary command grew beyond its bound");
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    let parent = path.parent().ok_or_else(|| error!("receipt has no directory"))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn write_receipt(control: &Path, sequence: u64, receipt: &serde_json::Value) -> Result<()> {
    write_new(
        &control.join(format!("receipt-{sequence:04}.json")),
        serde_json::to_vec_pretty(receipt)?.as_slice(),
    )
}

#[cfg(test)]
#[path = "tests/test_adversary_test_control.rs"]
mod tests;
