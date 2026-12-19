// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Intent-only never re-decides: the complete phase x candidate matrix.
//!
//! A production coordinator (custody signer, schema-4 namespace journal,
//! rollback anchor) decides `A` and is cut at one signing phase. The journal
//! is then reopened and asked for a replacement `B`, either directly or after
//! the startup replay (`recover_bootstrap`). Every phase, every first
//! decision and every replacement among the decisions one slot admits is a
//! cell:
//!
//! - phases: `before_intent`, `after_intent`, `before_sign`, `after_sign`,
//!   `before_signed`, `after_signed`;
//! - decisions: notarize and finalize of two blocks, skip, and two different
//!   own candidates of the same slot;
//! - cuts: an injected error that drops the coordinator in this process, and
//!   a real process exit at the same phase in a child process.
//!
//! In each cell the oracle below, written independently of the coordinator's
//! own compatibility rule, says whether `B` conflicts with `A`, and:
//!
//! - an intent that was not durable leaves nothing, and `B` is decided fresh;
//! - a durable unsigned intent is only ever continued: replay signs exactly
//!   `A` once at its original sequence, `B == A` releases a signature of `A`,
//!   and the record keeps its sequence and bytes;
//! - a signed record is released as stored, never signed again;
//! - a conflicting `B` is refused before the signer, leaves every journal row
//!   byte-identical, and after a reopen `A` still continues and `B` is still
//!   refused;
//! - a compatible, different `B` is a new decision at the next sequence and
//!   leaves `A`'s record untouched.
use super::*;
use crate::{
    authenticated_fixture::{runtime_with_members_at_key, TestDirectory},
    simplex_state::{FinalizeVote, NotarizeVote, SkipVote},
};
use consensus_common::session_runtime::AuthenticatedSessionRuntime;
use rtos_pq_consensus::{ConsensusKeyStore, PqConsensusCustody};
use std::{path::PathBuf, sync::Arc};

const VALIDATOR: [u8; 32] = [2; 32];
const PHASES: [&str; 6] =
    ["before_intent", "after_intent", "before_sign", "after_sign", "before_signed", "after_signed"];
const BLOCK: [u8; 32] = [0x61; 32];
const OTHER_BLOCK: [u8; 32] = [0x62; 32];
const CHILD: &str = "RTOS_INTENT_MATRIX_CHILD";
const CHILD_ANCHORS: &str = "RTOS_INTENT_MATRIX_ANCHORS";
const CHILD_PICK: &str = "RTOS_INTENT_MATRIX_PICK";
const CHILD_SEED: &str = "RTOS_INTENT_MATRIX_SEED";
const CRASH_EXIT: i32 = 77;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Pick {
    Notarize,
    NotarizeOther,
    Finalize,
    FinalizeOther,
    Skip,
    Candidate,
    CandidateOther,
}
const PICKS: [Pick; 7] = [
    Pick::Notarize,
    Pick::NotarizeOther,
    Pick::Finalize,
    Pick::FinalizeOther,
    Pick::Skip,
    Pick::Candidate,
    Pick::CandidateOther,
];

/// The independent oracle: does `b` conflict with an already persisted `a`
/// of the same slot? One candidate per slot; a skip excludes a finalize; a
/// notarize or finalize binds one block.
fn conflicts(a: Pick, b: Pick) -> bool {
    use Pick::*;
    if a == b {
        return false;
    }
    let candidate = |p: Pick| matches!(p, Candidate | CandidateOther);
    let block = |p: Pick| match p {
        Notarize | Finalize => Some(BLOCK),
        NotarizeOther | FinalizeOther => Some(OTHER_BLOCK),
        _ => None,
    };
    match (candidate(a), candidate(b)) {
        (true, true) => true,
        (true, false) | (false, true) => false,
        (false, false) => match (a, b) {
            (Skip, Finalize | FinalizeOther) | (Finalize | FinalizeOther, Skip) => true,
            (Skip, _) | (_, Skip) => false,
            _ => block(a) != block(b),
        },
    }
}

struct Held {
    store: Arc<ConsensusKeyStore>,
    custody: PqConsensusCustody,
    runtime: Arc<AuthenticatedSessionRuntime>,
}
fn held(seed: u8, anchors: &Path) -> Held {
    let store = Arc::new(ConsensusKeyStore::from_seed(&[seed; 32], 0).unwrap());
    let mut custody = PqConsensusCustody::default();
    custody.install(UInt256::from(VALIDATOR), store.clone(), 0, 0).unwrap();
    custody.set_signing_anchor_dir(anchors.to_path_buf());
    let (mut nodes, keys) = crate::pq_fixture::members();
    nodes[1] =
        crate::SimplexSessionNode::from_descriptor(&super::tests::custody_descriptor(&store))
            .unwrap();
    let members = nodes.iter().map(|node| node.descriptor.clone().unwrap()).collect();
    let runtime =
        runtime_with_members_at_key(members, keys[1].clone(), ShardIdent::masterchain(), 0, true).0;
    Held { store, custody, runtime }
}
fn open(held: &Held, db: &SimplexDbPtr) -> Result<Arc<SigningCoordinator>> {
    SessionSigner::from_custody_match(
        &held.custody,
        &UInt256::from(VALIDATOR),
        &held.runtime.committee()[1],
        1,
    )?
    .open(&held.runtime, db.clone())
}
/// The first slot of the next window this validator (index 1) leads.
fn slot(held: &Held) -> u32 {
    held.runtime.slots_per_leader_window() * (held.runtime.committee().len() as u32 + 1)
}
fn vote(held: &Held, pick: Pick) -> Option<Vote> {
    let slot = SlotIndex::new(slot(held));
    Some(match pick {
        Pick::Notarize => Vote::Notarize(NotarizeVote { slot, block_hash: UInt256::from(BLOCK) }),
        Pick::NotarizeOther => {
            Vote::Notarize(NotarizeVote { slot, block_hash: UInt256::from(OTHER_BLOCK) })
        }
        Pick::Finalize => Vote::Finalize(FinalizeVote { slot, block_hash: UInt256::from(BLOCK) }),
        Pick::FinalizeOther => {
            Vote::Finalize(FinalizeVote { slot, block_hash: UInt256::from(OTHER_BLOCK) })
        }
        Pick::Skip => Vote::Skip(SkipVote { slot }),
        Pick::Candidate | Pick::CandidateOther => return None,
    })
}
fn candidate(held: &Held, pick: Pick) -> CandidateData {
    let slot = slot(held) as i32;
    let mut block = crate::pq_fixture::block_id("empty");
    if pick == Pick::CandidateOther {
        block.seq_no += 1;
    }
    rtos_api::ton::consensus::candidatedata::Empty {
        slot,
        parent: rtos_api::ton::consensus::candidateid::CandidateId {
            slot: slot - 1,
            hash: UInt256::from([5; 32]),
        }
        .into_boxed(),
        block,
        signature: vec![],
    }
    .into_boxed()
}
fn binding(held: &Held) -> SigningBinding {
    SigningBinding::production(&held.runtime).unwrap()
}
fn decision(held: &Held, pick: Pick) -> Decision {
    match vote(held, pick) {
        Some(vote) => vote_decision(&vote).unwrap(),
        None => candidate_decision(candidate(held, pick), &binding(held)).unwrap(),
    }
}
/// Ask the coordinator for `pick`; the released bytes on success.
fn decide(coordinator: &SigningCoordinator, held: &Held, pick: Pick) -> Result<Vec<u8>> {
    match vote(held, pick) {
        Some(vote) => {
            let signed = coordinator.vote(&vote)?;
            rtos_api::serialize_boxed(&signed.into_boxed())
        }
        None => {
            let signed = coordinator.candidate(candidate(held, pick))?;
            binding(held).wire()?.serialize(&signed)
        }
    }
}
/// Released bytes are a valid signature of exactly `pick` by the local key.
fn assert_releases(held: &Held, pick: Pick, bytes: &[u8], cell: &str) {
    let b = binding(held);
    let record = Record {
        sequence: 1,
        binding: *UInt256::calc_file_hash(&encode(&b).unwrap()).as_array(),
        decision: decision(held, pick),
        signed: Some(bytes.to_vec()),
    };
    let identity = ValidatorIdentity::from_descriptor(&held.runtime.committee()[1]).unwrap();
    SigningCoordinator::verify_record(&identity, &b, &record)
        .unwrap_or_else(|e| panic!("{cell}: released bytes are not {pick:?}: {e}"));
}
fn rows(db: &SimplexDbPtr) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut rows = db.storage.get_by_prefix(PREFIX.to_vec(), None).wait().unwrap();
    rows.sort();
    rows
}
/// The journal's decisions in sequence order.
fn journal(db: &SimplexDbPtr) -> Vec<Record> {
    let mut records: Vec<Record> = rows(db)
        .into_iter()
        .filter(|(key, _)| key != HEADER)
        .map(|(_, value)| decode::<Record>(&value).unwrap())
        .collect();
    records.sort_by_key(|record| record.sequence);
    records
}
fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Resume {
    /// The reopened coordinator is asked for `B` directly.
    Direct,
    /// The startup replay runs first, as a restarted session does.
    Replay,
}

/// What the cut left: no intent, an unsigned intent of `A`, or a signed one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Left {
    Nothing,
    Intent,
    Signed,
}
fn left_by(phase: &str) -> Left {
    match phase {
        "before_intent" => Left::Nothing,
        "after_signed" => Left::Signed,
        _ => Left::Intent,
    }
}

/// Check the journal a cut at `phase` left after deciding `a`.
fn assert_cut_state(held: &Held, db: &SimplexDbPtr, phase: &str, a: Pick, cell: &str) {
    let records = journal(db);
    match left_by(phase) {
        Left::Nothing => assert!(records.is_empty(), "{cell}: an undurable intent left a record"),
        left => {
            assert_eq!(records.len(), 1, "{cell}");
            assert_eq!(records[0].sequence, 1, "{cell}");
            assert_eq!(records[0].decision, decision(held, a), "{cell}: the persisted decision");
            assert_eq!(records[0].signed.is_some(), left == Left::Signed, "{cell}");
        }
    }
}

/// Reopen the journal a cut left after deciding `a`, then ask for `b`.
fn resume_and_replace(
    held: &Held,
    path: &Path,
    phase: &str,
    a: Pick,
    b: Pick,
    resume: Resume,
    cell: &str,
) {
    let db = crate::database::SimplexDb::open(path, "production").unwrap();
    assert_cut_state(held, &db, phase, a, cell);
    let mut left = left_by(phase);
    let coordinator = open(held, &db).unwrap();
    let local = crate::block::ValidatorIndex::new(1);
    if resume == Resume::Replay {
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut bootstrap =
            db.load_pq_bootstrap_cancellable(&cancel, Duration::from_millis(10)).unwrap();
        let before = held.store.consensus_signatures_produced();
        coordinator.recover_bootstrap(&mut bootstrap, local).unwrap();
        let signed = held.store.consensus_signatures_produced() - before;
        assert_eq!(signed, u64::from(left == Left::Intent), "{cell}: replay signs only an intent");
        let own: Vec<Vec<u8>> = bootstrap
            .votes
            .iter()
            .filter(|v| v.node_idx == local)
            .map(|v| v.data.clone())
            .chain(bootstrap.candidate_payloads.iter().map(|(_, bytes)| bytes.clone()))
            .collect();
        assert_eq!(own.len(), usize::from(left != Left::Nothing), "{cell}: replayed decisions");
        for bytes in &own {
            assert_releases(held, a, bytes, cell);
        }
        if left == Left::Intent {
            let records = journal(&db);
            assert_eq!(records.len(), 1, "{cell}");
            assert_eq!(records[0].sequence, 1, "{cell}: replay keeps the intent's sequence");
            assert_eq!(records[0].decision, decision(held, a), "{cell}: replay re-decided");
            assert!(records[0].signed.is_some(), "{cell}");
            left = Left::Signed;
        }
    }
    let before_rows = rows(&db);
    let before = held.store.consensus_signatures_produced();
    let result = decide(&coordinator, held, b);
    let signed = held.store.consensus_signatures_produced() - before;
    let persisted = left != Left::Nothing;
    if persisted && conflicts(a, b) {
        assert!(result.is_err(), "{cell}: a conflicting replacement was released");
        assert_eq!(signed, 0, "{cell}: a conflicting replacement reached the signer");
        assert_eq!(rows(&db), before_rows, "{cell}: a refused replacement changed the journal");
        drop(coordinator);
        // The persisted decision still continues, and only it.
        let coordinator = open(held, &db).unwrap();
        let bytes = decide(&coordinator, held, a)
            .unwrap_or_else(|e| panic!("{cell}: the persisted decision no longer continues: {e}"));
        assert_releases(held, a, &bytes, cell);
        assert!(decide(&coordinator, held, b).is_err(), "{cell}: refused once, accepted later");
        let records = journal(&db);
        assert_eq!(records.len(), 1, "{cell}");
        assert_eq!(records[0].decision, decision(held, a), "{cell}");
        drop(coordinator);
    } else {
        let bytes = result.unwrap_or_else(|e| panic!("{cell}: a permitted decision failed: {e}"));
        assert_releases(held, b, &bytes, cell);
        let records = journal(&db);
        if !persisted {
            assert_eq!(signed, 1, "{cell}");
            assert_eq!(records.len(), 1, "{cell}");
            assert_eq!(records[0].sequence, 1, "{cell}");
            assert_eq!(records[0].decision, decision(held, b), "{cell}");
        } else if a == b {
            assert_eq!(
                signed,
                u64::from(left == Left::Intent),
                "{cell}: a signed record re-signed"
            );
            assert_eq!(records.len(), 1, "{cell}: continuing an intent added a record");
            assert_eq!(records[0].sequence, 1, "{cell}: continuing an intent moved its sequence");
            assert_eq!(records[0].decision, decision(held, a), "{cell}");
            assert_eq!(records[0].signed.as_deref(), Some(bytes.as_slice()), "{cell}");
            // Released again identically, with no further signature.
            let count = held.store.consensus_signatures_produced();
            assert_eq!(decide(&coordinator, held, a).unwrap(), bytes, "{cell}");
            assert_eq!(held.store.consensus_signatures_produced(), count, "{cell}");
        } else {
            assert_eq!(signed, 1, "{cell}");
            assert_eq!(records.len(), 2, "{cell}");
            let old = before_rows
                .iter()
                .filter(|(key, _)| key != HEADER)
                .map(|(_, value)| decode::<Record>(value).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(old.len(), 1, "{cell}");
            assert_eq!(records[0], old[0], "{cell}: a new decision touched the persisted one");
            assert_eq!(records[1].sequence, 2, "{cell}");
            assert_eq!(records[1].decision, decision(held, b), "{cell}");
        }
        drop(coordinator);
    }
    db.close(None).unwrap();
}

fn seed_of(phase: usize, a: usize) -> u8 {
    // Distinct keys per row, clear of the fixture members' keys; never
    // expiring, so no process-wide retirement.
    0x20 + (phase * PICKS.len() + a) as u8
}

#[test]
fn intent_only_never_re_decides_at_any_phase_or_candidate() {
    // One thread per phase; every cell owns its directories and key.
    let cells: usize = std::thread::scope(|scope| {
        let rows: Vec<_> = PHASES
            .into_iter()
            .enumerate()
            .map(|(p, phase)| scope.spawn(move || in_process_row(p, phase)))
            .collect();
        rows.into_iter().map(|row| row.join().unwrap()).sum()
    });
    assert_eq!(cells, PHASES.len() * PICKS.len() * PICKS.len() * 2);
}
fn in_process_row(p: usize, phase: &'static str) -> usize {
    let mut cells = 0;
    for (i, a) in PICKS.into_iter().enumerate() {
        for b in PICKS {
            for resume in [Resume::Direct, Resume::Replay] {
                let cell = format!("in-process cut {phase} A={a:?} B={b:?} {resume:?}");
                let directory = TestDirectory::new();
                let anchors = directory.path().join("anchors");
                std::fs::create_dir(&anchors).unwrap();
                let held = held(seed_of(p, i), &anchors);
                let path = directory.path().join("ns");
                let db = crate::database::SimplexDb::open(&path, "production").unwrap();
                let coordinator = open(&held, &db).unwrap();
                *coordinator.fail_at.lock().unwrap() = Some(phase);
                let before = held.store.consensus_signatures_produced();
                assert!(decide(&coordinator, &held, a).is_err(), "{cell}: released at a cut");
                let at_cut = held.store.consensus_signatures_produced() - before;
                let expected =
                    u64::from(["after_sign", "before_signed", "after_signed"].contains(&phase));
                assert_eq!(at_cut, expected, "{cell}: signatures computed at the cut");
                drop(coordinator);
                db.close(None).unwrap();
                drop(db);
                resume_and_replace(&held, &path, phase, a, b, resume, &cell);
                cells += 1;
            }
        }
    }
    cells
}

/// Child process: decide one pick and exit at the armed phase.
#[test]
fn intent_only_crash_child() {
    let Ok(path) = std::env::var(CHILD) else {
        return;
    };
    let anchors = PathBuf::from(std::env::var(CHILD_ANCHORS).unwrap());
    let seed: u8 = std::env::var(CHILD_SEED).unwrap().parse().unwrap();
    let pick: usize = std::env::var(CHILD_PICK).unwrap().parse().unwrap();
    let held = held(seed, &anchors);
    let db = crate::database::SimplexDb::open(PathBuf::from(path), "production").unwrap();
    let coordinator = open(&held, &db).unwrap();
    let result = decide(&coordinator, &held, PICKS[pick]);
    // Reaching this line means the armed phase never ran.
    panic!("the child was not cut: {:?}", result.map(|bytes| bytes.len()));
}

/// Run the child that decides `PICKS[a]` and exits at `phase`.
fn crash_child(path: &Path, anchors: &Path, probe: &Path, phase: &str, seed: u8, a: usize) {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "signing_coordinator::intent_matrix_tests::intent_only_crash_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD, path)
        .env(CHILD_ANCHORS, anchors)
        .env(CHILD_SEED, seed.to_string())
        .env(CHILD_PICK, a.to_string())
        .env("RTOS_SIGNING_PROBE_ROOT", probe)
        .env("RTOS_SIGNING_CRASH_AT", phase)
        .env_remove("RTOS_SIGNING_HOLD_AT")
        .env_remove("RTOS_SIGNING_ARM_AT")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(CRASH_EXIT),
        "child {phase} {:?}: {}{}",
        PICKS[a],
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn intent_only_never_re_decides_after_a_process_crash_at_any_phase() {
    let cells: usize = std::thread::scope(|scope| {
        let rows: Vec<_> = PHASES
            .into_iter()
            .enumerate()
            .map(|(p, phase)| scope.spawn(move || process_crash_row(p, phase)))
            .collect();
        rows.into_iter().map(|row| row.join().unwrap()).sum()
    });
    assert_eq!(cells, PHASES.len() * PICKS.len() * PICKS.len() * 2);
}
fn process_crash_row(p: usize, phase: &'static str) -> usize {
    let mut cells = 0;
    for (i, a) in PICKS.into_iter().enumerate() {
        let directory = TestDirectory::new();
        let live = directory.path().join("live");
        let path = live.join("ns");
        let anchors = live.join("anchors");
        std::fs::create_dir_all(&anchors).unwrap();
        let seed = seed_of(p, i) + (PHASES.len() * PICKS.len()) as u8;
        let held = held(seed, &anchors);
        let before = held.store.consensus_signatures_produced();
        crash_child(&path, &anchors, directory.path(), phase, seed, i);
        // The child's signatures are its own process's; the parent made none.
        assert_eq!(held.store.consensus_signatures_produced(), before);
        // Every replacement starts from the exact state the crash left.
        let crashed = directory.path().join("crashed");
        copy_dir(&live, &crashed);
        for b in PICKS {
            for resume in [Resume::Direct, Resume::Replay] {
                let cell = format!("process crash {phase} A={a:?} B={b:?} {resume:?}");
                std::fs::remove_dir_all(&live).unwrap();
                copy_dir(&crashed, &live);
                resume_and_replace(&held, &path, phase, a, b, resume, &cell);
                cells += 1;
            }
        }
    }
    cells
}

#[test]
fn intent_only_oracle_is_the_slot_rule() {
    // The oracle is symmetric, reflexively permissive, and admits exactly
    // the pairs one slot may hold together.
    let mut permitted = Vec::new();
    for a in PICKS {
        for b in PICKS {
            assert_eq!(conflicts(a, b), conflicts(b, a), "{a:?} {b:?}");
            if a != b && !conflicts(a, b) {
                permitted.push((a, b));
            }
        }
    }
    use Pick::*;
    let expected = [
        (Notarize, Finalize),
        (Notarize, Skip),
        (Notarize, Candidate),
        (Notarize, CandidateOther),
        (NotarizeOther, FinalizeOther),
        (NotarizeOther, Skip),
        (NotarizeOther, Candidate),
        (NotarizeOther, CandidateOther),
        (Finalize, Candidate),
        (Finalize, CandidateOther),
        (FinalizeOther, Candidate),
        (FinalizeOther, CandidateOther),
        (Skip, Candidate),
        (Skip, CandidateOther),
    ];
    let mut symmetric: Vec<_> = expected.iter().flat_map(|&(a, b)| [(a, b), (b, a)]).collect();
    symmetric.sort_by_key(|&(a, b)| (a as u8, b as u8));
    permitted.sort_by_key(|&(a, b)| (a as u8, b as u8));
    assert_eq!(permitted, symmetric);
}
