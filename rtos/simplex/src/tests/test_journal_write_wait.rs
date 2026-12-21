// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A journal write that is slow is not a failed write.
//!
//! Each test drives a production coordinator (custody signer, schema 4
//! journal, rollback anchor) whose storage writes are replaced by a hook that
//! delays, hides or fails them. For every case: no signature is computed
//! before its intent is durable, no signed bytes leave before their record is
//! durable, a conflicting decision is never signed, a write that is only late
//! poisons nothing, and a write storage reports as failed poisons the
//! coordinator as before.
use super::{
    signer_fault_tests::{assert_signs, finalize, held, open, skip, Held},
    *,
};
use crate::{authenticated_fixture::TestDirectory, simplex_state::NotarizeVote};
use consensus_common::{StorageAsyncResult, StorageAsyncResultPtr};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Condvar,
};

/// A storage result the test completes by hand.
#[derive(Default)]
struct Manual {
    state: Mutex<Option<Result<()>>>,
    ready: Condvar,
}
impl Manual {
    fn complete(&self, outcome: Result<()>) {
        *self.state.lock().unwrap() = Some(outcome);
        self.ready.notify_all();
    }
}
impl StorageAsyncResult<()> for Manual {
    fn is_ready(&self) -> bool {
        self.state.lock().unwrap().is_some()
    }
    fn try_get(&self) -> Option<Result<()>> {
        self.state.lock().unwrap().take()
    }
    fn wait_timeout(&self, timeout: Duration) -> Option<Result<()>> {
        let state = self.state.lock().unwrap();
        let (mut state, _) =
            self.ready.wait_timeout_while(state, timeout, |state| state.is_none()).unwrap();
        state.take()
    }
}

/// A gate the test opens to let held writes reach storage.
#[derive(Default)]
struct Gate {
    open: Mutex<bool>,
    opened: Condvar,
}
impl Gate {
    fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
    fn wait(&self) {
        let open = self.open.lock().unwrap();
        drop(self.opened.wait_while(open, |open| !*open).unwrap());
    }
}

/// What the hook does with the write of a given index.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    /// Reaches storage only once the gate opens, and is reported then.
    Held,
    /// Reaches storage only once the gate opens, and is then reported failed.
    HeldThenFailed,
    /// Never reaches storage and is reported failed at once.
    Failed,
    /// Reaches storage at once; the first wait for it lasts `PAUSE` and
    /// reports nothing, as a waiter does that the process stop woke late.
    Paused,
}
const PAUSE: Duration = Duration::from_secs(2);

/// Install a hook that applies `fault` to the writes whose index (from 0,
/// counted from now) is in `faulted`; every other write goes to storage.
fn install(
    coordinator: &SigningCoordinator,
    faulted: &'static [usize],
    fault: Fault,
) -> (Arc<Gate>, Arc<AtomicUsize>) {
    let gate = Arc::new(Gate::default());
    let writes = Arc::new(AtomicUsize::new(0));
    let (hook_gate, hook_writes) = (gate.clone(), writes.clone());
    let hook: WriteHook = Arc::new(move |db, key, value| -> StorageAsyncResultPtr<()> {
        let index = hook_writes.fetch_add(1, Ordering::SeqCst);
        if !faulted.contains(&index) {
            return db.storage.set(key, value, None);
        }
        let result = Arc::new(Manual::default());
        match fault {
            Fault::Failed => result.complete(Err(error!("injected storage failure"))),
            Fault::Held | Fault::HeldThenFailed => {
                let (db, gate, out) = (db.clone(), hook_gate.clone(), result.clone());
                std::thread::spawn(move || {
                    gate.wait();
                    let written = db.storage.set(key, value, None).wait();
                    out.complete(match fault {
                        Fault::HeldThenFailed => Err(error!("injected storage failure")),
                        _ => written,
                    });
                });
            }
            Fault::Paused => {
                let written = db.storage.set(key, value, None);
                return Arc::new(Paused { written, first: Mutex::new(true) });
            }
        }
        result
    });
    *coordinator.write_hook.lock().unwrap() = Some(hook);
    *coordinator.write_budget.lock().unwrap() = Some(Duration::from_millis(600));
    (gate, writes)
}

/// The waiter of a process that was stopped across its deadline: its first
/// wait returns nothing after `PAUSE`, longer than the whole budget.
struct Paused {
    written: StorageAsyncResultPtr<()>,
    first: Mutex<bool>,
}
impl StorageAsyncResult<()> for Paused {
    fn is_ready(&self) -> bool {
        self.written.is_ready()
    }
    fn try_get(&self) -> Option<Result<()>> {
        self.written.try_get()
    }
    fn wait_timeout(&self, timeout: Duration) -> Option<Result<()>> {
        let mut first = self.first.lock().unwrap();
        if std::mem::replace(&mut *first, false) {
            std::thread::sleep(PAUSE);
            return None;
        }
        self.written.wait_timeout(timeout)
    }
}

struct Fixture {
    _directory: TestDirectory,
    held: Held,
    db: SimplexDbPtr,
    coordinator: Arc<SigningCoordinator>,
}
fn fixture(seed: u8) -> Fixture {
    let directory = TestDirectory::new();
    let anchors = directory.path().join("anchors");
    std::fs::create_dir(&anchors).unwrap();
    let held = held(seed, 0, &anchors);
    let db = crate::database::SimplexDb::open(directory.path().join("ns"), "production").unwrap();
    let coordinator = open(&held, &db).unwrap();
    Fixture { _directory: directory, held, db, coordinator }
}
impl Fixture {
    fn signatures(&self) -> u64 {
        self.held.store.consensus_signatures_produced()
    }
    fn poisoned(&self) -> bool {
        self.coordinator.state.lock().unwrap().poisoned
    }
    fn pending(&self) -> bool {
        self.coordinator.state.lock().unwrap().pending.is_some()
    }
    fn close(self) {
        drop(self.coordinator);
        self.db.close(None).unwrap();
    }
}
fn notarize(slot: u32) -> Vote {
    Vote::Notarize(NotarizeVote {
        slot: SlotIndex::new(slot),
        block_hash: UInt256::from([0x4d; 32]),
    })
}
/// Drop `coordinator` and open the journal again.
fn reopen(
    held: &Held,
    db: &SimplexDbPtr,
    coordinator: Arc<SigningCoordinator>,
) -> Arc<SigningCoordinator> {
    drop(coordinator);
    open(held, db).unwrap()
}

#[test]
fn a_process_pause_across_the_deadline_neither_fails_nor_poisons_the_vote() {
    // The issue's run: the process is stopped while its intent write is
    // pending and wakes with the wall-clock deadline behind it. The pause
    // counts as one step of the budget, so the waiter sees the write complete.
    for faulted in [&[0usize][..], &[1][..]] {
        let f = fixture(0xd0 + faulted[0] as u8);
        install(&f.coordinator, faulted, Fault::Paused);
        let signed = f.coordinator.vote(&finalize()).unwrap();
        assert_signs(&f.held, &finalize(), &signed);
        assert!(!f.poisoned() && !f.pending());
        assert_eq!(f.signatures(), 1);
        assert_eq!(f.coordinator.vote(&finalize()).unwrap(), signed);
        assert!(f.coordinator.vote(&notarize(4)).is_ok(), "the next vote signs");
        f.close();
    }
}

#[test]
fn an_intent_that_lands_after_the_deadline_poisons_nothing_and_the_next_vote_signs() {
    let mut f = fixture(0xd2);
    let (gate, _) = install(&f.coordinator, &[0], Fault::Held);
    let error = f.coordinator.vote(&finalize()).unwrap_err().to_string();
    assert!(error.contains("still pending"), "{error}");
    assert!(!f.poisoned() && f.pending());
    assert_eq!(f.signatures(), 0, "nothing is signed before its intent is durable");
    // While the intent is unresolved no decision is admitted: not the same
    // one, not a conflicting one, not one of another slot.
    for vote in [finalize(), skip(), notarize(4)] {
        assert!(f.coordinator.vote(&vote).is_err());
        assert_eq!(f.signatures(), 0);
        assert!(!f.poisoned() && f.pending());
    }
    gate.open();
    // The next attempt settles the late intent, then signs it once.
    let signed = f.coordinator.vote(&finalize()).unwrap();
    assert_signs(&f.held, &finalize(), &signed);
    assert!(!f.poisoned() && !f.pending());
    assert_eq!(f.signatures(), 1);
    assert_eq!(f.coordinator.vote(&finalize()).unwrap(), signed);
    let next = f.coordinator.vote(&notarize(4)).unwrap();
    assert_signs(&f.held, &notarize(4), &next);
    assert_eq!(f.signatures(), 2);
    // The late intent is durable: after a restart the decision is the same
    // object and the conflicting skip is still refused.
    f.coordinator = reopen(&f.held, &f.db, f.coordinator);
    assert_eq!(f.coordinator.vote(&finalize()).unwrap(), signed);
    assert!(f.coordinator.vote(&skip()).is_err());
    assert_eq!(f.signatures(), 2);
    f.close();
}

#[test]
fn a_late_intent_refuses_a_conflicting_decision_asked_first_after_it_lands() {
    let mut f = fixture(0xd3);
    let (gate, _) = install(&f.coordinator, &[0], Fault::Held);
    assert!(f.coordinator.vote(&finalize()).is_err());
    gate.open();
    // The first request after the write lands is the conflicting skip: the
    // settled intent is in memory before the check, so the skip is refused.
    let error = f.coordinator.vote(&skip()).unwrap_err().to_string();
    assert!(error.contains("conflicting"), "{error}");
    assert_eq!(f.signatures(), 0, "no conflicting signature");
    f.coordinator = reopen(&f.held, &f.db, f.coordinator);
    let signed = f.coordinator.vote(&finalize()).unwrap();
    assert_signs(&f.held, &finalize(), &signed);
    assert!(f.coordinator.vote(&skip()).is_err());
    assert_eq!(f.signatures(), 1);
    f.close();
}

#[test]
fn a_signed_record_that_lands_late_is_released_only_once_durable_and_never_resigned() {
    let mut f = fixture(0xd4);
    let (gate, _) = install(&f.coordinator, &[1], Fault::Held);
    let error = f.coordinator.vote(&finalize()).unwrap_err().to_string();
    assert!(error.contains("still pending"), "{error}");
    assert!(!f.poisoned() && f.pending());
    assert_eq!(f.signatures(), 1, "signed, but not released");
    assert!(f.coordinator.vote(&finalize()).is_err(), "not released while pending");
    assert!(f.coordinator.vote(&skip()).is_err());
    assert_eq!(f.signatures(), 1, "not signed again while pending");
    gate.open();
    let released = f.coordinator.vote(&finalize()).unwrap();
    assert_signs(&f.held, &finalize(), &released);
    assert_eq!(f.signatures(), 1, "the durable bytes are released, not a second signature");
    assert!(!f.poisoned() && !f.pending());
    f.coordinator = reopen(&f.held, &f.db, f.coordinator);
    assert_eq!(f.coordinator.vote(&finalize()).unwrap(), released);
    assert_eq!(f.signatures(), 1);
    f.close();
}

#[test]
fn a_write_storage_reports_failed_still_poisons_and_signs_nothing() {
    for (faulted, fault, signatures) in [
        (&[0usize][..], Fault::Failed, 0),
        (&[1usize][..], Fault::Failed, 1),
        (&[0usize][..], Fault::HeldThenFailed, 0),
        (&[1usize][..], Fault::HeldThenFailed, 1),
    ] {
        let mut f = fixture(0xd5);
        let (gate, _) = install(&f.coordinator, faulted, fault);
        assert!(f.coordinator.vote(&finalize()).is_err());
        if fault == Fault::HeldThenFailed {
            assert!(!f.poisoned() && f.pending(), "a late write is not yet a failure");
            gate.open();
            let error = f.coordinator.vote(&finalize()).unwrap_err().to_string();
            assert!(error.contains("pending signing journal write failed"), "{error}");
        }
        assert!(f.poisoned(), "a failed write poisons");
        assert!(f.coordinator.vote(&finalize()).is_err());
        assert!(f.coordinator.vote(&skip()).is_err());
        assert!(f.coordinator.vote(&notarize(4)).is_err());
        assert_eq!(f.signatures(), signatures, "nothing is signed after the failure");
        // A reopened journal signs one object for the decision and refuses
        // the conflicting skip, whatever reached storage.
        f.coordinator = reopen(&f.held, &f.db, f.coordinator);
        let signed = f.coordinator.vote(&finalize()).unwrap();
        assert_signs(&f.held, &finalize(), &signed);
        assert!(f.coordinator.vote(&skip()).is_err());
        f.close();
    }
}

#[test]
fn a_waiter_with_a_result_that_answers_at_once_still_runs_its_budget_out() {
    // A storage result that reports "pending" without blocking must not spin
    // the session thread forever: every step counts at least one step.
    let result: StorageAsyncResultPtr<()> = Arc::new(Manual::default());
    let started = Instant::now();
    assert!(wait_counted(&result, Duration::from_millis(600)).is_none());
    assert!(started.elapsed() < Duration::from_secs(5));
    struct Instant0;
    impl StorageAsyncResult<()> for Instant0 {
        fn is_ready(&self) -> bool {
            false
        }
        fn try_get(&self) -> Option<Result<()>> {
            None
        }
        fn wait_timeout(&self, _: Duration) -> Option<Result<()>> {
            None
        }
    }
    let result: StorageAsyncResultPtr<()> = Arc::new(Instant0);
    assert!(wait_counted(&result, Duration::from_millis(600)).is_none());
}

const PAUSE_CHILD_ROOT: &str = "RTOS_JOURNAL_PAUSE_CHILD_ROOT";
const PAUSE_CHILD: &str =
    "signing_coordinator::journal_write_wait_tests::journal_write_pause_child";
/// Budget of the child's waits, and how long the parent stops it: the stop is
/// longer than the whole budget, as the role-matrix stall is longer than the
/// production budget.
const CHILD_BUDGET: Duration = Duration::from_secs(2);
const CHILD_STOP: Duration = Duration::from_secs(5);

/// Child side; does nothing unless spawned by the test below. Its first
/// journal write marks `submitted` and reaches storage only once `release`
/// exists; the parent stops the whole process while that write is pending.
#[test]
fn journal_write_pause_child() {
    let Ok(root) = std::env::var(PAUSE_CHILD_ROOT) else { return };
    let root = std::path::PathBuf::from(root);
    let anchors = root.join("anchors");
    std::fs::create_dir(&anchors).unwrap();
    let held = held(0xd8, 0, &anchors);
    let db = crate::database::SimplexDb::open(root.join("ns"), "production").unwrap();
    let coordinator = open(&held, &db).unwrap();
    let writes = Arc::new(AtomicUsize::new(0));
    let hook_root = root.clone();
    let hook: WriteHook = Arc::new(move |db, key, value| -> StorageAsyncResultPtr<()> {
        if writes.fetch_add(1, Ordering::SeqCst) != 0 {
            return db.storage.set(key, value, None);
        }
        let result = Arc::new(Manual::default());
        let (db, out, root) = (db.clone(), result.clone(), hook_root.clone());
        std::thread::spawn(move || {
            while !root.join("release").exists() {
                std::thread::sleep(Duration::from_millis(5));
            }
            out.complete(db.storage.set(key, value, None).wait());
        });
        std::fs::File::create(hook_root.join("submitted")).unwrap().sync_all().unwrap();
        result
    });
    *coordinator.write_hook.lock().unwrap() = Some(hook);
    *coordinator.write_budget.lock().unwrap() = Some(CHILD_BUDGET);
    let mut report = Vec::new();
    for (name, vote) in [("finalize", finalize()), ("notarize", notarize(4))] {
        match coordinator.vote(&vote) {
            Ok(signed) => {
                assert_signs(&held, &vote, &signed);
                report.push(format!("{name} ok"));
            }
            Err(error) => report.push(format!("{name} err {error}")),
        }
    }
    report.push(format!("poisoned {}", coordinator.state.lock().unwrap().poisoned));
    report.push(format!("signatures {}", held.store.consensus_signatures_produced()));
    std::fs::write(root.join("report"), report.join("\n")).unwrap();
    drop(coordinator);
    db.close(None).unwrap();
}

#[test]
fn a_process_stopped_while_its_intent_write_is_pending_signs_after_it_resumes() {
    let directory = TestDirectory::new();
    let root = directory.path().to_path_buf();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", PAUSE_CHILD, "--test-threads=1", "--nocapture"])
        .env(PAUSE_CHILD_ROOT, &root)
        .stdin(std::process::Stdio::null())
        .stdout(std::fs::File::create(root.join("child.stdout")).unwrap())
        .stderr(std::fs::File::create(root.join("child.stderr")).unwrap())
        .spawn()
        .unwrap();
    let signal = |name: &str| {
        let status = std::process::Command::new("kill")
            .args([format!("-{name}"), child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -{name}");
    };
    let started = Instant::now();
    while !root.join("submitted").exists() {
        assert!(started.elapsed() < Duration::from_secs(120), "the child never wrote");
        std::thread::sleep(Duration::from_millis(5));
    }
    // The whole process stops while its intent write is pending, longer than
    // the wait budget; the write completes only after it resumes.
    signal("STOP");
    std::thread::sleep(CHILD_STOP);
    std::fs::File::create(root.join("release")).unwrap().sync_all().unwrap();
    signal("CONT");
    let status = child.wait().unwrap();
    let stderr = std::fs::read_to_string(root.join("child.stderr")).unwrap_or_default();
    assert!(status.success(), "child failed: {stderr}");
    let report = std::fs::read_to_string(root.join("report")).unwrap();
    assert_eq!(
        report.lines().collect::<Vec<_>>(),
        ["finalize ok", "notarize ok", "poisoned false", "signatures 2"],
        "{stderr}"
    );
}
