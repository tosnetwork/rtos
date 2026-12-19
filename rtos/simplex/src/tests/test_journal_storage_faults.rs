// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Storage faults under the production (schema-4, namespace-owned) signing
//! journal, each in a real child process followed by a restart in a new
//! process over the same namespace (README 7.4, P6-03.03):
//! - a failed WAL sync of the intent or of the signed record;
//! - a failed sync of the namespace directory or of the ownership marker;
//! - a failed journal header write;
//! - loss of every WAL byte that was never synced (a power-loss model);
//! - a WAL torn anywhere inside the intent-to-signed replacement.
//!
//! Faults are injected at the actual `fsync`/`fdatasync` calls by the
//! LD_PRELOAD interposer `journal_storage_fault.c`, which also records every
//! successful sync so the loss of unsynced bytes can be applied exactly. A
//! plain process exit is never taken as a power loss: it keeps the page cache.
//! The power-loss model drops unsynced file data only, not directory metadata.
//!
//! Ignored in the parallel suite because they spawn processes (children
//! inherit flocks other tests hold); run each with `--ignored --exact`.
use super::*;
use std::{
    collections::BTreeMap,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

const ROOT_ENV: &str = "RTOS_JOURNAL_FAULT_CHILD_ROOT";
const ARM_AFTER_OPEN_ENV: &str = "RTOS_JOURNAL_FAULT_ARM_AFTER_DB_OPEN";
/// The runtime the child opens the journal with: the fixture session, or the
/// same coordinates on another network or in another session.
const RUNTIME_ENV: &str = "RTOS_JOURNAL_FAULT_RUNTIME";
/// The votes the child asks for, in order, comma-separated.
const VOTES_ENV: &str = "RTOS_JOURNAL_FAULT_VOTES";
/// The network of the `network` runtime.
const OTHER_GLOBAL_ID: i32 = -238;
const CHILD: &str = "signing_coordinator::production_tests::storage_faults::journal_fault_child";
const CHILD_DEADLINE: Duration = Duration::from_secs(120);
const CUT_EXIT: i32 = 77;
const SEED: u8 = 0xe5;

/// Ends the process at once, as a crash would.
fn crash_now() -> ! {
    unsafe extern "C" {
        fn _exit(status: std::ffi::c_int) -> !;
    }
    unsafe { _exit(CUT_EXIT) }
}

fn write_synced(path: &Path, bytes: &[u8]) {
    let mut file = File::create(path).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

/// The runtime of the `RUNTIME_ENV` variant.
fn runtime_variant(store: &ConsensusKeyStore, variant: &str) -> Arc<AuthenticatedSessionRuntime> {
    match variant {
        "network" => runtime_on_network(store, OTHER_GLOBAL_ID),
        "session" => runtime_on(store, ShardIdent::masterchain(), 1),
        _ => runtime(store),
    }
}

/// Child side; does nothing unless spawned by a test below. It opens the
/// production journal of one session and asks for the configured votes (by
/// default one notarize vote, twice), recording each outcome and its signer
/// calls, then crashes.
#[test]
fn journal_fault_child() {
    let Ok(root) = std::env::var(ROOT_ENV) else { return };
    let root = PathBuf::from(root);
    let held = node(SEED, 0);
    let runtime = runtime_variant(&held.store, &std::env::var(RUNTIME_ENV).unwrap_or_default());
    let votes = std::env::var(VOTES_ENV).unwrap_or_else(|_| "notarize,notarize".to_owned());
    let db = open_db(&root.join("ns"));
    if std::env::var(ARM_AFTER_OPEN_ENV).is_ok() {
        File::create(std::env::var("RTOS_WAL_FAIL_ARM").unwrap()).unwrap().sync_all().unwrap();
    }
    let mut report = Vec::new();
    match signer(&held, &runtime).open(&runtime, db.clone()) {
        Err(error) => report.push(format!("open err {error}")),
        Ok(coordinator) => {
            report.push("open ok".to_owned());
            for (attempt, role) in ["first", "again", "third"].into_iter().zip(votes.split(',')) {
                let asked = if role == "conflicting" { conflicting_vote() } else { vote(role) };
                match coordinator.vote(&asked) {
                    Ok(signed) => report.push(format!(
                        "{attempt} ok {}",
                        hex::encode(rtos_api::serialize_boxed(&signed.into_boxed()).unwrap())
                    )),
                    Err(error) => report.push(format!("{attempt} err {error}")),
                }
            }
        }
    }
    report.push(format!("signatures {}", held.store.consensus_signatures_produced()));
    write_synced(&root.join("report"), report.join("\n").as_bytes());
    crash_now()
}

struct Fixture {
    root: PathBuf,
    /// The session namespace: ownership marker and database directory.
    namespace: PathBuf,
    ledger: PathBuf,
    arm: PathBuf,
    library: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir()
            .join(format!("rtos-journal-fault-{name}-{}", UInt256::rand().to_hex_string()));
        std::fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let source = root.join("journal_storage_fault.c");
        std::fs::write(&source, include_str!("journal_storage_fault.c")).unwrap();
        let library = root.join("journal_storage_fault.so");
        let compile = Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror"])
            .arg(&source)
            .arg("-o")
            .arg(&library)
            .arg("-ldl")
            .output()
            .unwrap();
        assert!(compile.status.success(), "{}", String::from_utf8_lossy(&compile.stderr));
        Self {
            namespace: root.join("ns"),
            ledger: root.join("sync-ledger"),
            arm: root.join("armed"),
            library,
            root,
        }
    }
}

impl Fixture {
    /// The RocksDB directory inside the namespace.
    fn database(&self) -> PathBuf {
        self.namespace.join("production")
    }
}

/// How the child is faulted.
#[derive(Clone, Copy, Default)]
struct Fault<'a> {
    /// Interposer mode; `None` only records syncs.
    mode: Option<&'a str>,
    /// Arm the fault right after the namespace database is open.
    arm_after_open: bool,
    /// Arm the fault at this journal checkpoint.
    arm_at: Option<&'a str>,
    /// End the child at this journal checkpoint.
    crash_at: Option<&'a str>,
    /// Selected calls the one-shot mode lets pass before it fails one.
    skip: u32,
    /// Fault the fixture root (the database directory's parent) instead of
    /// the namespace in the directory modes.
    parent_dir: bool,
    /// The runtime variant the child opens the journal with.
    runtime: Option<&'a str>,
    /// The votes the child asks for.
    votes: Option<&'a str>,
}

/// What the child reported (nothing when it ended at a checkpoint) and the
/// interposer's ledger.
struct ChildRun {
    report: Vec<String>,
    ledger: Vec<String>,
}

impl ChildRun {
    fn line(&self, prefix: &str) -> &str {
        self.report
            .iter()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("no {prefix:?} in {:?}", self.report))
    }
    fn faults(&self) -> Vec<&String> {
        self.ledger.iter().filter(|line| line.starts_with("fault ")).collect()
    }
}

fn run_child(f: &Fixture, fault: Fault<'_>) -> ChildRun {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--exact", CHILD, "--test-threads=1", "--nocapture"])
        .env(ROOT_ENV, &f.root)
        .env("LD_PRELOAD", &f.library)
        .env("RTOS_JOURNAL_FAULT_ROOT", &f.namespace)
        .env("RTOS_JOURNAL_FAULT_LEDGER", &f.ledger)
        .env("RTOS_JOURNAL_FAULT_MODE", fault.mode.unwrap_or("record"))
        .env("RTOS_WAL_FAIL_ARM", &f.arm)
        .env("RTOS_JOURNAL_FAULT_SKIP", fault.skip.to_string())
        .env("RTOS_JOURNAL_FAULT_DIR", if fault.parent_dir { &f.root } else { &f.namespace })
        .env("RTOS_SIGNING_PROBE_ROOT", &f.root)
        .env_remove("RTOS_SIGNING_PROBE_CUSTODY")
        .env_remove("RTOS_SIGNING_HOLD_AT")
        .env_remove(ARM_AFTER_OPEN_ENV)
        .env_remove(RUNTIME_ENV)
        .env_remove(VOTES_ENV)
        .env_remove("RTOS_SIGNING_ARM_AT")
        .env_remove("RTOS_SIGNING_CRASH_AT");
    if fault.arm_after_open {
        child.env(ARM_AFTER_OPEN_ENV, "1");
    }
    if let Some(point) = fault.arm_at {
        child.env("RTOS_SIGNING_ARM_AT", point);
    }
    if let Some(point) = fault.crash_at {
        child.env("RTOS_SIGNING_CRASH_AT", point);
    }
    if let Some(variant) = fault.runtime {
        child.env(RUNTIME_ENV, variant);
    }
    if let Some(votes) = fault.votes {
        child.env(VOTES_ENV, votes);
    }
    let stderr = f.root.join("child.stderr");
    let mut running = child
        .stdin(Stdio::null())
        .stdout(File::create(f.root.join("child.stdout")).unwrap())
        .stderr(File::create(&stderr).unwrap())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + CHILD_DEADLINE;
    let status = loop {
        if let Some(status) = running.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let kill = running.kill();
            let reaped = running.wait();
            panic!(
                "the child did not finish within {CHILD_DEADLINE:?} (kill {kill:?}, reaped \
                 {reaped:?}): {}",
                std::fs::read_to_string(&stderr).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        status.code(),
        Some(CUT_EXIT),
        "the child must end at its cut: {}",
        std::fs::read_to_string(&stderr).unwrap_or_default()
    );
    let read_lines = |path: &Path| match std::fs::read_to_string(path) {
        Ok(text) => text.lines().map(str::to_owned).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => panic!("{}: {error}", path.display()),
    };
    let run =
        ChildRun { report: read_lines(&f.root.join("report")), ledger: read_lines(&f.ledger) };
    let _ = std::fs::remove_file(&f.arm);
    let _ = std::fs::remove_file(f.root.join("report"));
    run
}

/// The WAL files of the namespace and the last size at which each was synced.
fn wal_syncs(f: &Fixture, ledger: &[String]) -> BTreeMap<PathBuf, Vec<u64>> {
    let mut syncs: BTreeMap<PathBuf, Vec<u64>> = BTreeMap::new();
    for line in ledger {
        let mut parts = line.splitn(3, ' ');
        if let (Some("sync"), Some(size), Some(path)) = (parts.next(), parts.next(), parts.next()) {
            let path = PathBuf::from(path);
            if path.parent() == Some(f.database().as_path())
                && path.extension().is_some_and(|ext| ext == "log")
            {
                syncs.entry(path).or_default().push(size.parse().unwrap());
            }
        }
    }
    syncs
}

/// Power loss: every WAL byte that was never synced is gone. Returns, per
/// WAL, its length before and after.
fn lose_unsynced_wal_bytes(f: &Fixture, ledger: &[String]) -> Vec<(PathBuf, u64, u64)> {
    let syncs = wal_syncs(f, ledger);
    let mut changed = Vec::new();
    for entry in std::fs::read_dir(f.database()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "log") {
            continue;
        }
        let durable = syncs.get(&path).and_then(|sizes| sizes.iter().copied().max()).unwrap_or(0);
        let length = std::fs::metadata(&path).unwrap().len();
        if length > durable {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(durable).unwrap();
            file.sync_all().unwrap();
        }
        changed.push((path, length, durable.min(length)));
    }
    changed
}

/// What a new process finds and does over the namespace.
#[derive(Debug, PartialEq, Eq)]
struct Restart {
    /// The journal open succeeded (or why not).
    opened: std::result::Result<(), String>,
    /// Intent-only records found.
    intents: usize,
    /// Signed records found, with their exact bytes.
    signed: Vec<Vec<u8>>,
    /// The same decision asked again: its bytes.
    again: Option<Vec<u8>>,
    /// Signer calls the restarted process made for it.
    restart_signatures: u64,
    /// A notarize vote for another block in the slot is refused.
    conflict_refused: bool,
}

fn conflicting_vote() -> Vote {
    let Vote::Notarize(first) = vote("notarize") else { panic!("the fixture vote is a notarize") };
    Vote::Notarize(crate::simplex_state::NotarizeVote {
        slot: first.slot,
        block_hash: UInt256::from([0xee; 32]),
    })
}

fn restart(f: &Fixture) -> Restart {
    let held = node(SEED, 0);
    let runtime = runtime(&held.store);
    let db = open_db(&f.namespace);
    let mut intents = 0;
    let mut signed = Vec::new();
    for (key, value) in rows(&db) {
        if key == HEADER {
            continue;
        }
        let record: Record = decode(&value).unwrap();
        match record.signed {
            Some(bytes) => signed.push(bytes),
            None => intents += 1,
        }
    }
    let result = match signer(&held, &runtime).open(&runtime, db.clone()) {
        Err(error) => Restart {
            opened: Err(error.to_string()),
            intents,
            signed,
            again: None,
            restart_signatures: held.store.consensus_signatures_produced(),
            conflict_refused: true,
        },
        Ok(coordinator) => {
            let again = coordinator
                .vote(&vote("notarize"))
                .ok()
                .map(|v| rtos_api::serialize_boxed(&v.into_boxed()).unwrap());
            let restart_signatures = held.store.consensus_signatures_produced();
            let conflict_refused = coordinator.vote(&conflicting_vote()).is_err();
            assert_eq!(held.store.consensus_signatures_produced(), restart_signatures);
            drop(coordinator);
            Restart { opened: Ok(()), intents, signed, again, restart_signatures, conflict_refused }
        }
    };
    db.close(None).unwrap();
    result
}

/// The restart a namespace without a single durable decision gets: it opens,
/// signs the asked decision once and refuses the conflicting one.
fn assert_fresh_restart(restart: &Restart, what: &str) {
    assert_eq!(restart.opened, Ok(()), "{what}");
    assert_eq!((restart.intents, restart.signed.len()), (0, 0), "{what}: no decision record");
    assert!(restart.again.is_some(), "{what}: the decision is signed");
    assert_eq!(restart.restart_signatures, 1, "{what}: signed once");
    assert!(restart.conflict_refused, "{what}");
}

/// A WAL sync that fails for the intent or for the signed record stops the
/// decision: nothing is released, the coordinator signs nothing more, and the
/// error reaches the caller. A new process keeps the one decision: with the
/// page cache intact it finds the record that was written but not synced;
/// after the loss of unsynced bytes it finds the last synced state. Either
/// way it signs at most once more and refuses a conflicting decision.
#[test]
#[ignore = "spawns fault processes; run alone (see the module doc)"]
fn journal_wal_sync_failure_stops_the_decision_and_restart_keeps_it() {
    if std::env::var(ROOT_ENV).is_ok() {
        return;
    }
    for (arm_at, child_signatures) in [("before_intent", 0), ("before_signed", 1)] {
        for power_loss in [false, true] {
            let f = Fixture::new("wal");
            let run = run_child(
                &f,
                Fault { mode: Some("wal-sync-eio"), arm_at: Some(arm_at), ..Default::default() },
            );
            assert_eq!(run.line("open"), "open ok");
            assert!(run.line("first").starts_with("first err"), "{:?}", run.report);
            assert!(run.line("again").starts_with("again err"), "stopped: {:?}", run.report);
            assert_eq!(run.line("signatures"), format!("signatures {child_signatures}"));
            let faults = run.faults();
            assert!(
                !faults.is_empty() && faults.iter().all(|line| line.ends_with(".log")),
                "the injected fault is a WAL sync: {faults:?}"
            );
            let lost = power_loss.then(|| lose_unsynced_wal_bytes(&f, &run.ledger));
            let restart = restart(&f);
            eprintln!("JOURNAL_FAULT wal arm_at={arm_at} power_loss={power_loss} lost={lost:?} {restart:?}");
            assert_eq!(restart.opened, Ok(()));
            assert!(restart.conflict_refused);
            match (arm_at, power_loss) {
                ("before_intent", false) => {
                    assert_eq!((restart.intents, restart.signed.len()), (1, 0));
                    assert_eq!(restart.restart_signatures, 1);
                }
                ("before_intent", true) => assert_fresh_restart(&restart, "intent never synced"),
                ("before_signed", false) => {
                    assert_eq!((restart.intents, restart.signed.len()), (0, 1));
                    assert_eq!(restart.again.as_ref(), Some(&restart.signed[0]));
                    assert_eq!(restart.restart_signatures, 0);
                }
                _ => {
                    assert_eq!((restart.intents, restart.signed.len()), (1, 0));
                    assert_eq!(restart.restart_signatures, 1);
                }
            }
        }
    }
}

/// A failed sync of the namespace directory or of the ownership marker, and
/// a failed header write, fail the journal open: nothing is signed and the
/// error reaches the caller. The namespace still holds no decision, so a new
/// process initializes it and signs once. Each directory sync fails the open
/// on its own: the namespace after the ownership marker is written, the
/// namespace again after the header is written, and the namespace's parent,
/// which holds the namespace's own entry.
#[test]
#[ignore = "spawns fault processes; run alone (see the module doc)"]
fn journal_metadata_and_directory_sync_failures_fail_the_open() {
    if std::env::var(ROOT_ENV).is_ok() {
        return;
    }
    for (mode, skip, parent_dir, file) in [
        ("dir-sync-eio", 0, false, "/ns"),
        ("dir-sync-once", 0, false, "/ns"),
        ("dir-sync-once", 1, false, "/ns"),
        ("dir-sync-once", 0, true, ""),
        ("owner-sync-eio", 0, false, "/ns/signer.owner"),
        ("wal-sync-eio", 0, false, ".log"),
    ] {
        let f = Fixture::new(mode);
        let run = run_child(
            &f,
            Fault {
                mode: Some(mode),
                arm_after_open: true,
                skip,
                parent_dir,
                ..Default::default()
            },
        );
        let root = f.root.display().to_string();
        let file = if parent_dir { root.as_str() } else { file };
        eprintln!(
            "JOURNAL_FAULT open mode={mode} skip={skip} parent={parent_dir} report={:?} faults={:?}",
            run.report,
            run.faults()
        );
        assert!(run.line("open").starts_with("open err"), "{mode}: {:?}", run.report);
        assert_eq!(run.line("signatures"), "signatures 0");
        let faults = run.faults();
        assert!(
            !faults.is_empty() && faults.iter().all(|line| line.ends_with(file)),
            "{mode}: the injected fault is the expected sync: {faults:?}"
        );
        if mode == "dir-sync-once" {
            assert_eq!(faults.len(), 1, "{mode}: one call failed");
        }
        let restart = restart(&f);
        eprintln!("JOURNAL_FAULT open mode={mode} {restart:?}");
        assert_fresh_restart(&restart, mode);
    }
}

/// Acknowledged journal records survive the loss of every unsynced WAL byte:
/// an acknowledged intent is resumed (signed once), acknowledged signed bytes
/// are released as stored without a signature.
#[test]
#[ignore = "spawns fault processes; run alone (see the module doc)"]
fn journal_acknowledged_records_survive_loss_of_unsynced_wal_bytes() {
    if std::env::var(ROOT_ENV).is_ok() {
        return;
    }
    for crash_at in ["after_intent", "after_signed"] {
        let f = Fixture::new("power");
        let run = run_child(&f, Fault { crash_at: Some(crash_at), ..Default::default() });
        assert!(run.report.is_empty(), "the child ended inside the journal");
        let lost = lose_unsynced_wal_bytes(&f, &run.ledger);
        let restart = restart(&f);
        eprintln!("JOURNAL_FAULT power crash_at={crash_at} lost={lost:?} {restart:?}");
        assert_eq!(restart.opened, Ok(()));
        assert!(restart.conflict_refused);
        if crash_at == "after_intent" {
            assert_eq!((restart.intents, restart.signed.len()), (1, 0), "the intent survives");
            assert_eq!(restart.restart_signatures, 1);
        } else {
            assert_eq!((restart.intents, restart.signed.len()), (0, 1), "the bytes survive");
            assert_eq!(restart.again.as_ref(), Some(&restart.signed[0]));
            assert_eq!(restart.restart_signatures, 0);
        }
    }
}

/// The intent is replaced by the signed record under the same key. A WAL
/// torn at any point of that replacement leaves the synced intent (resumed
/// once, same decision) or, only when the whole record is present, the
/// exact signed bytes: never a lost decision, a damaged record or a refusal.
#[test]
#[ignore = "spawns fault processes; run alone (see the module doc)"]
fn journal_torn_wal_tail_keeps_the_intent_or_the_exact_signed_record() {
    if std::env::var(ROOT_ENV).is_ok() {
        return;
    }
    let f = Fixture::new("torn");
    let run = run_child(&f, Fault { crash_at: Some("after_signed"), ..Default::default() });
    let syncs = wal_syncs(&f, &run.ledger);
    let (wal, sizes) =
        syncs.iter().max_by_key(|(_, sizes)| sizes.len()).expect("the journal WAL was synced");
    assert!(sizes.len() >= 3, "header, intent and signed record syncs: {sizes:?}");
    let signed_end = sizes[sizes.len() - 1];
    let intent_end = sizes[sizes.len() - 2];
    assert!(intent_end < signed_end && std::fs::metadata(wal).unwrap().len() == signed_end);
    let pristine = f.root.join("pristine");
    std::fs::create_dir(&pristine).unwrap();
    let files: Vec<PathBuf> = std::fs::read_dir(f.database())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file())
        .collect();
    for path in &files {
        std::fs::copy(path, pristine.join(path.file_name().unwrap())).unwrap();
    }
    let middle = intent_end + (signed_end - intent_end) / 2;
    for cut in [intent_end, intent_end + 1, middle, signed_end - 1, signed_end] {
        // Each restart may replace or delete files; start every cut from the
        // state the child left.
        for path in &files {
            std::fs::copy(pristine.join(path.file_name().unwrap()), path).unwrap();
        }
        for entry in std::fs::read_dir(f.database()).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() && !files.contains(&path) {
                std::fs::remove_file(path).unwrap();
            }
        }
        OpenOptions::new().write(true).open(wal).unwrap().set_len(cut).unwrap();
        let restart = restart(&f);
        eprintln!(
            "JOURNAL_FAULT torn cut={cut} intent_end={intent_end} signed_end={signed_end} {restart:?}"
        );
        assert_eq!(restart.opened, Ok(()), "cut {cut}");
        assert!(restart.conflict_refused, "cut {cut}");
        if cut < signed_end {
            assert_eq!((restart.intents, restart.signed.len()), (1, 0), "cut {cut}");
            assert_eq!(restart.restart_signatures, 1, "cut {cut}");
        } else {
            assert_eq!((restart.intents, restart.signed.len()), (0, 1), "cut {cut}");
            assert_eq!(restart.again.as_ref(), Some(&restart.signed[0]), "cut {cut}");
            assert_eq!(restart.restart_signatures, 0, "cut {cut}");
        }
    }
}

/// The journal rows (key and value) and the ownership marker of a namespace.
type JournalState = (Vec<(Vec<u8>, Vec<u8>)>, Option<Vec<u8>>);

/// The journal rows and the ownership marker of the namespace.
fn journal_state(f: &Fixture) -> JournalState {
    let db = open_db(&f.namespace);
    let state = (rows(&db), std::fs::read(f.namespace.join(OWNER_FILE)).ok());
    db.close(None).unwrap();
    state
}

/// Rewrite one journal row of the namespace in place (`None` erases it).
fn rewrite_row(f: &Fixture, header: bool, change: impl FnOnce(Vec<u8>) -> Option<Vec<u8>>) {
    let db = open_db(&f.namespace);
    let (key, value) = rows(&db).into_iter().find(|(key, _)| (key == HEADER) == header).unwrap();
    match change(value) {
        Some(value) => db.storage.set(key, value, None).wait().unwrap(),
        None => db.storage.erase(key, None).wait().unwrap(),
    }
    db.close(None).unwrap();
}

/// A complete ownership marker for the binding `variant` implies here.
fn marker_for(f: &Fixture, variant: &str) -> Vec<u8> {
    let held = node(SEED, 0);
    let db = open_db(&f.namespace);
    let binding = SigningBinding::production(&runtime_variant(&held.store, variant)).unwrap();
    let marker = SigningCoordinator::ownership(&db, &binding).unwrap();
    db.close(None).unwrap();
    marker
}

/// A journal that does not belong to the restarting session, or whose header,
/// ownership marker or records are damaged or truncated, stops that session's
/// signing at a real restart: the new process refuses to open it, signs
/// nothing and releases nothing, and leaves the journal and marker exactly as
/// they were. Each case is first signed and crashed in one process, damaged,
/// and then reopened in another.
#[test]
#[ignore = "spawns fault processes; run alone (see the module doc)"]
fn restart_refuses_a_journal_of_another_network_or_session_or_a_damaged_one() {
    if std::env::var(ROOT_ENV).is_ok() {
        return;
    }
    let cases: [(&str, Option<&str>, &str); 11] = [
        ("whole namespace of another network", Some("network"), "marker differs from its nonempty"),
        ("whole namespace of another session", Some("session"), "marker differs from its nonempty"),
        ("header of another network", Some("network"), "signing journal binding mismatch"),
        ("header of another session", Some("session"), "signing journal binding mismatch"),
        ("header binding changed", None, "signing journal binding mismatch"),
        ("header truncated", None, "EOF while parsing"),
        ("header missing", None, "signing journal records exist without a header"),
        ("marker truncated", None, "marker differs from its nonempty"),
        ("marker missing", None, "signing journal exists without its ownership marker"),
        ("record truncated", None, "EOF while parsing"),
        ("record trailing bytes", None, "trailing characters"),
    ];
    for (what, variant, reason) in cases {
        let f = Fixture::new("refuse");
        let signed = run_child(&f, Fault::default());
        assert_eq!(signed.line("open"), "open ok", "{what}");
        assert_eq!(signed.line("signatures"), "signatures 1", "{what}");
        let first = signed.line("first").to_owned();
        assert!(first.starts_with("first ok "), "{what}: {first}");
        assert_eq!(signed.line("again"), first.replacen("first", "again", 1));
        match what {
            "header of another network" => {
                std::fs::write(f.namespace.join(OWNER_FILE), marker_for(&f, "network")).unwrap()
            }
            "header of another session" => {
                std::fs::write(f.namespace.join(OWNER_FILE), marker_for(&f, "session")).unwrap()
            }
            "header binding changed" => rewrite_row(&f, true, |value| {
                let mut header: Header = decode(&value).unwrap();
                header.binding.global_id = OTHER_GLOBAL_ID;
                Some(encode(&header).unwrap())
            }),
            "header truncated" => {
                rewrite_row(&f, true, |value| Some(value[..value.len() / 2].to_vec()))
            }
            "header missing" => rewrite_row(&f, true, |_| None),
            "marker truncated" => {
                let path = f.namespace.join(OWNER_FILE);
                let marker = std::fs::read(&path).unwrap();
                std::fs::write(&path, &marker[..marker.len() / 2]).unwrap();
            }
            "marker missing" => std::fs::remove_file(f.namespace.join(OWNER_FILE)).unwrap(),
            "record truncated" => {
                rewrite_row(&f, false, |value| Some(value[..value.len() - 9].to_vec()))
            }
            "record trailing bytes" => rewrite_row(&f, false, |mut value| {
                value.extend_from_slice(b"{}");
                Some(value)
            }),
            _ => {}
        }
        let before = journal_state(&f);
        let restart = run_child(&f, Fault { runtime: variant, ..Default::default() });
        eprintln!("JOURNAL_RESTART_REFUSAL case={what:?} report={:?}", restart.report);
        let open = restart.line("open");
        assert!(open.starts_with("open err") && open.contains(reason), "{what}: {open}");
        assert_eq!(restart.line("signatures"), "signatures 0", "{what}");
        assert!(
            !restart
                .report
                .iter()
                .any(|line| line.starts_with("first") || line.starts_with("again")),
            "{what}: nothing is asked of a refused journal"
        );
        assert_eq!(journal_state(&f), before, "{what}: the refused journal is left as it was");
    }
}

/// A journal sync that fails in a restarted process stops that session's
/// signing in that process: the failed decision is not signed, and even the
/// decision whose exact bytes the journal holds is no longer released. A
/// further restart resumes from the durable journal, releasing the committed
/// bytes without signing and refusing a conflicting decision.
#[test]
#[ignore = "spawns fault processes; run alone (see the module doc)"]
fn sync_failure_after_a_restart_stops_the_session_signing() {
    if std::env::var(ROOT_ENV).is_ok() {
        return;
    }
    let f = Fixture::new("restart-sync");
    let signed = run_child(&f, Fault::default());
    assert_eq!(signed.line("signatures"), "signatures 1");
    let committed = signed.line("first").trim_start_matches("first ok ").to_owned();
    let stopped = run_child(
        &f,
        Fault {
            mode: Some("wal-sync-eio"),
            arm_after_open: true,
            votes: Some("skip,notarize"),
            ..Default::default()
        },
    );
    eprintln!("JOURNAL_RESTART_SYNC stopped={:?} faults={:?}", stopped.report, stopped.faults());
    assert_eq!(stopped.line("open"), "open ok");
    assert!(stopped.line("first").starts_with("first err"), "{:?}", stopped.report);
    assert!(
        stopped.line("again").starts_with("again err"),
        "committed bytes are not released after the failure: {:?}",
        stopped.report
    );
    assert_eq!(stopped.line("signatures"), "signatures 0");
    let faults = stopped.faults();
    assert!(!faults.is_empty() && faults.iter().all(|line| line.ends_with(".log")), "{faults:?}");
    let resumed =
        run_child(&f, Fault { votes: Some("notarize,conflicting"), ..Default::default() });
    eprintln!("JOURNAL_RESTART_SYNC resumed={:?}", resumed.report);
    assert_eq!(resumed.line("open"), "open ok");
    assert_eq!(resumed.line("first"), format!("first ok {committed}"), "the exact committed bytes");
    assert!(resumed.line("again").starts_with("again err"), "a conflicting notarize is refused");
    // The skip intent the failed process wrote (page cache intact) is still a
    // durable decision; resuming it would sign once, but nothing asked for it.
    assert_eq!(resumed.line("signatures"), "signatures 0");
}
