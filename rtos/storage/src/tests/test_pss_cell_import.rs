// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::{
    db::{
        node::{open_node_db_for_bootstrap, CELLSCOUNTERS_CF_NAME, CELLS_CF_NAME},
        rocksdb::AccessType,
    },
    pss_cell_import::ensure_clean,
};
use rtos_block::{write_boc, BuilderData, ShardIdent};
use std::{
    path::Path,
    process::{Child, Command},
    time::Instant,
};

const DB_NAME: &str = "pss_test_states";
const OLD1: u32 = 1;
const OLD2: u32 = 2;
const TARGET: u32 = 3;
const BASELINE: [Option<u32>; 8] = [Some(1), Some(3), Some(1), None, None, None, None, Some(1)];
const COMMITTED: [Option<u32>; 8] =
    [Some(1), Some(6), Some(1), Some(1), Some(1), Some(1), Some(1), Some(1)];

fn id(seq: u32) -> BlockIdExt {
    BlockIdExt::with_params(
        ShardIdent::masterchain(),
        seq,
        UInt256::from([seq as u8; 32]),
        UInt256::from([0xff; 32]),
    )
}

fn cell(tag: u8, children: &[&Cell]) -> Result<Cell> {
    let mut builder = BuilderData::with_raw(vec![tag], 8)?;
    for child in children {
        builder.checked_append_reference((*child).clone())?;
    }
    builder.into_cell()
}

// O owns two edges to C, and the second root D owns one. C owns L once.
// T adds two edges to C from X, one from Y, and a new Z.
fn graph() -> Result<[Cell; 8]> {
    let l = cell(1, &[])?;
    let c = cell(2, &[&l])?;
    let o = cell(3, &[&c, &c])?;
    let z = cell(4, &[])?;
    let x = cell(5, &[&c, &c])?;
    let y = cell(6, &[&c, &z])?;
    let t = cell(7, &[&x, &y])?;
    let d = cell(8, &[&c])?;
    Ok([o, c, l, x, y, z, t, d])
}

fn config() -> CellsDbConfig {
    CellsDbConfig {
        cells_cache_size_bytes: 1 << 20,
        counters_cache_size_bytes: 1 << 20,
        cells_lru_cache_capacity: 64,
        counters_lru_cache_capacity: 64,
        ..Default::default()
    }
}

fn open(path: &Path) -> Result<(Arc<RocksDb>, Arc<ShardStateDb>)> {
    let db = open_node_db_for_bootstrap(path, &config(), AccessType::ReadWrite)?.finish()?;
    let states = ShardStateDb::new(
        db.clone(),
        DB_NAME,
        CELLS_CF_NAME,
        CELLSCOUNTERS_CF_NAME,
        config(),
        #[cfg(feature = "telemetry")]
        Arc::new(StorageTelemetry::default()),
        Arc::new(StorageAlloc::default()),
    )?;
    Ok((db, states))
}

async fn seed(states: &ShardStateDb, graph: &[Cell; 8]) -> Result<()> {
    for (seq, root) in [(OLD1, &graph[0]), (OLD2, &graph[7])] {
        states.put(&id(seq), root.clone(), None).await?;
    }
    states.sync_pending().await
}

fn stage_parts(import: &mut PssCellImport<'_>, graph: &[Cell; 8]) -> Result<Cell> {
    let [_, c, l, x, y, z, t, _] = graph;
    import.stage(&[l.clone(), c.clone(), x.clone()])?;
    import.stage(&[l.clone(), c.clone(), z.clone(), y.clone()])?;
    let stored_x = import.load_cell(x.repr_hash())?;
    let stored_y = import.load_cell(y.repr_hash())?;
    let assembled = cell(7, &[&stored_x, &stored_y])?;
    assert_eq!(assembled.repr_hash(), t.repr_hash());
    Ok(assembled)
}

fn assert_snapshot(
    db: &RocksDb,
    states: &ShardStateDb,
    graph: &[Cell; 8],
    counts: [Option<u32>; 8],
) -> Result<()> {
    ensure_clean(db)?;
    let cells_cf = db.cf_handle(CELLS_CF_NAME).unwrap();
    let counters_cf = db.cf_handle(CELLSCOUNTERS_CF_NAME).unwrap();
    for (cell, count) in graph.iter().zip(counts) {
        let hash = cell.repr_hash().as_slice();
        let stored = db.db().get_pinned_cf(&cells_cf, hash)?;
        let expected = count.map(|_| crate::types::serialize_stored_cell(cell)).transpose()?;
        assert_eq!(stored.as_deref(), expected.as_deref());
        let counter = db.db().get_pinned_cf(&counters_cf, hash)?;
        assert_eq!(
            counter.as_deref(),
            count.map(u32::to_le_bytes).as_ref().map(<[u8; 4]>::as_slice)
        );
    }
    let mut order = vec![id(OLD1), id(OLD2)];
    if counts[6].is_some() {
        order.push(id(TARGET));
        assert_eq!(write_boc(&states.get(&id(TARGET))?)?, write_boc(&graph[6])?);
    } else {
        assert!(!states.contains_state_record(&id(TARGET))?);
    }
    assert_eq!(states.states_in_store_order(), order);
    assert_eq!(write_boc(&states.get(&id(OLD1))?)?, write_boc(&graph[0])?);
    Ok(())
}

async fn close(db: Arc<RocksDb>, states: Arc<ShardStateDb>) -> Result<()> {
    states.stop().await?;
    drop(states);
    tokio::time::timeout(Duration::from_secs(10), async {
        while Arc::strong_count(&db) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    drop(db);
    Ok(())
}

async fn apply(states: &ShardStateDb, graph: &[Cell; 8]) -> Result<Cell> {
    let graph = graph.clone();
    states
        .import_verified_pss(&id(TARGET), graph[6].repr_hash().clone(), move |import| {
            stage_parts(import, &graph)
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pss_streamed_state_counts_shared_cells_and_adopts_once() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (db, states) = open(dir.path())?;
    let graph = graph()?;
    seed(&states, &graph).await?;
    assert_snapshot(&db, &states, &graph, BASELINE)?;

    let staged = graph.clone();
    let rejected = states
        .import_verified_pss(&id(TARGET), UInt256::default(), move |import| {
            stage_parts(import, &staged)
        })
        .await;
    assert!(rejected.unwrap_err().to_string().contains("differs from its verified block"));
    assert_snapshot(&db, &states, &graph, BASELINE)?;

    apply(&states, &graph).await?;
    assert_snapshot(&db, &states, &graph, COMMITTED)?;
    states
        .import_verified_pss(&id(TARGET), graph[6].repr_hash().clone(), |_| {
            panic!("committed PSS state must not rerun producer")
        })
        .await?;
    assert_snapshot(&db, &states, &graph, COMMITTED)?;

    let shared_root = graph[6].repr_hash().clone();
    let expected_root = shared_root.clone();
    let other = id(4);
    states
        .import_verified_pss(&other, shared_root, move |import| import.load_cell(&expected_root))
        .await?;
    let counters = db.cf_handle(CELLSCOUNTERS_CF_NAME).unwrap();
    let root_refs = db.db().get_pinned_cf(&counters, graph[6].repr_hash().as_slice())?.unwrap();
    assert_eq!(root_refs.as_ref(), &2u32.to_le_bytes());
    drop(root_refs);
    drop(counters);

    states.in_queue.fetch_add(1, Ordering::Relaxed);
    states.storer.send(StateCommand::Work(Job::DeleteState(other), None)).unwrap();
    states.sync_pending().await?;
    assert_snapshot(&db, &states, &graph, COMMITTED)?;

    states.in_queue.fetch_add(1, Ordering::Relaxed);
    states.storer.send(StateCommand::Work(Job::DeleteState(id(TARGET)), None)).unwrap();
    states.sync_pending().await?;
    assert_snapshot(&db, &states, &graph, BASELINE)?;
    close(db, states).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pss_streamed_state_cancelled_observer_drops_temporary_pins() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (db, states) = open(dir.path())?;
    let graph = graph()?;
    seed(&states, &graph).await?;
    let (entered, staged) = tokio::sync::oneshot::channel();
    let (resume, barrier) = std::sync::mpsc::channel();
    let caller = tokio::spawn({
        let states = states.clone();
        let graph = graph.clone();
        async move {
            states
                .import_verified_pss(&id(TARGET), graph[6].repr_hash().clone(), move |import| {
                    let root = stage_parts(import, &graph)?;
                    entered.send(()).unwrap();
                    barrier.recv_timeout(Duration::from_secs(10)).unwrap();
                    Ok(root)
                })
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(10), staged).await??;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    resume.send(())?;
    states.sync_pending().await?;
    assert_snapshot(&db, &states, &graph, BASELINE)?;
    close(db, states).await
}

#[cfg(unix)]
fn park_at_cut(dir: &Path) -> ! {
    use std::io::Write;
    let pending = dir.join("cut.pending");
    let mut file = std::fs::File::create(&pending).unwrap();
    file.write_all(b"synced").unwrap();
    file.sync_all().unwrap();
    std::fs::rename(pending, dir.join("cut")).unwrap();
    std::fs::File::open(dir).unwrap().sync_all().unwrap();
    loop {
        std::thread::park();
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "child process run through the PSS crash-cut parent"]
async fn pss_streamed_state_crash_child() -> Result<()> {
    let dir = std::path::PathBuf::from(std::env::var_os("PSS_TEST_CRASH_DIR").unwrap());
    let phase = std::env::var("PSS_TEST_CRASH_PHASE").unwrap();
    if phase == "cleanup" {
        let db = crate::db::node::open_node_db(&dir, &config(), AccessType::ReadWrite)?;
        assert!(
            crate::pss_cell_import::release_one_for_test(
                &db,
                CELLS_CF_NAME,
                CELLSCOUNTERS_CF_NAME,
            )? > 0
        );
        park_at_cut(&dir);
    }
    let (_db, states) = open(&dir)?;
    let graph = graph()?;
    seed(&states, &graph).await?;
    if phase == "published" {
        let hook_dir = dir.clone();
        *states.pss_after_publish.lock().unwrap() = Some(Box::new(move || park_at_cut(&hook_dir)));
    }
    states
        .import_verified_pss(&id(TARGET), graph[6].repr_hash().clone(), move |import| {
            let root = stage_parts(import, &graph)?;
            if phase == "staged" {
                park_at_cut(&dir);
            }
            Ok(root)
        })
        .await?;
    fail!("PSS crash worker exited before its barrier");
}

#[cfg(unix)]
struct KillAndWait(Child);

#[cfg(unix)]
impl Drop for KillAndWait {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
async fn crash_at(dir: &Path, phase: &str) -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    let test =
        format!("{}::pss_streamed_state_crash_child", module_path!().split_once("::").unwrap().1);
    let phase_log = dir.join(format!("{phase}.log"));
    let log = std::fs::File::create(&phase_log)?;
    let mut child = KillAndWait(
        Command::new(std::env::current_exe()?)
            .args(["--ignored", "--exact", &test, "--nocapture"])
            .env("PSS_TEST_CRASH_DIR", dir)
            .env("PSS_TEST_CRASH_PHASE", phase)
            .env("RTOS_CRASH_BUFFERED_WAL", "1")
            .stdout(std::process::Stdio::from(log.try_clone()?))
            .stderr(std::process::Stdio::from(log))
            .spawn()?,
    );
    let cut = dir.join("cut");
    let deadline = Instant::now() + Duration::from_secs(45);
    while !cut.is_file() {
        assert!(
            child.0.try_wait()?.is_none() && Instant::now() < deadline,
            "{phase}: {}",
            std::fs::read_to_string(&phase_log)?
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.0.kill()?;
    assert_eq!(child.0.wait()?.signal(), Some(9));
    std::fs::remove_file(cut)?;
    Ok(())
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pss_streamed_state_recovers_staged_and_published_cuts() -> Result<()> {
    for phase in ["staged", "published"] {
        let dir = tempfile::tempdir()?;
        crash_at(dir.path(), phase).await?;
        // Interrupt real cleanup after the first decrement committed. For the
        // unpublished case this deletes the root and queues its child edges.
        crash_at(dir.path(), "cleanup").await?;
        let read_only = open_node_db_for_bootstrap(dir.path(), &config(), AccessType::ReadOnly);
        let error = read_only.and_then(|boot| boot.finish()).err().unwrap();
        assert!(
            error.to_string().contains("Pending PSS pin journal requires writable recovery"),
            "{error}"
        );
        let graph = graph()?;
        let (db, states) = open(dir.path())?;
        let expected = if phase == "published" { COMMITTED } else { BASELINE };
        assert_snapshot(&db, &states, &graph, expected)?;
        close(db, states).await?;

        let (db, states) = open(dir.path())?;
        assert_snapshot(&db, &states, &graph, expected)?;
        apply(&states, &graph).await?;
        assert_snapshot(&db, &states, &graph, COMMITTED)?;
        close(db, states).await?;
    }
    Ok(())
}

async fn collect_target(states: &ShardStateDb) -> Result<()> {
    states.in_queue.fetch_add(1, Ordering::Relaxed);
    states
        .storer
        .send(StateCommand::Work(Job::DeleteState(id(TARGET)), None))
        .map_err(|_| error!("state writer stopped"))?;
    states.sync_pending().await
}

/// Every way an import can end, crossed with what must hold afterwards.
///
/// An import ends committed, refused for a root that is not the verified
/// block's (including another block's root), refused because its producer
/// failed after staging cells, or cut by a kill after staging, after
/// publication, and again in the middle of the cleanup that follows. For each
/// end, the stored cells and counters must equal the committed or the baseline
/// snapshot, survive a reopen, accept a retried import exactly once, and give
/// every cell back when the state is collected, also across a reopen.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pss_import_end_state_matrix_recovers_and_reclaims() -> Result<()> {
    let graph = graph()?;
    for case in
        ["committed", "foreign_root", "other_block_root", "producer_failed", "staged", "published"]
    {
        let dir = tempfile::tempdir()?;
        let expected = match case {
            "staged" | "published" => {
                crash_at(dir.path(), case).await?;
                crash_at(dir.path(), "cleanup").await?;
                if case == "published" {
                    COMMITTED
                } else {
                    BASELINE
                }
            }
            _ => {
                let (db, states) = open(dir.path())?;
                seed(&states, &graph).await?;
                let staged = graph.clone();
                let outcome = match case {
                    "committed" => apply(&states, &graph).await.map(|_| ()),
                    "foreign_root" => states
                        .import_verified_pss(&id(TARGET), UInt256::from([0x5a; 32]), move |i| {
                            stage_parts(i, &staged)
                        })
                        .await
                        .map(|_| ()),
                    "other_block_root" => states
                        .import_verified_pss(&id(TARGET), graph[0].repr_hash().clone(), move |i| {
                            stage_parts(i, &staged)
                        })
                        .await
                        .map(|_| ()),
                    _ => states
                        .import_verified_pss(&id(TARGET), graph[6].repr_hash().clone(), move |i| {
                            stage_parts(i, &staged)?;
                            fail!("producer failed after staging")
                        })
                        .await
                        .map(|_| ()),
                };
                let expected = match (case, outcome) {
                    ("committed", Ok(())) => COMMITTED,
                    ("committed", Err(e)) => return Err(e),
                    ("producer_failed", Err(e)) => {
                        assert!(e.to_string().contains("producer failed after staging"), "{e}");
                        BASELINE
                    }
                    (_, Err(e)) => {
                        assert!(e.to_string().contains("differs from its verified block"), "{e}");
                        BASELINE
                    }
                    (case, Ok(())) => fail!("{case}: import must be refused"),
                };
                assert_snapshot(&db, &states, &graph, expected)?;
                close(db, states).await?;
                expected
            }
        };
        let (db, states) = open(dir.path())?;
        assert_snapshot(&db, &states, &graph, expected)?;
        apply(&states, &graph).await?;
        states
            .import_verified_pss(&id(TARGET), graph[6].repr_hash().clone(), |_| {
                fail!("a committed state must not run its producer again")
            })
            .await?;
        assert_snapshot(&db, &states, &graph, COMMITTED)?;
        collect_target(&states).await?;
        assert_snapshot(&db, &states, &graph, BASELINE)?;
        close(db, states).await?;
        let (db, states) = open(dir.path())?;
        assert_snapshot(&db, &states, &graph, BASELINE)?;
        close(db, states).await?;
    }
    Ok(())
}
