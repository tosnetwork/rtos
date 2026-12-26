// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later

//! The last admitted write of a key is the one that stays on disk, however the
//! writers interleave. Each forced interleaving stops the first writer between
//! two of its steps and lets the second one run until it either finished or is
//! about to wait for the first, so no test depends on time.
use super::*;
use crate::{
    archives::{
        archive_manager::ArchiveManager, context::ArchiveDomain, db_provider::SingleDbProvider,
        package_entry_id::PackageEntryId,
    },
    db::rocksdb::{AccessType, RocksDb},
    tests::utils::create_block_handle_storage,
};
use rand::{rngs::SmallRng, Rng, SeedableRng};
use std::{
    sync::{atomic::AtomicU8, mpsc},
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(60);
const KEY: &str = "Cursor";

struct Fixture {
    storage: Arc<BlockHandleStorage>,
    handles: Arc<BlockHandleDb>,
    db: Arc<RocksDb>,
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new(no_cache: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = RocksDb::new(dir.path(), "db", None, AccessType::ReadWrite).unwrap();
        let (mut storage, handles) = create_block_handle_storage(db.clone());
        if no_cache {
            storage.set_no_cache();
        }
        Self { storage: Arc::new(storage), handles, db, dir }
    }

    fn handle(&self, seq_no: u32) -> Arc<BlockHandle> {
        self.storage.create_handle(id(seq_no), BlockMeta::default(), None).unwrap().unwrap()
    }

    fn assert_stored(&self, handle: &BlockHandle, case: &str) {
        let key = handle.id().root_hash();
        let stored = self.handles.try_get_raw(key.as_slice()).unwrap().unwrap().to_vec();
        assert_eq!(stored, handle.serialize(), "{case}: an older snapshot stayed on disk");
    }

    fn stored_state(&self) -> Option<BlockIdExt> {
        let value = self.storage.full_node_state_db.try_get_raw(KEY.as_bytes()).unwrap();
        value.map(|value| BlockIdExt::deserialize(value.as_ref()).unwrap())
    }

    fn state(&self) -> Option<BlockIdExt> {
        self.storage.load_full_node_state(KEY).unwrap().map(|id| id.as_ref().clone())
    }

    /// Runs `second` on its own thread and returns once it finished or is
    /// about to wait for the caller.
    fn overtaken_by(
        &self,
        second: impl FnOnce(&BlockHandleStorage) + Send + 'static,
    ) -> impl FnOnce() + Send + 'static {
        let storage = self.storage.clone();
        move || {
            let (progress, reached) = mpsc::channel();
            let blocked = progress.clone();
            storage.serializer.steps.blocked.arm(move || {
                let _ = blocked.send(());
            });
            std::thread::spawn(move || {
                second(&storage);
                let _ = progress.send(());
            });
            reached.recv_timeout(WAIT).expect("the second writer made no progress");
        }
    }
}

fn id(seq_no: u32) -> BlockIdExt {
    BlockIdExt::with_params(
        ShardIdent::masterchain(),
        seq_no,
        UInt256::from_le_bytes(&seq_no.to_le_bytes()),
        UInt256::default(),
    )
}

/// Lets the overtaking thread end before the final state is examined.
struct Finished(mpsc::Receiver<()>);
impl Finished {
    fn wait(self) {
        self.0.recv_timeout(WAIT).expect("the second writer did not finish");
    }
}
fn finished() -> (mpsc::Sender<()>, Finished) {
    let (send, receive) = mpsc::channel();
    (send, Finished(receive))
}

#[derive(Clone, Copy, Debug)]
enum Save {
    Queued,
    Durable,
}

async fn save(storage: &BlockHandleStorage, handle: &Arc<BlockHandle>, how: Save) {
    match how {
        Save::Queued => storage.save_handle(handle, None).unwrap(),
        Save::Durable => storage.save_handle_durable(handle).await.unwrap(),
    }
}

/// The first writer took its snapshot; the second one sets a flag and saves.
async fn overtaken_snapshot(first: Save, second: Save, no_cache: bool) {
    let fixture = Fixture::new(no_cache);
    let handle = fixture.handle(1);
    fixture.storage.sync_pending().await.unwrap();
    handle.set_data();
    let runtime = tokio::runtime::Handle::current();
    let (done, second_done) = finished();
    let other = handle.clone();
    handle.snapshot_taken.arm(fixture.overtaken_by(move |storage| {
        assert!(other.set_archived());
        runtime.block_on(save(storage, &other, second));
        done.send(()).unwrap();
    }));
    save(&fixture.storage, &handle, first).await;
    second_done.wait();
    fixture.storage.sync_pending().await.unwrap();
    assert!(handle.has_data() && handle.is_archived());
    fixture.assert_stored(&handle, &format!("{first:?} overtaken by {second:?}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn durable_save_overtaken_by_queued_save() {
    overtaken_snapshot(Save::Durable, Save::Queued, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_save_overtaken_by_durable_save() {
    overtaken_snapshot(Save::Queued, Save::Durable, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_save_overtaken_by_queued_save() {
    overtaken_snapshot(Save::Queued, Save::Queued, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn durable_save_overtaken_by_durable_save() {
    overtaken_snapshot(Save::Durable, Save::Durable, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uncached_save_overtaken_by_uncached_save() {
    overtaken_snapshot(Save::Queued, Save::Queued, true).await;
}

/// A queued save stores the handle as it was at the call, not flags set later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_save_stores_the_state_at_the_call() {
    let fixture = Fixture::new(false);
    let handle = fixture.handle(1);
    let paused = pause_writer(&fixture, &handle).await;
    handle.set_data();
    let expected = handle.serialize();
    fixture.storage.save_handle(&handle, None).unwrap();
    handle.set_archived();
    paused.release.notify_one();
    fixture.storage.sync_pending().await.unwrap();
    let key = handle.id().root_hash();
    let stored = fixture.handles.try_get_raw(key.as_slice()).unwrap().unwrap().to_vec();
    assert_eq!(stored, expected);
}

struct Pause {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}
#[async_trait::async_trait]
impl Callback for Pause {
    async fn invoke(&self, _job: StoreJob, ok: bool) {
        assert!(ok);
        self.entered.notify_one();
        self.release.notified().await;
    }
}

/// Holds the ordered writer in a callback, with nothing left to commit.
async fn pause_writer(fixture: &Fixture, handle: &Arc<BlockHandle>) -> Arc<Pause> {
    let pause = Arc::new(Pause { entered: Default::default(), release: Default::default() });
    fixture.storage.save_handle(handle, Some(pause.clone())).unwrap();
    tokio::time::timeout(WAIT, pause.entered.notified()).await.unwrap();
    pause
}

/// A direct write that failed replaces nothing: the queued write it would have
/// superseded is still acknowledged, so it must still be stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_direct_write_keeps_the_queued_write() {
    let fixture = Fixture::new(false);
    let handle = fixture.handle(1);
    let paused = pause_writer(&fixture, &handle).await;
    handle.set_data();
    fixture.storage.save_handle(&handle, None).unwrap();
    fixture.storage.serializer.steps.fail_direct.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(fixture.storage.save_handle_durable(&handle).await.is_err());
    paused.release.notify_one();
    fixture.storage.sync_pending().await.unwrap();
    fixture.assert_stored(&handle, "failed direct write");
}

/// A durable save goes on when its caller stops waiting. The handle stays
/// cached until then, so nobody loads the record it is about to replace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandoned_durable_save_keeps_the_handle_cached() {
    let fixture = Fixture::new(false);
    let handle = fixture.handle(1);
    let id = handle.id().clone();
    fixture.storage.sync_pending().await.unwrap();
    handle.set_data();
    let loaded = {
        let commit = fixture.storage.serializer.commit.lock().unwrap();
        assert!(fixture.storage.save_handle_durable(&handle).now_or_never().is_none());
        drop(handle);
        let loaded = fixture.storage.load_handle_by_id(&id).unwrap().unwrap();
        drop(commit);
        loaded
    };
    assert!(loaded.has_data(), "loaded a record that a pending save replaces");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_save_overtaken_by_state_save() {
    let fixture = Fixture::new(false);
    let (done, second_done) = finished();
    let second = fixture.overtaken_by(move |storage| {
        storage.save_full_node_state(KEY.to_owned(), &id(2)).unwrap();
        done.send(()).unwrap();
    });
    fixture.storage.serializer.steps.state_half_done.arm(second);
    fixture.storage.save_full_node_state(KEY.to_owned(), &id(1)).unwrap();
    second_done.wait();
    fixture.storage.sync_pending().await.unwrap();
    assert_eq!(fixture.state(), Some(id(2)));
    assert_eq!(fixture.stored_state(), Some(id(2)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_drop_overtaken_by_state_save() {
    let fixture = Fixture::new(false);
    let (done, second_done) = finished();
    let second = fixture.overtaken_by(move |storage| {
        storage.save_full_node_state(KEY.to_owned(), &id(2)).unwrap();
        done.send(()).unwrap();
    });
    fixture.storage.serializer.steps.state_half_done.arm(second);
    fixture.storage.drop_full_node_state(KEY.to_owned()).unwrap();
    second_done.wait();
    fixture.storage.sync_pending().await.unwrap();
    assert_eq!(fixture.state(), Some(id(2)));
    assert_eq!(fixture.stored_state(), Some(id(2)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_state_write_keeps_a_later_queued_state() {
    let fixture = Fixture::new(false);
    let paused = pause_writer(&fixture, &fixture.handle(1)).await;
    let (done, second_done) = finished();
    let second = fixture.overtaken_by(move |storage| {
        storage.save_full_node_state(KEY.to_owned(), &id(2)).unwrap();
        done.send(()).unwrap();
    });
    fixture.storage.serializer.steps.direct_captured.arm(second);
    fixture.storage.write_full_node_state_batch_sync(&[(KEY, &id(1))]).unwrap();
    second_done.wait();
    let seen = fixture.state();
    paused.release.notify_one();
    fixture.storage.sync_pending().await.unwrap();
    assert_eq!(seen, Some(id(2)), "a saved state was not visible");
    assert_eq!(fixture.state(), Some(id(2)));
    assert_eq!(fixture.stored_state(), Some(id(2)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_load_overtaken_by_state_save() {
    let fixture = Fixture::new(false);
    fixture.storage.write_full_node_state_batch_sync(&[(KEY, &id(1))]).unwrap();
    let (done, second_done) = finished();
    let second = fixture.overtaken_by(move |storage| {
        storage.save_full_node_state(KEY.to_owned(), &id(2)).unwrap();
        done.send(()).unwrap();
    });
    fixture.storage.serializer.steps.state_read.arm(second);
    let _ = fixture.state();
    second_done.wait();
    fixture.storage.sync_pending().await.unwrap();
    assert_eq!(fixture.stored_state(), Some(id(2)));
    assert_eq!(fixture.state(), Some(id(2)), "the cache kept the replaced state");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn state_load_does_not_cache_a_state_that_is_being_dropped() {
    let fixture = Fixture::new(false);
    fixture.storage.write_full_node_state_batch_sync(&[(KEY, &id(1))]).unwrap();
    let paused = pause_writer(&fixture, &fixture.handle(1)).await;
    fixture.storage.drop_full_node_state(KEY.to_owned()).unwrap();
    let _ = fixture.state();
    paused.release.notify_one();
    fixture.storage.sync_pending().await.unwrap();
    assert_eq!(fixture.stored_state(), None);
    assert_eq!(fixture.state(), None, "the cache kept the dropped state");
}

/// A write refused by a stopped writer returns an error and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_write_leaves_the_state_as_it_was() {
    let fixture = Fixture::new(false);
    let handle = fixture.handle(1);
    fixture.storage.write_full_node_state_batch_sync(&[(KEY, &id(1))]).unwrap();
    fixture.storage.stop_writer_and_wait().await.unwrap();
    let storage = fixture.storage.clone();
    let (done, refused) = mpsc::channel();
    std::thread::spawn(move || {
        let saved = storage.save_handle(&handle, None).is_ok();
        let state_saved = storage.save_full_node_state(KEY.to_owned(), &id(2)).is_ok();
        let dropped = storage.drop_full_node_state(KEY.to_owned()).is_ok();
        done.send(saved || state_saved || dropped).unwrap();
    });
    assert!(!refused.recv_timeout(WAIT).expect("a refused write did not return"));
    assert_eq!(fixture.state(), Some(id(1)));
    assert_eq!(fixture.stored_state(), Some(id(1)));
    assert_eq!(fixture.storage.serializer.admission.lock().unwrap().pending.len(), 0);
}

/// Another task loads, changes, saves and drops the handle between a loader's
/// read and its insert. The loader must not cache the record it read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handle_load_overtaken_by_a_complete_save() {
    let fixture = Fixture::new(false);
    drop(fixture.handle(1));
    fixture.storage.sync_pending().await.unwrap();
    let runtime = tokio::runtime::Handle::current();
    let (done, second_done) = finished();
    fixture.storage.serializer.steps.handle_read.arm(fixture.overtaken_by(move |storage| {
        let handle = storage.load_handle_by_id(&id(1)).unwrap().unwrap();
        assert!(handle.set_archived());
        runtime.block_on(storage.save_handle_durable(&handle)).unwrap();
        drop(handle);
        done.send(()).unwrap();
    }));
    let loaded = fixture.storage.load_handle_by_id(&id(1)).unwrap().unwrap();
    second_done.wait();
    assert!(loaded.is_archived(), "cached a record that was replaced");
    loaded.set_block_applied();
    fixture.storage.save_handle_durable(&loaded).await.unwrap();
    fixture.assert_stored(&loaded, "save after the load");
}

/// The same between a lookup that found nothing and the creation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handle_creation_overtaken_by_a_complete_save() {
    let fixture = Fixture::new(false);
    assert!(fixture.storage.load_handle_by_id(&id(1)).unwrap().is_none());
    let other = fixture.handle(1);
    other.set_archived();
    fixture.storage.save_handle_durable(&other).await.unwrap();
    drop(other);
    fixture.storage.sync_pending().await.unwrap();
    let created = fixture.storage.create_handle(id(1), BlockMeta::default(), None).unwrap();
    assert!(created.is_none(), "created a second handle over a stored record");
    fixture.storage.sync_pending().await.unwrap();
    let loaded = fixture.storage.load_handle_by_id(&id(1)).unwrap().unwrap();
    assert!(loaded.is_archived(), "the stored record was erased");
}

/// A queued write is acknowledged as durable. If an unsynchronized direct write
/// replaced it, that one has to be synchronized first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replacement_of_a_queued_write_is_synchronized() {
    let fixture = Fixture::new(true);
    let handle = fixture.handle(1);
    let pause = || Arc::new(Pause { entered: Default::default(), release: Default::default() });
    let (paused, replaced) = (pause(), pause());
    fixture.storage.drop_handle(id(2), Some(paused.clone())).unwrap();
    tokio::time::timeout(WAIT, paused.entered.notified()).await.unwrap();
    fixture.storage.drop_handle(id(1), Some(replaced.clone())).unwrap();
    handle.set_data();
    fixture.storage.save_handle(&handle, None).unwrap();
    let before = fixture.db.wal_synced_count().unwrap();
    paused.release.notify_one();
    // The callback checks the acknowledgement.
    tokio::time::timeout(WAIT, replaced.entered.notified()).await.unwrap();
    let after = fixture.db.wal_synced_count().unwrap();
    replaced.release.notify_one();
    fixture.assert_stored(&handle, "direct write after a queued drop");
    assert!(after > before, "acknowledged as durable without a synchronization");
}

/// Direct writes are remembered only while an older write is pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_writes_are_forgotten_with_the_oldest_pending_write() {
    let fixture = Fixture::new(false);
    let serializer = fixture.storage.serializer.clone();
    let admit = || serializer.admit(&mut serializer.admission().unwrap()).unwrap();
    let remembered = || {
        let admission = serializer.admission().unwrap();
        assert_eq!(admission.stored_directly.len(), admission.direct_order.len());
        admission.stored_directly.len()
    };
    let write = |n: u32| fixture.storage.save_validator_state_raw(&format!("k{n}"), &[1]).unwrap();
    write(0);
    assert_eq!(remembered(), 0);
    let first = admit();
    write(1);
    write(2);
    let second = admit();
    write(3);
    assert_eq!(remembered(), 3);
    drop(first);
    assert_eq!(remembered(), 1);
    drop(second);
    assert_eq!(remembered(), 0);
}

/// What a lost archived flag does: the loose files are removed once the flag
/// is durable, so a stale record without it leaves the block unreadable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archived_block_stays_readable_after_an_overtaken_save() {
    let fixture = Fixture::new(false);
    let binding = fixture.db.bind_archive_domain(ArchiveDomain::new()).unwrap();
    let startup = binding.view().unwrap().enter().unwrap();
    let root = Arc::new(fixture.dir.path().join("db"));
    let manager = Arc::new(
        ArchiveManager::with_data(
            binding.clone(),
            &startup,
            root.clone(),
            Arc::new(SingleDbProvider::new(binding.clone(), root)),
            0,
            Arc::new(AtomicU8::new(0)),
            #[cfg(feature = "telemetry")]
            Arc::new(StorageTelemetry::default()),
            Arc::new(StorageAlloc::default()),
        )
        .await
        .unwrap(),
    );
    let handle = fixture.handle(1);
    let block_id = handle.id().clone();
    manager.add_file(&PackageEntryId::Block(&block_id), &vec![1, 2, 3]).await.unwrap();
    manager.add_file(&PackageEntryId::Proof(&block_id), &vec![4, 5, 6]).await.unwrap();
    handle.set_data();
    handle.set_proof();
    fixture.storage.save_handle_durable(&handle).await.unwrap();

    // The state writer reports the saved state while the block is archived.
    let runtime = tokio::runtime::Handle::current();
    let (done, second_done) = finished();
    let (other, archive) = (handle.clone(), manager.clone());
    handle.snapshot_taken.arm(fixture.overtaken_by(move |storage| {
        runtime
            .block_on(archive.move_to_archive_with_completion(&other, || async {
                other.set_archived();
                storage.save_handle(&other, None)?;
                storage.sync_pending().await
            }))
            .unwrap();
        done.send(()).unwrap();
    }));
    handle.set_state();
    handle.set_state_saved();
    fixture.storage.save_handle(&handle, None).unwrap();
    second_done.wait();
    fixture.storage.sync_pending().await.unwrap();

    // A new process knows only the stored record.
    let (restarted, _) = create_block_handle_storage(fixture.db.clone());
    let reloaded = restarted.load_handle_by_id(&block_id).unwrap().unwrap();
    let data = manager.get_file(&reloaded, &PackageEntryId::Block(&block_id)).await;
    assert_eq!(data.expect("the block is unreadable after a restart"), [1, 2, 3]);
}

/// Several writers change and save the same handles and the same state key.
/// After the last save, disk and memory agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_writers_leave_disk_and_memory_equal() {
    const ROUNDS: u64 = 400;
    const WRITERS: u64 = 6;
    let seed = std::env::var("RTOS_WRITE_ORDER_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(rand::random::<u32>) as u64;
    println!("RTOS_WRITE_ORDER_SEED={seed}");
    let fixture = Fixture::new(false);
    let handles = Arc::new([fixture.handle(1), fixture.handle(2)]);
    for round in 0..ROUNDS {
        let start = Arc::new(tokio::sync::Barrier::new(WRITERS as usize));
        let tasks: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let (storage, handles, start) =
                    (fixture.storage.clone(), handles.clone(), start.clone());
                let mut rng = SmallRng::seed_from_u64(
                    seed.wrapping_mul(1_000_003).wrapping_add(round * WRITERS + writer),
                );
                tokio::spawn(async move {
                    start.wait().await;
                    for _ in 0..rng.gen_range(1..5) {
                        let handle = &handles[rng.gen_range(0..handles.len())];
                        match rng.gen_range(0..8) {
                            0 => drop(handle.set_data()),
                            1 => drop(handle.set_archived()),
                            2 => drop(handle.set_state_saved()),
                            3 => drop(handle.set_state()),
                            4 => drop(handle.set_block_applied()),
                            5 => handle.reset_archived(),
                            6 => handle.reset_data(),
                            _ => drop(handle.set_proof()),
                        }
                        let how = if rng.gen_ratio(1, 4) { Save::Durable } else { Save::Queued };
                        save(&storage, handle, how).await;
                        let state = id(rng.gen_range(0..1000));
                        match rng.gen_range(0..8) {
                            0..=3 => storage.save_full_node_state(KEY.to_owned(), &state).unwrap(),
                            4 => storage.drop_full_node_state(KEY.to_owned()).unwrap(),
                            5 => {
                                storage.write_full_node_state_batch_sync(&[(KEY, &state)]).unwrap()
                            }
                            _ => drop(storage.load_full_node_state(KEY).unwrap()),
                        }
                    }
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        fixture.storage.sync_pending().await.unwrap();
        for handle in handles.iter() {
            fixture.assert_stored(handle, &format!("seed {seed}, round {round}"));
        }
        let stored = fixture.stored_state();
        assert_eq!(fixture.state(), stored, "seed {seed}, round {round}: cached state differs");
    }
}
