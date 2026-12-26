// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Ordering and durability checks of the node database's write paths.
use super::*;
use crate::collator_test_bundle::create_engine_allocated;
#[cfg(feature = "telemetry")]
use crate::collator_test_bundle::create_engine_telemetry;
use std::sync::atomic::AtomicU8;
use storage::block_handle_db::{Callback, StoreJob};

async fn open_db(dir: &std::path::Path) -> Result<InternalDb> {
    open_db_with(dir, None).await
}

async fn open_db_with(
    dir: &std::path::Path,
    archival_mode: Option<storage::archives::epoch::ArchivalModeConfig>,
) -> Result<InternalDb> {
    open_db_restoring(dir, archival_mode, false).await
}

async fn open_db_restoring(
    dir: &std::path::Path,
    archival_mode: Option<storage::archives::epoch::ArchivalModeConfig>,
    restore_db: bool,
) -> Result<InternalDb> {
    InternalDb::with_update(
        InternalDbConfig {
            db_directory: dir.to_str().ok_or_else(|| error!("non UTF-8 path"))?.to_owned(),
            archival_mode,
            ..Default::default()
        },
        restore_db,
        false,
        false,
        None,
        &|| Ok(()),
        None,
        Arc::new(AtomicU8::new(0)),
        None,
        #[cfg(feature = "telemetry")]
        create_engine_telemetry(),
        create_engine_allocated(),
    )
    .await
}

fn mc(seq_no: u32) -> BlockIdExt {
    let mut hash = [0u8; 32];
    hash[..4].copy_from_slice(&seq_no.to_be_bytes());
    hash[31] = 0x3c;
    BlockIdExt::with_params(
        ShardIdent::masterchain(),
        seq_no,
        UInt256::from(hash),
        UInt256::default(),
    )
}

struct HeldWriter {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl Callback for HeldWriter {
    async fn invoke(&self, _job: StoreJob, _ok: bool) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

/// Holds the ordered handle writer inside a callback until released.
async fn hold_writer(db: &InternalDb) -> Result<Arc<HeldWriter>> {
    let held = Arc::new(HeldWriter { entered: Default::default(), release: Default::default() });
    let handle = db.create_test_block_handle(&mc(1_000_000))?;
    db.block_handle_storage.save_handle(&handle, Some(held.clone()))?;
    held.entered.notified().await;
    Ok(held)
}

/// Restore lowers LAST_ROTATION synchronously; an older value still queued
/// in the writer must not overwrite it afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restored_rotation_is_not_overwritten_by_older_queued_value() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = open_db(dir.path()).await?;
    let held = hold_writer(&db).await?;
    db.save_validator_state(LAST_ROTATION_MC_BLOCK, &mc(100))?;
    db.save_validator_state_sync(LAST_ROTATION_MC_BLOCK, &mc(7))?;
    held.release.notify_one();
    db.block_handle_storage.sync_pending().await?;
    assert_eq!(db.load_validator_state(LAST_ROTATION_MC_BLOCK)?.map(|id| id.seq_no()), Some(7));
    let raw = db.load_validator_state_raw(LAST_ROTATION_MC_BLOCK)?.unwrap_or_default();
    assert_eq!(BlockIdExt::deserialize(&raw)?.seq_no(), 7);
    db.stop_states_db().await?;
    Ok(())
}

/// The archive GC's deletion authority is made durable before deletion, and
/// it waits for every earlier queued pointer first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_gc_waits_for_durable_authority_before_deleting() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Arc::new(open_db(dir.path()).await?);
    let held = hold_writer(&db).await?;
    db.save_full_node_state(ARCHIVES_GC_BLOCK, &mc(40))?;
    let gc_db = db.clone();
    let mut gc = tokio::spawn(async move { gc_db.archive_gc(&mc(30)).await });
    let early = tokio::time::timeout(std::time::Duration::from_millis(500), &mut gc).await;
    let finished_while_held = early.is_ok();
    let stored = |key: &str| -> Result<bool> {
        Ok(db.full_node_state_db.try_get_raw(key.as_bytes())?.is_some())
    };
    let authority_while_held = stored(LAST_UNNEEDED_KEY_BLOCK)?;
    held.release.notify_one();
    match early {
        Ok(joined) => joined.map_err(|e| error!("{e}"))??,
        Err(_) => gc.await.map_err(|e| error!("{e}"))??,
    }
    assert!(!finished_while_held, "archive GC ran while earlier pointers were not durable");
    assert!(!authority_while_held);
    assert!(stored(ARCHIVES_GC_BLOCK)? && stored(LAST_UNNEEDED_KEY_BLOCK)?);
    db.stop_states_db().await?;
    Ok(())
}

/// After a failed write the archive GC refuses before destructive work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archive_gc_refuses_after_a_failed_write() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = open_db(dir.path()).await?;
    let handle = db.create_test_block_handle(&mc(5))?;
    db.block_handle_storage.sync_pending().await?;
    db.recovery_node_db.drop_table(storage::block_handle_db::BLOCK_HANDLE_DB_NAME)?;
    let queued = db.block_handle_storage.save_handle(&handle, None);
    assert!(queued.is_ok(), "admission succeeds; the commit fails");
    assert!(db.archive_gc(&mc(30)).await.is_err());
    assert!(db.full_node_state_db.try_get_raw(LAST_UNNEEDED_KEY_BLOCK.as_bytes())?.is_none());
    let _ = db.stop_storage().await;
    Ok(())
}

/// Reads the stored handle record, bypassing every in-memory cache.
fn stored_handle(db: &InternalDb, id: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
    let node_db = db.recovery_node_db.clone();
    let mut reader = BlockHandleStorage::with_dbs(
        Arc::new(BlockHandleDb::with_db(node_db.clone(), BLOCK_HANDLE_DB_NAME, false)?),
        Arc::new(NodeStateDb::with_db(
            node_db.clone(),
            storage::db::rocksdb::NODE_STATE_DB_NAME,
            false,
        )?),
        Arc::new(NodeStateDb::with_db(db.catchain_db.clone(), VALIDATOR_STATE_DB_NAME, false)?),
        #[cfg(feature = "telemetry")]
        db.telemetry.storage.clone(),
        db.allocated.storage.clone(),
    );
    reader.set_no_cache();
    reader.load_handle_by_id(id)
}

/// A durable applied flag is in the database when the call returns, even
/// while the ordered writer is held in a callback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn durable_applied_flag_is_stored_on_return() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = open_db(dir.path()).await?;
    let handle = db.create_test_block_handle(&mc(9))?;
    db.block_handle_storage.sync_pending().await?;
    let held = hold_writer(&db).await?;
    let applied = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        db.store_block_applied_durable(&handle),
    )
    .await;
    let stored = stored_handle(&db, &mc(9))?;
    held.release.notify_one();
    assert!(applied.map_err(|_| error!("durable applied write did not return"))??);
    assert!(stored.is_some_and(|handle| handle.is_applied()), "applied flag not stored on return");
    db.stop_states_db().await?;
    Ok(())
}

/// A notification that reports a state saved, with what was stored when it
/// fired.
struct ReportProbe {
    db: Arc<InternalDb>,
    id: BlockIdExt,
    archival_syncs: std::sync::Mutex<Option<Option<u64>>>,
    stored_saved: std::sync::Mutex<Option<bool>>,
    reported: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl storage::shardstate_db_async::Callback for ReportProbe {
    async fn invoke(&self, _job: storage::shardstate_db_async::Job) {
        if let StateDb::Archive(states) = &self.db.state_db {
            *self.archival_syncs.lock().unwrap() = Some(states.wal_synced_count());
        }
        let saved = stored_handle(&self.db, &self.id)
            .ok()
            .flatten()
            .is_some_and(|handle| handle.has_saved_state());
        *self.stored_saved.lock().unwrap() = Some(saved);
        self.reported.notify_one();
    }
}

/// Stores the fixture state with a report probe while the ordered writer is
/// held, and returns the probe after the report.
async fn report_saved_state(db: Arc<InternalDb>) -> Result<Arc<ReportProbe>> {
    let block = crate::block::BlockStuff::read_block_from_file("src/tests/static/b571525")?;
    let state = crate::shard_state::ShardStateStuff::read_from_file(
        block.id().clone(),
        "src/tests/static/ss571525",
        #[cfg(feature = "telemetry")]
        &db.telemetry,
        &db.allocated,
    )?;
    let handle = db
        .store_block_data(&block, None)
        .await?
        .to_updated()
        .ok_or_else(|| error!("block data not stored"))?;
    db.block_handle_storage.sync_pending().await?;
    let probe = Arc::new(ReportProbe {
        db: db.clone(),
        id: block.id().clone(),
        archival_syncs: Default::default(),
        stored_saved: Default::default(),
        reported: Default::default(),
    });
    let held = hold_writer(&db).await?;
    let reported = probe.reported.notified();
    db.store_shard_state_dynamic(
        &handle,
        &state,
        None,
        Some(probe.clone() as Arc<dyn storage::shardstate_db_async::Callback>),
        false,
    )
    .await?;
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), reported).await;
    held.release.notify_one();
    result.map_err(|_| error!("saved state never reported"))?;
    Ok(probe)
}

/// Archival mode: when the state is reported saved, the separate archival
/// state database has been synchronized and the saved flag is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn archival_state_is_durable_before_it_is_reported_saved() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Arc::new(
        open_db_with(
            &dir.path().join("node_db"),
            Some(storage::archives::epoch::ArchivalModeConfig {
                epoch_size: 20_000,
                new_epochs_path: dir.path().join("epochs"),
                existing_epochs: vec![],
            }),
        )
        .await?,
    );
    let StateDb::Archive(states) = &db.state_db else { fail!("archival state DB expected") };
    let synced_before = states.wal_synced_count().unwrap_or_default();
    let probe = report_saved_state(db.clone()).await?;
    let synced_at_report = probe.archival_syncs.lock().unwrap().flatten().unwrap_or_default();
    assert!(
        synced_at_report > synced_before,
        "archival state DB was not synchronized before the state was reported saved"
    );
    assert_eq!(*probe.stored_saved.lock().unwrap(), Some(true), "saved flag not stored at report");
    db.stop_states_db().await?;
    Ok(())
}

/// Recovery declares completion only after its metadata is durable: when the
/// final barrier fails, the recovery beacon stays, and the next start repeats
/// recovery and completes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupted_recovery_keeps_its_beacon_and_is_repeated() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("node_db");
    let beacon = root.join("ton_node.restoring");
    {
        let db = open_db(&root).await?;
        std::fs::write(root.join("ton_node.running"), b"")?;
        // Poison the ordered writer: its next commit fails.
        let handle = db.create_test_block_handle(&mc(3))?;
        db.block_handle_storage.sync_pending().await?;
        db.recovery_node_db.drop_table(storage::block_handle_db::BLOCK_HANDLE_DB_NAME)?;
        db.block_handle_storage.save_handle(&handle, None)?;
        let interrupted = restore::check_db(&db, 0, true, false, &|| Ok(()), None).await;
        assert!(interrupted.is_err(), "recovery completed over a failed metadata barrier");
        assert!(beacon.exists(), "recovery beacon removed before its metadata was durable");
        let _ = db.stop_storage().await;
    }
    assert!(beacon.exists(), "recovery beacon lost across restart");
    // Without repair an interrupted restore refuses the start; with repair
    // the next start repeats it and completes.
    assert!(open_db(&root).await.is_err(), "an interrupted restore must not be skipped");
    assert!(beacon.exists());
    let db = open_db_restoring(&root, None, true).await?;
    assert!(!beacon.exists(), "repeated recovery did not complete");
    db.stop_states_db().await?;
    Ok(())
}

/// Dynamic mode: when the state is reported saved, the saved flag is stored;
/// its synchronized write also covers the state written before it on the
/// same WAL. The report does not wait for a writer callback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dynamic_state_is_reported_saved_only_after_durable_flag() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Arc::new(open_db(dir.path()).await?);
    let probe = report_saved_state(db.clone()).await?;
    assert_eq!(*probe.stored_saved.lock().unwrap(), Some(true), "saved flag not stored at report");
    db.stop_states_db().await?;
    Ok(())
}

/// Complete storage shutdown must wait for the actual metadata callback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_shutdown_joins_held_metadata_writer_before_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("node_db");
    let db = open_db(&root).await?;
    let held = hold_writer(&db).await?;
    // Finish the inherited state/archive drain first. A pending full close must
    // then come from metadata shutdown, not an unrelated state worker join.
    let state_result = db.stop_states_db().await;
    if let Err(error) = state_result {
        held.release.notify_one();
        let _ = db.stop_handle_writer().await;
        return Err(error);
    }
    let mut states_again = Box::pin(db.stop_states_db());
    let states_ready = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(states_again.as_mut(), cx))
    })
    .await;
    drop(states_again);
    let mut closing = Box::pin(db.stop_storage());
    let observed = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(closing.as_mut(), cx))
    })
    .await;
    let pending = observed.is_pending();
    held.release.notify_one();
    let result = match observed {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => closing.as_mut().await,
    };
    drop(closing);
    // Independent rescue also joins the writer if the shutdown path regresses.
    db.stop_handle_writer().await?;
    result?;
    drop(db);
    let reopened = open_db(&root).await?;
    reopened.stop_storage().await?;
    assert!(
        matches!(states_ready, std::task::Poll::Ready(Ok(()))),
        "state drain itself was still pending"
    );
    assert!(pending, "storage shutdown returned with a callback still held");
    Ok(())
}

/// While a repair replaces the files of an archived block, another task saves
/// the handle and the process ends. The stored record must still lead to the
/// intact archived body, and an uninterrupted repair must end the routing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn save_during_artifact_repair_keeps_the_archived_body() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = open_db(dir.path()).await?;
    let id = mc(0);
    let block = crate::block::BlockStuff::fake_block(id.clone(), None, false)?;
    let proof = crate::block_proof::BlockProofStuff::fake(&id)?;
    let handle = db.store_block_data(&block, None).await?.to_any();
    db.store_block_proof(&id, Some(handle.clone()), &proof, None).await?;
    db.archive_block(&id, None).await?;
    let body = PackageEntryId::Block(&id);

    // The lease stops the repair in front of its first file. Polled here, the
    // repair cannot get further than that between two statements of this test.
    let lease = db.repair_leases.protection().registration()?;
    let mut repair =
        Box::pin(db.replace_block_artifacts(&handle, block.data(), proof.data(), proof.is_link()));
    assert!(futures::poll!(&mut repair).is_pending());
    assert!(handle.proof_file_lock().try_read().is_err(), "the repair has not started");
    db.store_persistent_state_flag(&handle).await?;
    let stored = stored_handle(&db, &id)?.ok_or_else(|| error!("no record"))?;
    let read = db.archive_manager.get_file(&stored, &body).await;
    assert_eq!(read.expect("the record lost an intact archived body"), block.data());

    drop(lease);
    repair.await?;
    assert!(!handle.is_archived(), "the repaired block still leads to the archive");
    db.sync_publication_metadata(&handle).await?;
    let stored = stored_handle(&db, &id)?.ok_or_else(|| error!("no record"))?;
    assert!(!stored.is_archived());
    assert_eq!(db.archive_manager.get_file(&stored, &body).await?, block.data());
    let proof_id = PackageEntryId::Proof(&id);
    assert_eq!(db.archive_manager.get_file(&stored, &proof_id).await?, proof.data());
    db.stop_states_db().await
}

/// The bundle engine creates the handle of a block on the first load. Later
/// loads find a record and must return its handle, with the same flags.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn collator_bundle_loads_a_handle_twice() -> Result<()> {
    use crate::engine_traits::EngineOperations;
    let bundle = crate::collator_test_bundle::CollatorTestBundle::load(
        "src/tests/static/0.8000000000000000_76770988_db9fc78e_collator_test_bundle",
    )?;
    let id = bundle.load_last_applied_mc_block_id()?.ok_or_else(|| error!("no last block"))?;
    let first = bundle.load_block_handle(&id)?.ok_or_else(|| error!("first load"))?;
    let applied = first.is_applied();
    let again = bundle.load_block_handle(&id)?.ok_or_else(|| error!("load of a held handle"))?;
    assert_eq!(again.is_applied(), applied);
    drop((first, again));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let stored = bundle.load_block_handle(&id)?.ok_or_else(|| error!("load of a stored handle"))?;
    assert_eq!(stored.is_applied(), applied);
    Ok(())
}

/// A migration has copied the files into the archive; a repair of the block
/// starts before the migration switches the routing and deletes the loose
/// files. The deletion must not take away the files of the repair.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_during_artifact_repair_keeps_the_body() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Arc::new(open_db(dir.path()).await?);
    let id = mc(0);
    let block = crate::block::BlockStuff::fake_block(id.clone(), None, false)?;
    let proof = crate::block_proof::BlockProofStuff::fake(&id)?;
    let handle = db.store_block_data(&block, None).await?.to_any();
    db.store_block_proof(&id, Some(handle.clone()), &proof, None).await?;
    let repair = Arc::new(tokio::sync::Mutex::new(None));
    db.archive_manager
        .move_to_archive_with_completion(&handle, || {
            let (db, handle, repair) = (db.clone(), handle.clone(), repair.clone());
            let (body, proof) = (block.data().to_vec(), proof.data().to_vec());
            async move {
                // The lease stops a repair that got this far at its first file.
                let lease = db.repair_leases.protection().registration()?;
                let (task_db, task_handle) = (db.clone(), handle.clone());
                *repair.lock().await = Some(tokio::spawn(async move {
                    task_db.replace_block_artifacts(&task_handle, &body, &proof, false).await
                }));
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                handle.set_archived();
                drop(lease);
                Ok(())
            }
        })
        .await?;
    let task = repair.lock().await.take().ok_or_else(|| error!("no repair"))?;
    task.await.map_err(|e| error!("{e}"))??;
    assert!(!handle.is_archived(), "the repaired block still leads to the archive");
    let read = db.archive_manager.get_file(&handle, &PackageEntryId::Block(&id)).await;
    assert_eq!(read.expect("the repaired body is lost"), block.data());
    let read = db.archive_manager.get_file(&handle, &PackageEntryId::Proof(&id)).await;
    assert_eq!(read.expect("the repaired proof is lost"), proof.data());
    db.stop_states_db().await
}

/// An owner of the repair protection may wait for a publication that repairs
/// files, while a migration of another block waits for that owner. The repair
/// must not join the queue behind the migration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn artifact_repair_ends_while_a_migration_waits_for_the_protection() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = Arc::new(open_db(dir.path()).await?);
    let id = mc(0);
    let block = crate::block::BlockStuff::fake_block(id.clone(), None, false)?;
    let proof = crate::block_proof::BlockProofStuff::fake(&id)?;
    let handle = db.store_block_data(&block, None).await?.to_any();
    db.store_block_proof(&id, Some(handle.clone()), &proof, None).await?;

    let owner = db.repair_leases.protection().authentication().await?;
    let mut migration = Box::pin(db.archive_manager.move_to_archive(&handle, || {
        handle.set_archived();
        Ok(())
    }));
    assert!(futures::poll!(&mut migration).is_pending(), "the migration did not wait");
    let repair = db.replace_block_artifacts(&handle, block.data(), proof.data(), false);
    tokio::time::timeout(std::time::Duration::from_secs(5), repair)
        .await
        .map_err(|_| error!("the repair waits behind the migration"))??;
    drop(owner);
    migration.await?;
    let read = db.archive_manager.get_file(&handle, &PackageEntryId::Block(&id)).await?;
    assert_eq!(read, block.data());
    db.stop_states_db().await
}
