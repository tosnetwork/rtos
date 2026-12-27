// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::publication_repair::{repair_mc_final, McFinalRepairRequest};
use consensus_common::session_runtime::SessionNetworkPin;
use storage::archives::package_entry_id::{GetFileName, PackageEntryId};

async fn request(pair: &Pair) -> McFinalRepairRequest {
    request_for(&pair.receiver, &pair.master).await
}

async fn request_for(engine: &Arc<Engine>, block: &BlockStuff) -> McFinalRepairRequest {
    let context =
        engine.historical_pq_publication_context(block.id(), block.block().unwrap()).await.unwrap();
    McFinalRepairRequest {
        pin: SessionNetworkPin {
            zerostate: context.zerostate().clone(),
            global_id: context.global_id(),
        },
        history_init: context.history_init().clone(),
        block_id: block.id().clone(),
        session_id: context.verifier().expected_session_id().clone(),
        profile: context.profile().clone(),
        protocol: context.protocol(),
        carrier_version: context.carrier_version(),
        wire_profile: WireProfile::T0,
    }
}

/// The files that hold the archived blocks, at least one.
fn archive_packages(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut pending = vec![root.join("archive/packages")];
    let mut packages = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "pack") {
                packages.push(path);
            }
        }
    }
    assert!(!packages.is_empty(), "nothing was archived");
    packages
}

/// Makes the slice with the blocks of a fixture an older one.
async fn archive_block_of_a_newer_slice(engine: &Arc<Engine>) {
    let id = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        20_001,
        UInt256::from([7; 32]),
        UInt256::from([8; 32]),
    );
    let block = BlockStuff::fake_block(id.clone(), None, false).unwrap();
    let handle = engine.db().store_block_data(&block, None).await.unwrap().to_any();
    let proof = BlockProofStuff::fake(&id).unwrap();
    engine.db().store_block_proof(&id, Some(handle), &proof, None).await.unwrap();
    engine.db().archive_block(&id, None).await.unwrap();
}

/// Takes the row without which the first archive slice cannot be opened, or
/// puts it back.
fn first_row_of_the_first_slice(root: &std::path::Path, restore: Option<&[u8]>) -> Vec<u8> {
    let db = publication_repair_dependency_tests::open_cells_for_fault_injection(root);
    let rows = db.db().cf_handle("entry_meta_db_0").unwrap();
    let key = 0u32.to_le_bytes();
    if let Some(row) = restore {
        db.db().put_cf(&rows, key, row).unwrap();
        return row.to_vec();
    }
    let row = db.db().get_cf(&rows, key).unwrap().expect("no row to take");
    db.db().delete_cf(&rows, key).unwrap();
    row
}

/// Why the receiver cannot read a block that it has applied and archived.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unreadable {
    No,
    Gone,
    NoAccess,
    ClosedSlice,
}

/// Restarts the receiver, connected to the provider, without its archived
/// blocks. The flags of the blocks still say that it has them.
async fn restart_without_archive(pair: &mut Pair, cause: Unreadable) {
    let root = std::path::PathBuf::from(pair.receiver.db_root_dir().unwrap());
    if cause == Unreadable::ClosedSlice {
        archive_block_of_a_newer_slice(&pair.receiver).await;
    }
    pair.receiver.clone().wait_stop().await.unwrap();
    drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
    if cause == Unreadable::ClosedSlice {
        first_row_of_the_first_slice(&root, None);
    }
    pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
    if matches!(cause, Unreadable::Gone | Unreadable::NoAccess) {
        // A start without the files would be refused.
        for path in archive_packages(&root) {
            std::fs::rename(&path, path.with_extension("aside")).unwrap();
            if cause == Unreadable::NoAccess {
                // It opens, but the system refuses to read it.
                std::fs::create_dir(&path).unwrap();
            }
        }
    }
    reconnect(pair).await;
    let handle = pair.receiver.load_block_handle(pair.master.id()).unwrap().unwrap();
    assert!(handle.is_archived() && handle.has_data() && handle.has_proof());
}

/// A warm start walks back over the blocks whose state was lost. One that it
/// cannot read is fetched from a peer, whatever the cause is. This runs only that
/// step: the last block of the fixture does not authenticate from its pin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn warm_start_fetches_a_block_that_it_cannot_read() {
    use Unreadable::*;
    for cause in [No, Gone, NoAccess, ClosedSlice] {
        let mut pair = Pair::with_propagation_profile("included", false, true).await;
        let result = std::panic::AssertUnwindSafe(async {
            let (master, shards) = pair.apply_by_normal_clients().await;
            restart_without_archive(&mut pair, cause).await;
            master.await.unwrap();
            shards.await.unwrap();
            let asked = || pair.provider.overlays_router().unwrap().test_block_download_queries();
            let id = pair.master.id();
            let handle = pair.receiver.load_block_handle(id).unwrap().unwrap();
            for start in 1..=2 {
                handle.reset_state();
                let before = asked();
                tokio::time::timeout(
                    Duration::from_secs(60),
                    crate::boot::ensure_block_chain_for_state(&pair.receiver, id),
                )
                .await
                .expect("the start hangs")
                .unwrap_or_else(|e| panic!("{cause:?}, start {start}: {e:#}"));
                // The second start has what the first one fetched.
                assert_eq!(asked() > before, cause != No && start == 1, "{cause:?}, start {start}");
            }
            assert_eq!(pair.receiver.load_block_raw(&handle).await.unwrap(), pair.master.data());
        })
        .catch_unwind()
        .await;
        pair.receiver.clone().wait_stop().await.unwrap();
        pair.provider.clone().wait_stop().await.unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
}

/// A closed slice counts as a missing block for the repair of a final too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_real_peer_restores_a_block_of_a_closed_slice() {
    let mut pair = Pair::with_propagation_profile("included", false, true).await;
    let result = std::panic::AssertUnwindSafe(async {
        let (master, shards) = pair.apply_by_normal_clients().await;
        let expected = request(&pair).await;
        restart_without_archive(&mut pair, Unreadable::ClosedSlice).await;
        master.await.unwrap();
        shards.await.unwrap();
        let before = pair.provider.overlays_router().unwrap().test_block_download_queries();
        let custody = repair_mc_final(pair.receiver.clone(), expected).await.unwrap();
        assert_eq!(custody.block_id(), pair.master.id());
        assert!(pair.provider.overlays_router().unwrap().test_block_download_queries() > before);
        drop(custody);
        let handle = pair.receiver.load_block_handle(pair.master.id()).unwrap().unwrap();
        assert_eq!(pair.receiver.load_block_raw(&handle).await.unwrap(), pair.master.data());
        pair.receiver.load_block_proof(&handle, false).await.unwrap();
    })
    .catch_unwind()
    .await;
    pair.receiver.clone().wait_stop().await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

async fn reconnect(pair: &Pair) {
    for (local, remote) in [(&pair.receiver, &pair.provider), (&pair.provider, &pair.receiver)] {
        let local_adnl = &local.network().context().stack.adnl;
        let remote_adnl = &remote.network().context().stack.adnl;
        let local_key = local_adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY).unwrap();
        let remote_key = remote_adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY).unwrap();
        local_adnl
            .add_peer(local_key.id(), remote_adnl.ip_address_adnl(), None, &remote_key)
            .unwrap();
        local
            .network()
            .context()
            .stack
            .quic
            .as_ref()
            .unwrap()
            .add_peer_key(remote_key.id().clone(), remote.network().context().quic_address.unwrap())
            .unwrap();
    }
    pair.receiver.set_test_chain_time(Some(1002));
    pair.receiver.initialize_test_full_node_overlays().await.unwrap();
    for (local, remote) in [(&pair.receiver, &pair.provider), (&pair.provider, &pair.receiver)] {
        let remote_adnl = &remote.network().context().stack.adnl;
        let remote_key = remote_adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY).unwrap();
        let client = local.overlay_client(pair.master.id().shard()).await.unwrap();
        client.overlay_client().neighbours().add(remote_key.id().clone()).unwrap();
        let id = adnl::OverlayShortId::from_data(*client.overlay_client().id().data());
        let advertised =
            remote.network().context().stack.overlay.get_signed_node(&id, false).unwrap();
        local
            .network()
            .context()
            .stack
            .overlay
            .add_public_peer(remote_adnl.ip_address_adnl(), &advertised, &id)
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_real_peer_restores_missing_artifacts_and_reopens() {
    for loss_mode in [0, 1, 2] {
        let mut pair = Pair::with_propagation_profile("included", false, true).await;
        let result = std::panic::AssertUnwindSafe(async {
            let (master, shards) = pair.apply_by_normal_clients().await;
            let expected = request(&pair).await;
            let root = std::path::PathBuf::from(pair.receiver.db_root_dir().unwrap());
            pair.receiver.clone().wait_stop().await.unwrap();
            master.await.unwrap();
            shards.await.unwrap();
            let path = root.join("archive/unapplied").join(if loss_mode != 0 {
                PackageEntryId::Proof(pair.master.id()).filename_short()
            } else {
                PackageEntryId::Block(pair.master.id()).filename_short()
            });
            // Normal MC apply archives its artifacts. Their content is lost while
            // the node is stopped, and the archived/applied flags stay. The
            // files keep their length: without one of them the start is refused.
            // This is an explicit storage-loss simulation.
            for path in archive_packages(&root) {
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[4..].fill(0);
                std::fs::write(&path, bytes).unwrap();
            }
            drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
            pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
            reconnect(&pair).await;
            let handle = pair.receiver.load_block_handle(pair.master.id()).unwrap().unwrap();
            assert!(handle.is_applied() && handle.has_data() && handle.has_proof());
            let before = pair.provider.overlays_router().unwrap().test_block_download_queries();
            let waiter_engine = pair.receiver.clone();
            let waiter_id = pair.master.id().clone();
            let (registered_tx, mut registered_rx) = tokio::sync::mpsc::unbounded_channel();
            let mut waiter = tokio::spawn(async move {
                waiter_engine
                    .shard_states_awaiters()
                    .wait(&waiter_id, None, || {
                        registered_tx.send(()).unwrap();
                        Ok(false)
                    })
                    .await
            });
            tokio::time::timeout(Duration::from_secs(10), registered_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let custody = repair_mc_final(pair.receiver.clone(), expected.clone()).await.unwrap();
            let notified = tokio::time::timeout(Duration::from_secs(2), &mut waiter).await;
            if notified.is_err() {
                waiter.abort();
                let _ = waiter.await;
            }
            let state = notified
                .expect("repair omitted state availability notification")
                .unwrap()
                .unwrap()
                .expect("repair notification must include its state");
            assert_eq!(state.block_id(), pair.master.id());
            assert_eq!(state.root_cell().repr_hash(), &pair.master_state_root);
            assert_eq!(custody.block_id(), pair.master.id());
            assert_eq!(custody.state_root(), &pair.master_state_root);
            assert_eq!(custody.parent_id(), &pair.anchor);
            assert_ne!(custody.proof_digest(), UInt256::default());
            assert!(path.is_file());
            assert!(
                pair.provider.overlays_router().unwrap().test_block_download_queries() > before,
                "must fetch through a real peer, never through spool fallback"
            );
            assert!(
                repair_mc_final(pair.receiver.clone(), expected.clone()).await.is_err(),
                "live same-ID lease excludes another worker"
            );
            drop(custody);
            pair.receiver.clone().wait_stop().await.unwrap();
            // The first repair durably rewrote unarchived files. Now exercise
            // loss of exactly one artifact with stale flags across a cold open.
            if loss_mode == 2 {
                let original = BlockProofStuff::deserialize(
                    pair.master.id(),
                    std::fs::read(&path).unwrap(),
                    false,
                )
                .unwrap();
                let BlockSignaturesVariant::SimplexPq(mut carrier) =
                    original.drain_signatures().unwrap()
                else {
                    panic!("PQ fixture required")
                };
                carrier.signatures[0].signature[0] ^= 1;
                let bad = full_proof(&pair.master, carrier);
                bad.check_proof_as_link().unwrap();
                std::fs::write(&path, bad.data()).unwrap();
            } else {
                std::fs::remove_file(&path).unwrap();
            }
            drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
            pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
            reconnect(&pair).await;
            let before = pair.provider.overlays_router().unwrap().test_block_download_queries();
            let repaired = repair_mc_final(pair.receiver.clone(), expected.clone()).await.unwrap();
            assert!(
                pair.provider.overlays_router().unwrap().test_block_download_queries() > before
            );
            drop(repaired);
            pair.receiver.clone().wait_stop().await.unwrap();
            drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
            if loss_mode < 2 {
                // Local malformed body/proof is replaceable, while actual byte
                // allowance errors remain terminal (separate limit fixture).
                std::fs::write(&path, [0u8, 1u8, 2u8]).unwrap();
                pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
                reconnect(&pair).await;
                let before = pair.provider.overlays_router().unwrap().test_block_download_queries();
                let repaired =
                    repair_mc_final(pair.receiver.clone(), expected.clone()).await.unwrap();
                assert!(
                    pair.provider.overlays_router().unwrap().test_block_download_queries() > before
                );
                drop(repaired);
                pair.receiver.clone().wait_stop().await.unwrap();
                drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
            }
            pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
            let handle = pair.receiver.load_block_handle(pair.master.id()).unwrap().unwrap();
            assert_eq!(pair.receiver.load_block_raw(&handle).await.unwrap(), pair.master.data());
            pair.receiver
                .load_block_proof(&handle, false)
                .await
                .unwrap()
                .check_proof(pair.receiver.as_ref())
                .await
                .unwrap();
            assert_eq!(
                pair.receiver.load_state(pair.master.id()).await.unwrap().root_cell().repr_hash(),
                &pair.master_state_root
            );
        })
        .catch_unwind()
        .await;
        pair.receiver.clone().wait_stop().await.unwrap();
        pair.provider.clone().wait_stop().await.unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_rejects_unknown_unapplied_and_wrong_domain_without_network() {
    let pair = Pair::with_propagation_profile("included", false, true).await;
    let result = std::panic::AssertUnwindSafe(async {
        let expected = request(&pair).await;
        let before = pair.provider.overlays_router().unwrap().test_block_download_queries();
        assert!(repair_mc_final(pair.receiver.clone(), expected.clone()).await.is_err());
        let proof = pair
            .provider
            .load_block_proof(
                &pair.provider.load_block_handle(pair.master.id()).unwrap().unwrap(),
                false,
            )
            .await
            .unwrap();
        let handle = pair.receiver.store_block(&pair.master).await.unwrap().to_any();
        pair.receiver
            .store_block_proof(pair.master.id(), Some(handle.clone()), &proof)
            .await
            .unwrap();
        assert!(!handle.is_applied());
        assert!(repair_mc_final(pair.receiver.clone(), expected.clone()).await.is_err());
        let mut wrong = expected.clone();
        wrong.pin.zerostate.root_hash = UInt256::default();
        assert!(repair_mc_final(pair.receiver.clone(), wrong).await.is_err());
        let mut wrong = expected;
        wrong.block_id = pair.shard.id().clone();
        assert!(repair_mc_final(pair.receiver.clone(), wrong).await.is_err());
        assert_eq!(pair.provider.overlays_router().unwrap().test_block_download_queries(), before);
    })
    .catch_unwind()
    .await;
    pair.receiver.clone().wait_stop().await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_canceled_waiter_remains_owned_until_real_barrier_finishes() {
    let pair = Pair::with_propagation_profile("included", false, true).await;
    let gate = crate::publication_repair::install_test_gate(&pair.receiver);
    let result = std::panic::AssertUnwindSafe(async {
        let (master, shards) = pair.apply_by_normal_clients().await;
        let expected = request(&pair).await;
        let waiter = tokio::spawn(repair_mc_final(pair.receiver.clone(), expected));
        tokio::time::timeout(Duration::from_secs(15), gate.entered.acquire())
            .await
            .unwrap()
            .unwrap()
            .forget();
        waiter.abort();
        assert!(matches!(waiter.await, Err(error) if error.is_cancelled()));
        let stop = tokio::spawn(pair.receiver.clone().wait_stop());
        tokio::time::sleep(Duration::from_millis(100)).await;
        let retained = !stop.is_finished();
        gate.release.add_permits(1);
        tokio::time::timeout(Duration::from_secs(30), stop).await.unwrap().unwrap().unwrap();
        master.await.unwrap();
        shards.await.unwrap();
        assert!(
            retained,
            "Engine shutdown must join the real accepted repair, even after waiter abort"
        );
    })
    .catch_unwind()
    .await;
    gate.release.add_permits(1);
    pair.receiver.clone().wait_stop().await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_guard_excludes_actual_state_gc_until_drop() {
    let mut pair = Pair::with_gc_options("included", false, true, true).await;
    let result = std::panic::AssertUnwindSafe(async {
        let (master, shards) = pair.apply_by_normal_clients().await;
        pair.receiver.clone().wait_stop().await.unwrap();
        master.await.unwrap();
        shards.await.unwrap();
        // Cold open excludes normal clients' predecessor/cache pins from the
        // repair guard's release control.
        drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
        pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
        let custody = repair_mc_final(pair.receiver.clone(), request(&pair).await).await.unwrap();
        let keeper = pair.receiver.shard_states_keeper();
        assert!(pair.receiver.db().test_contains_dynamic_state_record(&pair.anchor).unwrap());
        pair.receiver.db().test_watch_state_gc_batch(&pair.anchor);
        super::native_gc_fixture::establish_floor(&pair.receiver);
        keeper.test_retire_history_state(pair.master.id());
        // Native store order is published by a real collection pass. Observe
        // its unpinned zero-state control being deleted before testing release;
        // an immediate query before that pass only sees the old prefix.
        tokio::time::timeout(Duration::from_secs(15), async {
            while !pair.receiver.db().test_watched_state_gc_batch_completed() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("real GC must finish the unpinned control's batch");
        let parent = pair.master.construct_prev_id().unwrap().0;
        assert!(parent.seq_no() > 0);
        let parent_protected = !keeper.allow_state_gc(&parent).unwrap();
        let target_protected = !keeper.allow_state_gc(pair.master.id()).unwrap();
        for id in [&parent, pair.master.id()] {
            assert!(pair.receiver.db().test_contains_dynamic_state_record(id).unwrap());
        }
        drop(custody);
        let target_released = keeper.allow_state_gc(pair.master.id()).unwrap();
        tokio::time::timeout(Duration::from_secs(15), async {
            while pair.receiver.db().test_contains_dynamic_state_record(pair.master.id()).unwrap() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("dropping repair custody must permit actual target deletion");
        pair.receiver.clone().wait_stop().await.unwrap();
        assert!(parent_protected && target_protected, "actual resolver must honor live state pins");
        assert!(target_released, "guard Drop must release target GC pin");
    })
    .catch_unwind()
    .await;
    pair.receiver.clone().wait_stop().await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_missing_root_preflights_budget_before_rebuilding_durable_state() {
    let mut pair = Pair::with_gc_options("included", false, true, true).await;
    let result = std::panic::AssertUnwindSafe(async {
        let (master, shards) = pair.apply_by_normal_clients().await;
        let expected = request(&pair).await;
        pair.receiver.clone().wait_stop().await.unwrap();
        master.await.unwrap();
        shards.await.unwrap();
        let config_path = pair._dir.path().join("receiver/config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
        // GC captures its sleep interval at startup. Updating its atomic after
        // launch cannot wake the default 900-second sleep already in progress.
        config["gc"] = serde_json::json!({"enable_for_archives": false,
            "enable_for_shard_state_persistent": false,
            "cells_gc_config": {"gc_interval_sec": 1, "cells_lifetime_sec": 0}});
        std::fs::write(config_path, serde_json::to_vec(&config).unwrap()).unwrap();
        drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
        pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
        // A controlled established floor at MC3 admits real GC of MC1/MC2.
        super::native_gc_fixture::establish_floor(&pair.receiver);
        pair.receiver.shard_states_keeper().test_retire_history_state(pair.master.id());
        tokio::time::timeout(Duration::from_secs(15), async {
            while pair.receiver.db().test_contains_dynamic_state_record(pair.master.id()).unwrap() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("real GC must remove target state record");
        pair.receiver.clone().wait_stop().await.unwrap();
        drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
        pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
        // Local body/fullproof still exist, so no network setup is needed here.
        assert!(!pair.receiver.db().test_contains_dynamic_state_record(pair.master.id()).unwrap());
        // Restore the nonzero parent through the actual bounded repair path,
        // rooted at the retained original zero. Hold its real custody through
        // the target's budget refusal and successful reconstruction.
        let parent_id = pair.master.construct_prev_id().unwrap().0;
        assert!(parent_id.seq_no() > 0);
        let parent = pair
            .receiver
            .load_block(&pair.receiver.load_block_handle(&parent_id).unwrap().unwrap())
            .await
            .unwrap();
        let parent_custody =
            repair_mc_final(pair.receiver.clone(), request_for(&pair.receiver, &parent).await)
                .await
                .unwrap();
        let _bounded_only = crate::publication_repair::require_bounded_durability(&pair.receiver);
        crate::publication_repair::limit_next_candidate_for_test(&pair.receiver, 0);
        let failure = repair_mc_final(pair.receiver.clone(), expected.clone()).await;
        assert!(
            matches!(failure, Err(ref error) if crate::history_read_budget::stops_fallback(error))
        );
        assert!(
            !pair.receiver.db().test_contains_dynamic_state_record(pair.master.id()).unwrap(),
            "over-budget candidate must not create a durable target state"
        );
        let custody = repair_mc_final(pair.receiver.clone(), expected).await.unwrap();
        assert_eq!(custody.state_root(), &pair.master_state_root);
        assert!(pair.receiver.db().test_contains_dynamic_state_record(pair.master.id()).unwrap());
        drop(custody);
        drop(parent_custody);
        pair.receiver.clone().wait_stop().await.unwrap();
        drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
        pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
        assert_eq!(
            pair.receiver.load_state(pair.master.id()).await.unwrap().root_cell().repr_hash(),
            &pair.master_state_root
        );
    })
    .catch_unwind()
    .await;
    // A deliberate regression may poison the receiver's owned worker. Drain
    // both Engines before propagating either that failure or the test panic.
    let (receiver_stop, provider_stop) =
        tokio::join!(pair.receiver.clone().wait_stop(), pair.provider.clone().wait_stop(),);
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    receiver_stop.unwrap();
    provider_stop.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_applied_target_rejects_wrong_authenticated_coordinates() {
    let pair = Pair::with_propagation_profile("included", false, true).await;
    let result = std::panic::AssertUnwindSafe(async {
        let (master, shards) = pair.apply_by_normal_clients().await;
        let expected = request(&pair).await;
        let before = pair.provider.overlays_router().unwrap().test_block_download_queries();
        for field in 0..6 {
            let mut wrong = expected.clone();
            match field {
                0 => wrong.profile = UInt256::default(),
                1 => wrong.session_id = UInt256::default(),
                2 => wrong.carrier_version += 1,
                3 => wrong.pin.global_id ^= 1,
                4 => wrong.history_init.root_hash = UInt256::default(),
                _ => wrong.protocol = consensus_common::simplex_protocol::SimplexProtocol::Private,
            }
            assert!(
                repair_mc_final(pair.receiver.clone(), wrong).await.is_err(),
                "coordinate {field}"
            );
        }
        assert_eq!(
            pair.provider.overlays_router().unwrap().test_block_download_queries(),
            before,
            "wrong coordinates must not cause an otherwise unnecessary download"
        );
        // Rejections must release admission and leave the authentic request usable.
        drop(repair_mc_final(pair.receiver.clone(), expected).await.unwrap());
        pair.receiver.clone().wait_stop().await.unwrap();
        master.await.unwrap();
        shards.await.unwrap();
    })
    .catch_unwind()
    .await;
    pair.receiver.clone().wait_stop().await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mc_live_repair_missing_artifacts_without_peer_defers_without_custody() {
    let mut pair = Pair::with_propagation_profile("included", false, true).await;
    let result = std::panic::AssertUnwindSafe(async {
        let (master, shards) = pair.apply_by_normal_clients().await;
        let expected = request(&pair).await;
        let root = std::path::PathBuf::from(pair.receiver.db_root_dir().unwrap());
        pair.receiver.clone().wait_stop().await.unwrap();
        master.await.unwrap();
        shards.await.unwrap();
        drop(std::mem::replace(&mut pair.receiver, pair.provider.clone()));
        pair.receiver = open_engine(&pair._dir.path().join("receiver")).await;
        // Genuine applied artifacts disappear under the running node; do not
        // clear metadata flags. A start without them would be refused.
        for path in archive_packages(&root) {
            std::fs::rename(&path, path.with_extension("withdrawn")).unwrap();
        }
        pair.receiver.initialize_test_full_node_overlays().await.unwrap();
        let client = pair.receiver.overlay_client(pair.master.id().shard()).await.unwrap();
        assert_eq!(
            client.overlay_client().neighbours().count(),
            0,
            "cold receiver must have no supplied peer routes"
        );
        pair.receiver.db().test_reset_read_refusal_effects();
        let failure = tokio::time::timeout(
            Duration::from_secs(40),
            repair_mc_final(pair.receiver.clone(), expected),
        )
        .await
        .expect("owned read deadline must terminate");
        assert!(failure.is_err(), "no peer cannot yield a custody receipt");
        assert_eq!(
            pair.receiver.db().test_read_refusal_effects(),
            [1, 0],
            "the repair must try to fetch the block, and store nothing"
        );
        let body = root
            .join("archive/unapplied")
            .join(PackageEntryId::Block(pair.master.id()).filename_short());
        assert!(!body.exists(), "failed fetch must not synthesize a body from spool");
        assert!(pair.receiver.load_block_handle(pair.master.id()).unwrap().unwrap().is_applied());
    })
    .catch_unwind()
    .await;
    pair.receiver.clone().wait_stop().await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[path = "publication_repair_dependency_tests.rs"]
mod publication_repair_dependency_tests;
#[path = "publication_repair_limit_tests.rs"]
mod publication_repair_limit_tests;
