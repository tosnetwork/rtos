// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Retired-history reclamation on a real Engine: real capsules from session
//! preparation, real state and archive GC below a durable floor, a real source
//! debt written and acknowledged through the production source store, and
//! the GC floor service as the only trigger.
use super::*;
use consensus_common::session_runtime::{AuthenticatedSessionRuntime, SessionNetworkPin};
use consensus_common::validator_cleanup::{encode_checkpoint, GC_FLOOR_KEY};
use std::collections::BTreeSet;

fn capsule_root(engine: &Engine) -> std::path::PathBuf {
    std::path::PathBuf::from(engine.db_root_dir().unwrap()).join("retired-history-v1")
}

/// Anchor identities of every manifest on disk, and every blob referenced.
/// The floor service may unlink files while this reads: a vanished manifest
/// is simply absent.
fn capsules(root: &std::path::Path) -> (BTreeSet<String>, BTreeSet<String>, BTreeSet<String>) {
    let (mut ids, mut referenced, mut blobs) = Default::default();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if let Some(stem) = name.strip_suffix(".blob") {
            BTreeSet::insert(&mut blobs, stem.to_owned());
        } else if name.ends_with(".json") {
            let bytes = match std::fs::read(&path) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => panic!("{}: {error}", path.display()),
            };
            let manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            BTreeSet::insert(&mut ids, manifest["id"].as_str().unwrap().to_owned());
            BTreeSet::insert(&mut referenced, manifest["state"].as_str().unwrap().to_owned());
            for proof in manifest["proofs"].as_array().unwrap() {
                BTreeSet::insert(&mut referenced, proof["blob"].as_str().unwrap().to_owned());
            }
        }
    }
    (ids, referenced, blobs)
}

/// Store readers see a retryable busy writer while a reclamation pass holds
/// the store lock, as any reader does behind another writer; retry those.
macro_rules! unbusy {
    ($operation:expr) => {{
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            match $operation {
                Err(error)
                    if crate::retired_history::is_retryable(&error)
                        && std::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                other => break other,
            }
        }
    }};
}

fn set(ids: &[&BlockIdExt]) -> BTreeSet<String> {
    ids.iter().map(|id| id.to_string()).collect()
}

async fn wait_passes(engine: &Engine, passes: u64) {
    let db_root = std::path::PathBuf::from(engine.db_root_dir().unwrap());
    let start = crate::retired_history::test_reclaim_passes(&db_root);
    tokio::time::timeout(Duration::from_secs(30), async {
        while crate::retired_history::test_reclaim_passes(&db_root) < start + passes {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the GC floor service must keep running reclamation passes");
}

async fn wait_absent(root: &std::path::Path, id: &BlockIdExt) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while capsules(root).0.contains(&id.to_string()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the GC floor service never reclaimed {id}"));
}

/// A real source debt from the signed spool fixture, through the production
/// source store, bound to `governing` and started at `start`.
fn retain_source_debt(
    catchains: &std::path::Path,
    governing: &BlockIdExt,
    start: &BlockIdExt,
    parent: &BlockIdExt,
) -> std::path::PathBuf {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("testdata/v2-publication-spool.json")).unwrap();
    let row = &fixture["rows"][0];
    let block = fixture_block(row);
    let bytes = decode(&fixture["state_boc"]);
    let cell = read_single_root_boc(&bytes).unwrap();
    let zero = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        0,
        cell.repr_hash().clone(),
        UInt256::calc_file_hash(&bytes),
    );
    let config = ConfigParams::construct_from_cell(
        read_single_root_boc(decode(&fixture["config_boc"])).unwrap(),
    )
    .unwrap();
    let (committee, _) = config
        .validator_set()
        .unwrap()
        .calc_subset(&config.catchain_config().unwrap(), SHARD_FULL, 0, 7)
        .unwrap();
    let transport = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[0x61; 32]).unwrap();
    let runtime = AuthenticatedSessionRuntime::from_authenticated_config(
        SessionNetworkPin { global_id: -239, zerostate: zero },
        &config,
        rtos_api::session_identity::SessionCoordinates {
            shard: block.id().shard(),
            catchain_seqno: 7,
            vertical_seqno: 0,
            last_key_block_seqno: 0,
            new_catchain_ids: false,
        },
        committee,
        transport.id().clone(),
    )
    .unwrap()
    .bind_recovery_anchor(governing.clone())
    .unwrap();
    let record = propagation_tests::spool_pending_record(
        &runtime,
        &propagation_tests::spool_draft(&runtime, &block, row, false),
    );
    let namespace =
        std::path::PathBuf::from(runtime.runtime_directory(catchains.to_str().unwrap()).unwrap());
    simplex::finality_delivery::retain_session_start_for_test(
        &runtime,
        &namespace,
        vec![parent.clone()],
        start.clone(),
    )
    .unwrap();
    simplex::finality_delivery::retain_pending_finality(&namespace, &record).unwrap();
    namespace
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_history_reclaim_follows_debt_and_floor_across_real_gc_and_cold_restart() {
    let pair = Pair::with_gc_options("included", false, true, true).await;
    let (master_task, shard_task) = pair.apply_by_normal_clients().await;
    let mc1 = native_gc_fixture::masterchain_id(1);
    let mc2 = pair.master.id().clone();
    let mc3 = native_gc_fixture::masterchain_id(3);
    let mc4 = native_gc_fixture::masterchain_id(4);
    let db_root = std::path::PathBuf::from(pair.receiver.db_root_dir().unwrap());
    let result = std::panic::AssertUnwindSafe(async {
        let state = pair.receiver.load_state(&pair.anchor).await.unwrap();
        let config = state.config_params().unwrap();
        let (committee, _) = config
            .validator_set()
            .unwrap()
            .calc_subset(&config.catchain_config().unwrap(), SHARD_FULL, 0, 7)
            .unwrap();
        let runtime = Arc::new(
            AuthenticatedSessionRuntime::from_authenticated_config(
                SessionNetworkPin {
                    global_id: state.state().unwrap().global_id(),
                    zerostate: pair.anchor.clone(),
                },
                config,
                rtos_api::session_identity::SessionCoordinates {
                    shard: pair.shard.id().shard(),
                    catchain_seqno: 7,
                    vertical_seqno: 0,
                    last_key_block_seqno: 0,
                    new_catchain_ids: false,
                },
                committee,
                rtos_block::KeyId::from_data([0x91; 32]),
            )
            .unwrap()
            .bind_recovery_anchor(pair.anchor.clone())
            .unwrap(),
        );
        // Real preparation commits the governing zerostate and both starts.
        for start in [&mc2, &mc4] {
            crate::retired_history::prepare(pair.receiver.clone(), runtime.clone(), start.clone())
                .await
                .unwrap();
        }
        assert_eq!(capsules(&capsule_root(&pair.receiver)).0, set(&[&pair.anchor, &mc2, &mc4]));
    })
    .catch_unwind()
    .await;
    pair.receiver.clone().wait_stop().await.unwrap();
    master_task.await.unwrap();
    shard_task.await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
    let Pair { _dir: directory, receiver, provider, anchor, master_state_root, .. } = pair;
    drop(receiver);
    drop(provider);
    let receiver_dir = directory.path().join("receiver");
    let catchains = db_root.join("catchains");

    // Offline: an open source debt on MC2, and an unreadable namespace that
    // makes the inventory incomplete.
    let namespace = retain_source_debt(&catchains, &mc2, &mc2, &mc1);
    let blocker = catchains.join("consensus/v2/blocker/finality-pending");
    std::fs::create_dir_all(&blocker).unwrap();
    std::fs::write(blocker.join(".lock"), b"").unwrap();
    std::fs::write(blocker.join("unknown.bin"), b"x").unwrap();

    let engine = open_engine(&receiver_dir).await;
    let root = capsule_root(&engine);
    let result = std::panic::AssertUnwindSafe(async {
        native_gc_fixture::establish_floor(&engine);
        assert_eq!(engine.shard_states_keeper().cleanup_floor().unwrap().0, mc3);
        // Real state GC below the floor.
        engine.shard_states_keeper().test_retire_history_state(&mc2);
        tokio::time::timeout(Duration::from_secs(20), async {
            while engine.db().test_contains_dynamic_state_record(&mc2).unwrap() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("actual GC worker must physically remove the MC2 state record");
        // Real archive GC of the package holding MC1 and MC2.
        {
            use storage::archives::{package_id::PackageId, ARCHIVE_SLICE_SIZE};
            for id in [&mc1, &mc2] {
                engine.db().archive_block(id, None).await.unwrap();
            }
            let pack = PackageId::for_block(0)
                .full_path(std::path::Path::new(engine.db_root_dir().unwrap()), mc2.shard())
                .unwrap();
            assert!(pack.exists(), "archived MC1/MC2 must occupy the GC package");
            let cutoff = BlockIdExt::with_params(
                ShardIdent::masterchain(),
                ARCHIVE_SLICE_SIZE + 3,
                UInt256::default(),
                UInt256::default(),
            );
            engine.db().archive_gc(&cutoff).await.unwrap();
            assert!(!pack.exists(), "actual archive GC must remove the package");
        }
        assert!(engine.load_state(&mc2).await.is_err(), "ordinary MC2 state survived GC");
        // The state keeper's service workers, including the GC floor service
        // that triggers reclamation, as the full node starts them.
        engine
            .shard_states_keeper()
            .start_workers(engine.clone(), mc4.clone(), anchor.clone())
            .unwrap();

        // Incomplete debt inventory: every anchor stays.
        wait_passes(&engine, 2).await;
        assert_eq!(capsules(&root).0, set(&[&anchor, &mc2, &mc4]));
        std::fs::remove_dir_all(catchains.join("consensus/v2/blocker")).unwrap();

        // Missing durable floor key: every anchor stays.
        engine.db().write_validator_state_batch_sync(&[], &[GC_FLOOR_KEY.to_owned()]).unwrap();
        wait_passes(&engine, 2).await;
        assert_eq!(capsules(&root).0, set(&[&anchor, &mc2, &mc4]));
        engine
            .db()
            .write_validator_state_batch_sync(
                &[(GC_FLOOR_KEY.to_owned(), encode_checkpoint(&mc3))],
                &[],
            )
            .unwrap();

        // The zerostate anchor has no debt and lies below the floor; MC2 has
        // an unacknowledged debt; MC4 is above the floor.
        wait_absent(&root, &anchor).await;
        wait_passes(&engine, 2).await;
        assert_eq!(capsules(&root).0, set(&[&mc2, &mc4]));
        let verified =
            unbusy!(crate::retired_history::authenticate_state(engine.as_ref(), &mc2).await)
                .expect("evidence under open debt must still authenticate after real GC");
        assert_eq!(verified.state().root_cell().repr_hash(), &master_state_root);

        // Acknowledge through the production source store.
        let mut pending = simplex::finality_delivery::scan_pending_finality(&catchains).unwrap();
        assert_eq!(pending.len(), 1);
        pending.pop().unwrap().acknowledge(UInt256::from([0x5a; 32])).unwrap();
        assert!(namespace.join("finality-pending").read_dir().unwrap().any(|e| e
            .unwrap()
            .path()
            .extension()
            .is_some_and(|x| x == "acked")));
        wait_absent(&root, &mc2).await;
        // The pass that unlinked the manifest deletes its blobs before it counts.
        wait_passes(&engine, 2).await;
        let (ids, referenced, blobs) = capsules(&root);
        assert_eq!(ids, set(&[&mc4]));
        assert_eq!(blobs, referenced, "orphan or missing blob after reclamation");
        unbusy!(crate::retired_history::authenticate_state(engine.as_ref(), &mc4).await).unwrap();
    })
    .catch_unwind()
    .await;
    engine.clone().wait_stop().await.unwrap();
    drop(engine);
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));

    // Cold restart: the reclaimed anchors stay gone, the kept one authenticates.
    let engine = open_engine(&receiver_dir).await;
    let result = std::panic::AssertUnwindSafe(async {
        assert_eq!(engine.shard_states_keeper().cleanup_floor().unwrap().0, mc3);
        engine
            .shard_states_keeper()
            .start_workers(engine.clone(), mc4.clone(), anchor.clone())
            .unwrap();
        let (ids, referenced, blobs) = capsules(&root);
        assert_eq!(ids, set(&[&mc4]));
        assert_eq!(blobs, referenced);
        for id in [&anchor, &mc2] {
            assert!(unbusy!(
                crate::retired_history::authenticate_capsule_with_budget(engine.as_ref(), id, None)
                    .await
            )
            .unwrap()
            .is_none());
        }
        assert!(unbusy!(crate::retired_history::authenticate_state(engine.as_ref(), &mc2).await)
            .is_err());
        unbusy!(crate::retired_history::authenticate_state(engine.as_ref(), &mc4).await).unwrap();
        wait_passes(&engine, 2).await;
        assert_eq!(capsules(&root).0, set(&[&mc4]));
    })
    .catch_unwind()
    .await;
    engine.clone().wait_stop().await.unwrap();
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
}
