/*
 * Copyright (C) 2026 RTOS contributors.
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 */
use super::*;
use crate::{
    collator_test_bundle::create_engine_allocated,
    validator::validator_manager::emulator_network_bootstrap::EmulatorNetworkBootstrap,
};
use futures::FutureExt;
use rtos_block::{PqConsensusKey, UInt256};
use std::sync::atomic::AtomicUsize;

struct SnapshotEngine {
    zero: BlockIdExt,
    fail_after: AtomicUsize,
    applied: std::sync::RwLock<Option<Arc<crate::shard_state::ShardStateStuff>>>,
}
#[async_trait::async_trait]
impl EngineOperations for SnapshotEngine {
    fn zerostate_id(&self) -> Result<&BlockIdExt> {
        let left = self.fail_after.fetch_sub(1, Ordering::SeqCst);
        if left == 1 {
            return Err(error!("injected later overlay construction failure"));
        }
        Ok(&self.zero)
    }
    // A running engine: a stopped one ends each public overlay's broadcast
    // listener at once, which drops its consumer subscription, and the T0
    // full-node overlays then refuse to activate Plumtree.
    fn check_stop(&self) -> bool {
        false
    }
    fn load_last_applied_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        Ok(self.applied.read().unwrap().as_ref().map(|state| Arc::new(state.block_id().clone())))
    }
    async fn load_last_applied_mc_state(&self) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
        self.applied.read().unwrap().clone().ok_or_else(|| error!("no fixture applied state"))
    }
}

fn isolate_quic(bootstrap: &EmulatorNetworkBootstrap) -> Result<()> {
    let mut config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&bootstrap.config_path)?)?;
    config["ip_address_quic"] = "127.0.0.1:0".into();
    // Election IDs are also ADNL dynamic key tags; reserve the node's tags 1/2.
    for entry in config["validator_keys"].as_array_mut().unwrap() {
        entry["election_id"] = (entry["election_id"].as_i64().unwrap() + 1000).into();
    }
    std::fs::write(&bootstrap.config_path, serde_json::to_vec_pretty(&config)?)?;
    Ok(())
}

struct Fixture {
    router: Arc<FullNodeOverlaysRouter>,
    engine: Arc<SnapshotEngine>,
    bootstrap: EmulatorNetworkBootstrap,
}
impl Fixture {
    async fn new() -> Result<Self> {
        Self::with_pq_transport(false).await
    }
    async fn with_pq_transport(pq_only: bool) -> Result<Self> {
        let bootstrap = EmulatorNetworkBootstrap::build(2)?;
        isolate_quic(&bootstrap)?;
        if pq_only {
            let mut config: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&bootstrap.config_path)?)?;
            config["validator_keys"] = serde_json::json!([]);
            config["consensus_transport_bindings"] = serde_json::json!([{
                "validator_id": rtos_block::base64_encode(&[20; 32]),
                "adnl_key_id": rtos_block::base64_encode(bootstrap.validators[0].adnl_key.id().data()),
            }]);
            std::fs::write(&bootstrap.config_path, serde_json::to_vec(&config)?)?;
        }
        let allocated = create_engine_allocated();
        #[cfg(feature = "telemetry")]
        let telemetry = crate::collator_test_bundle::create_engine_telemetry();
        let network = NodeNetwork::new(
            bootstrap.load_node_config().await?,
            tokio_util::sync::CancellationToken::new(),
            #[cfg(feature = "telemetry")]
            telemetry.clone(),
            allocated.clone(),
        )
        .await?;
        let engine = Arc::new(SnapshotEngine {
            zero: bootstrap.zerostate_id.clone(),
            fail_after: AtomicUsize::new(usize::MAX),
            applied: std::sync::RwLock::new(None),
        });
        let tasks = Arc::new(OwnedTasks::new(network.cancellation_token().child_token()));
        let router = Arc::new_cyclic(|this| FullNodeOverlaysRouter {
            this: this.clone(),
            tasks: tasks.clone(),
            init_gate: Default::default(),
            public_generations: Default::default(),
            fast_sync_retiring: Default::default(),
            engine: engine.clone(),
            network,
            service: Arc::new(FullNodeOverlayService::new(engine.clone(), false, tasks)),
            policy: DhtSearchPolicy::default(),
            public_overlays: lockfree::map::Map::new(),
            fast_sync_overlays: lockfree::map::Map::new(),
            custom_overlays: lockfree::map::Map::new(),
            public_overlays_awaiters: AwaitersPool::new(
                "snapshot fixture",
                #[cfg(feature = "telemetry")]
                telemetry,
                allocated,
            ),
            fast_sync_snapshot: tokio::sync::Mutex::new(None),
            propagation_config: Default::default(),
            propagation_config_ready: AtomicBool::new(false),
            candidate_relays: Default::default(),
            fast_sync_refresh: tokio::sync::Mutex::new(()),
            fast_sync_refresh_gate: std::sync::Mutex::new(None),
            fail_fast_sync_sends: AtomicBool::new(false),
            fail_public_sends: AtomicBool::new(false),
            fail_custom_sends: AtomicBool::new(false),
            monitor_min_split_for_fast_sync: AtomicU8::new(0),
            last_known_keyblock_id: tokio::sync::Mutex::new(None),
            actual_monitor_min_split: AtomicU8::new(0),
            monitor_min_split_worker_started: AtomicBool::new(false),
            native_key_peek_ready: tokio_util::sync::CancellationToken::new(),
            fast_sync_peer_resolver: tokio::sync::Mutex::new(None),
            shard_certificates: Arc::new(
                crate::network::shard_overlay_certificates::ShardOverlayCertificates::new(),
            ),
            certificate_refresh_started: AtomicBool::new(false),
            ext_messages: Default::default(),
            ext_messages_broadcast_disabled: Arc::new(AtomicBool::new(false)),
            receive_relays: Default::default(),
            public_rebroadcast: false,
            // Made here, so that the engine counts only the zero state reads
            // of the overlays under test.
            build_records: parking_lot::Mutex::new(Some(
                super::super::node_build_record::service::NodeBuildRecords::new(
                    *bootstrap.zerostate_id.file_hash().as_array(),
                    super::super::node_build_record::sender::LocalBuild::new(None, 0),
                    Arc::new(super::super::node_build_record::service::NodeClock::default()),
                )
                .0,
            )),
        });
        Ok(Self { router, engine, bootstrap })
    }
    fn member(&self, index: usize) -> ValidatorDescr {
        ValidatorDescr::with_pq_params(
            UInt256::from([20 + index as u8; 32]),
            PqConsensusKey {
                algorithm_id: 1,
                key_id: rtos_block::derive_consensus_key_id(1, &vec![40 + index as u8; 1312]),
                public_key: vec![40 + index as u8; 1312],
            },
            1,
            UInt256::from(*self.bootstrap.validators[index].adnl_key.id().data()),
        )
    }
    // Only a state-provider scheduling fixture. The separate real Engine test
    // below exercises actual anchored startup; this does not authenticate blocks.
    fn publish_config(&self, config: ConfigParams, seqno: u32) -> Result<()> {
        use rtos_block::{McStateExtra, Serializable, ShardStateUnsplit};
        let mut state = ShardStateUnsplit::with_ident(ShardIdent::MASTERCHAIN);
        if seqno != 0 {
            state.set_seq_no(seqno);
        }
        let mut extra = McStateExtra::default();
        extra.config = config;
        state.write_custom(Some(&extra))?;
        let root = state.serialize()?;
        let id = BlockIdExt::with_params(
            ShardIdent::MASTERCHAIN,
            seqno,
            root.repr_hash().clone(),
            UInt256::calc_file_hash(&rtos_block::write_boc(&root)?),
        );
        let context = self.router.network.context();
        let state = crate::shard_state::ShardStateStuff::from_state(
            id,
            state,
            #[cfg(feature = "telemetry")]
            &context.engine_telemetry,
            &context.engine_allocated,
        )?;
        *self.engine.applied.write().unwrap() = Some(state);
        Ok(())
    }

    async fn stop(&self) {
        tokio::time::timeout(std::time::Duration::from_secs(10), self.router.stop_and_wait())
            .await
            .expect("router workers retained after router cancellation")
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(15), self.router.network.stop_adnl())
            .await
            .expect("network shutdown watchdog")
            .unwrap();
    }
}
fn set(members: Vec<ValidatorDescr>) -> ValidatorSet {
    ValidatorSet::with_cc_seqno(0, u32::MAX, members.len() as u16, 0, members).unwrap()
}
fn overlay(router: &FullNodeOverlaysRouter, shard: &ShardIdent) -> Arc<FastSyncOverlayClient> {
    router.fast_sync_overlays.get(shard).unwrap().val().clone()
}
fn assert_replaced(old: &Arc<FastSyncOverlayClient>, new: &Arc<FastSyncOverlayClient>) {
    assert!(!Arc::ptr_eq(old, new), "configuration change must replace the actual overlay");
    assert!(old.client().cancellation_token().is_cancelled(), "previous authority must be revoked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_sync_snapshot_previous_next_and_transport_changes_replace_live_overlays() -> Result<()>
{
    let f = Fixture::new().await?;
    let empty = ValidatorSet::default();
    let current = set(vec![f.member(0)]);
    let previous = set(vec![f.member(1)]);
    let key = f.router.find_transport_key(&[&current]).await?.unwrap();
    f.router
        .update_fast_sync_overlays(&empty, &current, &empty, 0, Some(&key), false, false)
        .await?;
    let mut master = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    let mut shard = overlay(&f.router, &ShardIdent::BASE_WORKCHAIN);
    f.router
        .update_fast_sync_overlays(&empty, &current, &empty, 0, Some(&key), false, false)
        .await?;
    assert!(Arc::ptr_eq(&master, &overlay(&f.router, &ShardIdent::MASTERCHAIN)));
    let mut next_member = f.member(1);
    next_member.adnl_addr = Some(UInt256::from([77; 32]));
    let next_set = set(vec![next_member]);
    for (prev, next, mc, base) in [
        (&previous, &empty, false, false),
        (&previous, &next_set, false, false),
        (&empty, &next_set, false, false),
        (&empty, &next_set, true, false),
        (&empty, &next_set, true, true),
    ] {
        f.router.update_fast_sync_overlays(prev, &current, next, 0, Some(&key), mc, base).await?;
        let new_master = overlay(&f.router, &ShardIdent::MASTERCHAIN);
        let new_shard = overlay(&f.router, &ShardIdent::BASE_WORKCHAIN);
        assert_replaced(&master, &new_master);
        assert_replaced(&shard, &new_shard);
        assert_eq!(new_master.use_twostep(), mc);
        assert_eq!(new_shard.use_twostep(), base);
        assert_eq!(
            new_master.client().neighbours().contains(f.bootstrap.validators[1].adnl_key.id()),
            !prev.list().is_empty()
        );
        assert_eq!(
            new_master.client().neighbours().contains(&KeyId::from_data([77; 32])),
            !next.list().is_empty()
        );
        master = new_master;
        shard = new_shard;
    }
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_sync_snapshot_local_rotation_and_loss_revoke_old_authority() -> Result<()> {
    let f = Fixture::new().await?;
    let empty = ValidatorSet::default();
    let current = set(vec![f.member(0), f.member(1)]);
    let first = f.bootstrap.validators[0].adnl_key.clone();
    let second = f.bootstrap.validators[1].adnl_key.clone();
    for key in [&first, &second] {
        f.router
            .network
            .context()
            .stack
            .adnl
            .add_key(key.clone(), 900 + usize::from(key.id() == second.id()))?;
    }
    f.router
        .update_fast_sync_overlays(&empty, &current, &empty, 0, Some(&first), false, false)
        .await?;
    let master = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    f.router
        .update_fast_sync_overlays(&empty, &current, &empty, 0, Some(&second), false, false)
        .await?;
    let rotated = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    assert_replaced(&master, &rotated);
    f.router.update_fast_sync_overlays(&empty, &current, &empty, 0, None, false, false).await?;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 0);
    assert!(rotated.client().cancellation_token().is_cancelled());
    f.router
        .update_fast_sync_overlays(&empty, &current, &empty, 0, Some(&second), false, false)
        .await?;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 2);
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_sync_snapshot_failure_revokes_partial_generation_and_retries() -> Result<()> {
    let f = Fixture::new().await?;
    let empty = ValidatorSet::default();
    let current = set(vec![f.member(0)]);
    let key = f.router.find_transport_key(&[&current]).await?.unwrap();
    f.router
        .update_fast_sync_overlays(&empty, &current, &empty, 0, Some(&key), false, false)
        .await?;
    let old = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    f.engine.fail_after.store(2, Ordering::SeqCst);
    let error = f
        .router
        .update_fast_sync_overlays(&empty, &current, &empty, 1, Some(&key), false, false)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("injected later overlay"));
    assert!(old.client().cancellation_token().is_cancelled());
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 0);
    assert!(f.router.fast_sync_snapshot.lock().await.is_none());
    assert!(f
        .router
        .network
        .context()
        .stack
        .overlay
        .get_query_prefix(&KeyId::from_data(*old.id().data()))
        .is_err());
    f.engine.fail_after.store(usize::MAX, Ordering::SeqCst);
    f.router
        .update_fast_sync_overlays(&empty, &current, &empty, 1, Some(&key), false, false)
        .await?;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 3);
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_sync_snapshot_prior_only_transport_registration_is_rechecked_without_chain_changes(
) -> Result<()> {
    use rtos_block::{ConfigParam32, ConfigParam34, ConfigParamEnum};
    let f = Fixture::new().await?;
    let previous = set(vec![f.member(0)]);
    let mut remote = f.member(1);
    remote.adnl_addr = Some(UInt256::from([199; 32]));
    let current = set(vec![remote]);
    let mut config = f.bootstrap.config_params().clone();
    config
        .set_config(ConfigParamEnum::ConfigParam32(ConfigParam32::with_validator_set(previous)))?;
    config
        .set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(current)))?;
    // This is an unexpired classical validator transport registration, which
    // can authorize fast-sync even when the chain descriptor uses PQ keys.
    // No PQ consensus identity or held signing key is inferred from it.
    let transport = f.bootstrap.validators[0].adnl_key.id();
    assert!(!f.router.network.config_handler().get_actual_validator_key_ids()?.contains(transport));
    f.router.update_private_overlays(&config).await?;
    let initial = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    assert_eq!(
        f.router.fast_sync_snapshot.lock().await.as_ref().unwrap().local_key.as_ref(),
        Some(transport)
    );
    let handler = f.router.network.config_handler();
    handler
        .add_validator_adnl_key(
            f.bootstrap.validators[0].validator_key.id().data(),
            f.bootstrap.validators[1].adnl_key.id().data(),
        )
        .await?;
    // Same config; the transport key remains loaded in ADNL, but its local
    // configuration has been revoked. Cached presence must not authorize it.
    assert!(f.router.network.context().stack.adnl.key_by_id(transport).is_ok());
    f.router.update_private_overlays(&config).await?;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 0);
    assert!(initial.client().cancellation_token().is_cancelled());
    handler
        .add_validator_adnl_key(
            f.bootstrap.validators[0].validator_key.id().data(),
            transport.data(),
        )
        .await?;
    f.router.update_private_overlays(&config).await?;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 2);
    let recovered = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    assert_replaced(&initial, &recovered);
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_sync_snapshot_real_engine_pq_transport_startup_and_keyring_notification() -> Result<()>
{
    use crate::engine::{run, EngineFlags, Stopper};
    use rtos_block::{ConfigParam32, ConfigParam34, ConfigParamEnum};
    use std::time::Duration;
    let bootstrap = EmulatorNetworkBootstrap::build_with_config(2, |config, keys| {
        let key_bytes = vec![71; 1312];
        let pq = ValidatorDescr::with_pq_params(
            UInt256::from([51; 32]),
            PqConsensusKey {
                algorithm_id: 1,
                key_id: rtos_block::derive_consensus_key_id(1, &key_bytes),
                public_key: key_bytes,
            },
            1,
            UInt256::from(*keys[0].adnl_key.id().data()),
        );
        let mut remote = pq.clone();
        remote.adnl_addr = Some(UInt256::from([199; 32]));
        // The local member exists only in the previous set; both sets use PQ
        // identities, with no corresponding consensus private key configured.
        config.set_config(ConfigParamEnum::ConfigParam32(ConfigParam32::with_validator_set(
            set(vec![pq]),
        )))?;
        config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(
            set(vec![remote]),
        )))?;
        Ok(())
    })?;
    isolate_quic(&bootstrap)?;
    let stopper = Arc::new(Stopper::new());
    let (engine, join) = run(
        bootstrap.load_node_config().await?,
        bootstrap.config_dir().to_str(),
        tokio::runtime::Handle::current(),
        tokio::runtime::Handle::current(),
        EngineFlags { initial_sync_disabled: true, force_check_db: false, truncate_db: None },
        stopper.clone(),
        None,
    )
    .await?;
    let result: Result<()> = async {
        let router = engine.overlays_router()?;
        let first = overlay(&router, &ShardIdent::MASTERCHAIN);
        assert_eq!(
            router.fast_sync_snapshot.lock().await.as_ref().unwrap().local_key.as_ref(),
            Some(bootstrap.validators[0].adnl_key.id())
        );
        engine
            .network()
            .config_handler()
            .add_validator_adnl_key(
                bootstrap.validators[0].validator_key.id().data(),
                bootstrap.validators[1].adnl_key.id().data(),
            )
            .await?;
        tokio::time::timeout(Duration::from_secs(10), async {
            while router.fast_sync_overlays.iter().count() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
        assert!(first.client().cancellation_token().is_cancelled());
        assert_eq!(engine.load_last_applied_mc_block_id()?.unwrap().seq_no, 0);
        Ok(())
    }
    .await;
    stopper.set_stop();
    tokio::time::timeout(Duration::from_secs(30), join).await??;
    tokio::time::timeout(Duration::from_secs(30), engine.wait_stop()).await??;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_sync_snapshot_rejects_expired_missing_and_implicit_transport_registration(
) -> Result<()> {
    let f = Fixture::new().await?;
    let registered = set(vec![f.member(0)]);
    let empty = ValidatorSet::default();
    let handler = f.router.network.config_handler();
    let local = &f.bootstrap.validators[0];
    let key = f.router.find_transport_key(&[&registered]).await?.unwrap();
    f.router
        .update_fast_sync_overlays(&empty, &registered, &empty, 0, Some(&key), false, false)
        .await?;
    let old = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    // Updating a registration clears its ADNL field; put that field back so
    // expiration, rather than missing registration, is the cause of rejection.
    handler.add_validator_key(local.validator_key.id().data(), 1001, 1).await?;
    handler
        .add_validator_adnl_key(local.validator_key.id().data(), local.adnl_key.id().data())
        .await?;
    let no_key = f.router.find_transport_key(&[&registered]).await?;
    assert!(no_key.is_none(), "expired classical registration must not authorize transport");
    f.router
        .update_fast_sync_overlays(&empty, &registered, &empty, 0, no_key.as_ref(), false, false)
        .await?;
    assert!(old.client().cancellation_token().is_cancelled());
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 0);

    handler.add_validator_key(local.validator_key.id().data(), 1001, i32::MAX).await?;
    f.router.network.context().stack.adnl.add_key(local.validator_key.clone(), 901)?;
    let mut implicit = f.member(0);
    implicit.adnl_addr = Some(UInt256::from(*local.validator_key.id().data()));
    assert!(
        f.router.find_transport_key(&[&set(vec![implicit])]).await?.is_none(),
        "a classical signing key must not become a transport fallback without registration"
    );
    handler.add_validator_adnl_key(local.validator_key.id().data(), &[198; 32]).await?;
    let mut missing = f.member(0);
    missing.adnl_addr = Some(UInt256::from([198; 32]));
    assert!(
        f.router.find_transport_key(&[&set(vec![missing])]).await?.is_none(),
        "an ADNL ID without its local private key is not custody"
    );
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_sync_snapshot_primary_adnl_is_an_independent_transport_source() -> Result<()> {
    let f = Fixture::new().await?;
    let primary = f.router.network.context().stack.adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY)?;
    assert!(!f
        .router
        .network
        .config_handler()
        .get_actual_validator_adnl_key_ids()?
        .contains(primary.id()));
    let mut descriptor = f.member(0);
    descriptor.adnl_addr = Some(UInt256::from(*primary.id().data()));
    let previous = set(vec![descriptor]);
    let key = f.router.find_transport_key(&[&previous]).await?.unwrap();
    assert_eq!(key.id(), primary.id());
    let empty = ValidatorSet::default();
    f.router
        .update_fast_sync_overlays(&previous, &empty, &empty, 0, Some(&key), false, false)
        .await?;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 2);
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_sync_snapshot_revocation_during_key_lookup_cannot_publish_stale_authority(
) -> Result<()> {
    use rtos_block::{ConfigParam34, ConfigParamEnum};
    let f = Fixture::new().await?;
    let mut config = f.bootstrap.config_params().clone();
    config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(set(
        vec![f.member(0)],
    ))))?;
    f.publish_config(config, 0)?;
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel();
    *f.router.fast_sync_refresh_gate.lock().unwrap() = Some((entered, held));
    let router = f.router.clone();
    let refresh = tokio::spawn(async move { router.refresh_fast_sync_from_applied_state().await });
    tokio::time::timeout(std::time::Duration::from_secs(10), ready).await??;
    f.router
        .network
        .config_handler()
        .add_validator_adnl_key(
            f.bootstrap.validators[0].validator_key.id().data(),
            f.bootstrap.validators[1].adnl_key.id().data(),
        )
        .await?;
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), refresh).await???;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 0);
    // The stale selected key must be discarded before even constructing a new
    // protocol registration, not installed and eventually cleaned by polling.
    assert_eq!(f.engine.fail_after.load(Ordering::SeqCst), usize::MAX);
    assert!(f.router.fast_sync_snapshot.lock().await.as_ref().unwrap().local_key.is_none());
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_sync_snapshot_delayed_refresh_cannot_overwrite_later_configuration() -> Result<()> {
    use rtos_block::{ConfigParam34, ConfigParam36, ConfigParamEnum};
    let f = Fixture::new().await?;
    let mut old_config = f.bootstrap.config_params().clone();
    old_config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(
        set(vec![f.member(0)]),
    )))?;
    let mut new_config = old_config.clone();
    new_config.set_config(ConfigParamEnum::ConfigParam36(ConfigParam36::with_validator_set(
        set(vec![f.member(1)]),
    )))?;
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel();
    *f.router.fast_sync_refresh_gate.lock().unwrap() = Some((entered, held));
    let router = f.router.clone();
    let old_refresh =
        tokio::spawn(async move { router.update_private_overlays(&old_config).await });
    tokio::time::timeout(std::time::Duration::from_secs(10), ready).await??;
    let router = f.router.clone();
    let mut new_refresh =
        tokio::spawn(async move { router.update_private_overlays(&new_config).await });
    let early_result =
        tokio::time::timeout(std::time::Duration::from_secs(2), &mut new_refresh).await;
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), old_refresh).await???;
    match early_result {
        Ok(result) => result??,
        Err(_) => tokio::time::timeout(std::time::Duration::from_secs(10), new_refresh).await???,
    }
    let actual = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    assert!(
        actual.client().neighbours().contains(f.bootstrap.validators[1].adnl_key.id()),
        "the delayed older refresh overwrote the newer transport set"
    );
    assert_eq!(
        f.router.fast_sync_snapshot.lock().await.as_ref().unwrap().next,
        set(vec![f.member(1)])
    );
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_sync_snapshot_applied_state_change_during_lookup_discards_older_inputs() -> Result<()>
{
    use rtos_block::{ConfigParam34, ConfigParam36, ConfigParamEnum};
    let f = Fixture::new().await?;
    let mut config = f.bootstrap.config_params().clone();
    config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(set(
        vec![f.member(0)],
    ))))?;
    f.publish_config(config.clone(), 0)?;
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel();
    *f.router.fast_sync_refresh_gate.lock().unwrap() = Some((entered, held));
    let router = f.router.clone();
    let old_refresh =
        tokio::spawn(async move { router.refresh_fast_sync_from_applied_state().await });
    tokio::time::timeout(std::time::Duration::from_secs(10), ready).await??;
    config.set_config(ConfigParamEnum::ConfigParam36(ConfigParam36::with_validator_set(set(
        vec![f.member(1)],
    ))))?;
    f.publish_config(config, 1)?;
    let router = f.router.clone();
    let new_refresh =
        tokio::spawn(async move { router.refresh_fast_sync_from_applied_state().await });
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), old_refresh).await???;
    tokio::time::timeout(std::time::Duration::from_secs(10), new_refresh).await???;
    let actual = overlay(&f.router, &ShardIdent::MASTERCHAIN);
    assert!(actual.client().neighbours().contains(f.bootstrap.validators[1].adnl_key.id()));
    assert_eq!(
        f.engine.fail_after.load(Ordering::SeqCst),
        usize::MAX - 2,
        "the obsolete applied configuration was constructed before the new generation"
    );
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fast_sync_snapshot_registration_expiring_during_lookup_cannot_publish() -> Result<()> {
    use rtos_block::{ConfigParam34, ConfigParamEnum};
    let f = Fixture::new().await?;
    let handler = f.router.network.config_handler();
    let local = &f.bootstrap.validators[0];
    let deadline = rtos_block::UnixTime::now() as i32 + 4;
    handler.add_validator_key(local.validator_key.id().data(), 1001, deadline).await?;
    handler
        .add_validator_adnl_key(local.validator_key.id().data(), local.adnl_key.id().data())
        .await?;
    tokio::time::timeout(std::time::Duration::from_secs(10), handler.wait_test_subscribers())
        .await??;
    let mut config = f.bootstrap.config_params().clone();
    config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(set(
        vec![f.member(0)],
    ))))?;
    f.publish_config(config, 0)?;
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel();
    *f.router.fast_sync_refresh_gate.lock().unwrap() = Some((entered, held));
    let router = f.router.clone();
    let refresh = tokio::spawn(async move { router.refresh_fast_sync_from_applied_state().await });
    tokio::time::timeout(std::time::Duration::from_secs(10), ready).await??;
    let revision = handler.validator_transport_revision()?;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while (rtos_block::UnixTime::now() as i64) < i64::from(deadline) {
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await?;
    assert_eq!(
        handler.validator_transport_revision()?,
        revision,
        "expiry must be detected without a config mutation"
    );
    release.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), refresh).await???;
    assert_eq!(f.router.fast_sync_overlays.iter().count(), 0);
    assert_eq!(f.engine.fail_after.load(Ordering::SeqCst), usize::MAX);
    assert!(f.router.fast_sync_snapshot.lock().await.as_ref().unwrap().local_key.is_none());
    f.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_shard_overlays_follow_the_applied_authority() -> Result<()> {
    check_public_shard_authority(false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_shard_overlays_accept_explicit_pq_transport_authority() -> Result<()> {
    check_public_shard_authority(true).await
}

async fn check_public_shard_authority(pq_only: bool) -> Result<()> {
    use crate::network::shard_overlay_certificates::{authority_rules, startup_rules};
    use rtos_block::{ConfigParam32, ConfigParam34, ConfigParamEnum};
    let f = Fixture::with_pq_transport(pq_only).await?;
    let result = std::panic::AssertUnwindSafe(async {
        let node = f.router.network.context().stack.overlay.clone();
        let id_of =
            |client: &FullNodeOverlayClient| KeyId::from_data(*client.overlay_client().id().data());
        let master = ShardIdent::MASTERCHAIN;
        let mc_id = id_of(&*f.router.overlay_client(&master).await?);
        assert_eq!(node.public_privacy_rules(&mc_id)?, Some(startup_rules()));

        // The applied previous set holds this node's transport root.
        let transport = f.bootstrap.validators[0].adnl_key.id().clone();
        let mut remote = f.member(1);
        remote.adnl_addr = Some(UInt256::from([199; 32]));
        let mut config = f.bootstrap.config_params().clone();
        config.set_config(ConfigParamEnum::ConfigParam32(ConfigParam32::with_validator_set(
            set(vec![f.member(0)]),
        )))?;
        config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(
            set(vec![remote.clone()]),
        )))?;
        // Clients are not retained across a refresh, which may recreate overlays.
        f.router.update_private_overlays(&config).await?;
        let mc = f.router.overlay_client(&master).await?;
        assert_eq!(id_of(&mc), mc_id);
        let authority = |config: &ConfigParams| -> Result<Vec<Arc<KeyId>>> {
            let mut all = Vec::new();
            for set in [
                config.prev_validator_set()?,
                config.validator_set()?,
                config.next_validator_set()?,
            ] {
                all.extend_from_slice(set.list());
            }
            Ok(fast_sync_transport_authority(&all, rtos_api::WireProfile::T0)?.0)
        };
        let rules = authority_rules(&authority(&config)?);
        assert!(rules.is_authorized_key(transport.data()));
        assert!(rules.is_authorized_key(&[199; 32]));
        assert_eq!(node.public_privacy_rules(&id_of(&mc))?, Some(rules.clone()));
        let certificates = f.router.shard_certificates();
        assert_eq!(certificates.signer_id()?, Some(transport.clone()));
        let ephemeral = certificates.local_key(&master).unwrap();
        let cert = node.local_certificate(&id_of(&mc), ephemeral.id())?.unwrap();
        assert_eq!(cert.issuer_hash(), transport.data());
        let now = rtos_block::UnixTime::now() as i32;
        let adnl = f.router.full_node_adnl_key()?;
        let source = certificates.choose_outbound_source(&master, &adnl, 4000, true, now)?;
        assert_eq!(source.id(), ephemeral.id(), "uncertified full-node key is not chosen");

        // An overlay created later starts with the current rules and a certificate.
        let base = f.router.overlay_client(&ShardIdent::BASE_WORKCHAIN).await?;
        assert_eq!(node.public_privacy_rules(&id_of(&base))?, Some(rules.clone()));
        let base_key = certificates.local_key(&ShardIdent::BASE_WORKCHAIN).unwrap();
        assert!(node.local_certificate(&id_of(&base), base_key.id())?.is_some());

        // Recreation keeps the ephemeral identity and reinstalls its certificate,
        // with rules installed although the propagation configuration is unchanged.
        mc.stop_and_wait().await?;
        drop(mc);
        f.router.public_overlays.remove(&master);
        let again = f.router.overlay_client(&master).await?;
        assert_eq!(certificates.local_key(&master).unwrap().id(), ephemeral.id());
        assert_eq!(node.public_privacy_rules(&id_of(&again))?, Some(rules.clone()));
        assert!(node.local_certificate(&id_of(&again), ephemeral.id())?.is_some());

        // The root leaves the applied sets: its authority and the signer go.
        config.set_config(ConfigParamEnum::ConfigParam32(ConfigParam32::with_validator_set(
            set(vec![remote]),
        )))?;
        f.router.update_private_overlays(&config).await?;
        let reduced = authority_rules(&authority(&config)?);
        assert!(!reduced.is_authorized_key(transport.data()));
        assert_eq!(node.public_privacy_rules(&id_of(&again))?, Some(reduced));
        assert_eq!(certificates.signer_id()?, None);
        Ok::<_, anyhow::Error>(())
    })
    .catch_unwind()
    .await;
    f.stop().await;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_shard_overlays_pq_signer_requires_bound_applied_member() -> Result<()> {
    let f = Fixture::with_pq_transport(true).await?;
    let result = std::panic::AssertUnwindSafe(async {
        let transport = f.bootstrap.validators[0].adnl_key.id().clone();
        let roots = vec![transport.clone()];
        let member = f.member(0);
        assert!(!f.router.network.config_handler().get_validator_status());
        assert_eq!(
            f.router.local_transport_signer(&roots, &[member.clone()]).await?.unwrap().id(),
            &transport
        );
        assert!(!f.router.network.config_handler().get_validator_status());
        // An ADNL match alone does not authenticate the bound validator identity.
        let mut wrong_validator = f.member(1);
        wrong_validator.adnl_addr = member.adnl_addr.clone();
        assert!(f.router.local_transport_signer(&roots, &[wrong_validator]).await?.is_none());
        // Nor does a validator-ID match authenticate a different transport.
        let mut wrong_transport = member.clone();
        wrong_transport.adnl_addr = Some(UInt256::from([199; 32]));
        assert!(f.router.local_transport_signer(&roots, &[wrong_transport]).await?.is_none());
        assert!(f.router.local_transport_signer(&roots, &[]).await?.is_none());
        assert!(f.router.local_transport_signer(&[], &[member]).await?.is_none());
        // The second private key is held in the fixture keyring but has no
        // configured binding; membership alone must not activate it.
        let unbound = f.bootstrap.validators[1].adnl_key.id().clone();
        assert!(f.router.local_transport_signer(&[unbound], &[f.member(1)]).await?.is_none());
        Ok::<_, anyhow::Error>(())
    })
    .catch_unwind()
    .await;
    f.stop().await;
    match result {
        Ok(result) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}
