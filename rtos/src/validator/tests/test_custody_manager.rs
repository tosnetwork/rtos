// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Local membership, group admission and observer selection follow consensus
//! key custody, as in the reference node: a transport key, a transport binding
//! or another held key never makes this node a member or chooses its signer.
//! Every case uses seeds of its own: a retired key stays retired for the rest
//! of the process.
use super::*;
use crate::pq_consensus_config::PqCustodyShared;
use consensus_common::session_runtime::LocalRole;
use rtos_pq_consensus::{ConsensusKeyStore, PqConsensusCustody};

struct Member {
    validator_id: UInt256,
    store: Arc<ConsensusKeyStore>,
    transport: PrivateKey,
    transport_json: KeyOptionJson,
}

impl Member {
    fn new(seed: u8, expire_at: u32) -> Result<Self> {
        let store = Arc::new(ConsensusKeyStore::from_seed(&[seed; 32], expire_at)?);
        let (transport_json, transport) =
            Ed25519KeyOption::<ZeroizingBytes>::from_private_key_with_json(&[seed ^ 0x5a; 32])?;
        Ok(Self { validator_id: UInt256::from([seed; 32]), store, transport, transport_json })
    }
    fn descriptor(&self) -> ValidatorDescr {
        ValidatorDescr::with_pq_params(
            self.validator_id.clone(),
            self.store.consensus_key().clone(),
            1,
            UInt256::from(*self.transport.id().data()),
        )
    }
}

fn custody_of(validator: &Member, held: &[(Arc<ConsensusKeyStore>, u32)]) -> Arc<PqCustodyShared> {
    let mut custody = PqConsensusCustody::default();
    for (valid_from, (store, expire_at)) in held.iter().enumerate() {
        custody
            .install(validator.validator_id.clone(), store.clone(), valid_from as u32, *expire_at)
            .unwrap();
    }
    Arc::new(PqCustodyShared::new(validator.validator_id.clone(), custody))
}

/// A two-member post-quantum committee under Simplex `protocol`, with
/// `previous` as the previous total set.
fn configure(
    bootstrap: &mut EmulatorNetworkBootstrap,
    members: &[&Member],
    previous: &[ValidatorDescr],
    next: &[ValidatorDescr],
    protocol: u8,
) -> Result<()> {
    let set: Vec<_> = members.iter().map(|member| member.descriptor()).collect();
    bootstrap.validator_set = ValidatorSet::with_cc_seqno(0, u32::MAX, 2, 0, set)?;
    bootstrap.config_params.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34 {
        cur_validators: bootstrap.validator_set.clone(),
    }))?;
    if !previous.is_empty() {
        bootstrap.config_params.set_config(ConfigParamEnum::ConfigParam32(
            rtos_block::ConfigParam32 {
                prev_validators: ValidatorSet::with_cc_seqno(0, u32::MAX, 1, 0, previous.to_vec())?,
            },
        ))?;
    }
    if !next.is_empty() {
        bootstrap.config_params.set_config(ConfigParamEnum::ConfigParam36(
            rtos_block::ConfigParam36 {
                next_validators: ValidatorSet::with_cc_seqno(0, u32::MAX, 1, 0, next.to_vec())?,
            },
        ))?;
    }
    // The emulator fixtures pin the 2400 ms target rate their genesis was built with.
    let simplex = SimplexConfig {
        protocol_version: protocol,
        noncritical_params: rtos_block::NoncriticalParams {
            target_rate_ms: 2400,
            ..Default::default()
        },
        ..Default::default()
    };
    bootstrap.config_params.set_config(ConfigParamEnum::ConfigParam30(NewConsensusConfigAll {
        mc: Some(simplex.clone()),
        shard: Some(simplex),
    }))?;
    let mut catchain = bootstrap.config_params.catchain_config()?;
    catchain.shard_validators_num = 2;
    bootstrap.config_params.set_config(ConfigParamEnum::ConfigParam28(catchain))?;
    Ok(())
}

struct Fixture {
    bootstrap: EmulatorNetworkBootstrap,
    engine: Arc<BootstrapTestEngine>,
    state: Arc<ShardStateStuff>,
}

async fn build_fixture(
    members: &[&Member],
    previous: &[ValidatorDescr],
    protocol: u8,
    custody: Option<Arc<PqCustodyShared>>,
    transports: &[&Member],
) -> Result<Fixture> {
    build_fixture_with_next(members, previous, &[], protocol, custody, transports).await
}

async fn build_fixture_with_next(
    members: &[&Member],
    previous: &[ValidatorDescr],
    next: &[ValidatorDescr],
    protocol: u8,
    custody: Option<Arc<PqCustodyShared>>,
    transports: &[&Member],
) -> Result<Fixture> {
    build_fixture_with_config(members, previous, next, protocol, custody, transports, |_| Ok(()))
        .await
}

/// A fixture whose governing configuration is changed by `mutate` after the
/// committee and Simplex `protocol` are configured.
async fn build_fixture_with_config(
    members: &[&Member],
    previous: &[ValidatorDescr],
    next: &[ValidatorDescr],
    protocol: u8,
    custody: Option<Arc<PqCustodyShared>>,
    transports: &[&Member],
    mutate: fn(&mut rtos_block::ConfigParams) -> Result<()>,
) -> Result<Fixture> {
    let mut bootstrap = EmulatorNetworkBootstrap::build(2)?;
    configure(&mut bootstrap, members, previous, next, protocol)?;
    let mut engine = BootstrapTestEngine::new_with_local_keys(&bootstrap, Vec::new()).await?;
    engine.custody = custody;
    let network = Arc::get_mut(&mut engine.validator_network).unwrap();
    for member in transports {
        network.transport_keys.push(member.transport.clone());
    }
    // The governing state carries the changed configuration under its own
    // identity, as a state whose configuration differs would.
    let built = engine.build_masterchain_state(&bootstrap, 0)?;
    let mut raw = built.state()?.clone();
    let mut extra = raw.read_custom()?.ok_or_else(|| error!("no masterchain extra"))?;
    mutate(&mut extra.config)?;
    raw.write_custom(Some(&extra))?;
    let cell = raw.serialize()?;
    let id = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        0,
        cell.repr_hash().clone(),
        UInt256::calc_file_hash(&rtos_block::write_boc(&cell)?),
    );
    let state = ShardStateStuff::from_state(
        id,
        raw,
        #[cfg(feature = "telemetry")]
        &engine.telemetry,
        &engine.allocated,
    )?;
    bootstrap.zerostate_id = state.block_id().clone();
    engine.init_mc_block_id = state.block_id().clone();
    let engine = Arc::new(engine);
    engine.install_masterchain_state(state.clone(), None)?;
    Ok(Fixture { bootstrap, engine, state })
}

fn manager_of(fixture: &Fixture) -> ValidatorManagerImpl {
    ValidatorManagerImpl::create(
        fixture.engine.clone(),
        tokio::runtime::Handle::current(),
        ValidatorManagerConfig::default(),
    )
}

/// One manager pass. Starting a created group's session may fail in this
/// adapter; group selection and admission, which these cases check, happen
/// before any start.
async fn update(manager: &mut ValidatorManagerImpl, state: &Arc<ShardStateStuff>) {
    if let Err(error) =
        tokio::time::timeout(Duration::from_secs(20), manager.update_shards(state.clone()))
            .await
            .expect("manager update deadline")
    {
        eprintln!("custody manager fixture: update_shards: {error}");
    }
}

async fn teardown(mut manager: ValidatorManagerImpl) -> Result<()> {
    let ids: HashSet<_> =
        manager.current_sessions.keys().chain(manager.future_sessions.keys()).cloned().collect();
    tokio::time::timeout(Duration::from_secs(20), manager.stop_and_remove_sessions(&ids))
        .await
        .map_err(|e| error!("custody manager teardown: {e}"))??;
    // Observer groups are not session-fenced; shutdown stops them.
    tokio::time::timeout(Duration::from_secs(20), manager.stop_validation())
        .await
        .map_err(|e| error!("custody manager observer teardown: {e}"))?
}

fn masterchain_committee(fixture: &Fixture) -> Result<Vec<ValidatorDescr>> {
    let catchain = fixture.bootstrap.config_params.catchain_config()?;
    Ok(fixture.bootstrap.validator_set.calc_subset(&catchain, SHARD_FULL, MASTERCHAIN_ID, 0)?.0)
}

fn simplex_options(protocol: u8) -> ConsensusOptions {
    let protocol =
        consensus_common::simplex_protocol::SimplexProtocol::try_from(u32::from(protocol)).unwrap();
    ConsensusOptions::Simplex(SimplexSessionOptions { protocol, ..Default::default() })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custody_member_of_protocols_0_and_1_gets_a_refused_idle_group_with_its_exact_signer(
) -> Result<()> {
    for (protocol, seed) in [(0u8, 0x40u8), (1, 0x44)] {
        let ours = Member::new(seed, 0)?;
        let theirs = Member::new(seed + 1, 0)?;
        // Holding the other member's transport key confers nothing.
        let fixture = build_fixture(
            &[&ours, &theirs],
            &[],
            protocol,
            Some(custody_of(&ours, &[(ours.store.clone(), 0)])),
            &[&ours, &theirs],
        )
        .await?;
        let mut manager = manager_of(&fixture);
        update(&mut manager, &fixture.state).await;
        let masterchain = manager
            .current_sessions
            .values()
            .find(|group| group.shard().is_masterchain())
            .cloned()
            .ok_or_else(|| error!("protocol {protocol}: no masterchain group"))?;
        let mut groups = 0;
        for group in manager.current_sessions.values().chain(manager.future_sessions.values()) {
            groups += 1;
            let runtime = group.authenticated_runtime().ok_or_else(|| error!("no runtime"))?;
            let LocalRole::Validator(index) = runtime.local_role() else {
                fail!("protocol {protocol}: a member group was admitted as observer");
            };
            let member = &runtime.committee()[index as usize];
            anyhow::ensure!(member.validator_id()? == ours.validator_id, "protocol {protocol}");
            anyhow::ensure!(runtime.local_adnl() == ours.transport.id());
            let signer = group.consensus_signer().ok_or_else(|| error!("group has no signer"))?;
            anyhow::ensure!(signer.validator() == &ours.validator_id);
            anyhow::ensure!(
                Arc::ptr_eq(signer.store(), &ours.store),
                "signer is not the custody store"
            );
            anyhow::ensure!(signer.descriptor().pq_key() == Some(ours.store.consensus_key()));
        }
        anyhow::ensure!(groups >= 2, "protocol {protocol}: expected current and future groups");
        anyhow::ensure!(masterchain.consensus_signer().is_some());
        anyhow::ensure!(manager.owned_current_shards >= 1, "protocol {protocol}");
        // This build does not run protocol 0 or 1 consensus: every group is
        // refused for good, stays idle and never signs, however often the
        // manager passes over it.
        let before: Vec<_> = manager
            .current_sessions
            .values()
            .chain(manager.future_sessions.values())
            .cloned()
            .collect();
        for _ in 0..3 {
            update(&mut manager, &fixture.state).await;
        }
        for group in manager.current_sessions.values().chain(manager.future_sessions.values()) {
            anyhow::ensure!(
                before.iter().any(|old| Arc::ptr_eq(old, group)),
                "protocol {protocol}: a refused group was recreated"
            );
            anyhow::ensure!(
                group.unsupported_protocol().map(|p| p.version()) == Some(u32::from(protocol)),
                "protocol {protocol}: the group is not refused"
            );
            // A future group is refused by a task that the pass leaves running.
            tokio::time::timeout(Duration::from_secs(20), async {
                while !group.protocol_refusal_reported.load(Ordering::Acquire) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .map_err(|_| error!("protocol {protocol}: the refusal is not reported"))?;
            anyhow::ensure!(!group.try_prepare_start().await?, "protocol {protocol}: start");
            anyhow::ensure!(!group.is_start_pending().await, "protocol {protocol}: pending");
            anyhow::ensure!(!group.needs_materialization_retry().await, "protocol {protocol}");
            anyhow::ensure!(
                group.get_status().await == ValidatorGroupStatus::Created,
                "protocol {protocol}: a refused group built a session engine"
            );
        }
        anyhow::ensure!(
            ours.store.consensus_signatures_produced() == 0,
            "protocol {protocol}: the custody signer signed"
        );
        teardown(manager).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_key_and_binding_without_custody_get_no_group() -> Result<()> {
    for (protocol, seed) in [(1u8, 0x48u8), (2, 0x4a)] {
        let ours = Member::new(seed, 0)?;
        let theirs = Member::new(seed + 1, 0)?;
        let mut fixture = build_fixture(&[&ours, &theirs], &[], protocol, None, &[&ours]).await?;
        // A transport binding of our committee identity to its descriptor's
        // transport key, whose private key is loaded: still no membership.
        let local_config = serde_json::from_value(serde_json::json!({
            "validator_keys": [],
            "validator_key_ring": { base64_encode(ours.transport.id().data()): ours.transport_json },
            "consensus_transport_bindings": [{
                "validator_id": base64_encode(ours.validator_id.as_slice()),
                "adnl_key_id": base64_encode(ours.transport.id().data()),
            }],
        }))?;
        let (handler, context) = crate::config::NodeConfigHandler::create(
            local_config,
            tokio::runtime::Handle::current(),
        )?;
        handler.clone().start_sheduler(context, vec![])?;
        Arc::get_mut(&mut fixture.engine).unwrap().transport_config = Some(handler.clone());
        anyhow::ensure!(!fixture.engine.consensus_transport_bindings()?.is_empty());
        let mut manager = manager_of(&fixture);
        anyhow::ensure!(manager
            .local_validator_id(fixture.bootstrap.validator_set.list())
            .is_none());
        update(&mut manager, &fixture.state).await;
        anyhow::ensure!(manager.current_sessions.is_empty(), "protocol {protocol}: a group exists");
        anyhow::ensure!(manager.future_sessions.is_empty(), "protocol {protocol}: a future exists");
        anyhow::ensure!(manager.owned_current_shards == 0);
        teardown(manager).await?;
        handler.stop_and_wait().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_rotated_away_from_the_set_gets_no_group() -> Result<()> {
    let ours = Member::new(0x4c, 0)?;
    let theirs = Member::new(0x4d, 0)?;
    // Custody still holds an older key of our identity; the set lists another.
    let older = Arc::new(ConsensusKeyStore::from_seed(&[0x4e; 32], 0)?);
    let fixture =
        build_fixture(&[&ours, &theirs], &[], 1, Some(custody_of(&ours, &[(older, 0)])), &[&ours])
            .await?;
    let mut manager = manager_of(&fixture);
    anyhow::ensure!(manager.local_validator_id(fixture.bootstrap.validator_set.list()).is_none());
    update(&mut manager, &fixture.state).await;
    anyhow::ensure!(manager.current_sessions.is_empty() && manager.future_sessions.is_empty());
    teardown(manager).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expiry_after_selection_refuses_creation_without_a_fence() -> Result<()> {
    // Expiry between the caller's selection and the creation-time recheck.
    let ours = Member::new(0x50, 1000)?;
    let theirs = Member::new(0x51, 0)?;
    let fixture = build_fixture(
        &[&ours, &theirs],
        &[],
        1,
        Some(custody_of(&ours, &[(ours.store.clone(), 1000)])),
        &[&ours],
    )
    .await?;
    let committee = masterchain_committee(&fixture)?;
    let shard = ShardIdent::masterchain();
    let manager = manager_of(&fixture);
    fixture.engine.clock_script.lock().unwrap().extend([999, 1000]);
    let selected = manager.local_validator_id(&committee).expect("selected before its deadline");
    anyhow::ensure!(selected == ours.validator_id);
    anyhow::ensure!(manager
        .admit_validator_group(&shard, &committee, &selected, &simplex_options(1))
        .is_none());
    anyhow::ensure!(manager.destroyed_sessions.is_empty(), "a creation refusal fenced the session");
    // The next update decides again from custody, which no longer holds the key.
    let mut manager = manager;
    let reads = fixture.engine.clock_reads.load(Ordering::SeqCst);
    update(&mut manager, &fixture.state).await;
    anyhow::ensure!(fixture.engine.clock_reads.load(Ordering::SeqCst) > reads, "no retry");
    anyhow::ensure!(manager.current_sessions.is_empty() && manager.destroyed_sessions.is_empty());

    // Expiry between the recheck and the exact signer lookup.
    let ours = Member::new(0x52, 1000)?;
    let theirs = Member::new(0x53, 0)?;
    let fixture = build_fixture(
        &[&ours, &theirs],
        &[],
        1,
        Some(custody_of(&ours, &[(ours.store.clone(), 1000)])),
        &[&ours],
    )
    .await?;
    let committee = masterchain_committee(&fixture)?;
    let manager = manager_of(&fixture);
    fixture.engine.clock_script.lock().unwrap().extend([999, 999, 1000]);
    let selected = manager.local_validator_id(&committee).expect("selected before its deadline");
    anyhow::ensure!(manager
        .admit_validator_group(&shard, &committee, &selected, &simplex_options(1))
        .is_none());
    anyhow::ensure!(manager.destroyed_sessions.is_empty());
    anyhow::ensure!(ours.store.retired(), "the signer lookup observed the deadline");
    teardown(manager).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_transport_key_defers_the_group_until_it_is_loaded() -> Result<()> {
    let ours = Member::new(0x54, 0)?;
    let theirs = Member::new(0x55, 0)?;
    let fixture = build_fixture(
        &[&ours, &theirs],
        &[],
        1,
        Some(custody_of(&ours, &[(ours.store.clone(), 0)])),
        &[],
    )
    .await?;
    let mut manager = manager_of(&fixture);
    update(&mut manager, &fixture.state).await;
    anyhow::ensure!(manager.current_sessions.is_empty(), "a group without its transport key");
    anyhow::ensure!(manager.destroyed_sessions.is_empty(), "the deferral fenced the session");
    fixture.engine.late_transport_keys.write().unwrap().push(ours.transport.clone());
    update(&mut manager, &fixture.state).await;
    anyhow::ensure!(
        manager.current_sessions.values().any(|group| group.consensus_signer().is_some()),
        "the deferred group was not created once its transport key was loaded"
    );
    teardown(manager).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protocol_2_custody_selects_the_validator_admission() -> Result<()> {
    let ours = Member::new(0x56, 0)?;
    let theirs = Member::new(0x57, 0)?;
    let fixture = build_fixture(
        &[&ours, &theirs],
        &[],
        2,
        Some(custody_of(&ours, &[(ours.store.clone(), 0)])),
        &[&ours],
    )
    .await?;
    let committee = masterchain_committee(&fixture)?;
    let manager = manager_of(&fixture);
    let selected = manager.local_validator_id(&committee).expect("custody member");
    anyhow::ensure!(selected == ours.validator_id);
    let runtime = manager.simplex_session_runtime(
        &fixture.state,
        &ShardIdent::masterchain(),
        0,
        0,
        0,
        &committee,
        SessionAdmission::Validator(&selected),
    )?;
    let LocalRole::Validator(index) = runtime.local_role() else { fail!("observer admission") };
    anyhow::ensure!(committee[index as usize].validator_id()? == ours.validator_id);
    anyhow::ensure!(runtime.local_adnl() == ours.transport.id());
    // Its exact signer is the custody store of that descriptor.
    let admitted = manager
        .admit_validator_group(
            &ShardIdent::masterchain(),
            &committee,
            &selected,
            &simplex_options(2),
        )
        .ok_or_else(|| error!("not admitted"))?;
    anyhow::ensure!(admitted.index == index);
    anyhow::ensure!(Arc::ptr_eq(admitted.signer.as_ref().unwrap().store(), &ours.store));
    teardown(manager).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observers_are_selected_by_custody_outside_the_committee() -> Result<()> {
    let first = Member::new(0x58, 0)?;
    let second = Member::new(0x59, 0)?;
    let outside = Member::new(0x5b, 0)?;
    let previous = [outside.descriptor(), first.descriptor()];
    let (first_ref, second_ref, outside_ref, previous_ref) = (&first, &second, &outside, &previous);
    let config = move |custody| async move {
        let fixture = build_fixture(
            &[first_ref, second_ref],
            previous_ref,
            2,
            custody,
            &[first_ref, outside_ref],
        )
        .await?;
        let committee = masterchain_committee(&fixture)?;
        let manager = manager_of(&fixture);
        let selected = manager.local_observers(fixture.state.config_params()?, &committee)?;
        let observers = selected.iter().map(|observer| observer.adnl().clone()).collect::<Vec<_>>();
        let runtime = selected
            .into_iter()
            .next()
            .map(|observer| {
                manager.simplex_session_runtime(
                    &fixture.state,
                    &ShardIdent::masterchain(),
                    0,
                    0,
                    0,
                    &committee,
                    SessionAdmission::Observer(observer),
                )
            })
            .transpose()?;
        teardown(manager).await?;
        Ok::<_, anyhow::Error>((observers, runtime))
    };
    // Custody of a previous validator outside the committee: an observer at
    // that descriptor's transport identity.
    let (observers, runtime) =
        config(Some(custody_of(&outside, &[(outside.store.clone(), 0)]))).await?;
    anyhow::ensure!(observers == vec![outside.transport.id().clone()]);
    let runtime = runtime.ok_or_else(|| error!("no observer admission"))?;
    anyhow::ensure!(runtime.local_role() == LocalRole::Observer);
    anyhow::ensure!(runtime.local_adnl() == outside.transport.id());
    // A committee member is never an observer, whatever it holds; holding only
    // a transport key selects nothing.
    let (observers, runtime) =
        config(Some(custody_of(&first, &[(first.store.clone(), 0)]))).await?;
    anyhow::ensure!(observers.is_empty() && runtime.is_none());
    let (observers, runtime) = config(None).await?;
    anyhow::ensure!(observers.is_empty() && runtime.is_none());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_signer_matches_the_exact_descriptor_key() -> Result<()> {
    let ours = Member::new(0x5c, 0)?;
    let theirs = Member::new(0x5d, 0)?;
    let fixture = build_fixture(
        &[&ours, &theirs],
        &[],
        1,
        Some(custody_of(
            &ours,
            &[
                (ours.store.clone(), 0),
                (Arc::new(ConsensusKeyStore::from_seed(&[0x5f; 32], 0)?), 0),
            ],
        )),
        &[&ours],
    )
    .await?;
    let manager = manager_of(&fixture);
    let shard = ShardIdent::masterchain();
    // A descriptor that records our key identity with another public key: the
    // key identity alone makes this node a member, but no held store matches.
    let mut forged = ours.descriptor();
    if let rtos_block::ValidatorKey::Pq(key) = &mut forged.key {
        key.public_key = theirs.store.consensus_key().public_key.clone();
    }
    // Custody also holds a second key of our identity: it never signs for a
    // set that records the first.
    let committee = vec![ours.descriptor(), theirs.descriptor()];
    let admitted = manager
        .admit_validator_group(&shard, &committee, &ours.validator_id, &simplex_options(1))
        .ok_or_else(|| error!("listed key not admitted"))?;
    anyhow::ensure!(Arc::ptr_eq(admitted.signer.as_ref().unwrap().store(), &ours.store));
    let committee = vec![forged, theirs.descriptor()];
    let selected = manager.local_validator_id(&committee).expect("member by key identity");
    anyhow::ensure!(manager
        .admit_validator_group(&shard, &committee, &selected, &simplex_options(1))
        .is_none());
    // A classical committee never gets a Simplex group.
    let classical = Ed25519KeyOption::<ZeroizingBytes>::generate()?;
    let mut manager = manager;
    manager.validator_list_status.add_list(UInt256::from([0x5e; 32]), vec![classical.clone()]);
    let committee =
        vec![ValidatorDescr::with_params(SigPubKey::from_bytes(classical.pub_key()?)?, 1, None)];
    let selected = manager.local_validator_id(&committee).expect("classical member");
    anyhow::ensure!(manager
        .admit_validator_group(&shard, &committee, &selected, &simplex_options(1))
        .is_none());
    teardown(manager).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_group_takes_only_the_signer_of_its_admitted_member() -> Result<()> {
    let ours = Member::new(0x60, 0)?;
    let theirs = Member::new(0x61, 0)?;
    let fixture = build_fixture(
        &[&ours, &theirs],
        &[],
        1,
        Some(custody_of(&ours, &[(ours.store.clone(), 0)])),
        &[&ours],
    )
    .await?;
    let set = ValidatorSet::with_cc_seqno(0, 0, 0, 0, masterchain_committee(&fixture)?)?;
    let committee = set.list().to_vec();
    let shard = ShardIdent::masterchain();
    let manager = manager_of(&fixture);
    let runtime = manager.simplex_session_runtime(
        &fixture.state,
        &shard,
        0,
        0,
        0,
        &committee,
        SessionAdmission::Validator(&ours.validator_id),
    )?;
    let (info, id) = derive_governing_session_info(&fixture.state, &shard, &committee, 0, 0, 0)?;
    let ConsensusOptions::Simplex(options) = simplex_options(1) else { unreachable!() };
    let options = SimplexSessionOptions {
        proto_version: runtime.carrier_version(),
        wire_profile: runtime.wire_profile(),
        slots_per_leader_window: runtime.slots_per_leader_window(),
        ..options
    };
    let group = || {
        ValidatorGroup::new(
            info.clone(),
            ours.transport.clone(),
            id.clone(),
            UInt256::from([1; 32]),
            set.clone(),
            0,
            ConsensusOptions::Simplex(options.clone()),
            fixture.engine.clone(),
            false,
            None,
        )
    };
    let signer = |custody: &PqCustodyShared, validator: &Member| {
        let descriptor = committee
            .iter()
            .find(|member| member.validator_id().unwrap() == validator.validator_id)
            .unwrap();
        custody.read(|custody| {
            simplex::SessionSigner::from_custody_match(
                custody,
                &validator.validator_id,
                descriptor,
                1,
            )
        })
    };
    let ours_custody = custody_of(&ours, &[(ours.store.clone(), 0)]);
    let ours_signer = signer(&ours_custody, &ours)?;
    // Without the runtime there is no admitted member to sign for.
    anyhow::ensure!(group().with_consensus_signer(ours_signer.clone()).is_err());
    let attached = group().with_authenticated_runtime(runtime.clone())?;
    anyhow::ensure!(attached.consensus_signer().is_none());
    let attached = attached.with_consensus_signer(ours_signer.clone())?;
    anyhow::ensure!(attached.consensus_signer().is_some());
    anyhow::ensure!(attached.with_consensus_signer(ours_signer).is_err(), "signer replaced");
    // Another member's signer is refused.
    let theirs_signer = signer(&custody_of(&theirs, &[(theirs.store.clone(), 0)]), &theirs)?;
    anyhow::ensure!(group()
        .with_authenticated_runtime(runtime)?
        .with_consensus_signer(theirs_signer)
        .is_err());
    teardown(manager).await
}

/// The production session factory, for every supported protocol: a validator
/// session needs its custody signer, an observer session refuses one, and an
/// observer exists only where the protocol puts observers in the private overlay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_factory_takes_a_signer_for_validators_only() -> Result<()> {
    use consensus_common::session_runtime::{
        AuthenticatedSessionRuntime, AuthorizedObserver, LocalAdmission, SessionNetworkPin,
    };
    for (protocol, seed) in [(0u8, 0x62u8), (1, 0x65), (2, 0x68)] {
        let ours = Member::new(seed, 0)?;
        let theirs = Member::new(seed + 1, 0)?;
        let outside = Member::new(seed + 2, 0)?;
        let custody = custody_of(&ours, &[(ours.store.clone(), 0)]);
        let fixture = build_fixture(
            &[&ours, &theirs],
            &[outside.descriptor()],
            protocol,
            Some(custody.clone()),
            &[&ours, &outside],
        )
        .await?;
        let committee = masterchain_committee(&fixture)?;
        let shard = ShardIdent::masterchain();
        let manager = manager_of(&fixture);
        let validator = manager.simplex_session_runtime(
            &fixture.state,
            &shard,
            0,
            0,
            0,
            &committee,
            SessionAdmission::Validator(&ours.validator_id),
        )?;
        let options = SimplexSessionOptions {
            protocol: validator.protocol(),
            proto_version: validator.carrier_version(),
            wire_profile: validator.wire_profile(),
            slots_per_leader_window: validator.slots_per_leader_window(),
            ..Default::default()
        };
        let root = tempfile::tempdir()?;
        let create = |runtime: Arc<AuthenticatedSessionRuntime>,
                      key: &PrivateKey,
                      signer: Option<simplex::SessionSigner>| {
            crate::validator::consensus::ConsensusFactory::create_simplex_authenticated_session(
                &options,
                runtime,
                key,
                root.path().to_string_lossy().to_string(),
                consensus_common::ConsensusCommonFactory::create_dummy_overlay_manager(),
                std::sync::Weak::<
                    crate::validator::validator_session_listener::ValidatorSessionListener,
                >::new(),
                None,
                None,
                None,
                signer,
            )
            .err()
            .map(|failure| failure.to_string())
        };
        let signer = custody.read(|custody| {
            simplex::SessionSigner::from_custody_match(
                custody,
                &ours.validator_id,
                &committee[0],
                1,
            )
            .or_else(|_| {
                simplex::SessionSigner::from_custody_match(
                    custody,
                    &ours.validator_id,
                    &committee[1],
                    1,
                )
            })
        })?;
        if protocol < 2 {
            // This build runs authenticated sessions only under protocol 2:
            // a protocol 0 or 1 validator session is refused with or without
            // its custody signer, before the signer is ever used.
            for held in [None, Some(signer.clone())] {
                let with_signer = held.is_some();
                let refused =
                    create(validator.clone(), &ours.transport, held).ok_or_else(|| {
                        error!("protocol {protocol}: a validator session was created")
                    })?;
                anyhow::ensure!(
                    refused.contains(&format!(
                        "Simplex protocol {protocol} is not supported by this build"
                    )),
                    "{protocol} signer={with_signer}: {refused}"
                );
            }
            anyhow::ensure!(
                ours.store.consensus_signatures_produced() == 0,
                "protocol {protocol}: the custody signer signed"
            );
        } else {
            let refused = create(validator.clone(), &ours.transport, None).ok_or_else(|| {
                error!("protocol {protocol}: a validator session without a signer")
            })?;
            anyhow::ensure!(
                refused.contains("requires its consensus signer"),
                "{protocol}: {refused}"
            );
        }
        let observers =
            AuthorizedObserver::select(fixture.state.config_params()?, &committee, |d| {
                d.validator_id().is_ok_and(|id| id == outside.validator_id)
            })?;
        anyhow::ensure!(observers.len() == 1, "protocol {protocol}: observer selection");
        let observer = AuthenticatedSessionRuntime::from_authenticated_admission(
            SessionNetworkPin {
                global_id: fixture.state.state()?.global_id(),
                zerostate: fixture.bootstrap.zerostate_id.clone(),
            },
            fixture.state.config_params()?,
            rtos_api::session_identity::SessionCoordinates {
                shard: &shard,
                catchain_seqno: 0,
                vertical_seqno: 0,
                last_key_block_seqno: 0,
                new_catchain_ids: false,
            },
            committee.clone(),
            LocalAdmission::Observer(observers[0].clone()),
        );
        if protocol < 2 {
            // Observers of protocols 0 and 1 are not private overlay members.
            anyhow::ensure!(observer.is_err(), "protocol {protocol}: an observer runtime");
            teardown(manager).await?;
            continue;
        }
        let observer = Arc::new(observer?);
        anyhow::ensure!(observer.local_role() == LocalRole::Observer);
        let refused = create(observer, &outside.transport, Some(signer))
            .ok_or_else(|| error!("an observer session took a signer"))?;
        anyhow::ensure!(refused.contains("takes no consensus signer"), "{refused}");
        teardown(manager).await?;
    }
    Ok(())
}

/// Where an isolated signing profile would sit for `runtime` under `root`: the
/// per-session profile inside the session namespace, or the successor schedule
/// beside every validator namespace. These are the paths the session factory
/// probes; a file there of any content counts as a configured profile.
fn plant_isolated_profile(
    root: &std::path::Path,
    runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    schedule: bool,
) -> Result<std::path::PathBuf> {
    let namespace = std::path::PathBuf::from(runtime.runtime_directory(&root.to_string_lossy())?);
    let path = if schedule {
        let parent = namespace.parent().ok_or_else(|| error!("namespace has no parent"))?;
        std::fs::create_dir_all(parent)?;
        parent.join("isolated-signing-schedule.json")
    } else {
        std::fs::create_dir_all(&namespace)?;
        namespace.join("isolated-signing.json")
    };
    std::fs::write(&path, b"{\"schema\":1}")?;
    Ok(path)
}

/// The production session factory never lets an isolated signing profile
/// choose a signer: beside a custody signer it is refused before the signer is
/// used, and a build without the isolated-consensus-signing capability refuses
/// the profile outright, for a validator and for an observer session. A
/// misplaced profile of another session or role changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_isolated_signing_profile_never_chooses_the_signer() -> Result<()> {
    use consensus_common::session_runtime::{
        AuthenticatedSessionRuntime, AuthorizedObserver, LocalAdmission, SessionNetworkPin,
    };
    let ours = Member::new(0xc0, 0)?;
    let theirs = Member::new(0xc1, 0)?;
    let outside = Member::new(0xc2, 0)?;
    let custody = custody_of(&ours, &[(ours.store.clone(), 0)]);
    let fixture = build_fixture(
        &[&ours, &theirs],
        &[outside.descriptor()],
        2,
        Some(custody.clone()),
        &[&ours, &outside],
    )
    .await?;
    let committee = masterchain_committee(&fixture)?;
    let shard = ShardIdent::masterchain();
    let manager = manager_of(&fixture);
    let validator = manager.simplex_session_runtime(
        &fixture.state,
        &shard,
        0,
        0,
        0,
        &committee,
        SessionAdmission::Validator(&ours.validator_id),
    )?;
    let observers = AuthorizedObserver::select(fixture.state.config_params()?, &committee, |d| {
        d.validator_id().is_ok_and(|id| id == outside.validator_id)
    })?;
    anyhow::ensure!(observers.len() == 1, "observer selection");
    let observer = Arc::new(AuthenticatedSessionRuntime::from_authenticated_admission(
        SessionNetworkPin {
            global_id: fixture.state.state()?.global_id(),
            zerostate: fixture.bootstrap.zerostate_id.clone(),
        },
        fixture.state.config_params()?,
        rtos_api::session_identity::SessionCoordinates {
            shard: &shard,
            catchain_seqno: 0,
            vertical_seqno: 0,
            last_key_block_seqno: 0,
            new_catchain_ids: false,
        },
        committee.clone(),
        LocalAdmission::Observer(observers[0].clone()),
    )?);
    anyhow::ensure!(observer.local_role() == LocalRole::Observer);
    let options = SimplexSessionOptions {
        protocol: validator.protocol(),
        proto_version: validator.carrier_version(),
        wire_profile: validator.wire_profile(),
        slots_per_leader_window: validator.slots_per_leader_window(),
        ..Default::default()
    };
    let signer = custody.read(|custody| {
        simplex::SessionSigner::from_custody_match(custody, &ours.validator_id, &committee[0], 1)
            .or_else(|_| {
                simplex::SessionSigner::from_custody_match(
                    custody,
                    &ours.validator_id,
                    &committee[1],
                    1,
                )
            })
    })?;
    // Each case gets a fresh database root, so a profile planted for one case
    // never leaks into another.
    let create = |root: &std::path::Path,
                  runtime: Arc<AuthenticatedSessionRuntime>,
                  key: &PrivateKey,
                  signer: Option<simplex::SessionSigner>| {
        crate::validator::consensus::ConsensusFactory::create_simplex_authenticated_session(
            &options,
            runtime,
            key,
            root.to_string_lossy().to_string(),
            consensus_common::ConsensusCommonFactory::create_dummy_overlay_manager(),
            std::sync::Weak::<crate::validator::validator_session_listener::ValidatorSessionListener>::new(),
            None,
            None,
            None,
            signer,
        )
        .err()
        .map(|failure| failure.to_string())
    };
    const BESIDE_CUSTODY: &str = "refusing to choose between them";
    const NEEDS_BUILD: &str = "requires an explicit isolated-consensus-signing build";

    // 1. A custody signer beside a profile of its own session, or beside the
    // successor schedule shared by every validator namespace: refused before
    // the signer is used.
    for schedule in [false, true] {
        let root = tempfile::tempdir()?;
        let planted = plant_isolated_profile(root.path(), &validator, schedule)?;
        let refused = create(root.path(), validator.clone(), &ours.transport, Some(signer.clone()))
            .ok_or_else(|| error!("schedule={schedule}: custody signed beside a profile"))?;
        anyhow::ensure!(refused.contains(BESIDE_CUSTODY), "schedule={schedule}: {refused}");
        anyhow::ensure!(planted.exists(), "the refusal touched the planted profile");
    }
    anyhow::ensure!(
        ours.store.consensus_signatures_produced() == 0,
        "the custody signer signed beside an isolated profile"
    );

    // 2. Only the profile paths of this exact session and role count: a
    // profile of the observer namespace, or a schedule in an unrelated root,
    // never reaches the validator's admission.
    {
        let root = tempfile::tempdir()?;
        let other = tempfile::tempdir()?;
        plant_isolated_profile(root.path(), &observer, false)?;
        plant_isolated_profile(other.path(), &validator, true)?;
        let outcome = create(root.path(), validator.clone(), &ours.transport, Some(signer.clone()));
        anyhow::ensure!(
            outcome
                .as_deref()
                .is_none_or(|e| !e.contains(BESIDE_CUSTODY) && !e.contains(NEEDS_BUILD)),
            "a profile of another role or root refused the validator: {outcome:?}"
        );
        // The schedule names validator successors only: an observer beside it
        // is admitted as the plain observer it is.
        let root = tempfile::tempdir()?;
        plant_isolated_profile(root.path(), &validator, true)?;
        let outcome = create(root.path(), observer.clone(), &outside.transport, None);
        anyhow::ensure!(
            outcome
                .as_deref()
                .is_none_or(|e| !e.contains(BESIDE_CUSTODY) && !e.contains(NEEDS_BUILD)),
            "the validator schedule reached an observer: {outcome:?}"
        );
    }

    // 3. Without the isolated capability the profile is refused outright: a
    // validator without a custody signer and an observer each get the build
    // refusal, never a signer-less session. With the capability the profile is
    // the isolated provisioning path, which its own fixtures exercise.
    #[cfg(not(feature = "isolated-consensus-signing"))]
    {
        let root = tempfile::tempdir()?;
        plant_isolated_profile(root.path(), &validator, true)?;
        let refused = create(root.path(), validator.clone(), &ours.transport, None)
            .ok_or_else(|| error!("a default build created a signer-less validator session"))?;
        anyhow::ensure!(refused.contains(NEEDS_BUILD), "validator: {refused}");

        let root = tempfile::tempdir()?;
        plant_isolated_profile(root.path(), &observer, false)?;
        let refused = create(root.path(), observer.clone(), &outside.transport, None)
            .ok_or_else(|| error!("a default build created an observer from a profile"))?;
        anyhow::ensure!(refused.contains(NEEDS_BUILD), "observer: {refused}");

        // Control: the same validator without any profile is refused only for
        // its missing custody signer.
        let root = tempfile::tempdir()?;
        let refused = create(root.path(), validator.clone(), &ours.transport, None)
            .ok_or_else(|| error!("a validator session without a signer"))?;
        anyhow::ensure!(
            refused.contains("requires its consensus signer") && !refused.contains(NEEDS_BUILD),
            "control: {refused}"
        );
    }
    teardown(manager).await
}

/// Every observer group of the manager, checked to be an observer of its key.
fn observer_groups_of(manager: &ValidatorManagerImpl) -> Result<Vec<(ObserverGroupId, LocalRole)>> {
    let mut groups = Vec::new();
    for ((session, adnl), group) in &manager.observer_groups {
        let runtime = group.authenticated_runtime().ok_or_else(|| error!("no runtime"))?;
        anyhow::ensure!(runtime.session_id() == session, "observer group under another session");
        anyhow::ensure!(runtime.local_adnl() == adnl, "observer group under another identity");
        anyhow::ensure!(group.consensus_signer().is_none(), "an observer group has a signer");
        groups.push(((session.clone(), adnl.clone()), runtime.local_role()));
    }
    Ok(groups)
}

/// The reference manager keys observer groups by session and local identity,
/// independently of validator membership: a node that validates one session
/// observes the other sessions it is no committee member of, under the
/// custody-selected observer identity, with no signer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observer_groups_are_owned_per_session_beside_validator_groups() -> Result<()> {
    let first = Member::new(0x70, 0)?;
    let second = Member::new(0x71, 0)?;
    let third = Member::new(0x72, 0)?;
    let fixture = build_fixture(
        &[&first, &second, &third],
        &[],
        2,
        Some(custody_of(&third, &[(third.store.clone(), 0)])),
        &[&third],
    )
    .await?;
    let mut manager = manager_of(&fixture);
    update(&mut manager, &fixture.state).await;
    let observers = observer_groups_of(&manager)?;
    anyhow::ensure!(!observers.is_empty(), "no observer group");
    for ((session, adnl), role) in &observers {
        anyhow::ensure!(*role == LocalRole::Observer);
        anyhow::ensure!(adnl == third.transport.id());
        anyhow::ensure!(
            !manager.current_sessions.contains_key(session),
            "a session is both validated and observed under one transport"
        );
    }
    // The masterchain committee is the two main validators: the third observes it.
    let masterchain = observers.iter().find(|((session, _), _)| {
        manager
            .observer_groups
            .get(&(session.clone(), third.transport.id().clone()))
            .is_some_and(|group| group.shard().is_masterchain())
    });
    anyhow::ensure!(masterchain.is_some(), "the masterchain session is not observed");
    for group in manager.current_sessions.values() {
        let runtime = group.authenticated_runtime().ok_or_else(|| error!("no runtime"))?;
        anyhow::ensure!(matches!(runtime.local_role(), LocalRole::Validator(_)));
        anyhow::ensure!(group.consensus_signer().is_some(), "a validator group lacks its signer");
    }
    anyhow::ensure!(manager.observer_transport_conflicts.is_empty());
    // An unchanged pass keeps the same groups.
    let before: Vec<_> = manager.observer_groups.values().cloned().collect();
    update(&mut manager, &fixture.state).await;
    for group in before {
        anyhow::ensure!(
            manager.observer_groups.values().any(|kept| Arc::ptr_eq(kept, &group)),
            "an unchanged observer group was recreated"
        );
    }
    teardown(manager).await
}

/// A descriptor listed in several total sets is one observer identity. Two
/// identities of one session are distinct observer ids; the transport joins
/// a session's overlays under one local identity, so the second is reported
/// and not created.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observer_identities_are_deduplicated_and_one_session_joins_once() -> Result<()> {
    let first = Member::new(0x74, 0)?;
    let second = Member::new(0x75, 0)?;
    let outside = Member::new(0x76, 0)?;
    let other = Member::new(0x77, 0)?;
    // The same outside descriptor in the previous and next sets.
    let fixture = build_fixture_with_next(
        &[&first, &second],
        &[outside.descriptor()],
        &[outside.descriptor()],
        2,
        Some(custody_of(&outside, &[(outside.store.clone(), 0)])),
        &[&outside],
    )
    .await?;
    let committee = masterchain_committee(&fixture)?;
    let manager = manager_of(&fixture);
    let selected = manager.local_observers(fixture.state.config_params()?, &committee)?;
    anyhow::ensure!(selected.len() == 1, "one descriptor in two sets is one identity");
    teardown(manager).await?;

    // Two outside identities, both custodied: two observer ids per session.
    let mut custody = PqConsensusCustody::default();
    custody.install(outside.validator_id.clone(), outside.store.clone(), 0, 0)?;
    custody.install(other.validator_id.clone(), other.store.clone(), 0, 0)?;
    let custody = Arc::new(PqCustodyShared::new(outside.validator_id.clone(), custody));
    let fixture = build_fixture_with_next(
        &[&first, &second],
        &[outside.descriptor()],
        &[other.descriptor()],
        2,
        Some(custody),
        &[&outside, &other],
    )
    .await?;
    let committee = masterchain_committee(&fixture)?;
    let mut manager = manager_of(&fixture);
    let selected = manager.local_observers(fixture.state.config_params()?, &committee)?;
    anyhow::ensure!(selected.len() == 2, "two distinct observer identities");
    update(&mut manager, &fixture.state).await;
    let observers = observer_groups_of(&manager)?;
    let sessions: HashSet<_> = observers.iter().map(|((session, _), _)| session.clone()).collect();
    anyhow::ensure!(!sessions.is_empty());
    anyhow::ensure!(observers.len() == sessions.len(), "one transport identity per session");
    let first_id = selected[0].adnl().clone();
    for ((session, adnl), _) in &observers {
        anyhow::ensure!(adnl == &first_id, "the first selected identity joins the session");
        anyhow::ensure!(manager
            .observer_transport_conflicts
            .contains(&(session.clone(), selected[1].adnl().clone())));
    }
    teardown(manager).await
}

/// An observer group whose identity custody no longer holds is retired
/// through the ordinary update: its own observer namespace gets a cleanup
/// record and the session is never fenced; retiring one observer group
/// leaves another one intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_observer_groups_record_their_own_namespace_without_a_fence() -> Result<()> {
    use consensus_common::validator_cleanup::{parse_canonical_namespace_name, NamespaceLayout};
    let first = Member::new(0x78, 0)?;
    let second = Member::new(0x79, 0)?;
    let outside = Member::new(0x7a, 1000)?;
    let fixture = build_fixture(
        &[&first, &second],
        &[outside.descriptor()],
        2,
        Some(custody_of(&outside, &[(outside.store.clone(), 1000)])),
        &[&outside],
    )
    .await?;
    let mut manager = manager_of(&fixture);
    update(&mut manager, &fixture.state).await;
    let ids: Vec<_> = manager.observer_groups.keys().cloned().collect();
    anyhow::ensure!(ids.len() >= 2, "expected masterchain and shard observer groups: {ids:?}");
    let groups: Vec<_> = manager.observer_groups.values().cloned().collect();
    // Retire one: its own namespace record, no fence, the others stay.
    let fence = manager.destroyed_sessions.clone();
    manager.retire_observer_group(&ids[0]);
    anyhow::ensure!(manager.pending_cleanup_records.len() == 1);
    let record = manager.pending_cleanup_records[0].clone();
    anyhow::ensure!(record.session_id == ids[0].0);
    anyhow::ensure!(
        parse_canonical_namespace_name(&record.namespace, &ids[0].0).map(|parsed| parsed.layout)
            == Some(NamespaceLayout::V2Observer(UInt256::from(*ids[0].1.data())))
    );
    anyhow::ensure!(manager.destroyed_sessions == fence, "an observer retirement fenced");
    anyhow::ensure!(manager.observer_groups.len() == ids.len() - 1);
    manager.drain_retiring().await?;
    // Custody expiry retires every remaining observer group at the next update.
    fixture.engine.clock_default.store(2000, Ordering::SeqCst);
    update(&mut manager, &fixture.state).await;
    anyhow::ensure!(manager.observer_groups.is_empty(), "an expired identity still observes");
    anyhow::ensure!(manager.destroyed_sessions == fence, "an observer retirement fenced");
    for group in groups {
        anyhow::ensure!(group.teardown_drained(), "a retired observer group was not drained");
    }
    teardown(manager).await
}

/// Every group the manager holds: current, future and observer.
fn every_group(manager: &ValidatorManagerImpl) -> Vec<Arc<ValidatorGroup>> {
    manager
        .current_sessions
        .values()
        .chain(manager.future_sessions.values())
        .chain(manager.observer_groups.values())
        .cloned()
        .collect()
}

/// No unadmitted governing configuration gives this node a current, future
/// or observer group, whichever role custody selects it for. The unchanged
/// configuration is the control: it gets all three kinds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unadmitted_governing_configs_get_no_current_future_or_observer_group() -> Result<()> {
    use crate::validator::admission_cases::{cases, Scope};
    let cases = cases();
    let control: fn(&mut rtos_block::ConfigParams) -> Result<()> = |_| Ok(());
    let table = std::iter::once(("control", None, control))
        .chain(cases.iter().map(|case| (case.name, Some(case.scope), case.mutate)));
    let mut seed = 0xa0u8;
    for (name, scope, mutate) in table {
        // Every case has keys of its own; the control retires its keys.
        let first = Member::new(seed, 0)?;
        let second = Member::new(seed.wrapping_add(1), 0)?;
        let outside = Member::new(seed.wrapping_add(2), 0)?;
        seed = seed.wrapping_add(3);
        // The validator role runs protocol 1, whose groups this adapter can
        // build without signed history; observer groups need protocol 2.
        for (role, held, protocol) in [("validator", &first, 1), ("observer", &outside, 2)] {
            let fixture = build_fixture_with_config(
                &[&first, &second],
                &[outside.descriptor()],
                &[],
                protocol,
                Some(custody_of(held, &[(held.store.clone(), 0)])),
                &[held],
                mutate,
            )
            .await?;
            let mut manager = manager_of(&fixture);
            update(&mut manager, &fixture.state).await;
            let groups = every_group(&manager);
            let masterchain = groups.iter().filter(|group| group.shard().is_masterchain()).count();
            match scope {
                None if role == "validator" => {
                    anyhow::ensure!(
                        manager.current_sessions.values().any(|g| g.shard().is_masterchain()),
                        "control: no current masterchain group"
                    );
                    anyhow::ensure!(
                        !manager.future_sessions.is_empty(),
                        "control: no future group"
                    );
                    for group in &groups {
                        anyhow::ensure!(group.consensus_signer().is_some(), "control: no signer");
                    }
                }
                None => anyhow::ensure!(
                    manager.observer_groups.values().any(|g| g.shard().is_masterchain()),
                    "control: no masterchain observer group"
                ),
                Some(Scope::MasterchainOnly) => {
                    anyhow::ensure!(masterchain == 0, "{name} {role}: a masterchain group exists");
                    if role == "validator" {
                        anyhow::ensure!(
                            !manager.current_sessions.is_empty(),
                            "{name} {role}: the admitted shard selection got no group"
                        );
                    }
                }
                Some(Scope::Everywhere | Scope::ManagerOnly) => {
                    // No side effect either: no signature and no retirement
                    // or fence record.
                    anyhow::ensure!(
                        held.store.consensus_signatures_produced() == 0,
                        "{name} {role}: the custody signer signed"
                    );
                    anyhow::ensure!(
                        manager.pending_cleanup_records.is_empty()
                            && manager.destroyed_sessions.is_empty(),
                        "{name} {role}: a cleanup or fence record exists"
                    );
                    anyhow::ensure!(
                        groups.is_empty(),
                        "{name} {role}: {} current, {} future, {} observer groups",
                        manager.current_sessions.len(),
                        manager.future_sessions.len(),
                        manager.observer_groups.len()
                    );
                    anyhow::ensure!(
                        manager.block_sync_observers.is_empty(),
                        "{name} {role}: a block-sync observer exists"
                    );
                }
            }
            teardown(manager).await?;
        }
    }
    Ok(())
}

/// A node configuration directory as the engine reads it at startup: a private
/// key directory, published seed files and `config.json` with its
/// `pq_consensus` binding.
struct ConfigDir(tempfile::TempDir);

impl ConfigDir {
    fn new() -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        Ok(Self(dir))
    }
    /// Publish `seed` as an ML-DSA-44 consensus key file in the reference format.
    fn publish(&self, name: &str, seed: u8) -> Result<std::path::PathBuf> {
        let path = self.0.path().join(name);
        rtos_pq_consensus::write_consensus_key_seed(
            &path,
            rtos_block::MLDSA44_ALGORITHM_ID,
            &[seed; 32],
        )?;
        Ok(path)
    }
    fn bind(&self, validator_id: &UInt256, key_file: &std::path::Path) -> Result<()> {
        let config = serde_json::json!({ "pq_consensus": {
            "@type": "engine.validator.pqConsensus",
            "validator_id": base64_encode(validator_id.as_slice()),
            "consensus_key_file": key_file,
        }});
        std::fs::write(
            self.0.path().join(crate::pq_consensus_config::NODE_CONFIG_FILE_NAME),
            serde_json::to_vec(&config)?,
        )?;
        Ok(())
    }
    /// The engine's startup load of this directory.
    fn load(&self) -> Result<Option<crate::pq_consensus_config::LoadedPqConsensus>> {
        crate::pq_consensus_config::load_pq_consensus_from_dir(
            self.0.path(),
            crate::pq_consensus_config::pq_custody_now(),
        )
    }
    fn refusal(&self) -> Result<String> {
        match self.load() {
            Ok(_) => fail!("the startup load accepted the configuration"),
            Err(error) => Ok(error.to_string()),
        }
    }
}

/// One manager pass over a committee of `ours` and `theirs` with the custody
/// the engine loaded from `dir`. Returns every group's signer.
async fn groups_with_loaded_custody(
    ours: &Member,
    theirs: &Member,
    custody: Arc<PqCustodyShared>,
) -> Result<Vec<Option<simplex::SessionSigner>>> {
    let fixture = build_fixture(&[ours, theirs], &[], 1, Some(custody), &[ours, theirs]).await?;
    let mut manager = manager_of(&fixture);
    update(&mut manager, &fixture.state).await;
    let signers = manager
        .current_sessions
        .values()
        .chain(manager.future_sessions.values())
        .map(|group| group.consensus_signer().cloned())
        .collect();
    teardown(manager).await?;
    Ok(signers)
}

/// From the node configuration file to the group signer: the engine's startup
/// load opens the configured seed file under its permission checks, binds the
/// key it derives to the configured validator identity, and the validator
/// manager signs only where the committee records exactly that identity with
/// exactly that key. Any other identity, a file holding another key, or a seed
/// file or directory that fails its permission, path or owner check fails
/// closed: no signer, or no startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn configured_custody_file_binds_its_key_to_the_runtime_identity_and_fails_closed(
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let ours = Member::new(0x90, 0)?;
    let theirs = Member::new(0x91, 0)?;

    // Bound: the configured file's key and identity sign our groups.
    let dir = ConfigDir::new()?;
    let key_file = dir.publish("consensus.key", 0x90)?;
    dir.bind(&ours.validator_id, &key_file)?;
    let loaded = dir.load()?.ok_or_else(|| error!("no custody loaded"))?;
    anyhow::ensure!(loaded.config.validator_id == ours.validator_id);
    let file_key_id = *loaded
        .key_ids_by_file
        .get(&key_file)
        .ok_or_else(|| error!("the configured file has no derived key"))?;
    anyhow::ensure!(file_key_id == *ours.store.consensus_key().key_id.as_array());
    let held = loaded
        .custody
        .read(|custody| custody.held_keys(&ours.validator_id))
        .remove(&file_key_id)
        .ok_or_else(|| error!("the file's key is not held for the configured identity"))?;
    let signers = groups_with_loaded_custody(&ours, &theirs, loaded.custody.clone()).await?;
    anyhow::ensure!(signers.len() >= 2, "expected current and future groups");
    for signer in &signers {
        let signer = signer.as_ref().ok_or_else(|| error!("a member group has no signer"))?;
        anyhow::ensure!(signer.validator() == &ours.validator_id);
        anyhow::ensure!(
            Arc::ptr_eq(signer.store(), &held.store),
            "the signer is not the store loaded from the configured file"
        );
        anyhow::ensure!(signer.descriptor().pq_key() == Some(ours.store.consensus_key()));
    }
    drop((signers, held, loaded));

    // Identity mismatch: the same file bound to an identity outside the
    // committee, or to another member whose descriptor records another key.
    for (what, validator) in [
        ("outside identity", UInt256::from([0x92; 32])),
        ("other member", theirs.validator_id.clone()),
    ] {
        let dir = ConfigDir::new()?;
        let key_file = dir.publish("consensus.key", 0x90)?;
        dir.bind(&validator, &key_file)?;
        let loaded = dir.load()?.ok_or_else(|| error!("{what}: no custody loaded"))?;
        let signers = groups_with_loaded_custody(&ours, &theirs, loaded.custody.clone()).await?;
        anyhow::ensure!(signers.iter().all(Option::is_none), "{what}: a group got a signer");
        anyhow::ensure!(signers.is_empty(), "{what}: a group was created");
    }

    // Path mismatch: our identity bound to a file that holds another key (the
    // other member's), so the key the set records for us is not held.
    {
        let dir = ConfigDir::new()?;
        let key_file = dir.publish("consensus.key", 0x91)?;
        dir.bind(&ours.validator_id, &key_file)?;
        let loaded = dir.load()?.ok_or_else(|| error!("no custody loaded"))?;
        let signers = groups_with_loaded_custody(&ours, &theirs, loaded.custody.clone()).await?;
        anyhow::ensure!(signers.is_empty(), "a file holding another key made this node a member");
    }

    // Permission, path and owner refusals stop startup before any custody.
    let refusals: [(&str, &str); 6] = [
        ("group-readable seed", "group or world permission bits"),
        ("world-readable seed", "group or world permission bits"),
        ("group-writable directory", "writable by group or others"),
        ("symlinked seed", "without following a symlink"),
        ("missing seed", "without following a symlink"),
        ("seed of another owner", "owned by another user"),
    ];
    for (what, reason) in refusals {
        let dir = ConfigDir::new()?;
        let key_file = dir.publish("consensus.key", 0x90)?;
        let configured = match what {
            "group-readable seed" => {
                std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o640))?;
                key_file
            }
            "world-readable seed" => {
                std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o604))?;
                key_file
            }
            "group-writable directory" => {
                std::fs::set_permissions(dir.0.path(), std::fs::Permissions::from_mode(0o770))?;
                key_file
            }
            "symlinked seed" => {
                let link = dir.0.path().join("link.key");
                std::os::unix::fs::symlink(&key_file, &link)?;
                link
            }
            "missing seed" => dir.0.path().join("absent.key"),
            _ => {
                // A system file owned by another user, in a directory only its
                // owner can write: refused at the owner check, before any byte
                // is read as a seed.
                use std::os::unix::fs::MetadataExt;
                let path = std::path::PathBuf::from("/etc/passwd");
                // SAFETY: geteuid has no inputs or memory effects.
                anyhow::ensure!(std::fs::metadata(&path)?.uid() != unsafe { libc::geteuid() });
                path
            }
        };
        dir.bind(&ours.validator_id, &configured)?;
        let refused = dir.refusal().map_err(|e| error!("{what}: {e}"))?;
        anyhow::ensure!(refused.contains(reason), "{what}: {refused}");
        anyhow::ensure!(
            refused.contains(&configured.display().to_string()),
            "{what}: the refusal names the configured path: {refused}"
        );
    }
    Ok(())
}

/// A governing state of the fixture's engine at masterchain `seqno` and
/// catchain counter `cc`, after `configure` set its committee, previous total
/// set and Simplex `protocol`: the next state the manager sees.
fn governing_state(
    fixture: &mut Fixture,
    members: &[&Member],
    previous: &[ValidatorDescr],
    protocol: u8,
    seqno: u32,
    cc: u32,
) -> Result<Arc<ShardStateStuff>> {
    configure(&mut fixture.bootstrap, members, previous, &[], protocol)?;
    let built = fixture.engine.build_masterchain_state(&fixture.bootstrap, seqno)?;
    let mut raw = built.state()?.clone();
    let mut extra = raw.read_custom()?.ok_or_else(|| error!("no masterchain extra"))?;
    extra.validator_info.catchain_seqno = cc;
    // Every switch also starts a new workchain catchain, as a real chain does
    // when the governing configuration of a shard changes.
    let workchain = ShardIdent::with_tagged_prefix(0, SHARD_FULL)?;
    let mut descr =
        extra.shards().get_shard(&workchain)?.ok_or_else(|| error!("no workchain shard"))?.descr;
    descr.next_catchain_seqno = cc;
    extra.add_workchain(0, &descr)?;
    raw.write_custom(Some(&extra))?;
    let cell = raw.serialize()?;
    let id = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        seqno,
        cell.repr_hash().clone(),
        UInt256::calc_file_hash(&rtos_block::write_boc(&cell)?),
    );
    let state = ShardStateStuff::from_state(
        id,
        raw,
        #[cfg(feature = "telemetry")]
        &fixture.engine.telemetry,
        &fixture.engine.allocated,
    )?;
    // The block that made this state was generated by catchain `cc`, as the
    // manager checks against the state's validator info.
    let mut info = BlockInfo::new();
    info.set_shard(ShardIdent::masterchain());
    info.set_seq_no(seqno)?;
    info.set_gen_catchain_seqno(cc);
    let mut block = Block::default();
    block.write_info(&info)?;
    fixture.engine.blocks.write().map_err(|_| error!("block map poisoned"))?.insert(
        state.block_id().clone(),
        BlockStuff::fake_with_block(state.block_id().clone(), block),
    );
    fixture.engine.install_masterchain_state(state.clone(), None)?;
    Ok(state)
}

/// One step of a protocol and membership switch: the groups that hold
/// authority at this step (current, observer, and future groups created at
/// this step) and their sessions.
struct SwitchStep {
    sessions: HashSet<UInt256>,
    groups: Vec<Arc<ValidatorGroup>>,
    futures: HashSet<UInt256>,
}

/// Check every group the manager holds after a pass over a state whose
/// Simplex protocol is `protocol`. A current, observer, or newly created
/// future group was built on that protocol, under the session its runtime
/// was admitted for, with the block-sync overlay exactly under protocol 1; a
/// group with a signer is a committee member signing as our custody
/// identity, and an observer group exists only under protocol 2 and signs
/// nothing. A future group pre-built at an earlier step under the configuration
/// of that step (`earlier_futures`) is not promoted: its session is not a
/// current one and it never started; the manager retires it once the shard's
/// current catchain reaches it.
async fn switch_step(
    manager: &ValidatorManagerImpl,
    protocol: u8,
    ours: &Member,
    member: bool,
    earlier_futures: &HashSet<UInt256>,
) -> Result<SwitchStep> {
    let mut sessions = HashSet::new();
    let mut futures = HashSet::new();
    let mut groups = Vec::new();
    for (id, group) in &manager.future_sessions {
        if earlier_futures.contains(id) {
            anyhow::ensure!(
                !manager.current_sessions.contains_key(id),
                "protocol {protocol}: an earlier future session became current"
            );
            let status = group.get_status().await;
            anyhow::ensure!(
                status <= ValidatorGroupStatus::EngineCreated,
                "protocol {protocol}: an earlier future session is {status}"
            );
        } else {
            futures.insert(id.clone());
            groups.push(group.clone());
        }
    }
    groups.extend(manager.current_sessions.values().cloned());
    groups.extend(manager.observer_groups.values().cloned());
    for group in &groups {
        let runtime = group.authenticated_runtime().ok_or_else(|| error!("no runtime"))?;
        let options = group.simplex_options().ok_or_else(|| error!("not a Simplex group"))?;
        anyhow::ensure!(
            options.protocol.version() == u32::from(protocol),
            "protocol {protocol}: a group of {} session {:x} runs protocol {}",
            group.shard(),
            runtime.session_id(),
            options.protocol.version()
        );
        anyhow::ensure!(
            group.block_sync_attached() == (protocol == 1),
            "protocol {protocol}: block-sync overlay attached={}",
            group.block_sync_attached()
        );
        anyhow::ensure!(sessions.insert(runtime.session_id().clone()), "two groups of one session");
        // Only protocol 2 groups run; protocol 0 and 1 groups are refused.
        anyhow::ensure!(
            group.unsupported_protocol().is_some() == (protocol < 2),
            "protocol {protocol}: refusal={:?}",
            group.unsupported_protocol()
        );
        match (runtime.local_role(), group.consensus_signer()) {
            (LocalRole::Validator(index), Some(signer)) => {
                anyhow::ensure!(member, "protocol {protocol}: a retired member keeps a signer");
                anyhow::ensure!(
                    runtime.committee()[index as usize].validator_id()? == ours.validator_id
                );
                anyhow::ensure!(Arc::ptr_eq(signer.store(), &ours.store));
            }
            (LocalRole::Observer, None) => {
                anyhow::ensure!(protocol == 2, "protocol {protocol}: a private-overlay observer");
                anyhow::ensure!(!member, "a committee member observes its own session");
            }
            (role, signer) => {
                fail!("protocol {protocol}: role {role:?} with signer={}", signer.is_some())
            }
        }
    }
    anyhow::ensure!(
        manager.observer_groups.is_empty() || protocol == 2,
        "protocol {protocol}: observer groups"
    );
    Ok(SwitchStep { sessions, groups, futures })
}

/// Protocol switches 0 -> 1 -> 2 -> 1 -> 0 -> 2 -> 0, every transition
/// between the three protocols, combined with member rotation (our member
/// leaves the committee, stays in the previous total set, and returns) on one
/// manager. ConfigParam 30 is part of the session identity, so every switch
/// yields new sessions: no group, generation or signer of one step survives
/// into the next, every group of the previous step is retired and drained, a
/// retired committee member keeps no signer, and only protocol 2 makes it a
/// private-overlay observer. A protocol 2 step finds our member outside the
/// committee: this adapter has no signed history, which a protocol 2
/// validator group requires.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protocol_switches_with_member_rotation_reuse_no_generation_or_signer() -> Result<()> {
    let ours = Member::new(0xa0, 0)?;
    let second = Member::new(0xa1, 0)?;
    let third = Member::new(0xa2, 0)?;
    let mut fixture = build_fixture(
        &[&ours, &second],
        &[],
        0,
        Some(custody_of(&ours, &[(ours.store.clone(), 0)])),
        &[&ours],
    )
    .await?;
    let mut manager = manager_of(&fixture);
    let with_ours = [&ours, &second];
    let without_ours = [&second, &third];
    let previous_with_ours = [ours.descriptor(), second.descriptor()];
    // (protocol, committee, previous total set, our member is in the committee)
    let steps: [(u8, &[&Member], &[ValidatorDescr], bool); 7] = [
        (0, &with_ours, &[], true),
        (1, &with_ours, &[], true),
        (2, &without_ours, &previous_with_ours, false),
        (1, &without_ours, &previous_with_ours, false),
        (0, &with_ours, &previous_with_ours, true),
        (2, &without_ours, &previous_with_ours, false),
        (0, &with_ours, &previous_with_ours, true),
    ];
    let mut seen: HashSet<UInt256> = HashSet::new();
    let mut earlier_futures: HashSet<UInt256> = HashSet::new();
    let mut previous: Option<SwitchStep> = None;
    for (n, (protocol, committee, total_previous, member)) in steps.into_iter().enumerate() {
        let seqno = n as u32 + 1;
        let state =
            governing_state(&mut fixture, committee, total_previous, protocol, seqno, seqno)?;
        let updated =
            tokio::time::timeout(Duration::from_secs(20), manager.update_shards(state.clone()))
                .await
                .map_err(|e| error!("step {n}: update deadline: {e}"))?;
        if let Err(error) = updated {
            // Every protocol 2 group prepares retired history, which needs
            // signed historical states this adapter does not have; any other
            // update failure fails the test.
            anyhow::ensure!(
                protocol == 2 && error.to_string() == "History runtime protocol/wire mismatch",
                "step {n}: update_shards: {error}"
            );
        }
        manager.drain_retiring().await?;
        let step = switch_step(&manager, protocol, &ours, member, &earlier_futures)
            .await
            .map_err(|e| error!("step {n}: {e}"))?;
        earlier_futures.extend(step.futures.iter().cloned());
        if member {
            anyhow::ensure!(
                step.groups.iter().any(|g| g.consensus_signer().is_some()),
                "step {n}: our committee member has no signing group"
            );
        } else if protocol == 2 {
            anyhow::ensure!(!manager.observer_groups.is_empty(), "step {n}: no observer group");
        }
        for session in &step.sessions {
            anyhow::ensure!(seen.insert(session.clone()), "step {n}: a session of an earlier step");
        }
        if let Some(earlier) = previous.take() {
            // Every group that held authority at the previous step, except a
            // future group not yet reached, is retired and drained.
            for group in earlier.groups {
                if group
                    .authenticated_runtime()
                    .is_some_and(|runtime| earlier.futures.contains(runtime.session_id()))
                {
                    continue;
                }
                anyhow::ensure!(
                    !step.groups.iter().any(|kept| Arc::ptr_eq(kept, &group)),
                    "step {n}: a group of the previous step survived the switch"
                );
                anyhow::ensure!(
                    group.teardown_drained(),
                    "step {n}: a replaced group is not drained"
                );
            }
        }
        previous = Some(step);
    }
    teardown(manager).await
}

/// An operator signing fence refuses a session before its group exists: no
/// group, no fenced session, and so no database or retained history that a
/// retry could pile up. Lifting the fence admits the group at the next update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fenced_session_gets_no_group_until_the_fence_is_lifted() -> Result<()> {
    let ours = Member::new(0xb0, 0)?;
    let theirs = Member::new(0xb1, 0)?;
    let custody = custody_of(&ours, &[(ours.store.clone(), 0)]);
    let root = tempfile::tempdir()?;
    let anchors = simplex::prepare_signing_anchor_dir(root.path())?;
    custody.set_signing_anchor_dir(anchors.clone());
    let fixture = build_fixture(&[&ours, &theirs], &[], 1, Some(custody), &[&ours]).await?;
    let fence = anchors.join(simplex::SIGNING_FENCE_FILE);
    let validator = ours.validator_id.to_hex_string();
    let shard_entry = |workchain: i32| {
        serde_json::json!({
            "workchain": workchain, "shard": "8000000000000000", "catchain_seqno": 1_000_000
        })
    };
    let fences = [
        serde_json::json!({ "schema": 1, "validator": validator, "stop": true, "shards": [] }),
        serde_json::json!({
            "schema": 1, "validator": validator, "stop": false,
            "shards": [shard_entry(-1), shard_entry(0)],
        }),
    ];
    let mut manager = manager_of(&fixture);
    for value in fences {
        std::fs::write(&fence, value.to_string())?;
        update(&mut manager, &fixture.state).await;
        anyhow::ensure!(
            manager.current_sessions.is_empty() && manager.future_sessions.is_empty(),
            "a fenced session got a group under {value}"
        );
        anyhow::ensure!(manager.destroyed_sessions.is_empty(), "the refusal fenced the session");
        let names: Vec<_> = std::fs::read_dir(&anchors)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<_>>()?;
        anyhow::ensure!(names.len() == 1, "a fenced session took an anchor: {names:?}");
    }
    std::fs::remove_file(&fence)?;
    update(&mut manager, &fixture.state).await;
    anyhow::ensure!(
        manager.current_sessions.values().any(|group| group.consensus_signer().is_some()),
        "the group was not created once the fence was lifted"
    );
    teardown(manager).await
}
