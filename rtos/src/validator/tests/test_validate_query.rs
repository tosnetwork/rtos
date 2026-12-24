/*
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::*;
use crate::validator::validator_utils::block_creation_reward;
use rtos_block::{
    BlockCreateFees, BuilderData, ConfigParam0, ConfigParam14, ConfigParam15, FutureSplitMerge,
    IBitstring, MsgAddressInt, ShardDescr, StateInit,
};

#[test]
fn block_creation_reward_matches_native_workchain_rule() {
    let mut config = ConfigParams::default();
    assert_eq!(block_creation_reward(&config, &ShardIdent::MASTERCHAIN).unwrap(), Coins::zero());

    config
        .set_config(ConfigParamEnum::ConfigParam14(ConfigParam14 {
            block_create_fees: BlockCreateFees {
                masterchain_block_fee: 19.into(),
                basechain_block_fee: 11.into(),
            },
        }))
        .unwrap();
    let base_left = ShardIdent::with_tagged_prefix(0, 0x4000_0000_0000_0000).unwrap();
    let other_full = ShardIdent::with_workchain_id(1).unwrap();
    let other_left = ShardIdent::with_tagged_prefix(1, 0x4000_0000_0000_0000).unwrap();
    for (shard, amount) in [
        (ShardIdent::MASTERCHAIN, 19),
        (ShardIdent::BASE_WORKCHAIN, 11),
        (base_left, 5),
        (other_full, 0),
        (other_left, 0),
    ] {
        assert_eq!(block_creation_reward(&config, &shard).unwrap(), Coins::from(amount));
    }
}

#[test]
fn account_deferral_matches_native_queue_context() {
    // TOS ae2f4f74, OutMsgQueueLimits.SoftLimitOpensDeferral.
    let empty = AccountDeferral::new(false, false, false, false);
    assert!(empty.refusal(true, false).unwrap().contains("first message"));
    assert!(empty.refusal(false, true).unwrap().contains("special accounts"));
    assert_eq!(empty.refusal(false, false), None);
    for permissive in [
        AccountDeferral::new(false, false, false, true),
        AccountDeferral::new(true, true, false, false),
        AccountDeferral::new(false, true, true, false),
    ] {
        assert_eq!(permissive.refusal(true, true), None);
    }

    assert!(AccountDeferral::new(true, false, false, false).defer_all);
    assert!(!AccountDeferral::new(true, true, false, false).defer_all);
    assert!(AccountDeferral::new(true, true, true, false).defer_all);
}

#[test]
fn dispatch_progress_uses_the_post_cleanup_queue_size() {
    // TOS ae2f4f74, SecurityBoundaries.DispatchCleanupAndRegrowth.
    let (old, post_cleanup, final_size, limit) = (2000, 800, 2100, 1000);
    assert!(ValidateQuery::dispatch_progress_required(old, post_cleanup, limit));
    assert!(!ValidateQuery::dispatch_progress_required(old, final_size, limit));
    assert!(ValidateQuery::dispatch_progress_required(old, limit, limit));
    assert!(!ValidateQuery::dispatch_progress_required(old, limit + 1, limit));
    assert!(ValidateQuery::dispatch_progress_required(limit, 2000, limit));
}

#[test]
fn only_validated_dequeue_descriptors_count_as_dispatch_cleanup() {
    let ordinary = OutMsg::Dequeue(Default::default());
    let short = OutMsg::DequeueShort(Default::default());
    let immediate = OutMsg::DequeueImmediate(Default::default());
    let requeued = OutMsg::TransitRequeued(Default::default());
    assert!(ValidateQuery::is_pre_dispatch_cleanup(true, &ordinary));
    assert!(ValidateQuery::is_pre_dispatch_cleanup(true, &short));
    assert!(!ValidateQuery::is_pre_dispatch_cleanup(true, &immediate));
    assert!(!ValidateQuery::is_pre_dispatch_cleanup(true, &requeued));
    assert!(!ValidateQuery::is_pre_dispatch_cleanup(false, &ordinary));
}

#[test]
fn special_message_shape_matches_native_flags_time_and_payload() {
    let mut info = BlockInfo::default();
    info.set_gen_utime(100);
    info.set_start_lt(7_000_000);
    let header = InternalMessageHeader {
        bounce: true,
        created_at: info.gen_utime(),
        created_lt: info.start_lt(),
        ..Default::default()
    };
    let message = Message::with_int_header(header);
    let mut envelope = MsgEnvelope::default();
    let validate = |env: &MsgEnvelope, msg: &Message| {
        ValidateQuery::check_special_message_shape(env, msg, &info).is_ok()
    };
    assert!(validate(&envelope, &message));

    let mut changed = message.clone();
    changed.int_header_mut().unwrap().ihr_disabled = false;
    assert!(!validate(&envelope, &changed));
    changed = message.clone();
    changed.int_header_mut().unwrap().bounce = false;
    assert!(!validate(&envelope, &changed));
    changed = message.clone();
    changed.int_header_mut().unwrap().bounced = true;
    assert!(!validate(&envelope, &changed));
    changed = message.clone();
    changed.int_header_mut().unwrap().created_at += 1;
    assert!(!validate(&envelope, &changed));
    changed = message.clone();
    changed.int_header_mut().unwrap().created_lt += 1;
    assert!(!validate(&envelope, &changed));
    changed = message.clone();
    changed.set_state_init(StateInit::default());
    assert!(!validate(&envelope, &changed));

    let mut cell = BuilderData::new();
    message.header().write_to(&mut cell).unwrap();
    cell.append_bit_bool(false).unwrap();
    cell.append_bit_bool(true).unwrap();
    cell.checked_append_reference(Cell::default()).unwrap();
    let referenced_body = Message::construct_from_cell(cell.into_cell().unwrap()).unwrap();
    assert!(!validate(&envelope, &referenced_body));

    envelope.set_metadata(0, Some(MsgMetadata::default()));
    assert!(!validate(&envelope, &message));
}

#[test]
fn implicit_emission_requires_absence_on_the_wire() {
    let mut envelope = MsgEnvelope::default();
    let hash = UInt256::default();
    assert!(ValidateQuery::require_implicit_emission_time(&envelope, &hash).is_ok());
    for time in [0, 91] {
        envelope.set_emitted_lt_opt(Some(time));
        assert!(ValidateQuery::require_implicit_emission_time(&envelope, &hash).is_err());
    }
}

#[test]
fn outbound_enqueue_lt_matches_native_rules() {
    let start = 7_000_000;
    for msg in [OutMsg::New(Default::default()), OutMsg::DeferredTransit(Default::default())] {
        for (enqueued, expected) in
            [(start + 5, true), (start + 6, false), (start + 900, false), (start + 4, false)]
        {
            assert_eq!(
                ValidateQuery::outbound_enqueue_lt_matches(&msg, start + 5, enqueued, start),
                expected
            );
        }
    }
    for msg in [OutMsg::Transit(Default::default()), OutMsg::TransitRequeued(Default::default())] {
        for (emitted, enqueued, expected) in [
            (start - 3000, start, true),
            (start - 3000, start + 1, false),
            (start - 3000, start + 500, false),
            (start + 1, start, false),
        ] {
            assert_eq!(
                ValidateQuery::outbound_enqueue_lt_matches(&msg, emitted, enqueued, start),
                expected
            );
        }
    }
}

#[test]
fn accepts_native_transit_requeue_at_capacity() -> Result<()> {
    use rtos_block::{read_single_root_boc, OutMsgQueue};

    // These dictionaries come from the requeue case of TOS ae2f4f74
    // OutMsgQueueLimits.RealCollatorAllowsNeutralImportsAtCapacity.
    let prior = OutMsgQueue::construct_from_cell(read_single_root_boc(include_bytes!(
        "data/native-requeue/old.boc"
    ))?)?;
    let next = OutMsgQueue::construct_from_cell(read_single_root_boc(include_bytes!(
        "data/native-requeue/next.boc"
    ))?)?;
    let descriptors = OutMsgDescr::construct_from_cell(read_single_root_boc(include_bytes!(
        "data/native-requeue/descriptors.boc"
    ))?)?;
    let mut base = ValidateBase { out_msg_descr: descriptors, ..Default::default() };
    base.info.set_start_lt(50_000);
    base.info.set_end_lt(51_000);
    let mut size = Some(prior.len()?);
    let mut updates = 0;
    prior.scan_diff_with_aug(&next, |key, old, new| {
        let cleanup =
            ValidateQuery::precheck_one_message_queue_update(&base, &mut size, &key, old, new)?;
        assert!(!cleanup);
        updates += 1;
        Ok(true)
    })?;
    assert_eq!(updates, 2);
    assert_eq!(size, Some(2));
    assert_eq!(next.len()?, 2);
    Ok(())
}

#[test]
fn outbound_queue_decoder_distinguishes_missing_size_from_zero() {
    let encoded = rtos_block::OutMsgQueueInfo::default().serialize().unwrap();
    let info = rtos_block::OutMsgQueueInfo::construct_from_cell(encoded).unwrap();
    assert!(info.has_recorded_queue_size());
    assert_eq!(info.extra().out_queue_size(), 0);

    let mut encoded = BuilderData::new();
    rtos_block::OutMsgQueue::default().write_to(&mut encoded).unwrap();
    rtos_block::ProcessedInfo::default().write_to(&mut encoded).unwrap();
    encoded.append_bit_one().unwrap();
    encoded.append_bits(0, 4).unwrap();
    rtos_block::DispatchQueue::default().write_to(&mut encoded).unwrap();
    encoded.append_bit_zero().unwrap();
    let info =
        rtos_block::OutMsgQueueInfo::construct_from_cell(encoded.into_cell().unwrap()).unwrap();
    assert!(!info.has_recorded_queue_size());
    assert_eq!(info.extra().out_queue_size(), 0);

    let mut canonical = BuilderData::new();
    rtos_block::OutMsgQueue::default().write_to(&mut canonical).unwrap();
    rtos_block::ProcessedInfo::default().write_to(&mut canonical).unwrap();
    canonical.append_bit_zero().unwrap();
    assert_eq!(info.serialize().unwrap(), canonical.into_cell().unwrap());

    let mut extra = rtos_block::OutMsgQueueExtra::default();
    let mut account_queue = rtos_block::AccountDispatchQueue::default();
    account_queue.insert(1, &rtos_block::EnqueuedMsg::default()).unwrap();
    extra.dispatch_queue.set_augmentable(&AccountId::from([0; 32]), &account_queue).unwrap();
    let mut info = rtos_block::OutMsgQueueInfo::with_params(
        rtos_block::OutMsgQueue::default(),
        rtos_block::ProcessedInfo::default(),
        extra,
    );
    info.omit_queue_size();
    let decoded =
        rtos_block::OutMsgQueueInfo::construct_from_cell(info.serialize().unwrap()).unwrap();
    assert!(!decoded.has_recorded_queue_size());
    assert_eq!(decoded.extra().dispatch_queue, info.extra().dispatch_queue);
}

#[test]
fn outbound_queue_hard_limit_matches_native_capacity_cases() {
    let hard = 100;
    for (next, prior, reject) in [
        (0, Some(0), false),
        (100, Some(40), false),
        (101, Some(40), true),
        (150, Some(150), false),
        (120, Some(150), false),
        (151, Some(150), true),
        (150, None, true),
        (100, None, false),
    ] {
        assert_eq!(ValidateQuery::outbound_queue_exceeds_hard_limit(next, hard, prior), reject);
    }
}

#[tokio::test]
async fn unrecorded_pruned_queue_recovers_size_from_the_same_predecessor() -> Result<()> {
    use rtos_block::{
        ChildCell, IntermediateAddress, InternalMessageHeader, OutMsgQueue, OutMsgQueueInfo,
        ProcessedInfo,
    };

    struct Predecessor(Arc<ShardStateStuff>);

    #[async_trait::async_trait]
    impl EngineOperations for Predecessor {
        async fn wait_state(
            self: Arc<Self>,
            id: &BlockIdExt,
            timeout_ms: Option<u64>,
            _: bool,
        ) -> Result<Arc<ShardStateStuff>> {
            assert_eq!(id, self.0.block_id());
            assert!(timeout_ms.is_some());
            Ok(self.0.clone())
        }
    }

    let shard = ShardIdent::with_workchain_id(0)?;
    let id = BlockIdExt::with_params(shard.clone(), 8, [1; 32].into(), [2; 32].into());
    let mut queue = OutMsgQueue::default();
    let message =
        Message::with_int_header(InternalMessageHeader { created_lt: 1, ..Default::default() });
    let envelope = MsgEnvelope::with_routing(
        ChildCell::with_struct(&message)?,
        Coins::default(),
        IntermediateAddress::full_dest(),
        IntermediateAddress::full_dest(),
        1,
        None,
    );
    for prefix in [1, 2] {
        let key = OutMsgQueueKey::with_workchain_id_and_prefix(0, prefix, envelope.message_hash());
        queue.set_augmentable(&key, &EnqueuedMsg::with_param(prefix + 1, &envelope)?)?;
    }
    let hidden = queue.data().unwrap().reference(0)?.repr_hash().clone();
    let mut queue =
        OutMsgQueueInfo::with_params(queue, ProcessedInfo::default(), Default::default());
    queue.omit_queue_size();
    let mut state = ShardStateUnsplit::with_ident(shard.clone());
    state.set_seq_no(id.seq_no);
    state.write_out_msg_queue_info(&queue)?;
    let root = state.serialize()?;
    let proof = MerkleProof::create(&root, |hash| hash != &hidden)?.proof.virtualize(1);
    let allocated = crate::collator_test_bundle::create_engine_allocated();
    #[cfg(feature = "telemetry")]
    let telemetry = crate::collator_test_bundle::create_engine_telemetry();
    let make_state = |root| {
        ShardStateStuff::from_root_cell(
            id.clone(),
            root,
            #[cfg(feature = "telemetry")]
            &telemetry,
            &allocated,
        )
    };
    let full = make_state(root)?;
    let partial = make_state(proof)?;
    let partial_queue = partial.state()?.read_out_msg_queue_info()?;
    assert!(!partial_queue.has_recorded_queue_size());
    assert_eq!(
        partial_queue.out_queue().len().unwrap_err().downcast_ref(),
        Some(&ExceptionCode::PrunedCellAccess),
    );
    let base =
        ValidateBase { full_collated_data: true, prev_states: vec![partial], ..Default::default() };
    let validator = ValidateQuery::new(
        shard,
        0,
        vec![id],
        None,
        BlockCandidate::default(),
        ValidatorSet::default(),
        Arc::new(Predecessor(full)),
        false,
        false,
        false,
    );
    let prior = OutMsgQueueInfoStuff::default();
    assert_eq!(validator.recover_previous_outbound_queue_size(&base, &prior).await?, 2);
    Ok(())
}

#[test]
fn shard_forecast_matches_tos_rules() {
    for row in include_str!("shard_forecast_cases.tsv").lines().filter(|row| !row.starts_with('#'))
    {
        let fields = row.split_ascii_whitespace().collect::<Vec<_>>();
        let [case, now, depth, max_split, predecessor, own_fsm, own_start, own_flags, sibling_fsm, sibling_start, sibling_flags, expected] =
            fields.as_slice()
        else {
            panic!("invalid forecast case: {row}");
        };
        let depth = depth.parse().unwrap();
        let shard = ShardIdent::with_prefix_len(depth, 0, 0).unwrap();
        let record = |shard, fsm, start: &str, flags: &str| {
            let start = start.parse().unwrap();
            let split_merge_at = match fsm {
                "none" => FutureSplitMerge::None,
                "split" => FutureSplitMerge::Split { split_utime: start, interval: 20 },
                "merge" => FutureSplitMerge::Merge { merge_utime: start, interval: 20 },
                _ => panic!("{case}: unknown forecast {fsm}"),
            };
            McShardRecord::from_shard_descr(
                shard,
                ShardDescr {
                    split_merge_at,
                    want_merge: flags.contains('W'),
                    before_split: flags.contains('S'),
                    before_merge: flags.contains('M'),
                    ..Default::default()
                },
            )
        };
        let info = record(shard.clone(), own_fsm, own_start, own_flags);
        let prev = match *predecessor {
            "same" => info.clone(),
            "idle" => record(shard.clone(), "none", "0", "-"),
            _ => panic!("{case}: unknown predecessor {predecessor}"),
        };
        let sibling = (*sibling_fsm != "absent")
            .then(|| record(shard.sibling(), sibling_fsm, sibling_start, sibling_flags));
        let wc = WorkchainDescr {
            max_split: max_split.parse().unwrap(),
            split_merge_timings: Some(WcSplitMergeTimings {
                min_split_merge_interval: 10,
                ..Default::default()
            }),
            ..Default::default()
        };
        let outcome = ValidateQuery::check_shard_forecast(
            now.parse().unwrap(),
            &info,
            sibling.as_ref(),
            Some(&prev),
            Some(&wc),
        );
        match *expected {
            "accept" => assert!(outcome.is_ok(), "{case}: {outcome:?}"),
            "reject" => assert!(outcome.is_err(), "{case} was accepted"),
            _ => panic!("{case}: unknown expected result {expected}"),
        }
    }
}

#[test]
fn shard_forecast_rejects_unknown_workchain() {
    let shard = ShardIdent::with_prefix_len(1, 0, 0).unwrap();
    let info = McShardRecord::from_shard_descr(
        shard,
        ShardDescr {
            split_merge_at: FutureSplitMerge::Split { split_utime: 100, interval: 20 },
            ..Default::default()
        },
    );
    let error =
        ValidateQuery::check_shard_forecast(119, &info, None, Some(&info), None).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<NodeError>(),
        Some(NodeError::ValidatorReject(message)) if message.contains("in unknown workchain")
    ));
}

/// A configuration the reference accepts (`workchain-base-original-r0` in the
/// block crate's configuration corpus).
fn base_config() -> ConfigParams {
    let bytes = include_bytes!("../../../../block/src/tests/data/workchain-config-base.boc");
    ConfigParams::with_root(rtos_block::read_single_root_boc(bytes).unwrap()).unwrap()
}

fn with_address(config: &ConfigParams, address: [u8; 32]) -> ConfigParams {
    let mut config = config.clone();
    config
        .set_config(ConfigParamEnum::ConfigParam0(ConfigParam0 {
            config_addr: AccountId::from(address),
        }))
        .unwrap();
    config.config_addr = AccountId::from(address);
    config
}

fn changed(config: &ConfigParams) -> ConfigParams {
    let mut config = config.clone();
    config
        .set_config(ConfigParamEnum::ConfigParam15(ConfigParam15 {
            validators_elected_for: 77,
            elections_start_before: 7,
            elections_end_before: 7,
            stake_held_for: 7,
        }))
        .unwrap();
    config
}

/// The persistent data of a configuration contract: the dictionary root in
/// the first reference, as the reference contract stores it.
fn wrapper(root: &Cell) -> Cell {
    let mut data = BuilderData::new();
    data.append_u32(0).unwrap();
    data.checked_append_reference(root.clone()).unwrap();
    data.into_cell().unwrap()
}

fn add_contract(accounts: &mut ShardAccounts, address: [u8; 32], data: Cell) {
    let state = StateInit::with_code_and_data(Cell::default(), data);
    let account = Account::active(
        MsgAddressInt::standard(-1, AccountId::from(address)),
        CurrencyCollection::with_coins(1_000_000_000),
        1,
        1,
        state,
        0,
    )
    .unwrap();
    accounts.insert(0, &account, UInt256::default(), 1).unwrap();
}

struct Scenario {
    prev: ConfigParams,
    next: ConfigParams,
    accounts: ShardAccounts,
}

impl Scenario {
    fn run(&self) -> Result<()> {
        let mut base = ValidateBase {
            config_params: self.prev.clone(),
            next_state_accounts: self.accounts.clone(),
            ..Default::default()
        };
        // A configuration change must come in a key block.
        base.info.set_key_block(self.prev.root() != self.next.root());
        base.prev_state_extra.config = self.prev.clone();
        base.next_state_extra.config = self.next.clone();
        ValidateQuery::check_config_update(&base)
    }
}

const A: [u8; 32] = [0xa1; 32];
const B: [u8; 32] = [0xb2; 32];
const C: [u8; 32] = [0xc3; 32];

fn unchanged() -> Scenario {
    let config = with_address(&base_config(), A);
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, wrapper(config.root().unwrap()));
    Scenario { prev: config.clone(), next: config, accounts }
}

fn is_rejection(result: &Result<()>) -> bool {
    matches!(
        result.as_ref().err().and_then(|e| e.downcast_ref::<NodeError>()),
        Some(NodeError::ValidatorReject(_))
    )
}

fn rejected_with(result: Result<()>, text: &str) {
    assert!(is_rejection(&result), "{result:?}");
    let message = result.unwrap_err().to_string();
    assert!(message.contains(text), "{message}");
}

#[test]
fn config_update_accepts_matching_contract_data() {
    assert!(base_config().config_data_is_valid(false, None));
    unchanged().run().unwrap();
}

// Unchanged address: the next state configuration must equal the dictionary
// held by the configuration contract in the next account state.
#[test]
fn config_update_rejects_contract_data_differing_from_state() {
    let mut scenario = unchanged();
    let other = changed(&scenario.next);
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, wrapper(other.root().unwrap()));
    scenario.accounts = accounts;
    rejected_with(scenario.run(), "different from that stored in the persistent data");
}

// The dictionary root is the first reference of the contract data, not the
// data cell itself.
#[test]
fn config_update_reads_the_first_reference_of_contract_data() {
    let mut scenario = unchanged();
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, scenario.next.root().unwrap().clone());
    scenario.accounts = accounts;
    rejected_with(scenario.run(), "different from that stored in the persistent data");
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, BuilderData::new().into_cell().unwrap());
    scenario.accounts = accounts;
    rejected_with(scenario.run(), "cannot extract configuration from the new state of the (old)");
}

// A changed address is looked up at the new address.
#[test]
fn config_update_looks_up_the_new_contract_at_the_new_address() {
    let prev = with_address(&base_config(), A);
    let next = with_address(&base_config(), B);
    // The old contract asks for B, the new contract holds the next configuration.
    let old_contract = with_address(&base_config(), B);
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, wrapper(old_contract.root().unwrap()));
    let scenario = Scenario { prev: prev.clone(), next: next.clone(), accounts: accounts.clone() };
    rejected_with(scenario.run(), "cannot extract configuration from the new state of the (new)");

    let mut with_new = accounts.clone();
    add_contract(&mut with_new, B, wrapper(changed(&next).root().unwrap()));
    let scenario = Scenario { prev: prev.clone(), next: next.clone(), accounts: with_new };
    rejected_with(scenario.run(), "different from that stored in the persistent data");

    // Matching data at B: the reference then evaluates the suggested switchover
    // to B, whose configuration is valid, and rejects the block.
    let mut with_new = accounts.clone();
    add_contract(&mut with_new, B, wrapper(next.root().unwrap()));
    let scenario = Scenario { prev: prev.clone(), next: next.clone(), accounts: with_new };
    rejected_with(scenario.run(), "the switchover did not happen without a good reason");

    // The old contract asking for a third address while the address changed to B.
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, wrapper(with_address(&base_config(), C).root().unwrap()));
    add_contract(&mut accounts, B, wrapper(next.root().unwrap()));
    let scenario = Scenario { prev, next, accounts };
    rejected_with(scenario.run(), "changed to a different value");
}

// The configuration held by the old contract in the next state is validated
// with relaxed parameter 0.
#[test]
fn config_update_validates_the_old_contract_configuration() {
    let prev = with_address(&base_config(), A);
    let next = with_address(&base_config(), B);
    let mut broken = with_address(&base_config(), B);
    broken.set_config(ConfigParamEnum::ConfigParamAny(26, Cell::default())).unwrap();
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, wrapper(broken.root().unwrap()));
    add_contract(&mut accounts, B, wrapper(next.root().unwrap()));
    let scenario = Scenario { prev, next, accounts };
    rejected_with(
        scenario.run(),
        "configuration extracted from (old) configuration smart contract",
    );
}

// Switchover paths. With an unchanged address the old and the new contract
// are the same, so parameter 0 of the held configuration must already name
// that contract (the strict check of the next configuration); a suggested
// switch can only be observed together with an address change, and the
// reference then rejects the block whenever the suggested contract holds a
// valid configuration (see config_update_looks_up_the_new_contract_at_the_new_address).
#[test]
fn config_update_switchover_paths() {
    let prev = with_address(&base_config(), A);
    let held = with_address(&base_config(), C);
    let mut next = held.clone();
    next.config_addr = AccountId::from(A);
    let mut accounts = ShardAccounts::default();
    add_contract(&mut accounts, A, wrapper(held.root().unwrap()));
    let scenario = Scenario { prev, next, accounts };
    rejected_with(scenario.run(), "failed to pass per-parameter automated validity");
}

// Malformed next configuration is a rejection; a malformed previous state is
// an internal failure.
#[test]
fn config_update_distinguishes_new_and_old_shape_failures() {
    let mut scenario = unchanged();
    let malformed = ConfigParams::with_address_and_params(
        AccountId::from(A),
        Some(BuilderData::new().into_cell().unwrap()),
    );
    scenario.next = malformed.clone();
    rejected_with(scenario.run(), "new configuration failed to pass automated validity checks");
    let mut scenario = unchanged();
    scenario.prev = malformed;
    let result = scenario.run();
    assert!(result.is_err() && !is_rejection(&result), "{result:?}");
}

// The previous mandatory-parameter list is enforced on the next configuration.
#[test]
fn config_update_enforces_previous_mandatory_list() {
    let mut scenario = unchanged();
    let mut prev = scenario.prev.clone();
    let mut list = rtos_block::ConfigParam9::default();
    list.mandatory_params.set(&77u32, &rtos_block::EmptyValue).unwrap();
    prev.set_config(ConfigParamEnum::ConfigParam9(list)).unwrap();
    scenario.prev = prev;
    rejected_with(scenario.run(), "one of mandatory configuration parameters is missing");
}

/// Ruling for a shard split or merge concurrent with a validator-set change.
/// No network in the D8 scope can split: the local TOS network's workchain 0
/// (its pinned zero state, which its live key blocks carry unchanged) has
/// min_split = max_split = 0, and the v17 mixed-harness profiles set no split
/// depth, so the reference genesis builder gives them max_split = split = 0.
/// A split announced together with a rotation is therefore refused like any
/// other split there, and an existing announcement cannot be carried into it.
#[test]
fn d8_workchain_cannot_split_so_a_split_with_a_rotation_fails_closed() {
    let zero = ShardStateUnsplit::construct_from_bytes(include_bytes!(
        "../../tests/static/target-network-local/zerostate.boc"
    ))
    .unwrap();
    let config = zero.read_custom().unwrap().unwrap().config;
    let workchains = config.workchains().unwrap();
    let wc = workchains.get(&0).unwrap().unwrap();
    assert_eq!((wc.min_split(), wc.max_split(), wc.monitor_min_split()), (0, 0, 0));
    assert!(workchains.get(&1).unwrap().is_none(), "workchain 0 is the only workchain");
    let profiles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ci/interop");
    let mut checked = 0;
    for entry in std::fs::read_dir(profiles).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !(name.starts_with("testnet-v17") && name.ends_with(".json")) {
            continue;
        }
        let profile: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for key in ["split", "max_split", "min_split", "monitor_min_split"] {
            assert!(profile.get(key).is_none(), "{name} sets {key}");
        }
        checked += 1;
    }
    assert!(checked >= 10, "only {checked} v17 profiles found");

    let full = ShardIdent::with_tagged_prefix(0, rtos_block::SHARD_FULL).unwrap();
    let record = |split_merge_at, before_split, want_split| {
        McShardRecord::from_shard_descr(
            full.clone(),
            ShardDescr { split_merge_at, before_split, want_split, ..Default::default() },
        )
    };
    let now = 2_000;
    let idle = record(FutureSplitMerge::None, false, true);
    // A fresh split announcement, even with want_split set.
    let announced =
        record(FutureSplitMerge::Split { split_utime: now + 30, interval: 20 }, false, true);
    let error = ValidateQuery::check_shard_forecast(now, &announced, None, Some(&idle), Some(&wc))
        .unwrap_err()
        .to_string();
    assert!(error.contains("split conditions are not met"), "{error}");
    // A carried announcement whose time has come, and a split executed at
    // the rotation: both are refused.
    let expired =
        record(FutureSplitMerge::Split { split_utime: now - 30, interval: 20 }, false, true);
    assert!(ValidateQuery::check_shard_forecast(now, &expired, None, Some(&expired), Some(&wc))
        .is_err());
    let splitting =
        record(FutureSplitMerge::Split { split_utime: now - 30, interval: 20 }, true, true);
    assert!(ValidateQuery::check_shard_forecast(
        now,
        &splitting,
        None,
        Some(&splitting),
        Some(&wc)
    )
    .is_err());
    // Without any announcement the unsplit shard stays valid.
    ValidateQuery::check_shard_forecast(now, &idle, None, Some(&idle), Some(&wc)).unwrap();
    // Red control: the same announcement is admitted where splitting is allowed.
    let splittable = WorkchainDescr { max_split: 2, ..wc.clone() };
    ValidateQuery::check_shard_forecast(now, &announced, None, Some(&idle), Some(&splittable))
        .unwrap();
}

/// The gas of a block may pass the hard limit by one transaction, for each kind of account.
#[test]
fn a_block_has_its_gas_and_one_transaction_more_at_most() {
    let prices = GasLimitsPrices { gas_limit: 10, special_gas_limit: 70, ..Default::default() };
    let totals = GasTotals::default();
    let mut add = |special, gas| totals.add(special, gas, 100, &prices).is_none();
    // the two kinds of accounts do not share a sum
    assert!(add(false, 100));
    assert!(add(true, 170));
    assert!(add(false, 10));
    assert!(!add(false, 1));
    assert!(!add(true, 1));
    // one transaction that uses no gas does not heal a block
    assert!(!add(false, 0));
}

/// A tick or a tock is taken only of a special account that asks for it, the tick as the
/// first transaction of the account and of the block, the tock as its last one.
#[test]
fn a_tick_or_a_tock_has_one_place() {
    for case in 0..64u32 {
        let bit = |n: u32| case >> n & 1 == 1;
        let place = TickTockPlace {
            is_special: bit(0),
            flags: rtos_block::TickTock::with_values(bit(1), bit(2)),
            is_first: bit(3),
            is_last: bit(4),
            starts_block: bit(5),
        };
        let tick = bit(0) && bit(1) && bit(3) && bit(5);
        let tock = bit(0) && bit(2) && bit(4);
        assert_eq!(place.refusal(false).is_none(), tick, "case {case}");
        assert_eq!(place.refusal(true).is_none(), tock, "case {case}");
    }
}
