// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The frozen target network: the epoch-8 public testnet.
//!
//! Its configuration is read from the network zero state, which is pinned by the
//! root and file hashes in the network's global configuration. The network never
//! produced a key block, so this zero state configuration is the configuration it
//! ran under. The tests bind workchain selection, AUTH admission and the
//! ConfigParam8 execution path to that configuration, and check that unknown
//! configurations derived from it fail closed.
use super::transaction_config::from_chain;
use crate::{
    boot::admit_initial_state,
    collator_test_bundle::create_engine_allocated,
    shard_state::ShardStateStuff,
    validating_utils::{supported_capabilities, supported_version},
};
use rtos_block::{
    base64_decode, read_single_root_boc, validate_auth_policy_admission, AuthPolicy, BlockIdExt,
    BuilderData, Cell, ConfigParam12, ConfigParam9, ConfigParamEnum, ConfigParams, Deserializable,
    GlobalCapabilities, HashUpdate, HashmapRemover, HashmapType, IBitstring, Message, Serializable,
    ShardAccount, ShardIdent, TransactionTickTock, UInt256, WorkchainFormat, LT_ALIGN,
    MASTERCHAIN_ID, SHARD_FULL,
};
use rtos_executor::{
    ExecuteParams, OrdinaryTransactionExecutor, TickTockTransactionExecutor, TransactionExecutor,
};
use serde_json::Value;
use std::sync::Arc;

const ZEROSTATE: &[u8] = include_bytes!("static/target-network-epoch8/zerostate.boc");
const TXN_EFFECTS: &str = include_str!("static/target-network-epoch8/txn-effects.jsonl");
// validator.zero_state of the epoch-8 global configuration (SHA-256 85d72a7c...).
const ROOT_HASH: &str = "cJXyKV2cCiMQ51MPPU96wDlwEzoZ2WFnrGqofQP/kIw=";
const FILE_HASH: &str = "v8dzz7sSKRc1PJP3JJQDXUmGt+SuDci3vjk0f3pUYYY=";
// The AUTH network tag of the epoch-8 profile.
const AUTH_NETWORK: &str = "b7d72ce529d8d73dcf0332a2d9984a4ce08191126075e8799cfff7d5211f2011";

fn hash(base64: &str) -> UInt256 {
    UInt256::from_slice(&base64_decode(base64).unwrap())
}

fn zero_id() -> BlockIdExt {
    BlockIdExt {
        shard_id: ShardIdent::with_tagged_prefix(MASTERCHAIN_ID, SHARD_FULL).unwrap(),
        seq_no: 0,
        root_hash: hash(ROOT_HASH),
        file_hash: hash(FILE_HASH),
    }
}

/// The zero state as the node loads it at boot: the file hash is checked by
/// deserialization, the root hash by the state's own identity check.
fn zero_state() -> Arc<ShardStateStuff> {
    let id = zero_id();
    let state = ShardStateStuff::deserialize_zerostate(
        id.clone(),
        ZEROSTATE,
        #[cfg(feature = "telemetry")]
        &crate::collator_test_bundle::create_engine_telemetry(),
        &create_engine_allocated(),
    )
    .unwrap();
    state.verify_zerostate(&id).unwrap();
    assert_eq!(*state.root_cell().repr_hash(), hash(ROOT_HASH));
    state
}

fn target_config() -> ConfigParams {
    zero_state().config_params().unwrap().clone()
}

fn set_raw(config: &mut ConfigParams, index: u32, value: Cell) {
    let mut builder = BuilderData::new();
    builder.checked_append_reference(value).unwrap();
    config.config_params.set_builder(index.write_to_bitstring().unwrap(), &builder).unwrap();
}

fn with_workchain0(
    config: &ConfigParams,
    change: impl FnOnce(&mut rtos_block::WorkchainDescr),
) -> ConfigParams {
    let mut workchains = config.workchains().unwrap();
    let mut descr = workchains.get(&0).unwrap().unwrap();
    change(&mut descr);
    workchains.set(&0, &descr).unwrap();
    let mut changed = config.clone();
    changed.set_config(ConfigParamEnum::ConfigParam12(ConfigParam12 { workchains })).unwrap();
    changed
}

fn admit(config: &ConfigParams) -> rtos_block::Result<()> {
    crate::auth_admission::admit_auth_policy_config("target", &zero_id(), config)
}

#[test]
fn target_config_passes_joint_workchain_and_auth_admission() {
    let state = zero_state();
    let config = target_config();

    // The node's boot gate for an initial masterchain state.
    admit_initial_state(&state).unwrap();
    admit(&config).unwrap();
    // The configuration validity consumer and the descriptor value check.
    assert!(config.config_data_is_valid(false, None));
    config.validate_workchain_descriptor_config().unwrap();
    // An unchanged configuration is an admissible transition for both rules.
    validate_auth_policy_admission(Ok(&config), Some(Ok(&config))).unwrap();
    config.validate_workchain_execution_transition(&config).unwrap();

    // AUTH: the epoch-8 policy, mandatory and critical.
    let policy = config.auth_policy().unwrap().unwrap();
    assert_eq!(
        policy,
        AuthPolicy { network: AUTH_NETWORK.parse().unwrap(), sequence: 0, retired: 0, deadline: 0 }
    );
    assert!(config.mandatory_params().unwrap().get(&48u32).unwrap().is_some());

    // Workchain selection: exactly workchain 0, the local TVM engine, active.
    let workchains = config.workchains().unwrap();
    let mut ids = Vec::new();
    workchains
        .iterate_with_keys(|id: i32, descr: rtos_block::WorkchainDescr| {
            ids.push(id);
            assert!(descr.active);
            match descr.format {
                WorkchainFormat::Basic(format) => {
                    assert_eq!((format.vm_version, format.vm_mode), (-1, 0))
                }
                WorkchainFormat::Extended(_) => panic!("unexpected extended workchain"),
            }
            Ok(true)
        })
        .unwrap();
    assert_eq!(ids, vec![0]);
    config.validate_local_workchain_execution(MASTERCHAIN_ID).unwrap();
    config.validate_local_workchain_execution(0).unwrap();
}

#[test]
fn target_config_unknown_workchain_engine_fails_closed() {
    let config = target_config();

    let unknown = with_workchain0(&config, |descr| {
        descr.format = WorkchainFormat::Basic(rtos_block::WorkchainFormat1::with_params(7, 0));
    });
    let error = unknown.validate_local_workchain_execution(0).unwrap_err().to_string();
    assert!(error.contains("missing local workchain execution engine"), "{error}");
    let error = config.validate_workchain_execution_transition(&unknown).unwrap_err().to_string();
    assert!(error.contains("changes execution key"), "{error}");

    let mode = with_workchain0(&config, |descr| {
        descr.format = WorkchainFormat::Basic(rtos_block::WorkchainFormat1::with_params(-1, 1));
    });
    let error = mode.validate_local_workchain_execution(0).unwrap_err().to_string();
    assert!(error.contains("requires vm_mode=0"), "{error}");

    let genesis = with_workchain0(&config, |descr| descr.zerostate_root_hash = UInt256::default());
    let error = config.validate_workchain_execution_transition(&genesis).unwrap_err().to_string();
    assert!(error.contains("changes zerostate_root_hash"), "{error}");

    let mut removed = config.clone();
    removed
        .set_config(ConfigParamEnum::ConfigParam12(ConfigParam12 {
            workchains: Default::default(),
        }))
        .unwrap();
    let error = config.validate_workchain_execution_transition(&removed).unwrap_err().to_string();
    assert!(error.contains("removes its execution descriptor"), "{error}");
}

#[test]
fn target_config_unknown_auth_policy_fails_closed() {
    let config = target_config();
    let policy = config.auth_policy().unwrap().unwrap();
    // An unknown policy profile: the policy layout with a different profile hash.
    let mut builder = BuilderData::new();
    builder.append_u8(0xa1).unwrap();
    policy.network.write_to(&mut builder).unwrap();
    builder.append_u64(policy.sequence).unwrap().append_u16(policy.retired).unwrap();
    builder.append_bit_zero().unwrap();
    UInt256::from([0x5a; 32]).write_to(&mut builder).unwrap();
    let mut unknown = config.clone();
    set_raw(&mut unknown, 48, builder.into_cell().unwrap());
    let error = admit(&unknown).unwrap_err().to_string();
    assert!(error.contains("invalid AUTH policy profile"), "{error}");
    assert!(!unknown.config_data_is_valid(false, None));
    assert!(validate_auth_policy_admission(Ok(&unknown), Some(Ok(&config))).is_err());

    // Version 16 requires the policy: removing it is refused standalone and as
    // a transition.
    let mut absent = config.clone();
    absent.config_params.remove(48u32.write_to_bitstring().unwrap()).unwrap();
    let error = admit(&absent).unwrap_err().to_string();
    assert!(error.contains("AUTH policy is required"), "{error}");
    assert!(validate_auth_policy_admission(Ok(&absent), Some(Ok(&config))).is_err());

    // The policy must stay mandatory.
    let mut optional = config.clone();
    let mut mandatory = config.mandatory_params().unwrap();
    assert!(mandatory.remove(&48u32).unwrap());
    optional
        .set_config(ConfigParamEnum::ConfigParam9(ConfigParam9 { mandatory_params: mandatory }))
        .unwrap();
    let error = admit(&optional).unwrap_err().to_string();
    assert!(error.contains("mandatory and critical"), "{error}");

    // Another network's policy is not a transition of this one.
    let mut foreign = config.clone();
    let mut other = policy.clone();
    other.network = UInt256::from([0x5a; 32]);
    foreign.set_config(ConfigParamEnum::ConfigParam48(other)).unwrap();
    admit(&foreign).unwrap();
    assert!(validate_auth_policy_admission(Ok(&foreign), Some(Ok(&config))).is_err());
}

#[test]
fn target_param8_is_fully_defined_for_the_node() {
    let config = target_config();
    assert!(config.has_capabilities());
    assert_eq!(config.global_version(), 16);
    assert_eq!(config.capabilities(), 0x1ee);
    let known = [
        GlobalCapabilities::CapCreateStatsEnabled,
        GlobalCapabilities::CapBounceMsgBody,
        GlobalCapabilities::CapReportVersion,
        GlobalCapabilities::CapShortDequeue,
        GlobalCapabilities::CapStoreOutMsgQueueSize,
        GlobalCapabilities::CapMsgMetadata,
        GlobalCapabilities::CapDeferMessages,
    ];
    let enabled = known.iter().fold(0u64, |mask, cap| mask | *cap as u64);
    assert_eq!(enabled, config.capabilities(), "every enabled capability is a named capability");
    assert_eq!(config.capabilities() & !supported_capabilities(), 0);
    assert!(config.global_version() <= supported_version());

    for is_masterchain in [true, false] {
        let execution = from_chain(&config, is_masterchain).unwrap();
        assert_eq!(execution.global_version(), 16);
        assert_eq!(execution.capabilites(), 0x1ee);
    }
}

fn cell(value: &Value) -> Cell {
    read_single_root_boc(base64_decode(value.as_str().unwrap()).unwrap()).unwrap()
}

/// The configuration a fixture row ran under: the pinned zero state
/// configuration, with only ConfigParam8 replaced for control rows.
fn row_config(target: &ConfigParams, row: &Value) -> ConfigParams {
    let mut config = target.clone();
    if !row["param8"].is_null() {
        let global_version = rtos_block::GlobalVersion {
            version: row["param8"]["version"].as_u64().unwrap() as u32,
            capabilities: row["param8"]["capabilities"].as_u64().unwrap(),
        };
        config
            .set_config(ConfigParamEnum::ConfigParam8(rtos_block::ConfigParam8 { global_version }))
            .unwrap();
    }
    assert_eq!(
        format!("{:x}", config.root().unwrap().repr_hash()),
        row["config_root_hash"].as_str().unwrap(),
        "{}",
        row["id"]
    );
    config
}

fn execute(config: &ConfigParams, ctx: &Value) -> Value {
    let message = ctx.get("message").map(cell);
    let is_masterchain = match &message {
        Some(message) => {
            let message = Message::construct_from_cell(message.clone()).unwrap();
            message.dst_ref().unwrap().workchain_id() == MASTERCHAIN_ID
        }
        None => true,
    };
    let execution = from_chain(config, is_masterchain).unwrap();
    let version = execution.block_version();
    let threshold = execution.size_limits_config().acc_state_cells_for_storage_dict;
    let executor: Box<dyn TransactionExecutor> = match ctx.get("tick_tock") {
        None => Box::new(OrdinaryTransactionExecutor::new(execution)),
        Some(kind) => {
            assert_eq!(kind, "tick");
            Box::new(TickTockTransactionExecutor::new(execution, TransactionTickTock::Tick))
        }
    };
    let mut shard = ShardAccount::construct_from_cell(cell(&ctx["shard_account"])).unwrap();
    let old_hash = shard.account_hash();
    let mut account = shard.read_account().unwrap();
    let lt = ctx["lt"].as_u64().unwrap();
    let params = ExecuteParams {
        block_unixtime: ctx["now"].as_u64().unwrap() as u32,
        block_lt: lt - lt % LT_ALIGN,
        last_tr_lt: lt,
        seed_block: ctx["rand_seed"].as_str().unwrap().parse().unwrap(),
        ..Default::default()
    };
    let mut tx = executor.execute_with_params(message, &mut account, params).unwrap();
    account.finalize_storage_stat(version, threshold).unwrap();
    tx.set_prev_trans_hash(shard.last_trans_hash().clone());
    tx.set_prev_trans_lt(shard.last_trans_lt());
    shard.write_account(&account).unwrap();
    tx.write_state_update(&HashUpdate::with_hashes(old_hash, shard.account_hash())).unwrap();
    let tx_lt = tx.logical_time();
    let tx = tx.serialize().unwrap();
    shard.set_last_trans_hash(tx.repr_hash().clone());
    shard.set_last_trans_lt(tx_lt);
    serde_json::json!({
        "outcome": "accepted",
        "transaction_hash": format!("{:X}", tx.repr_hash()),
        "account_hash": format!("{:X}", shard.account_hash()),
        "shard_account_hash": format!("{:X}", shard.serialize().unwrap().repr_hash()),
    })
}

#[test]
fn target_param8_drives_node_transaction_execution() {
    let target = target_config();
    let rows: Vec<Value> =
        TXN_EFFECTS.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(rows.len(), 18);
    let mut authentic = std::collections::HashMap::new();
    let mut changed = Vec::new();
    for row in &rows {
        let id = row["id"].as_str().unwrap();
        let config = row_config(&target, row);
        let effects = execute(&config, &row["context"]);
        assert_eq!(effects, row["effects"], "{id}: node execution differs from the reference");
        let (variant, case) = id.split_once('/').unwrap();
        if variant == "authentic" {
            assert!(row["param8"].is_null());
            authentic.insert(case.to_string(), effects);
        } else if authentic[case] != effects {
            changed.push(id.to_string());
        }
    }
    // ConfigParam8 decides these effects on both implementations.
    assert_eq!(
        changed,
        [
            "control-without-bounce-body/elector-unknown-op",
            "control-without-bounce-body/masterchain-uninit-bounce",
            "control-without-bounce-body/workchain-uninit-bounce",
            "control-previous-version/config-tick",
        ]
    );
}
