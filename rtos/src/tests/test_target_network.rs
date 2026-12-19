// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Target networks: the local TOS network the node must interoperate with
//! (the acceptance target), and the retired epoch-8 public testnet.
//!
//! Each configuration is read from the network zero state, which is pinned by
//! the root and file hashes in the network's global configuration. The tests
//! bind workchain selection, AUTH admission and the ConfigParam8 execution
//! path to that configuration, and check that unknown configurations derived
//! from it fail closed. For the local network the governance parameters of its
//! latest key block, signed by its live validators, are checked to equal the
//! zero state ones, so the zero state configuration is the one in force.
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
    GlobalCapabilities, HashUpdate, IBitstring, Message, Serializable, ShardAccount, ShardIdent,
    TransactionTickTock, UInt256, WorkchainFormat, LT_ALIGN, MASTERCHAIN_ID, SHARD_FULL,
};
use rtos_executor::{
    ExecuteParams, OrdinaryTransactionExecutor, TickTockTransactionExecutor, TransactionExecutor,
};
use serde_json::Value;
use std::sync::Arc;

struct TargetNetwork {
    name: &'static str,
    zerostate: &'static [u8],
    txn_effects: &'static str,
    /// validator.zero_state of the network's global configuration.
    root_hash: &'static str,
    file_hash: &'static str,
    /// The AUTH network tag of the network profile.
    auth_network: &'static str,
    global_version: i32,
    /// Rows whose effects differ from the authentic row of the same case.
    param8_decided: [&'static str; 4],
}

/// The local TOS network (global ID 3, v17): `/data/tos-global.json`, SHA-256
/// d9c65416...; its validators run the native node.
const LOCAL: TargetNetwork = TargetNetwork {
    name: "local",
    zerostate: include_bytes!("static/target-network-local/zerostate.boc"),
    txn_effects: include_str!("static/target-network-local/txn-effects.jsonl"),
    root_hash: "WCIZX65RGA7G+3ngDW6c8ko3z/xakDf+y+DPmaXIo1o=",
    file_hash: "+2b7mHU4jKjdzjwLNOqVVe7uxS5AaAOrkmfgXRJtiYs=",
    auth_network: "69e2fda46c26ee49c2c40b847dc2a18fffdb25c49e9ee4e3796e095bdef2a759",
    global_version: 17,
    param8_decided: [
        "control-without-bounce-body/elector-unknown-op",
        "control-without-bounce-body/masterchain-uninit-bounce",
        "control-without-bounce-body/workchain-uninit-bounce",
        "control-earlier-version/config-tick",
    ],
};

/// The retired epoch-8 public testnet (v16): global configuration SHA-256
/// 85d72a7c...; it never produced a key block.
const EPOCH8: TargetNetwork = TargetNetwork {
    name: "epoch-8",
    zerostate: include_bytes!("static/target-network-epoch8/zerostate.boc"),
    txn_effects: include_str!("static/target-network-epoch8/txn-effects.jsonl"),
    root_hash: "cJXyKV2cCiMQ51MPPU96wDlwEzoZ2WFnrGqofQP/kIw=",
    file_hash: "v8dzz7sSKRc1PJP3JJQDXUmGt+SuDci3vjk0f3pUYYY=",
    auth_network: "b7d72ce529d8d73dcf0332a2d9984a4ce08191126075e8799cfff7d5211f2011",
    global_version: 16,
    param8_decided: [
        "control-without-bounce-body/elector-unknown-op",
        "control-without-bounce-body/masterchain-uninit-bounce",
        "control-without-bounce-body/workchain-uninit-bounce",
        "control-previous-version/config-tick",
    ],
};

const NETWORKS: [&TargetNetwork; 2] = [&LOCAL, &EPOCH8];

fn hash(base64: &str) -> UInt256 {
    UInt256::from_slice(&base64_decode(base64).unwrap())
}

fn zero_id(net: &TargetNetwork) -> BlockIdExt {
    BlockIdExt {
        shard_id: ShardIdent::with_tagged_prefix(MASTERCHAIN_ID, SHARD_FULL).unwrap(),
        seq_no: 0,
        root_hash: hash(net.root_hash),
        file_hash: hash(net.file_hash),
    }
}

/// The zero state as the node loads it at boot: the file hash is checked by
/// deserialization, the root hash by the state's own identity check.
fn zero_state(net: &TargetNetwork) -> Arc<ShardStateStuff> {
    let id = zero_id(net);
    let state = ShardStateStuff::deserialize_zerostate(
        id.clone(),
        net.zerostate,
        #[cfg(feature = "telemetry")]
        &crate::collator_test_bundle::create_engine_telemetry(),
        &create_engine_allocated(),
    )
    .unwrap();
    state.verify_zerostate(&id).unwrap();
    assert_eq!(*state.root_cell().repr_hash(), hash(net.root_hash));
    state
}

fn target_config(net: &TargetNetwork) -> ConfigParams {
    zero_state(net).config_params().unwrap().clone()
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

fn admit(net: &TargetNetwork, config: &ConfigParams) -> rtos_block::Result<()> {
    crate::auth_admission::admit_auth_policy_config(net.name, &zero_id(net), config)
}

#[test]
fn target_config_passes_joint_workchain_and_auth_admission() {
    for net in NETWORKS {
        let state = zero_state(net);
        let config = target_config(net);

        // The node's boot gate for an initial masterchain state.
        admit_initial_state(&state).unwrap();
        admit(net, &config).unwrap();
        // The configuration validity consumer and the descriptor value check.
        assert!(config.config_data_is_valid(false, None), "{}", net.name);
        config.validate_workchain_descriptor_config().unwrap();
        // An unchanged configuration is an admissible transition for both rules.
        validate_auth_policy_admission(Ok(&config), Some(Ok(&config))).unwrap();
        config.validate_workchain_execution_transition(&config).unwrap();

        // AUTH: the network's policy, mandatory and critical.
        let policy = config.auth_policy().unwrap().unwrap();
        assert_eq!(
            policy,
            AuthPolicy {
                network: net.auth_network.parse().unwrap(),
                sequence: 0,
                retired: 0,
                deadline: 0
            },
            "{}",
            net.name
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
        assert_eq!(ids, vec![0], "{}", net.name);
        config.validate_local_workchain_execution(MASTERCHAIN_ID).unwrap();
        config.validate_local_workchain_execution(0).unwrap();
    }
}

#[test]
fn target_config_unknown_workchain_engine_fails_closed() {
    for net in NETWORKS {
        let config = target_config(net);

        let unknown = with_workchain0(&config, |descr| {
            descr.format = WorkchainFormat::Basic(rtos_block::WorkchainFormat1::with_params(7, 0));
        });
        let error = unknown.validate_local_workchain_execution(0).unwrap_err().to_string();
        assert!(error.contains("missing local workchain execution engine"), "{error}");
        let error =
            config.validate_workchain_execution_transition(&unknown).unwrap_err().to_string();
        assert!(error.contains("changes execution key"), "{error}");

        let mode = with_workchain0(&config, |descr| {
            descr.format = WorkchainFormat::Basic(rtos_block::WorkchainFormat1::with_params(-1, 1));
        });
        let error = mode.validate_local_workchain_execution(0).unwrap_err().to_string();
        assert!(error.contains("requires vm_mode=0"), "{error}");

        let genesis =
            with_workchain0(&config, |descr| descr.zerostate_root_hash = UInt256::default());
        let error =
            config.validate_workchain_execution_transition(&genesis).unwrap_err().to_string();
        assert!(error.contains("changes zerostate_root_hash"), "{error}");

        let mut removed = config.clone();
        removed
            .set_config(ConfigParamEnum::ConfigParam12(ConfigParam12 {
                workchains: Default::default(),
            }))
            .unwrap();
        let error =
            config.validate_workchain_execution_transition(&removed).unwrap_err().to_string();
        assert!(error.contains("removes its execution descriptor"), "{error}");
    }
}

#[test]
fn target_config_unknown_auth_policy_fails_closed() {
    for net in NETWORKS {
        let config = target_config(net);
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
        let error = admit(net, &unknown).unwrap_err().to_string();
        assert!(error.contains("invalid AUTH policy profile"), "{error}");
        assert!(!unknown.config_data_is_valid(false, None));
        assert!(validate_auth_policy_admission(Ok(&unknown), Some(Ok(&config))).is_err());

        // Version 16 and later require the policy: removing it is refused
        // standalone and as a transition.
        let mut absent = config.clone();
        absent.config_params.remove(48u32.write_to_bitstring().unwrap()).unwrap();
        let error = admit(net, &absent).unwrap_err().to_string();
        assert!(error.contains("AUTH policy is required"), "{error}");
        assert!(validate_auth_policy_admission(Ok(&absent), Some(Ok(&config))).is_err());

        // The policy must stay mandatory.
        let mut optional = config.clone();
        let mut mandatory = config.mandatory_params().unwrap();
        assert!(mandatory.remove(&48u32).unwrap());
        optional
            .set_config(ConfigParamEnum::ConfigParam9(ConfigParam9 { mandatory_params: mandatory }))
            .unwrap();
        let error = admit(net, &optional).unwrap_err().to_string();
        assert!(error.contains("mandatory and critical"), "{error}");

        // Another network's policy is not a transition of this one.
        let mut foreign = config.clone();
        let mut other = policy.clone();
        other.network = UInt256::from([0x5a; 32]);
        foreign.set_config(ConfigParamEnum::ConfigParam48(other)).unwrap();
        admit(net, &foreign).unwrap();
        assert!(validate_auth_policy_admission(Ok(&foreign), Some(Ok(&config))).is_err());
    }
}

#[test]
fn target_param8_is_fully_defined_for_the_node() {
    for net in NETWORKS {
        let config = target_config(net);
        assert!(config.has_capabilities());
        assert_eq!(config.global_version(), net.global_version, "{}", net.name);
        assert_eq!(config.capabilities(), 0x1ee, "{}", net.name);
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
        assert_eq!(
            enabled,
            config.capabilities(),
            "every enabled capability is a named capability"
        );
        assert_eq!(config.capabilities() & !supported_capabilities(), 0);
        assert!(config.global_version() <= supported_version());

        for is_masterchain in [true, false] {
            let execution = from_chain(&config, is_masterchain).unwrap();
            assert_eq!(execution.global_version(), net.global_version, "{}", net.name);
            assert_eq!(execution.capabilites(), 0x1ee);
        }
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
    for net in NETWORKS {
        let target = target_config(net);
        let rows: Vec<Value> =
            net.txn_effects.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        assert_eq!(rows.len(), 18, "{}", net.name);
        let mut authentic = std::collections::HashMap::new();
        let mut changed = Vec::new();
        for row in &rows {
            let id = row["id"].as_str().unwrap();
            let config = row_config(&target, row);
            let effects = execute(&config, &row["context"]);
            assert_eq!(
                effects, row["effects"],
                "{} {id}: node execution differs from the reference",
                net.name
            );
            let (variant, case) = id.split_once('/').unwrap();
            if variant == "authentic" {
                assert!(row["param8"].is_null());
                authentic.insert(case.to_string(), effects);
            } else if authentic[case] != effects {
                changed.push(id.to_string());
            }
        }
        // ConfigParam8 decides these effects on both implementations.
        assert_eq!(changed, net.param8_decided, "{}", net.name);
    }
}

fn local_key_block(
    seqno: u32,
    root: &str,
    file: &str,
    bytes: &[u8],
) -> crate::block_proof::BlockProofStuff {
    let id = BlockIdExt {
        shard_id: ShardIdent::with_tagged_prefix(MASTERCHAIN_ID, SHARD_FULL).unwrap(),
        seq_no: seqno,
        root_hash: root.parse().unwrap(),
        file_hash: file.parse().unwrap(),
    };
    crate::block_proof::BlockProofStuff::deserialize(&id, bytes.to_vec(), false).unwrap()
}

/// The configuration in force on the local network: a key block of the live
/// chain, whose identity its validators sign in a certificate checked against
/// the previous key block, carries the same governance parameters as the
/// pinned zero state.
#[test]
fn local_key_block_governance_equals_the_pinned_zero_state() {
    let earlier = local_key_block(
        1137668,
        "2ae2c89c48fd8179b977087a321cd4f91da827e3eec56c9ae9c162d84035ef99",
        "a39665d3562619588a3148ec0d0a7c7bd406366656e69e2a683a73871ffb3ca5",
        include_bytes!("static/local_pq_proofs/proof__1137668"),
    );
    let key = local_key_block(
        1137818,
        "309927312b81ec58953279d8f2ed51edf25d525ce6ede60182993e28c2303801",
        "0c5ca8c13d2739c7e13ac8a3a5eb9a1cd92e7da166fe7401547a9ff538d1d7bc",
        include_bytes!("static/local_pq_proofs/proof__1137818"),
    );
    let authority =
        crate::block_proof::BootstrapAuthority::from_checkpoint(earlier.id(), earlier.clone())
            .unwrap();
    authority.advance_key_block(key.id(), key.clone()).unwrap();
    // The proof prunes the configuration. The full key block is bound to the
    // signed identity by its file hash and root hash.
    let block = crate::block::BlockStuff::deserialize_block_checked(
        key.id().clone(),
        Arc::new(include_bytes!("static/local_pq_proofs/block__1137818").to_vec()),
    )
    .unwrap();
    block.verify_expected_id(key.id()).unwrap();
    assert_eq!(block.block().unwrap().global_id(), 3);

    let live = block.read_config_params().unwrap();
    let pinned = target_config(&LOCAL);
    // Version and capabilities, mandatory parameters, workchains and the AUTH
    // policy: every parameter the admission and execution checks read.
    for index in [8u32, 9, 12, 48] {
        let key = index.write_to_bitstring().unwrap();
        let live_value = live.config_params.get(key.clone()).unwrap();
        assert!(live_value.is_some(), "ConfigParam{index} is missing from the key block");
        assert_eq!(live_value, pinned.config_params.get(key).unwrap(), "ConfigParam{index}");
    }
    assert_eq!((live.global_version(), live.capabilities()), (17, 0x1ee));
    for is_masterchain in [true, false] {
        let execution = from_chain(&live, is_masterchain).unwrap();
        assert_eq!((execution.global_version(), execution.capabilites()), (17, 0x1ee));
    }
    admit(&LOCAL, &live).unwrap();
    live.validate_local_workchain_execution(0).unwrap();
    validate_auth_policy_admission(Ok(&live), Some(Ok(&pinned))).unwrap();
    pinned.validate_workchain_execution_transition(&live).unwrap();
}
