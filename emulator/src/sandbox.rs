/*
 * Copyright (C) 2026 RTOS contributors.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
//! Local experiment runs on the node's own executor and VM.
//!
//! [`Emulator`] is the one execution path behind both the C ABI in this crate
//! and the `rtos-sandbox` command. It runs `rtos_executor` and `rtos_vm`, the
//! same crates the collator and the validator link, on a copy of one account.
//! It never opens a node database, a network socket or a key store.
//!
//! An experiment is described by an [`ExperimentProfile`]: a JSON document of
//! its own kind, separate from the node configuration. A profile must say
//! `"kind": "experiment"`, may hold only the keys listed in
//! [`PROFILE_KEYS`], and a node configuration file is refused by name.
//!
//! `ignore_chksig` makes every signature check succeed. It exists for fee and
//! behaviour experiments only; production executors never set it.

use rtos_block::{
    base64_decode, base64_encode, fail, read_single_root_boc, write_boc, Cell, ConfigParams,
    Deserializable, HashUpdate, HashmapE, Result, Serializable, ShardAccount, SliceData,
    TransactionTickTock, UInt256,
};
use rtos_executor::{
    BlockchainConfig, ExecuteParams, ExecutorError, OrdinaryTransactionExecutor,
    TickTockTransactionExecutor, TransactionExecutor,
};
use rtos_vm::{
    executor::BehaviorModifiers,
    smart_contract_info::PrevBlocksInfo,
    stack::{read_stack_item, StackItem},
};
use serde_json::{json, Map, Value};

/// The value `kind` must hold in every experiment profile.
pub const PROFILE_KIND: &str = "experiment";

/// Every key an experiment profile may hold.
pub const PROFILE_KEYS: &[&str] = &[
    "kind",
    "config_params_boc",
    "shard_account_boc",
    "message_boc",
    "is_tock",
    "now",
    "lt",
    "rand_seed",
    "libs_boc",
    "prev_blocks_info_boc",
    "ignore_chksig",
];

/// Keys that only a node configuration holds. A file carrying any of them is
/// refused as a node configuration rather than as an unknown profile key, so
/// a production config can never be mistaken for an experiment.
pub const NODE_CONFIG_KEYS: &[&str] = &[
    "log_config_name",
    "ton_global_config_name",
    "internal_db_path",
    "ip_address",
    "adnl_node",
    "validator_keys",
    "control_server",
    "control_server_port",
    "liteserver",
    "json_rpc_server",
    "boot_from_zerostate",
    "secrets_vault_config",
];

/// The largest BoC a profile may carry in one field, after base64 decoding.
pub const MAX_PROFILE_BOC_BYTES: usize = 16 * 1024 * 1024;

/// One local execution context: configuration, block parameters and the
/// experiment-only CHKSIG switch.
#[derive(Default)]
pub struct Emulator {
    pub(crate) config_params: ConfigParams,
    pub(crate) unixtime: u32,
    pub(crate) lt: u64,
    pub(crate) rand_seed: UInt256,
    pub(crate) ignore_chksig: bool,
    pub(crate) prev_blocks_info: PrevBlocksInfo,
    pub(crate) libs: Option<Cell>,
}

/// What a profile asks to run.
pub struct ExperimentProfile {
    emulator: Emulator,
    shard_account: ShardAccount,
    message: Option<Cell>,
    is_tock: bool,
}

pub(crate) fn decode_boc(base64: &str) -> Result<Cell> {
    let data = base64_decode(base64.as_bytes())?;
    if data.len() > MAX_PROFILE_BOC_BYTES {
        fail!("BoC of {} bytes exceeds the {} byte limit", data.len(), MAX_PROFILE_BOC_BYTES)
    }
    read_single_root_boc(data)
}

/// The 13th c7 element: a tuple, or an empty tuple when the value is not one.
pub(crate) fn prev_blocks_info_from_cell(cell: Cell) -> Result<PrevBlocksInfo> {
    let info = read_stack_item(&mut SliceData::load_cell(cell)?)?;
    Ok(if info.is_tuple() {
        PrevBlocksInfo::Tuple(info)
    } else {
        PrevBlocksInfo::Tuple(StackItem::tuple(Vec::new()))
    })
}

fn string_field<'a>(object: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => fail!("profile key {key:?} must be a string"),
    }
}

fn required_string<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    match string_field(object, key)? {
        Some(value) if !value.is_empty() => Ok(value),
        _ => fail!("profile key {key:?} is required"),
    }
}

fn u64_field(object: &Map<String, Value>, key: &str) -> Result<Option<u64>> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => match value.as_u64() {
            Some(number) => Ok(Some(number)),
            None => fail!("profile key {key:?} must be a non-negative integer"),
        },
    }
}

fn bool_field(object: &Map<String, Value>, key: &str) -> Result<bool> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => fail!("profile key {key:?} must be true or false"),
    }
}

impl ExperimentProfile {
    /// Parses and checks a profile. Every error names the offending key.
    pub fn from_json(text: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(text)
            .map_err(|err| rtos_block::error!("profile is not valid JSON: {err}"))?;
        let Value::Object(object) = value else { fail!("profile must be a JSON object") };
        let node_keys: Vec<&str> =
            NODE_CONFIG_KEYS.iter().copied().filter(|key| object.contains_key(*key)).collect();
        if !node_keys.is_empty() {
            fail!(
                "this is a node configuration (it holds {}), not an experiment profile; \
                 the sandbox never reads node configuration",
                node_keys.join(", ")
            )
        }
        if let Some(unknown) = object.keys().find(|key| !PROFILE_KEYS.contains(&key.as_str())) {
            fail!("profile key {unknown:?} is not part of an experiment profile")
        }
        match string_field(&object, "kind")? {
            Some(PROFILE_KIND) => {}
            Some(other) => fail!("profile kind must be {PROFILE_KIND:?}, not {other:?}"),
            None => fail!("profile key \"kind\" is required and must be {PROFILE_KIND:?}"),
        }
        let config_params =
            ConfigParams::with_root(decode_boc(required_string(&object, "config_params_boc")?)?)?;
        let shard_account = ShardAccount::construct_from_cell(decode_boc(required_string(
            &object,
            "shard_account_boc",
        )?)?)?;
        let message = match string_field(&object, "message_boc")? {
            Some(boc) if !boc.is_empty() => Some(decode_boc(boc)?),
            _ => None,
        };
        let is_tock = bool_field(&object, "is_tock")?;
        if message.is_some() && is_tock {
            fail!("a profile with \"message_boc\" runs an ordinary transaction; \"is_tock\" must be false")
        }
        let unixtime = match u64_field(&object, "now")? {
            Some(now) => u32::try_from(now)
                .map_err(|_| rtos_block::error!("profile key \"now\" exceeds 32 bits"))?,
            None => 0,
        };
        let lt = u64_field(&object, "lt")?.unwrap_or(0);
        let rand_seed = match string_field(&object, "rand_seed")? {
            Some(seed) => {
                if seed.len() != 64 || !seed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    fail!("profile key \"rand_seed\" must be 64 hexadecimal digits")
                }
                seed.parse::<UInt256>()?
            }
            None => UInt256::default(),
        };
        let libs = match string_field(&object, "libs_boc")? {
            Some(boc) if !boc.is_empty() => Some(decode_boc(boc)?),
            _ => None,
        };
        let prev_blocks_info = match string_field(&object, "prev_blocks_info_boc")? {
            Some(boc) if !boc.is_empty() => prev_blocks_info_from_cell(decode_boc(boc)?)?,
            _ => PrevBlocksInfo::default(),
        };
        let ignore_chksig = bool_field(&object, "ignore_chksig")?;
        Ok(Self {
            emulator: Emulator {
                config_params,
                unixtime,
                lt,
                rand_seed,
                ignore_chksig,
                prev_blocks_info,
                libs,
            },
            shard_account,
            message,
            is_tock,
        })
    }

    pub fn ignore_chksig(&self) -> bool {
        self.emulator.ignore_chksig
    }

    /// Runs the experiment. The result is the emulator ABI's JSON object with
    /// a `sandbox` object added that records the profile switches in force.
    pub fn run(self) -> Result<Value> {
        let ignore_chksig = self.emulator.ignore_chksig;
        let mut result =
            self.emulator.emulate_transaction(self.shard_account, self.message, self.is_tock)?;
        if let Value::Object(object) = &mut result {
            object.insert(
                "sandbox".to_string(),
                json!({ "kind": PROFILE_KIND, "ignore_chksig": ignore_chksig }),
            );
        }
        Ok(result)
    }
}

impl Emulator {
    pub(crate) fn new(config_params: ConfigParams) -> Self {
        Emulator { config_params, ..Default::default() }
    }

    /// The behaviour modifiers an emulation runs with. Only this experiment
    /// path and the RPC fee estimate on an account copy ever set them.
    pub(crate) fn behavior_modifiers(&self) -> BehaviorModifiers {
        BehaviorModifiers { chksig_always_succeed: self.ignore_chksig }
    }

    /// Contract execution needs a deeper stack than the caller's thread is
    /// guaranteed to have, so the emulation runs on its own thread.
    pub(crate) fn emulate_transaction(
        &self,
        shard_acc: ShardAccount,
        in_msg_cell: Option<Cell>,
        is_tock: bool,
    ) -> Result<Value> {
        rtos_vm::run_with_execution_stack("emulator", || {
            self.emulate_transaction_here(shard_acc, in_msg_cell, is_tock)
        })?
    }

    fn emulate_transaction_here(
        &self,
        mut shard_acc: ShardAccount,
        in_msg_cell: Option<Cell>,
        is_tock: bool,
    ) -> Result<Value> {
        let config = BlockchainConfig::with_config(self.config_params.clone())
            .inspect_err(|err| log::error!("Failed to create BlockchainConfig: {err}"))?;

        let dict_hash_min_cells = config.size_limits_config().acc_state_cells_for_storage_dict;
        let block_version = config.block_version();
        let executor: Box<dyn TransactionExecutor> = if in_msg_cell.is_some() {
            Box::new(OrdinaryTransactionExecutor::new(config))
        } else {
            Box::new(TickTockTransactionExecutor::new(config, TransactionTickTock::new(is_tock)))
        };
        let last_tr_lt = self.lt;
        let block_lt = last_tr_lt.saturating_sub(last_tr_lt % 1_000_000);
        let mut account = shard_acc
            .read_account()
            .inspect_err(|err| log::error!("Failed to read account: {err}"))?;
        let params = ExecuteParams {
            // an empty account is a new one to the reference emulator
            new_in_block: account.is_none(),
            block_lt,
            last_tr_lt,
            block_unixtime: self.unixtime,
            seed_block: self.rand_seed.clone(),
            state_libs: HashmapE::with_hashmap(256, self.libs.clone()),
            behavior_modifiers: Some(self.behavior_modifiers()),
            prev_blocks_info: self.prev_blocks_info.clone(),
            ..Default::default()
        };
        let now = std::time::Instant::now();
        let result = executor.execute_with_params(in_msg_cell, &mut account, params);
        let elapsed_time = i64::try_from(now.elapsed().as_micros()).unwrap_or(i64::MAX);
        let result = match result {
            Ok(mut transaction) => {
                account.finalize_storage_stat(block_version, dict_hash_min_cells)?;
                transaction.set_prev_trans_lt(shard_acc.last_trans_lt());
                transaction.set_prev_trans_hash(shard_acc.last_trans_hash().clone());
                let old_hash = shard_acc.account_hash();
                shard_acc.write_account(&account)?;
                let new_hash = shard_acc.account_hash();
                let hash_update = HashUpdate::with_hashes(old_hash, new_hash);
                transaction.write_state_update(&hash_update)?;
                let tr_cell = transaction.serialize()?;
                shard_acc.set_last_trans_hash(tr_cell.repr_hash().clone());
                shard_acc.set_last_trans_lt(transaction.logical_time());
                let actions = json!(null);
                json!({
                    "success": true,
                    "transaction": base64_encode(write_boc(&tr_cell)?),
                    "shard_account": shard_acc.write_to_base64()?,
                    "vm_log": "",
                    "actions": actions,
                    "elapsed_time": elapsed_time,
                })
            }
            Err(err) => {
                if let Some(vm_exit_code) = err
                    .downcast_ref::<ExecutorError>()
                    .and_then(ExecutorError::external_rejection_code)
                {
                    json!({
                        "success": false,
                        "error": "External message not accepted by smart contract",
                        "external_not_accepted": true,
                        "vm_log": "",
                        "vm_exit_code": vm_exit_code,
                        "elapsed_time": elapsed_time,
                    })
                } else {
                    json!({
                        "success": false,
                        "error": err.to_string(),
                        "external_not_accepted": false,
                    })
                }
            }
        };
        Ok(result)
    }
}
