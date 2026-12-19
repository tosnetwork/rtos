// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Transaction execution is governed by authenticated chain configuration.
use rtos_block::{BlockLimits, Coins, ConfigParams, FundamentalSmcAddresses, Result, ShardIdent};
use rtos_executor::BlockchainConfig;

/// The execution rules a block producer and a block validator both derive
/// from the authenticated masterchain configuration, as the native
/// `FetchConfigParams` serves both. Each rule has exactly one source here, so
/// a missing or malformed parameter fails, or defaults, identically on both
/// paths.
pub(super) struct ExecutionRules {
    /// Gas, forward and storage prices, size limits, version and capabilities.
    pub(super) transaction: BlockchainConfig,
    pub(super) block_limits: BlockLimits,
    /// Fundamental smart contracts; only a masterchain block has them.
    pub(super) special_contracts: FundamentalSmcAddresses,
    /// The block creation fee the block's value flow must declare.
    pub(super) creation_reward: Coins,
}

impl ExecutionRules {
    pub(super) fn from_chain(config: &ConfigParams, shard: &ShardIdent) -> Result<Self> {
        config.validate_local_workchain_execution(shard.workchain_id())?;
        let is_masterchain = shard.is_masterchain();
        let transaction = from_chain(config, is_masterchain)?;
        let block_limits = config.block_limits(is_masterchain)?;
        let special_contracts = if is_masterchain {
            config.fundamental_smc_addr()?
        } else {
            FundamentalSmcAddresses::default()
        };
        let creation_reward = super::validator_utils::block_creation_reward(config, shard)?;
        Ok(Self { transaction, block_limits, special_contracts, creation_reward })
    }
}

/// The transaction part of [`ExecutionRules`]. The collator and the validator
/// take it only through [`ExecutionRules::from_chain`]; tests read it alone.
pub(super) fn from_chain(config: &ConfigParams, is_masterchain: bool) -> Result<BlockchainConfig> {
    BlockchainConfig::with_params_for_shard(
        config.capabilities(),
        config.global_version(),
        config.clone(),
        is_masterchain,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtos_block::{
        base64_decode, read_single_root_boc, Cell, Deserializable, HashUpdate, Serializable,
        ShardAccount, LT_ALIGN,
    };
    use rtos_executor::{ExecuteParams, OrdinaryTransactionExecutor, TransactionExecutor};
    use serde_json::Value;

    fn cell(value: &Value) -> Cell {
        read_single_root_boc(base64_decode(value.as_str().unwrap()).unwrap()).unwrap()
    }

    #[test]
    fn authenticated_version_matches_native_transaction_boundary() {
        // The native reference was rerun on ae2f4f74: both rows match. They
        // differ only in ConfigParam8 (v10/v11); a local v16 override changes
        // the account/transaction hashes and must fail this regression.
        let fixture = include_str!(
            "../../../executor/src/tests/data/conformance/txn/fixtures/storage-hash-version-boundary.jsonl"
        );
        let mut hashes = Vec::new();
        for line in fixture.lines() {
            let row: Value = serde_json::from_str(line).unwrap();
            let ctx = &row["context"];
            let config = ConfigParams::with_root(cell(&ctx["config"])).unwrap();
            let config = from_chain(&config, false).unwrap();
            let version = config.block_version();
            let threshold = config.size_limits_config().acc_state_cells_for_storage_dict;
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
            let mut tx = OrdinaryTransactionExecutor::new(config)
                .execute_with_params(Some(cell(&ctx["message"])), &mut account, params)
                .unwrap();
            account.finalize_storage_stat(version, threshold).unwrap();
            tx.set_prev_trans_hash(shard.last_trans_hash().clone());
            tx.set_prev_trans_lt(shard.last_trans_lt());
            shard.write_account(&account).unwrap();
            tx.write_state_update(&HashUpdate::with_hashes(old_hash, shard.account_hash()))
                .unwrap();
            let tx_lt = tx.logical_time();
            let tx = tx.serialize().unwrap();
            shard.set_last_trans_hash(tx.repr_hash().clone());
            shard.set_last_trans_lt(tx_lt);
            let effects = &row["effects"];
            assert_eq!(format!("{:X}", tx.repr_hash()), effects["transaction_hash"]);
            assert_eq!(format!("{:X}", shard.account_hash()), effects["account_hash"]);
            assert_eq!(
                format!("{:X}", shard.serialize().unwrap().repr_hash()),
                effects["shard_account_hash"]
            );
            hashes.push(tx.repr_hash().clone());
        }
        assert_eq!(hashes.len(), 2);
        assert_ne!(hashes[0], hashes[1]);
    }
}
