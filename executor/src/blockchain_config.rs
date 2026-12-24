/*
 * RTOS project modifications (2026-10-10): project naming and storage fee integration.
 * Storage fee adaptation: Copyright (C) 2026 TOS Blockchain Teams.
 * Copyright (C) 2019-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use num::BigInt;
use rtos_block::{
    accrued_storage_fee, fail, AccountId, BurningConfig, Coins, ConfigParam18, ConfigParamEnum,
    ConfigParams, FundamentalSmcAddresses, GasLimitsPrices, GlobalCapabilities, Mask,
    MsgAddressInt, MsgForwardPrices, Result, SizeLimitsConfig, StorageInfo, StoragePrices, UInt256,
};

pub(crate) trait DefaultConfig {
    /// Get default value for masterchain
    fn default_mc() -> Self;
    /// Get default value for workchains
    fn default_wc() -> Self;
}

impl DefaultConfig for MsgForwardPrices {
    fn default_mc() -> Self {
        MsgForwardPrices {
            lump_price: 10000000,
            bit_price: 655360000,
            cell_price: 65536000000,
            ihr_price_factor: 98304,
            first_frac: 21845,
            next_frac: 21845,
        }
    }

    fn default_wc() -> Self {
        MsgForwardPrices {
            lump_price: 1000000,
            bit_price: 65536000,
            cell_price: 6553600000,
            ihr_price_factor: 98304,
            first_frac: 21845,
            next_frac: 21845,
        }
    }
}

#[derive(Clone)]
pub struct AccStoragePrices {
    prices: Vec<StoragePrices>,
}

impl Default for AccStoragePrices {
    fn default() -> Self {
        AccStoragePrices {
            prices: vec![StoragePrices {
                utime_since: 0,
                bit_price_ps: 1,
                cell_price_ps: 500,
                mc_bit_price_ps: 1000,
                mc_cell_price_ps: 500000,
            }],
        }
    }
}

impl AccStoragePrices {
    /// Calculate storage fee for provided data
    pub fn calc_storage_fees(
        &self,
        cells: u64,
        bits: u64,
        last_paid: u32,
        now: u32,
        is_masterchain: bool,
    ) -> Result<u128> {
        let fee: BigInt =
            accrued_storage_fee(&self.prices, cells, bits, last_paid, now, false, is_masterchain)?;
        Ok(fee.try_into()?)
    }

    fn with_config(config: &ConfigParam18) -> Result<Self> {
        let prices = config.prices()?;
        Ok(AccStoragePrices { prices })
    }
}

impl DefaultConfig for GasLimitsPrices {
    fn default_mc() -> Self {
        GasLimitsPrices {
            gas_price: 655360000,
            flat_gas_limit: 100,
            flat_gas_price: 1000000,
            gas_limit: 1000000,
            special_gas_limit: 10000000,
            gas_credit: 10000,
            block_gas_limit: 10000000,
            freeze_due_limit: 100000000,
            delete_due_limit: 1000000000,
            max_gas_threshold: 10000000000,
        }
    }

    fn default_wc() -> Self {
        GasLimitsPrices {
            gas_price: 65536000,
            flat_gas_limit: 100,
            flat_gas_price: 100000,
            gas_limit: 1000000,
            special_gas_limit: 1000000,
            gas_credit: 10000,
            block_gas_limit: 10000000,
            freeze_due_limit: 100000000,
            delete_due_limit: 1000000000,
            max_gas_threshold: 1000000000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rtos_block::{
        base64_decode, read_single_root_boc, ConfigParam31, ConfigParam8, GlobalVersion,
        SUPPORTED_VERSION,
    };
    use serde_json::Value;

    #[test]
    fn software_version_is_independent_of_execution_config() -> Result<()> {
        assert_eq!(SUPPORTED_VERSION, 17);
        assert_eq!(BlockchainConfig::default().global_version(), 16);

        let row: Value = serde_json::from_str(
            include_str!("tests/data/conformance/txn/fixtures/storage-hash-version-boundary.jsonl")
                .lines()
                .next()
                .unwrap(),
        )?;
        let raw_config = base64_decode(row["context"]["config"].as_str().unwrap())?;
        let mut config = ConfigParams::with_root(read_single_root_boc(raw_config)?)?;
        for version in [16, 17] {
            let global_version = GlobalVersion { version, capabilities: config.capabilities() };
            config.set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 { global_version }))?;
            assert_eq!(
                BlockchainConfig::with_config(config.clone())?.global_version(),
                version as i32
            );
        }
        Ok(())
    }

    #[test]
    fn optional_fundamental_contracts_keep_config_account_special() -> Result<()> {
        let row: Value = serde_json::from_str(
            include_str!("tests/data/conformance/txn/fixtures/storage-hash-version-boundary.jsonl")
                .lines()
                .next()
                .unwrap(),
        )?;
        let raw_config = base64_decode(row["context"]["config"].as_str().unwrap())?;
        let mut config = ConfigParams::with_root(read_single_root_boc(raw_config)?)?;
        let extra_account = AccountId::from([0x42; 32]);
        let mut fundamental = ConfigParam31::default();
        fundamental.add_address(extra_account.clone());
        config.set_config(ConfigParamEnum::ConfigParam31(fundamental))?;
        let with_list = BlockchainConfig::with_config(config.clone())?;
        assert!(with_list.is_special_account(true, &extra_account)?);

        config.update_param(31, |entry| *entry = None)?;
        let config_account = config.config_addr.clone();
        let without_list = BlockchainConfig::with_config(config)?;
        assert!(without_list.is_special_account(true, &config_account)?);
        assert!(!without_list.is_special_account(true, &extra_account)?);
        Ok(())
    }

    /// An explicitly chosen version or capability mask, as tools and isolated
    /// tests select, applies to that one configuration: it changes neither the
    /// standalone default nor the prices and limits, which come only from the
    /// configuration parameters.
    #[test]
    fn explicit_version_selection_changes_neither_defaults_nor_prices() -> Result<()> {
        fn prices(config: &BlockchainConfig) -> Vec<String> {
            let storage = |config: &BlockchainConfig| {
                [(false, 86_400), (true, 86_400), (false, 31_536_000), (true, 31_536_000)]
                    .into_iter()
                    .map(|(mc, now)| {
                        config.storage_prices.calc_storage_fees(1_000, 100_000, 0, now, mc)
                    })
                    .map(|fee| format!("{fee:?}"))
                    .collect::<Vec<_>>()
            };
            let mut out = vec![
                format!("{:?}", config.get_gas_config(true)),
                format!("{:?}", config.get_gas_config(false)),
                format!("{:?}", config.get_fwd_prices(true)),
                format!("{:?}", config.get_fwd_prices(false)),
                format!("{:?}", config.size_limits_config()),
            ];
            out.extend(storage(config));
            out
        }
        let default = BlockchainConfig::default();
        let default_view = (default.global_version(), default.capabilites(), prices(&default));
        assert_eq!((default_view.0, default_view.1), (16, 0x1ee));

        let row: Value = serde_json::from_str(
            include_str!("tests/data/conformance/txn/fixtures/storage-hash-version-boundary.jsonl")
                .lines()
                .next()
                .ok_or_else(|| rtos_block::error!("empty fixture"))?,
        )?;
        let raw_config = base64_decode(
            row["context"]["config"].as_str().ok_or_else(|| rtos_block::error!("no config"))?,
        )?;
        let mut config = ConfigParams::with_root(read_single_root_boc(raw_config)?)?;
        // Move every gas and forwarding price away from the defaults.
        let overflow = || rtos_block::error!("price overflow");
        for (index, masterchain) in [(20, true), (21, false)] {
            let mut gas = config.gas_prices(masterchain)?;
            let step = index - 19;
            gas.gas_price = gas.gas_price.checked_add(65_536 * step).ok_or_else(overflow)?;
            gas.flat_gas_price = gas.flat_gas_price.checked_add(step).ok_or_else(overflow)?;
            config.set_config(if masterchain {
                ConfigParamEnum::ConfigParam20(gas)
            } else {
                ConfigParamEnum::ConfigParam21(gas)
            })?;
        }
        for (index, masterchain) in [(24, true), (25, false)] {
            let mut fwd = config.fwd_prices(masterchain)?;
            let step = index - 23;
            fwd.lump_price = fwd.lump_price.checked_add(step).ok_or_else(overflow)?;
            fwd.bit_price = fwd.bit_price.checked_add(step).ok_or_else(overflow)?;
            config.set_config(if masterchain {
                ConfigParamEnum::ConfigParam24(fwd)
            } else {
                ConfigParamEnum::ConfigParam25(fwd)
            })?;
        }
        let from_chain = BlockchainConfig::with_config(config.clone())?;
        let chain_prices = prices(&from_chain);
        // Each price set now differs from the standalone default, so
        // substituting a default for a configured value is visible.
        for (index, (chain, default)) in
            chain_prices.iter().zip(&default_view.2).take(4).enumerate()
        {
            assert_ne!(chain, default, "price set {index} equals the default");
        }
        for (version, capabilities) in [(19, u64::MAX), (SUPPORTED_VERSION as i32 + 1, 0), (1, 0)] {
            let explicit = BlockchainConfig::with_params(capabilities, version, config.clone())?;
            assert_eq!(explicit.global_version(), version);
            assert_eq!(explicit.capabilites(), capabilities);
            assert_eq!(prices(&explicit), chain_prices, "v{version} changed prices or limits");
            // The chain configuration and the default are unchanged afterwards.
            assert_eq!(
                BlockchainConfig::with_config(config.clone())?.global_version(),
                from_chain.global_version()
            );
            let default = BlockchainConfig::default();
            assert_eq!(
                (default.global_version(), default.capabilites(), prices(&default)),
                default_view
            );
        }
        Ok(())
    }

    #[test]
    fn calc_storage_fees_rounds_after_summing_intervals() {
        let prices = AccStoragePrices {
            prices: vec![
                StoragePrices {
                    utime_since: 1,
                    bit_price_ps: 0,
                    cell_price_ps: 1,
                    mc_bit_price_ps: 0,
                    mc_cell_price_ps: 1,
                },
                StoragePrices {
                    utime_since: 2,
                    bit_price_ps: 0,
                    cell_price_ps: 1,
                    mc_bit_price_ps: 0,
                    mc_cell_price_ps: 1,
                },
            ],
        };

        let fee = prices.calc_storage_fees(1, 0, 1, 65_537, false).unwrap();

        assert_eq!(fee, 1);
    }
}

/// Blockchain configuration parameters
#[derive(Clone)]
pub struct BlockchainConfig {
    gas_prices_mc: GasLimitsPrices,
    gas_prices_wc: GasLimitsPrices,
    fwd_prices_mc: MsgForwardPrices,
    fwd_prices_wc: MsgForwardPrices,
    storage_prices: AccStoragePrices,
    burning_cfg: Option<BurningConfig>,
    special_contracts: FundamentalSmcAddresses,
    limits: SizeLimitsConfig,
    capabilities: u64,
    global_version: i32,
    raw_config: ConfigParams,
    pub deferring_enabled: bool,
}

impl Default for BlockchainConfig {
    fn default() -> Self {
        let capabilities = 0x1ee;
        BlockchainConfig {
            gas_prices_mc: GasLimitsPrices::default_mc(),
            gas_prices_wc: GasLimitsPrices::default_wc(),
            fwd_prices_mc: MsgForwardPrices::default_mc(),
            fwd_prices_wc: MsgForwardPrices::default_wc(),
            storage_prices: AccStoragePrices::default(),
            burning_cfg: None,
            special_contracts: Self::get_default_special_contracts(),
            limits: Default::default(),
            raw_config: Self::get_defult_raw_config(),
            // Standalone execution keeps the current network defaults until CP8 is supplied.
            global_version: 16,
            capabilities,
            deferring_enabled: capabilities.bit(GlobalCapabilities::CapDeferMessages as u64),
        }
    }
}

impl BlockchainConfig {
    fn get_default_special_contracts() -> FundamentalSmcAddresses {
        let mut map = FundamentalSmcAddresses::default();
        map.add_key(&UInt256::with_array([0x33u8; 32])).unwrap();
        map.add_key(&UInt256::with_array([0x66u8; 32])).unwrap();
        map.add_key(
            &"34517C7BDF5187C55AF4F8B61FDC321588C7AB768DEE24B006DF29106458D7CF"
                .parse::<UInt256>()
                .unwrap(),
        )
        .unwrap();
        map
    }

    fn get_defult_raw_config() -> ConfigParams {
        ConfigParams { config_addr: [0x55; 32].into(), ..ConfigParams::default() }
    }

    /// Create `BlockchainConfig` struct with `ConfigParams` taken from blockchain
    pub fn with_config(config: ConfigParams) -> Result<Self> {
        Self::with_params(config.capabilities(), config.global_version(), config)
    }

    /// Create execution rules with the native signed global-version semantics.
    /// ConfigParams::global_version() interprets the uint32 ConfigParam8 field.
    pub fn with_params(
        capabilities: u64,
        global_version: i32,
        config: ConfigParams,
    ) -> Result<Self> {
        Self::with_params_for_shard(capabilities, global_version, config, true)
    }

    /// Shardchain transactions cannot treat accounts as masterchain special contracts.
    /// Their partial configuration proofs therefore need not contain parameter31.
    pub fn with_params_for_shard(
        capabilities: u64,
        global_version: i32,
        config: ConfigParams,
        is_masterchain: bool,
    ) -> Result<Self> {
        log::debug!(
            "Creating BlockchainConfig: capabilities={capabilities:#x}, block_version={global_version}"
        );
        let burning_cfg = match config.config(5)? {
            Some(ConfigParamEnum::ConfigParam5(burning_cfg)) => Some(burning_cfg),
            _ => None,
        };
        Ok(BlockchainConfig {
            gas_prices_mc: config.gas_prices(true)?,
            gas_prices_wc: config.gas_prices(false)?,
            fwd_prices_mc: config.fwd_prices(true)?,
            fwd_prices_wc: config.fwd_prices(false)?,
            storage_prices: AccStoragePrices::with_config(&config.storage_prices()?)?,
            burning_cfg,
            limits: config.size_limits_config()?,
            special_contracts: if is_masterchain {
                config.fundamental_smc_addr()?
            } else {
                Default::default()
            },
            capabilities,
            global_version,
            raw_config: config,
            deferring_enabled: capabilities.bit(GlobalCapabilities::CapDeferMessages as u64),
        })
    }

    pub fn global_version(&self) -> i32 {
        self.global_version
    }

    /// Get `MsgForwardPrices` for message forward fee calculation
    pub fn get_fwd_prices(&self, is_masterchain: bool) -> &MsgForwardPrices {
        if is_masterchain {
            &self.fwd_prices_mc
        } else {
            &self.fwd_prices_wc
        }
    }

    pub fn size_limits_config(&self) -> &SizeLimitsConfig {
        &self.limits
    }

    pub fn burning_config(&self) -> Option<&BurningConfig> {
        self.burning_cfg.as_ref()
    }

    /// Calculate gas fee for account
    pub fn calc_gas_fee(&self, gas_used: u64, address: &MsgAddressInt) -> Result<u128> {
        self.get_gas_config(address.is_masterchain()).calc_gas_fee(gas_used)
    }

    /// Get `GasLimitsPrices` for account gas fee calculation
    pub fn get_gas_config(&self, is_masterchain: bool) -> &GasLimitsPrices {
        if is_masterchain {
            &self.gas_prices_mc
        } else {
            &self.gas_prices_wc
        }
    }

    /// Calculate account storage fee
    pub fn calc_storage_fees(
        &self,
        storage: &StorageInfo,
        is_masterchain: bool,
        now: u32,
    ) -> Result<Coins> {
        let storage_fee = self.storage_prices.calc_storage_fees(
            storage.used().cells(),
            storage.used().bits(),
            storage.last_paid(),
            now,
            is_masterchain,
        )?;
        Coins::try_from(storage_fee)
    }

    /// Check if account is special account
    pub fn is_special_account(&self, is_masterchain: bool, account_id: &AccountId) -> Result<bool> {
        if is_masterchain {
            // special account adresses are stored in hashmap
            // config account is special too
            Ok(&self.raw_config.config_addr == account_id
                || self.special_contracts.get(account_id)?.is_some())
        } else {
            Ok(false)
        }
    }

    pub fn block_version(&self) -> i32 {
        self.global_version
    }

    pub fn raw_config(&self) -> &ConfigParams {
        &self.raw_config
    }

    pub fn has_capability(&self, capability: GlobalCapabilities) -> bool {
        (self.capabilities & (capability as u64)) != 0
    }

    pub fn capabilites(&self) -> u64 {
        self.capabilities
    }

    pub(crate) fn check_fixed_prefix_length(&self, fixed_prefix_length: u32) -> Result<()> {
        if fixed_prefix_length > self.limits.max_acc_fixed_prefix_length as u32 {
            fail!(
                "fixed prefix length {fixed_prefix_length} more than {}",
                self.limits.max_acc_fixed_prefix_length
            )
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/test_storage_fees.rs"]
mod storage_fee_tests;

#[cfg(test)]
#[path = "tests/test_receive_rules.rs"]
mod receive_rules_tests;

#[cfg(test)]
impl BlockchainConfig {
    pub(crate) fn force_state_rollback(&mut self) {
        self.limits.max_mc_acc_state_cells = 0;
    }

    pub(crate) fn send_fixture(&mut self, cells: u32, bits: u32, total: u32, cell_price: u64) {
        let config = self;
        config.fwd_prices_mc = MsgForwardPrices::default_mc();
        config.fwd_prices_wc = MsgForwardPrices::default_wc();
        config.limits.max_msg_cells = cells;
        config.limits.max_msg_bits = bits;
        config.limits.max_total_msg_cells = total;
        config.limits.max_total_msg_bits = 1 << 23;
        config.fwd_prices_mc.cell_price = cell_price;
        config.fwd_prices_wc.cell_price = cell_price;
    }
}
