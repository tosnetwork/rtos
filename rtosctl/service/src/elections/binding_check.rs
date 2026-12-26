// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The check made on chain before a binding is removed.
//!
//! The saved status of a binding can be minutes old, and removing a binding
//! that still validates or has stake in the elector leaves nobody to serve or
//! collect it. So the removal reads the chain again, at one recent block.

use super::{
    providers::{DefaultElectionsProvider, ElectionsProvider, FixedStateProvider},
    runner::{find_validator_entries, stake_obligations, staking_accounts},
};
use crate::runtime_config::{RuntimeConfig, open_nominator_pool, open_wallet};
use anyhow::Context;
use common::{app_config::AppConfig, time_format};
use contracts::{ElectorWrapper, ElectorWrapperImpl, elector::elector_impl::ELECTOR_ADDRESS};
use control_client::client_adnl::{ControlClientAdnl, GetMethodState};
use rtos_block::{ConfigParamEnum, Deserializable, ShardStateUnsplit, ValidatorSet};
use std::sync::Arc;

/// The largest difference between the clock of this host and the creation time
/// of the block the check reads, in seconds.
const MAX_CHECKPOINT_AGE: u64 = 60;

/// What the chain says about a binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BindingUse {
    /// In no validator set, and the elector holds nothing for it.
    Clear,
    /// The elector holds stake or credit of the binding.
    Stake,
    /// The binding is in the current or the next validator set.
    Validator,
}

/// Reads from the chain whether a binding can be removed. An error means that
/// this could not be established.
#[async_trait::async_trait]
pub(crate) trait BindingCheck: Send + Sync {
    async fn binding_use(&self, config: &AppConfig, node: &str) -> anyhow::Result<BindingUse>;
}

/// The check over proven state of the bound node.
pub(crate) struct ChainBindingCheck {
    runtime_cfg: Arc<dyn RuntimeConfig>,
}

impl ChainBindingCheck {
    pub(crate) fn new(runtime_cfg: Arc<dyn RuntimeConfig>) -> Self {
        Self { runtime_cfg }
    }

    /// The staking accounts of the binding as `config` describes it. They are
    /// not taken from the opened wallets and pools, which can be older.
    async fn accounts(&self, config: &AppConfig, node: &str) -> anyhow::Result<Vec<[u8; 32]>> {
        let binding = config.bindings.get(node).context("binding not found")?;
        let wallet_cfg = config
            .wallets
            .get(&binding.wallet)
            .with_context(|| format!("wallet '{}' not found", binding.wallet))?;
        let rpc_client = self.runtime_cfg.rpc_client();
        let wallet =
            open_wallet(wallet_cfg, rpc_client.clone(), self.runtime_cfg.vault(), false).await?;
        let pool = match &binding.pool {
            None => None,
            Some(name) => {
                let pool_cfg =
                    config.pools.get(name).with_context(|| format!("pool '{name}' not found"))?;
                Some(open_nominator_pool(pool_cfg, rpc_client, &wallet.address().await?)?)
            }
        };
        staking_accounts(&wallet, pool.as_ref()).await
    }
}

#[async_trait::async_trait]
impl BindingCheck for ChainBindingCheck {
    async fn binding_use(&self, config: &AppConfig, node: &str) -> anyhow::Result<BindingUse> {
        let accounts = self.accounts(config, node).await?;
        let node_cfg =
            config.nodes.get(node).with_context(|| format!("node '{node}' not found"))?;
        let vault = self.runtime_cfg.vault();
        let mut client =
            ControlClientAdnl::new(node_cfg.to_node_adnl_config(vault.clone()).await?, 4);
        let mut provider =
            DefaultElectionsProvider::new(node_cfg.to_node_adnl_config(vault).await?);
        let result = async {
            let state = client.get_method_state(ELECTOR_ADDRESS).await?.require_proof()?;
            binding_use_at(&mut provider, &accounts, state, time_format::now()).await
        }
        .await;
        // The answer does not depend on how the connections close.
        let _ = client.shutdown().await;
        let _ = provider.shutdown().await;
        result
    }
}

/// What the block of the proven elector state `state` says about `accounts`.
/// The elector and both validator sets are read from that one block, so stake
/// cannot move from one to the other between the reads.
async fn binding_use_at(
    api: &mut dyn ElectionsProvider,
    accounts: &[[u8; 32]],
    state: GetMethodState,
    now: u64,
) -> anyhow::Result<BindingUse> {
    anyhow::ensure!(
        now.abs_diff(u64::from(state.gen_utime)) <= MAX_CHECKPOINT_AGE,
        "the last block of the node, created at {}, is not recent",
        state.gen_utime
    );
    let (current, next) = validator_sets(&state)?;
    let elector = ElectorWrapperImpl::new(Arc::new(FixedStateProvider::new(
        ELECTOR_ADDRESS.to_string(),
        state,
    )));
    let snapshot = elector.snapshot(accounts).await?;
    if stake_obligations(&snapshot, accounts)?.pending() {
        return Ok(BindingUse::Stake);
    }
    let config = api.validator_config().await?;
    let (active, upcoming) =
        find_validator_entries(api, &config, accounts, Some(&current), next.as_ref()).await?;
    Ok(if active.is_some() || upcoming { BindingUse::Validator } else { BindingUse::Clear })
}

/// The current validator set and, when the state has one, the next.
fn validator_sets(state: &GetMethodState) -> anyhow::Result<(ValidatorSet, Option<ValidatorSet>)> {
    let mc_state = ShardStateUnsplit::construct_from_cell(state.mc_state.clone())?;
    let config =
        mc_state.read_custom()?.context("the proven state has no masterchain part")?.config;
    let Some(ConfigParamEnum::ConfigParam34(current)) = config.config(34)? else {
        anyhow::bail!("the proven state has no current validator set");
    };
    let next = match config.config(36)? {
        None => None,
        Some(ConfigParamEnum::ConfigParam36(next)) => Some(next.next_validators),
        Some(_) => anyhow::bail!("invalid next validator set"),
    };
    Ok((current.cur_validators, next))
}

#[cfg(test)]
#[path = "binding_check_tests.rs"]
mod binding_check_tests;
