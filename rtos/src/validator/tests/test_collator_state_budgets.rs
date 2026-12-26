// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The collator writes no masterchain block that every validator refuses for its size: neither a
//! table of shards over the visit budget nor accounts that own more currencies than are read.
use super::*;
use rtos_block::{Augmentation, CurrencyCollection, ShardAccount};

/// The tests are about what is written and not about how fast: a collation that takes longer than
/// the default limits of a node, as it may in a build that is not optimized, is not stopped.
const COLLATION_TIME_LIMIT_MS: u32 = 600_000;

fn owning(count: u32) -> Result<CurrencyCollection> {
    let mut result = CurrencyCollection::with_coins(1);
    for id in 1..=count {
        result.set_other(id, 1)?;
    }
    Ok(result)
}

/// The next masterchain block over the zero state after this change.
async fn collate_over(change: impl FnOnce(&mut ShardStateUnsplit) -> Result<()>) -> Result<()> {
    let (mut state, _, _) =
        construct_from_file::<ShardStateUnsplit>("src/tests/static/zerostate.boc")?;
    change(&mut state)?;
    let file = tempfile::NamedTempFile::new()?;
    std::fs::write(file.path(), rtos_block::write_boc(&state.serialize()?)?)?;
    let path = file.path().to_str().unwrap();
    let mut bundle =
        CollatorTestBundle::build_with_zero_state(path, &["src/tests/static/basestate0.boc"])
            .await?;
    bundle.set_collation_time_limit(COLLATION_TIME_LIMIT_MS);
    let bundle = Arc::new(bundle);
    let id = bundle.index.last_mc_state.clone();
    let prev = bundle.index.prev_blocks.clone();
    let shard = ShardIdent::masterchain();
    let seed = Some(UInt256::default());
    match try_collate(bundle, &id, shard, prev, None, None, seed, true, true, true).await? {
        CollateResult::Ok { .. } => Ok(()),
        CollateResult::Err { err, .. } => Err(err),
    }
}

/// The shard of the workchain declares funds with this many currencies.
async fn collate_with_table(count: u32) -> Result<()> {
    collate_over(|state| {
        let mut extra = state.read_custom()?.unwrap();
        let workchain = extra.config.workchains()?.get(&0)?.unwrap();
        let (root, file) = (workchain.zerostate_root_hash, workchain.zerostate_file_hash);
        if !extra.shards.contains(&0)? {
            extra.shards.add_workchain(0, 0, root, file)?;
        }
        let funds = owning(count)?;
        extra.shards.update_shard(&ShardIdent::with_workchain_id(0)?, |mut descr| {
            descr.funds_created = funds;
            Ok(descr)
        })?;
        state.write_custom(Some(&extra))
    })
    .await
}

/// The accounts of the masterchain own this many currencies when the block is made, one account
/// all but those that the block itself mints.
async fn collate_with_balance(count: u32) -> Result<()> {
    collate_over(|state| {
        let mut accounts = state.read_accounts()?;
        let (key, shard_account) = accounts.get_min(false)?.unwrap();
        let mut account = shard_account.read_account()?;
        let mut minted = Vec::new();
        state.read_custom()?.unwrap().config.to_mint()?.iterate_with_keys(|id: u32, _| {
            minted.push(id);
            Ok(true)
        })?;
        // One that is minted anyway does not count twice.
        let mut own = count;
        while own + minted.iter().filter(|id| **id > own).count() as u32 > count {
            own -= 1;
        }
        let mut balance = account.balance_checked();
        balance.other = owning(own)?.other;
        account.set_balance(balance);
        let (hash, lt) = (shard_account.last_trans_hash().clone(), shard_account.last_trans_lt());
        accounts.set(&key, &ShardAccount::with_params(&account, hash, lt)?, &account.aug()?)?;
        state.set_total_balance(accounts.full_balance().clone());
        state.write_accounts(&accounts)
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn collator_keeps_the_table_of_shards_within_its_budget() -> Result<()> {
    collate_with_table(4999).await?;
    let error = collate_with_table(5000).await.err().expect("a table over the budget").to_string();
    assert!(error.contains("new ShardHashes is invalid"), "{error}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn collator_keeps_the_currencies_of_all_accounts_within_their_budget() -> Result<()> {
    collate_with_balance(512).await?;
    let error = collate_with_balance(513).await.err().expect("too many currencies").to_string();
    assert!(error.contains("the sum of the balances of all accounts"), "{error}");
    Ok(())
}
