// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The collator writes no block that every validator refuses for its random seed or for the fees
//! that the state keeps for the validators.
use super::*;
use rtos_block::CurrencyCollection;

/// The next masterchain block over the zero state after this change.
async fn collate_over(
    seed: Option<UInt256>,
    change: impl FnOnce(&mut ShardStateUnsplit) -> Result<()>,
) -> Result<rtos_block::Block> {
    let (mut state, _, _) =
        construct_from_file::<ShardStateUnsplit>("src/tests/static/zerostate.boc")?;
    change(&mut state)?;
    let file = tempfile::NamedTempFile::new()?;
    std::fs::write(file.path(), rtos_block::write_boc(&state.serialize()?)?)?;
    let path = file.path().to_str().unwrap();
    let bundle =
        CollatorTestBundle::build_with_zero_state(path, &["src/tests/static/basestate0.boc"])
            .await?;
    let bundle = Arc::new(bundle);
    let id = bundle.index.last_mc_state.clone();
    let prev = bundle.index.prev_blocks.clone();
    let shard = ShardIdent::masterchain();
    match try_collate(bundle, &id, shard, prev, None, None, seed, true, true, true).await? {
        CollateResult::Ok { candidate, .. } => {
            rtos_block::Block::construct_from_bytes(&candidate.data)
        }
        CollateResult::Err { err, .. } => Err(err),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn collator_never_writes_a_zero_seed() -> Result<()> {
    let given = UInt256::from([5; 32]);
    let block = collate_over(Some(given.clone()), |_| Ok(())).await?;
    assert_eq!(block.read_extra()?.rand_seed(), &given);
    for seed in [Some(UInt256::default()), None] {
        let block = collate_over(seed, |_| Ok(())).await?;
        assert!(!block.read_extra()?.rand_seed().is_zero());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn collator_takes_no_state_with_other_currencies_as_fees() -> Result<()> {
    let with_fees = |count: u32| {
        collate_over(None, move |state| {
            let mut fees = CurrencyCollection::with_coins(7);
            for id in 1..=count {
                fees.set_other(id, 1)?;
            }
            state.set_total_validator_fees(fees);
            Ok(())
        })
    };
    with_fees(0).await?;
    let error = with_fees(1).await.err().expect("a currency kept as a fee").to_string();
    assert!(error.contains("total_validator_fees of the previous state"), "{error}");
    Ok(())
}
