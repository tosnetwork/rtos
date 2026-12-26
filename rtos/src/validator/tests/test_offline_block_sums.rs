// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The dictionaries with kept values that a block has beside those of its state: descriptors of
//! the messages, accounts with their transactions, and fees of the shards.
//!
//! Each is taken from the first archived block that has it with more than one entry, and gets the
//! same false values as a dictionary of a state.
use super::{
    super::repeated_cells::with_many, accepted, after, ending_in, five_more, sum_case, unpacked,
    with_false_values, with_flow, with_other_labels, SumCase, World, FIVE,
};
use rtos_block::{
    AccountBlock, Augmentable, Augmentation, Block, BlockExtra, Coins, ConfigParamEnum,
    CurrencyCollection, Deserializable, HashmapAugType, HashmapType, ImportFees, McStateExtra,
    Serializable, ShardFeeCreated, ShardFees, ShardIdentFull, ValueFlow,
};

/// The dictionary of an archived block with false values and with other labels.
fn changed<K, X, Y, D>(new: &D, change: impl Fn(&Y) -> Y) -> Vec<(&'static str, D)>
where
    K: Clone + Deserializable + Serializable,
    X: Deserializable + Serializable + Augmentation<Y>,
    Y: Augmentable + PartialEq,
    D: HashmapAugType<K, X, Y> + Clone + Default,
{
    let nothing = D::default();
    let mut cases = with_false_values(&nothing, new, change);
    cases.extend(with_other_labels(&nothing, new));
    cases
}

fn richer(value: &CurrencyCollection) -> CurrencyCollection {
    let mut value = value.clone();
    assert!(value.coins.add_checked(&Coins::from(FIVE)));
    value
}

fn has_fork(dictionary: &impl HashmapType) -> bool {
    dictionary.len().unwrap() > 1
}

/// The first of these blocks for which this gives something.
fn first<T>(worlds: &[World], find: impl Fn(&Block) -> Option<T>) -> (World, T) {
    worlds
        .iter()
        .find_map(|world| Some((world.clone(), find(&world.block())?)))
        .expect("no block with such a dictionary")
}

type Case = (&'static str, World);

fn in_messages(worlds: &[World]) -> Vec<Case> {
    let (world, messages) = first(worlds, |block| {
        Some(block.read_extra().unwrap().read_in_msg_descr().unwrap()).filter(has_fork)
    });
    let more = |fees: &ImportFees| ImportFees {
        fees_collected: fees.fees_collected,
        value_imported: richer(&fees.value_imported),
    };
    written(&world, changed(&messages, more), |extra, messages| {
        extra.write_in_msg_descr(messages).unwrap()
    })
}

fn out_messages(worlds: &[World]) -> Vec<Case> {
    let (world, messages) = first(worlds, |block| {
        Some(block.read_extra().unwrap().read_out_msg_descr().unwrap()).filter(has_fork)
    });
    written(&world, changed(&messages, richer), |extra, messages| {
        extra.write_out_msg_descr(messages).unwrap()
    })
}

fn accounts(worlds: &[World]) -> Vec<Case> {
    let (world, blocks) = first(worlds, |block| {
        Some(block.read_extra().unwrap().read_account_blocks().unwrap()).filter(has_fork)
    });
    written(&world, changed(&blocks, richer), |extra, blocks| {
        extra.write_account_blocks(blocks).unwrap()
    })
}

/// The transactions of one account. A block does not keep their sum beside them, but the value
/// kept beside the account is the one in their root.
fn transactions(worlds: &[World]) -> Vec<Case> {
    let (world, (blocks, block)) = first(worlds, |block| {
        let blocks = block.read_extra().unwrap().read_account_blocks().unwrap();
        let mut found = None;
        blocks
            .iterate_objects(|account: AccountBlock| {
                if has_fork(account.transactions()) {
                    found = Some(account);
                }
                Ok(found.is_none())
            })
            .unwrap();
        Some((blocks, found?))
    });
    let cases = changed(block.transactions(), richer)
        .into_iter()
        .filter(|(kind, _)| *kind != "total")
        .map(|(kind, mut transactions)| {
            transactions.update_root_extra().unwrap();
            let update = block.read_state_update().unwrap();
            let id = block.account_id();
            let block = AccountBlock::with_params(id, &transactions, &update).unwrap();
            let mut blocks = blocks.clone();
            blocks.set(id, &block, transactions.root_extra()).unwrap();
            (kind, blocks)
        })
        .collect();
    written(&world, cases, |extra, blocks| extra.write_account_blocks(blocks).unwrap())
}

fn shard_fees(worlds: &[World]) -> Vec<Case> {
    let (world, fees) = first(worlds, |block| {
        let extra = block.read_extra().unwrap().read_custom().unwrap()?;
        Some(extra.fees().clone()).filter(has_fork)
    });
    let more = |fee: &ShardFeeCreated| ShardFeeCreated {
        fees: richer(&fee.fees),
        create: fee.create.clone(),
    };
    written(&world, changed(&fees, more), |extra, fees| {
        let mut custom = extra.read_custom().unwrap().unwrap();
        *custom.fees_mut() = fees.clone();
        extra.write_custom(&custom).unwrap();
    })
}

fn world_fees_created(world: &World) -> u128 {
    let extra = world.block().read_extra().unwrap().read_custom().unwrap().unwrap();
    extra.fees().root_extra().create.coins.as_u128()
}

/// The masterchain block takes in 5 more than its shards have collected, and gives it to the
/// validators. The records of the shards are right; only a sum of them is not.
fn fees_from_nowhere(worlds: &[World]) -> Vec<Case> {
    let (world, fees) = first(worlds, |block| {
        let extra = block.read_extra().unwrap().read_custom().unwrap()?;
        Some(extra.fees().clone()).filter(has_fork)
    });
    let more = |fee: &ShardFeeCreated| ShardFeeCreated {
        fees: richer(&fee.fees),
        create: fee.create.clone(),
    };
    let false_values = with_false_values(&ShardFees::default(), &fees, more);
    let cases = false_values.into_iter().filter_map(|(kind, fees)| match kind {
        "total" => Some(("taken_with_total", fees)),
        "fork_and_total" => Some(("taken_with_fork_and_total", fees)),
        _ => None,
    });
    let mut state = unpacked(&after(&world));
    let extra: McStateExtra = state.read_custom().unwrap().unwrap();
    let burned = |flow: &ValueFlow| match extra.config.config(5).unwrap() {
        Some(ConfigParamEnum::ConfigParam5(config)) => {
            let mut fees = flow.fees_imported.coins.as_u128();
            fees -= world_fees_created(&world);
            config.calculate_burned_fees(fees).unwrap()
        }
        _ => Coins::default(),
    };
    let mut flow = world.block().read_value_flow().unwrap();
    let before = burned(&flow);
    five_more(&mut flow.fees_imported);
    // A part of the fees is burned.
    let mut burned_more = burned(&flow);
    assert!(burned_more.sub_checked(&before));
    let mut taken = CurrencyCollection::from_coins(Coins::from(FIVE));
    assert!(taken.coins.sub_checked(&burned_more));
    assert!(flow.burned.coins.add_checked(&burned_more));
    assert!(flow.fees_collected.coins.add_checked(&taken.coins));
    let mut fees = state.total_validator_fees().clone();
    assert!(fees.coins.add_checked(&taken.coins));
    state.set_total_validator_fees(fees);
    let taking = with_flow(&ending_in(&world, &state), |of_block| *of_block = flow.clone());
    written(&taking, cases.collect(), |extra, fees| {
        let mut custom = extra.read_custom().unwrap().unwrap();
        *custom.fees_mut() = fees.clone();
        extra.write_custom(&custom).unwrap();
    })
}

/// The block with 2^`depth` more records in its fees, all of them one cell and all of nothing, so
/// that every sum is right.
pub(super) fn repeated_fees(depth: usize) -> World {
    let (world, mut fees) = first(&worlds(), |block| {
        let extra = block.read_extra().unwrap().read_custom().unwrap()?;
        Some(extra.fees().clone()).filter(has_fork)
    });
    let nothing = ShardFeeCreated::default();
    let key = ShardIdentFull::new(i32::MIN, 0);
    fees.set(&key, &nothing, &nothing).unwrap();
    let key = key.write_to_bitstring().unwrap();
    *fees.data_mut() = Some(with_many(fees.data().unwrap(), key, &nothing, depth));
    written(&world, vec![("", fees)], |extra, fees| {
        let mut custom = extra.read_custom().unwrap().unwrap();
        *custom.fees_mut() = fees.clone();
        extra.write_custom(&custom).unwrap();
    })
    .remove(0)
    .1
}

fn written<D>(
    world: &World,
    dictionaries: Vec<(&'static str, D)>,
    write: impl Fn(&mut BlockExtra, &D),
) -> Vec<Case> {
    dictionaries
        .into_iter()
        .map(|(kind, dictionary)| {
            let mut block = world.block();
            let mut extra = block.read_extra().unwrap();
            write(&mut extra, &dictionary);
            block.write_extra(&extra).unwrap();
            (kind, world.with_block(&block))
        })
        .collect()
}

fn worlds() -> Vec<World> {
    [
        "native-v17-nonempty-candidates",
        "native-shard-transitions",
        "mixed-v17-cross-validation",
        "native-current-history-and-mutants",
        "native-burn-topology-import",
        "native-minted-currency-split-child",
        "native-governed-cp12-merge-custody",
        "native-workchain-timing",
    ]
    .into_iter()
    .flat_map(accepted)
    .collect()
}

pub(super) fn cases() -> Vec<SumCase> {
    let worlds = worlds();
    let mut cases = Vec::new();
    const MESSAGES_IN: &str = "InMsgDescr of the new block failed to pass handwritten";
    const MESSAGES_OUT: &str = "OutMsgDescr of the new block failed to pass handwritten";
    const ACCOUNTS: &str = "ShardAccountBlocks of the new block failed to pass handwritten";
    const FEES: &str = "ShardFees dictionary is invalid";
    for (name, dictionary, refusal) in [
        ("in_messages", in_messages as fn(&[World]) -> Vec<Case>, MESSAGES_IN),
        ("out_messages", out_messages, MESSAGES_OUT),
        ("account_blocks", accounts, ACCOUNTS),
        ("transactions", transactions, ACCOUNTS),
        ("shard_fees", shard_fees, FEES),
        ("shard_fees", fees_from_nowhere, FEES),
    ] {
        for (kind, world) in dictionary(&worlds) {
            let refusal = (!kind.starts_with("label")).then_some(refusal);
            cases.push(sum_case(format!("{name}:{kind}"), world, refusal));
        }
    }
    cases
}
