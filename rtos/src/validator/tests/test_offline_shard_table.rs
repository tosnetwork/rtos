// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The budgets for the table of shards in a masterchain block and for the sum of all accounts.
//!
//! The reference refuses a table that takes more than 10000 visits, before it follows a single
//! shard, and a sum of the accounts with more than 512 currencies. The candidates are whole
//! blocks on both sides of these limits. `export_shard_table_contexts` writes them for the
//! reference validator; the expected verdicts are the ones it gives.
use super::*;
use crate::validator::validate_query::shard_table_pass;

const TABLE: &str = "ShardHashes of the new masterchain block is invalid";

struct Case {
    name: &'static str,
    world: World,
    /// What a refusal says, nothing if the block is accepted.
    refusal: Option<&'static str>,
}

fn accepted(family: &str, id: &str) -> World {
    let (rows, blobs) = family_rows(family);
    let row = rows.iter().find(|row| row["metadata"]["fixture_id"] == id).unwrap();
    assert_eq!(row["effects"]["outcome"], "accepted");
    World(resolve(&row["context"], &blobs))
}

/// This many currencies, each in a cell of its own.
fn owning(count: u32) -> CurrencyCollection {
    let mut result = CurrencyCollection::with_coins(1);
    for id in 1..=count {
        result.set_other(id, 1).unwrap();
    }
    result
}

/// The table in which the one shard of the workchain declares these funds.
fn declaring(
    shards: &ShardHashes,
    fees: &CurrencyCollection,
    funds: &CurrencyCollection,
) -> ShardHashes {
    let mut result = shards.clone();
    let shard = ShardIdent::with_workchain_id(0).unwrap();
    result
        .update_shard(&shard, |mut descr| {
            descr.fees_collected = fees.clone();
            descr.funds_created = funds.clone();
            Ok(descr)
        })
        .unwrap();
    result
}

fn table_of(state: &Cell) -> ShardHashes {
    let state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
    state.read_custom().unwrap().unwrap().shards
}

fn visits(shards: &ShardHashes) -> u32 {
    shard_table_pass(shards).unwrap().visits
}

type Change<'a> = &'a dyn Fn(&ShardHashes) -> ShardHashes;

/// The candidate with the table changed in the old state, in the new state and in the block.
fn with_tables(world: &World, in_old: Change, in_new: Change, in_block: Change) -> World {
    let over = |state: &Cell, change: Change| {
        edited(state, |state| {
            let mut extra: McStateExtra = state.read_custom().unwrap().unwrap();
            extra.shards = change(&extra.shards);
            state.write_custom(Some(&extra)).unwrap();
        })
    };
    let old = MerkleProof::construct_from_cell(world.state(-1, WHOLE)).unwrap().proof;
    let new = world.block().read_state_update().unwrap().new;
    let (old, new) = (over(&old, in_old), over(&new, in_new));

    let mut block = world.block();
    let mut extra = block.read_extra().unwrap();
    let mut custom = extra.read_custom().unwrap().unwrap();
    *custom.shards_mut() = in_block(custom.shards());
    extra.write_custom(&custom).unwrap();
    block.write_extra(&extra).unwrap();

    let (old_hash, old_depth) = (old.hash(0).clone(), old.depth(0));
    let (new_hash, new_depth) = (new.hash(0).clone(), new.depth(0));
    let proof = MerkleProof { hash: old_hash.clone(), depth: old_depth, proof: old.clone() };
    let mut world = world.with_block(&block);
    world.set_state(-1, WHOLE, &proof.serialize().unwrap());
    let update = MerkleUpdate { old_hash, new_hash, old_depth, new_depth, old, new };
    let request = request(&world.0, &serde_json::Map::new());
    let (_, before) = request.states.iter().find(|(id, _)| *id == request.prev[0]).unwrap();
    with_update_of(&world, before, &update)
}

fn cases() -> Vec<Case> {
    // The shard of the workchain stays as it was in this block.
    let idle = accepted("native-current-history-and-mutants", "mc-2");
    let plain = table_of(&idle.block().read_state_update().unwrap().new);
    let nothing = CurrencyCollection::default();
    let mut cases = Vec::new();
    // The visits of a table that is accepted.
    for (name, fees, funds, expected) in [
        ("empty", nothing.clone(), nothing.clone(), Some(3)),
        ("fees_3300", owning(3300), nothing.clone(), Some(6602)),
        ("below", owning(2500), owning(2499), Some(9999)),
        ("last", owning(4999), nothing.clone(), Some(10_000)),
        ("first_over", owning(2500), owning(2500), None),
        ("fees_5000", owning(5000), nothing.clone(), None),
        ("fees_6000", owning(6000), nothing.clone(), None),
        // 13 and 14 cells. Each cell counts as often as it is reached.
        ("repeated_last", currencies(12), nothing.clone(), Some(8194)),
        ("repeated_over", currencies(13), nothing.clone(), None),
    ] {
        let change = |shards: &ShardHashes| declaring(shards, &fees, &funds);
        let table = change(&plain);
        let pass = shard_table_pass(&table).unwrap();
        assert_eq!(pass.accepted.then_some(pass.visits), expected, "{name}");
        let world = with_tables(&idle, &change, &change, &change);
        let refusal = expected.is_none().then_some(TABLE);
        cases.push(Case { name, world, refusal });
    }
    let same = |shards: &ShardHashes| shards.clone();
    let over = |shards: &ShardHashes| declaring(shards, &owning(5000), &nothing);
    cases.push(Case {
        name: "over_in_the_block_alone",
        world: with_tables(&idle, &same, &same, &over),
        refusal: Some(TABLE),
    });
    cases.push(Case {
        name: "over_in_the_state_alone",
        world: with_tables(&idle, &over, &over, &same),
        refusal: Some("ShardHashes in the new state and in the block differ"),
    });
    // The block replaces the entry of the shard, and nothing is asked of the old table.
    let busy = accepted("native-v17-nonempty-candidates", "mc-62");
    cases.push(Case {
        name: "over_in_the_old_state_alone",
        world: with_tables(&busy, &over, &same, &same),
        refusal: None,
    });
    cases
}

/// An account of the new state owns so many currencies, and so do all accounts together.
async fn sums_of_accounts() -> Vec<Case> {
    let (world, last) = busy();
    let plain = collated(&world.queued(0, RIGHT, &[&carrier(&last, None)])).await;
    [
        ("sum_512", 512, "declares to_next_blk"),
        ("sum_513", 513, "cannot extract total account balance"),
    ]
    .map(|(name, count, refusal)| {
        let new = edited(&plain.new_state(), |state| {
            let mut accounts = state.read_accounts().unwrap();
            let (key, value) = accounts.get_min(false).unwrap().unwrap();
            let mut owner = value.read_account().unwrap();
            owner.set_balance(owning(count));
            let (hash, lt) = (value.last_trans_hash().clone(), value.last_trans_lt());
            let value = ShardAccount::with_params(&owner, hash, lt).unwrap();
            accounts.set(&key, &value, &owner.aug().unwrap()).unwrap();
            state.write_accounts(&accounts).unwrap();
            // The state declares the same total, so that only the value flow is wrong. With the
            // other sum it keeps its old total, as that one is read first.
            if count == 512 {
                state.set_total_balance(accounts.full_balance().clone());
            }
        });
        Case { name, world: starting_anywhere(&plain, &new), refusal: Some(refusal) }
    })
    .into()
}

async fn check(cases: Vec<Case>) {
    let mut wrong = Vec::new();
    for Case { name, world, refusal } in cases {
        let verdict = world.verdict().await;
        println!("{name}: {verdict:?}");
        let expected = match (&verdict, refusal) {
            (Ok(_), None) => true,
            (Err(e), Some(refusal)) => e.contains(refusal),
            _ => false,
        };
        if !expected {
            wrong.push(format!("{name}: expected {refusal:?}, got {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_table_of_shards_is_read_within_its_budget() {
    check(cases()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sum_of_all_accounts_is_read_within_its_budget() {
    check(sums_of_accounts().await).await
}

/// The tables of the archived blocks, all with one workchain and no extra currencies. A shard
/// takes three visits of its own, so thousands of shards fit into the budget.
#[test]
fn a_table_of_a_network_is_far_below_the_budget() {
    let mut most = 0;
    for family in [
        "native-current-history-and-mutants",
        "native-v17-nonempty-candidates",
        "native-roundtrip",
        "mixed-v17-cross-validation",
    ] {
        let (rows, blobs) = family_rows(family);
        for row in rows.iter().filter(|row| row["effects"]["outcome"] == "accepted") {
            let world = World(resolve(&row["context"], &blobs));
            if world.0["block_id"]["workchain"] == -1 {
                let extra = world.block().read_extra().unwrap();
                most = most.max(visits(extra.read_custom().unwrap().unwrap().shards()));
            }
        }
    }
    println!("the largest table takes {most} visits");
    assert!((1..=100).contains(&most), "{most}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_shard_table_contexts() {
    let out = std::env::var("SHARD_TABLE_CONTEXTS").unwrap();
    let mut cases = cases();
    cases.extend(sums_of_accounts().await);
    let (mut contexts, mut names) = (String::new(), String::new());
    for Case { name, world, refusal } in cases {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {}\n", refusal.is_none()));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
