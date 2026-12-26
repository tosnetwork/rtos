// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Two small rules on a whole block: its random seed is not zero, and the fees that a state keeps
//! for the validators are coins alone.
//!
//! `export_seed_and_fee_contexts` writes the candidates for the reference validator; the expected
//! verdicts are the ones it gives.
use super::{super::account_blocks_tests::family_rows, processed_record_form::with_update_of, *};
use rtos_block::{
    AddSub, CurrencyCollection, McStateExtra, MerkleProof, ShardHashes, TopBlockDescr,
    TopBlockDescrSet,
};

const HISTORY: &str = "native-current-history-and-mutants";
const CANDIDATES: &str = "native-v17-nonempty-candidates";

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

fn seeded(world: &World, seed: UInt256) -> World {
    let mut block = world.block();
    let mut extra = block.read_extra().unwrap();
    *extra.rand_seed_mut() = seed;
    block.write_extra(&extra).unwrap();
    world.with_block(&block)
}

fn seed_cases() -> Vec<Case> {
    const REFUSAL: &str = "has zero rand seed";
    let masterchain = accepted(HISTORY, "mc-2");
    let (workchain, _) = World::new();
    let mut last_bit = [0; 32];
    last_bit[31] = 1;
    // The creator is wrong as well, and the seed is read first.
    let mut both = seeded(&masterchain, UInt256::default()).block();
    let mut extra = both.read_extra().unwrap();
    extra.created_by = UInt256::from([7; 32]);
    both.write_extra(&extra).unwrap();
    vec![
        Case { name: "seed_one", world: seeded(&masterchain, last_bit.into()), refusal: None },
        Case {
            name: "seed_zero",
            world: seeded(&masterchain, UInt256::default()),
            refusal: Some(REFUSAL),
        },
        Case {
            name: "seed_zero_and_wrong_creator",
            world: masterchain.with_block(&both),
            refusal: Some(REFUSAL),
        },
        Case {
            name: "seed_zero_in_workchain",
            world: seeded(&workchain, UInt256::default()),
            refusal: Some(REFUSAL),
        },
    ]
}

type Change<'a, T> = &'a dyn Fn(&mut T);

/// The masterchain candidate with its old state, its new state and its block changed.
fn changed(
    world: &World,
    in_old: Change<ShardStateUnsplit>,
    in_new: Change<ShardStateUnsplit>,
    in_block: Change<Block>,
) -> World {
    let over = |state: &Cell, change: Change<ShardStateUnsplit>| {
        let mut state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
        change(&mut state);
        state.serialize().unwrap()
    };
    let old = MerkleProof::construct_from_cell(world.state(-1, WHOLE)).unwrap().proof;
    let new = world.block().read_state_update().unwrap().new;
    let (old, new) = (over(&old, in_old), over(&new, in_new));
    let mut block = world.block();
    in_block(&mut block);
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

fn keep(state: &mut ShardStateUnsplit, extra: &CurrencyCollection) {
    let mut fees = state.total_validator_fees().clone();
    fees.add(extra).unwrap();
    state.set_total_validator_fees(fees);
}

/// The shard block that the masterchain block registers has collected these fees as well. Returns
/// its new root hash. Every sum of the value flow holds, so nothing else is wrong.
fn collecting(world: &mut World, shard: &ShardIdent, extra: &CurrencyCollection) -> UInt256 {
    let bytes = base64_decode(world.0["collated_data"].as_str().unwrap()).unwrap();
    let mut roots = rtos_block::read_boc(&bytes).unwrap().roots;
    let mut result = None;
    for root in &mut roots {
        let Ok(set) = TopBlockDescrSet::construct_from_cell(root.clone()) else { continue };
        let descr = set.get_top_block_descr(shard).unwrap().unwrap();
        let mut chain = descr.chain().clone();
        let proof = MerkleProof::construct_from_cell(chain[0].clone()).unwrap();
        let mut block = Block::construct_from_cell(proof.proof).unwrap();
        let mut flow = block.read_value_flow().unwrap();
        flow.fees_collected.add(extra).unwrap();
        block.write_value_flow(&flow).unwrap();
        let cell = block.serialize().unwrap();
        let (hash, depth) = (cell.hash(0).clone(), cell.depth(0));
        chain[0] = MerkleProof { hash: hash.clone(), depth, proof: cell }.serialize().unwrap();
        let mut id = descr.proof_for().clone();
        id.root_hash = hash.clone();
        let old = id_json(descr.proof_for());
        for state in world.0["states"].as_array_mut().unwrap() {
            if state["block"] == old {
                state["block"] = id_json(&id);
            }
        }
        let signatures = descr.signatures().expect("a signed description").clone();
        let mut signed = TopBlockDescr::with_id_and_signatures(id, signatures);
        chain.into_iter().for_each(|proof| signed.append_proof(proof));
        let mut set = TopBlockDescrSet::default();
        set.insert(shard, &signed).unwrap();
        *root = set.serialize().unwrap();
        result = Some(hash);
    }
    let mut collated = Vec::new();
    rtos_block::BocWriter::with_roots(roots).unwrap().write(&mut collated).unwrap();
    world.0["collated_data"] = base64_encode(&collated).into();
    // The signatures are those of the block as it was.
    world.0["skip_shard_signatures"] = true.into();
    result.unwrap()
}

/// The masterchain block registers fees with this many currencies and keeps them in its state.
fn with_fees_of_a_shard(id: &str, count: u32) -> World {
    let mut world = accepted(CANDIDATES, id);
    let extra = currencies(count);
    let shard = ShardIdent::with_workchain_id(0).unwrap();
    let root_hash = collecting(&mut world, &shard, &extra);
    let table = |shards: &mut ShardHashes| {
        shards
            .update_shard(&shard, |mut descr| {
                descr.root_hash = root_hash.clone();
                descr.fees_collected.add(&extra)?;
                Ok(descr)
            })
            .unwrap();
    };
    changed(
        &world,
        &|_| (),
        &|state| {
            let mut custom: McStateExtra = state.read_custom().unwrap().unwrap();
            table(&mut custom.shards);
            state.write_custom(Some(&custom)).unwrap();
            keep(state, &extra);
        },
        &|block| {
            let mut flow = block.read_value_flow().unwrap();
            flow.fees_imported.add(&extra).unwrap();
            flow.fees_collected.add(&extra).unwrap();
            block.write_value_flow(&flow).unwrap();
            let mut block_extra = block.read_extra().unwrap();
            let mut custom = block_extra.read_custom().unwrap().unwrap();
            table(custom.shards_mut());
            let descr = custom.shards().get_shard(&shard).unwrap().unwrap().descr;
            custom
                .fees_mut()
                .store_shard_fees(&shard, descr.fees_collected, descr.funds_created)
                .unwrap();
            block_extra.write_custom(&custom).unwrap();
            block.write_extra(&block_extra).unwrap();
        },
    )
}

fn currencies(count: u32) -> CurrencyCollection {
    let mut result = CurrencyCollection::default();
    for id in 1..=count {
        result.set_other(id, 5).unwrap();
    }
    result
}

fn fee_cases() -> Vec<Case> {
    const NEW: &str = "cannot unpack total_validator_fees of the new state";
    const PREVIOUS: &str = "cannot unpack total_validator_fees of the previous state";
    let mut cases = Vec::new();
    for (name, id, count) in [
        ("fee_control_7", "mc-7", 0),
        ("fee_control_62", "mc-62", 0),
        ("fee_currency_7", "mc-7", 1),
        ("fee_currency_62", "mc-62", 1),
        ("fee_two_currencies_62", "mc-62", 2),
    ] {
        let refusal = (count > 0).then_some(NEW);
        cases.push(Case { name, world: with_fees_of_a_shard(id, count), refusal });
    }
    // The old state has the currency already, and the block keeps it.
    let plain = accepted(HISTORY, "mc-2");
    let extra = currencies(1);
    let kept = |state: &mut ShardStateUnsplit| keep(state, &extra);
    cases.push(Case {
        name: "fee_currency_in_both_states",
        world: changed(&plain, &kept, &kept, &|_| ()),
        refusal: Some(PREVIOUS),
    });
    cases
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
async fn a_zero_random_seed_is_refused() {
    check(seed_cases()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn fees_kept_for_the_validators_are_coins_alone() {
    check(fee_cases()).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_seed_and_fee_contexts() {
    let out = std::env::var("SEED_AND_FEE_CONTEXTS").unwrap();
    let (mut contexts, mut names) = (String::new(), String::new());
    for Case { name, world, refusal } in seed_cases().into_iter().chain(fee_cases()) {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {}\n", refusal.is_none()));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
