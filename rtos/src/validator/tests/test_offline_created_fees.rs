// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! A masterchain block imports from every new shard block the fees it collected and the part of
//! them that it created. The reference subtracts the created part whether or not configuration
//! parameter 5 burns fees, and refuses the block when the shard blocks created more than they
//! collected.
//!
//! Each case is an accepted native candidate in which one shard block declares other created
//! funds. The proof of the shard block, its hash, the new shard configuration and the record of
//! the imported fees all follow, so that only the subtraction can tell the case apart. The
//! ignored `write_created_fees_contexts` writes the cases as validate contexts for the shared
//! runner.
use super::{
    first_merge_tests::collate_on, new_state_value_tests::accepted_context, run, tests::request,
    Outcome, Request,
};
use crate::{
    config::CollatorConfig, types::top_block_descr::TopBlockDescrStuff,
    validator::collator::CollateResult,
};
use rtos_block::{
    base64_decode, base64_encode, read_boc, read_single_root_boc, write_boc, write_boc_multi,
    AddSub, Block, BlockIdExt, BlockSignatures, BuilderData, Cell, Coins, ConfigParamEnum,
    CurrencyCollection, Deserializable, HashmapAugType, HashmapType, IBitstring, LabelReader,
    McShardRecord, MerkleProof, MerkleUpdate, Serializable, ShardStateUnsplit, SliceData,
    TopBlockDescr, TopBlockDescrSet, UInt256, ValueFlow,
};
use serde_json::{json, Map, Value};
use std::sync::Arc;

/// What the configuration says about burning fees.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Burning {
    Absent,
    Nothing,
    Half,
}

const SOURCES: [(&str, &str, Burning); 3] = [
    ("native-elected-successor-installation", "mc-228171", Burning::Absent),
    ("native-v17-nonempty-candidates", "mc-62", Burning::Nothing),
    ("native-governed-cp5-fee-burn", "mc-11", Burning::Half),
];

struct Case {
    name: String,
    context: Value,
    accepted: bool,
}

fn root_of(context: &Value) -> Cell {
    read_single_root_boc(base64_decode(context["block"].as_str().unwrap()).unwrap()).unwrap()
}

fn masterchain_state(context: &Value) -> Cell {
    let request = request(context, &Map::new());
    let mut states = request.states.into_iter();
    states.find(|(id, _)| *id == request.top_masterchain).unwrap().1
}

fn with_child(cell: &Cell, index: usize, child: Cell) -> Cell {
    let mut builder = BuilderData::from_cell(cell).unwrap();
    builder.replace_reference_cell(index, child);
    builder.into_cell().unwrap()
}

/// The proof of a shard block whose value flow declares these created funds, and its root hash.
fn proof_declaring(proof: &Cell, created: &CurrencyCollection) -> (Cell, UInt256) {
    let mut proof = MerkleProof::construct_from_cell(proof.clone()).unwrap();
    let mut flow = ValueFlow::construct_from_cell(proof.proof.reference(1).unwrap()).unwrap();
    flow.created = created.clone();
    proof.proof = with_child(&proof.proof, 1, flow.serialize().unwrap());
    proof.hash = proof.proof.hash(0).clone();
    proof.depth = proof.proof.depth(0);
    let hash = proof.hash.clone();
    (proof.serialize().unwrap(), hash)
}

/// The collated data's roots and the only new shard block they describe.
pub(super) fn described(context: &Value) -> (Vec<Cell>, usize, TopBlockDescr) {
    let data = base64_decode(context["collated_data"].as_str().unwrap()).unwrap();
    let roots = read_boc(data).unwrap().roots;
    let (index, set) = roots
        .iter()
        .enumerate()
        .find_map(|(i, r)| Some((i, TopBlockDescrSet::construct_from_cell(r.clone()).ok()?)))
        .unwrap();
    let mut found = vec![];
    set.collection()
        .iterate(|descr| {
            found.push(descr.0);
            Ok(true)
        })
        .unwrap();
    assert_eq!(found.len(), 1);
    (roots, index, found.pop().unwrap())
}

/// The new shard block's record in the shard configuration of the block.
fn new_shard(context: &Value) -> McShardRecord {
    let block = Block::construct_from_cell(root_of(context)).unwrap();
    let extra = block.read_extra().unwrap().read_custom().unwrap().unwrap();
    let (_, _, descr) = described(context);
    extra.shards().get_shard(descr.proof_for().shard()).unwrap().unwrap()
}

fn value_flow(proof: &Cell) -> ValueFlow {
    let proof = MerkleProof::construct_from_cell(proof.clone()).unwrap();
    ValueFlow::construct_from_cell(proof.proof.reference(1).unwrap()).unwrap()
}

/// What the blocks before the last one of the described chain created.
fn created_before(descr: &TopBlockDescr) -> CurrencyCollection {
    let mut before = CurrencyCollection::default();
    for proof in &descr.chain()[1..] {
        assert!(before.add(&value_flow(proof).created).unwrap());
    }
    before
}

/// The candidate in which the chain of the only new shard top declares these created funds.
fn declaring(context: &Value, created: &CurrencyCollection) -> Value {
    let (mut roots, index, old) = described(context);
    // Only the last block of the chain changes, so that no other block has to name another
    // predecessor. It declares what the earlier ones did not create.
    let mut last = created.clone();
    assert!(last.sub(&created_before(&old)).unwrap());
    let (proof, hash) = proof_declaring(&old.chain()[0], &last);
    let old_id = old.proof_for().clone();
    let id = BlockIdExt { root_hash: hash, ..old_id.clone() };

    // The validators of the shard would have to sign the declaring block. Their keys are not at
    // hand, so the descriptor names their set, carries no signatures and the request permits that.
    let info = old.signatures().unwrap().validator_info().clone();
    let none = BlockSignatures::with_params(info, Default::default());
    let mut descr = TopBlockDescr::with_id_and_ordinary_signatures(id.clone(), none);
    descr.append_proof(proof);
    for earlier in &old.chain()[1..] {
        descr.append_proof(earlier.clone());
    }
    let mut set = TopBlockDescrSet::default();
    set.insert(id.shard(), &descr).unwrap();
    roots[index] = set.serialize().unwrap();

    let root = root_of(context);
    let mut block = Block::construct_from_cell(root.clone()).unwrap();
    let mut extra = block.read_extra().unwrap();
    let mut custom = extra.read_custom().unwrap().unwrap();
    let mut fees = CurrencyCollection::default();
    let mut old_created = CurrencyCollection::default();
    custom
        .shards_mut()
        .update_shard(id.shard(), |mut descr| {
            descr.root_hash = id.root_hash.clone();
            old_created = std::mem::replace(&mut descr.funds_created, created.clone());
            fees = descr.fees_collected.clone();
            Ok(descr)
        })
        .unwrap();
    custom.fees_mut().store_shard_fees(id.shard(), fees, created.clone()).unwrap();
    extra.write_custom(&custom).unwrap();
    block.write_extra(&extra).unwrap();

    // The funds the shard blocks created are part of the global balance.
    let old_state = masterchain_state(context);
    let update = MerkleUpdate::construct_from_cell(root.reference(2).unwrap()).unwrap();
    let new_state = update.apply_for(&old_state).unwrap().0;
    let mut state = ShardStateUnsplit::construct_from_cell(new_state).unwrap();
    let mut state_extra = state.read_custom().unwrap().unwrap();
    state_extra.shards = custom.shards().clone();
    assert!(state_extra.global_balance.sub(&old_created).unwrap());
    assert!(state_extra.global_balance.add(created).unwrap());
    state.write_custom(Some(&state_extra)).unwrap();
    let update = MerkleUpdate::create(&old_state, &state.serialize().unwrap()).unwrap();
    let root = with_child(&block.serialize().unwrap(), 2, update.serialize().unwrap());

    let mut changed = with_root(context, &root);
    changed["collated_data"] = json!(base64_encode(write_boc_multi(roots).unwrap()));
    changed["skip_shard_signatures"] = json!(true);
    // The state of the shard block is served under the new id of the block.
    let hex = old_id.root_hash.to_hex_string().to_uppercase();
    let states = changed["states"].as_array_mut().unwrap();
    let state = states.iter_mut().find(|s| s["block"]["root_hash"] == json!(hex)).unwrap();
    state["block"]["root_hash"] = json!(id.root_hash.to_hex_string().to_uppercase());
    changed
}

fn with_root(context: &Value, root: &Cell) -> Value {
    let mut changed = context.clone();
    let boc = write_boc(root).unwrap();
    changed["block"] = json!(base64_encode(&boc));
    changed["block_id"]["root_hash"] = json!(root.repr_hash().to_hex_string().to_uppercase());
    changed["block_id"]["file_hash"] =
        json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
    changed
}

/// Where a wrong total of the imported fees stands.
#[derive(Clone, Copy, Debug)]
enum Total {
    /// Beside the dictionary only.
    Dictionary,
    /// In the root of the dictionary, which is a fork, too.
    Fork,
}

/// The candidate that imports more fees than its shard blocks collected. Its value flow and its
/// new state follow the wrong total.
fn importing_more(context: &Value, total: Total) -> Value {
    const MORE: u64 = 5_000_000_000;
    let root = root_of(context);
    let mut block = Block::construct_from_cell(root.clone()).unwrap();
    let mut extra = block.read_extra().unwrap();
    let mut custom = extra.read_custom().unwrap().unwrap();
    let mut wrong = custom.fees().root_extra().clone();
    assert!(wrong.fees.coins.add(&Coins::new(MORE)).unwrap());
    if let Total::Fork = total {
        let node = custom.fees().data().unwrap().clone();
        assert_eq!(node.references_count(), 2);
        let mut rest = SliceData::load_cell_ref(&node).unwrap();
        let all = rest.remaining_bits();
        LabelReader::read_label(&mut rest, 96).unwrap();
        let label = all - rest.remaining_bits();
        let mut whole = SliceData::load_cell_ref(&node).unwrap();
        let mut fork = BuilderData::new();
        for _ in 0..label {
            fork.append_bit_bool(whole.get_next_bit().unwrap()).unwrap();
        }
        fork.checked_append_reference(node.reference(0).unwrap()).unwrap();
        fork.checked_append_reference(node.reference(1).unwrap()).unwrap();
        wrong.write_to(&mut fork).unwrap();
        *custom.fees_mut().data_mut() = Some(fork.into_cell().unwrap());
    }
    custom.fees_mut().set_root_extra(wrong.clone());
    extra.write_custom(&custom).unwrap();
    block.write_extra(&extra).unwrap();
    let mut flow = block.read_value_flow().unwrap();
    flow.fees_imported = wrong.fees;
    assert!(flow.fees_collected.coins.add(&Coins::new(MORE)).unwrap());
    block.write_value_flow(&flow).unwrap();

    let old_state = masterchain_state(context);
    let update = MerkleUpdate::construct_from_cell(root.reference(2).unwrap()).unwrap();
    let new_state = update.apply_for(&old_state).unwrap().0;
    let mut state = ShardStateUnsplit::construct_from_cell(new_state).unwrap();
    let mut fees = state.total_validator_fees().clone();
    assert!(fees.coins.add(&Coins::new(MORE)).unwrap());
    state.set_total_validator_fees(fees);
    let update = MerkleUpdate::create(&old_state, &state.serialize().unwrap()).unwrap();
    with_root(context, &with_child(&block.serialize().unwrap(), 2, update.serialize().unwrap()))
}

/// Totals of the imported fees that are not the sum of the records.
fn wrong_totals() -> Vec<Case> {
    [
        ("native-v17-nonempty-candidates", "mc-62", Total::Dictionary),
        ("native-workchain-timing", "mc-464", Total::Dictionary),
        ("native-workchain-timing", "mc-464", Total::Fork),
    ]
    .into_iter()
    .map(|(family, source, total)| Case {
        name: format!("{source}:more_than_the_sum:{total:?}"),
        context: importing_more(&accepted_context(family, source), total),
        accepted: false,
    })
    .collect()
}

fn cases() -> Vec<Case> {
    let mut cases = vec![];
    for (family, source, burning) in SOURCES {
        let context = accepted_context(family, source);
        let state = ShardStateUnsplit::construct_from_cell(masterchain_state(&context)).unwrap();
        let config = state.read_custom().unwrap().unwrap().config;
        let found = match config.config(5).unwrap() {
            None => Burning::Absent,
            Some(ConfigParamEnum::ConfigParam5(config)) if config.fee_burn_num == 0 => {
                Burning::Nothing
            }
            Some(ConfigParamEnum::ConfigParam5(config)) => {
                assert_eq!((config.fee_burn_num, config.fee_burn_denom), (1, 2));
                Burning::Half
            }
            _ => unreachable!(),
        };
        assert_eq!(found, burning);
        // Fees that the shard block did not create would have to be burned by half.
        let burns = burning == Burning::Half;

        let shard = new_shard(&context);
        let collected = shard.descr().fees_collected.clone();
        let created = shard.descr().funds_created.clone();
        assert!(!created.is_zero().unwrap());
        let own = declaring(&context, &created);
        // Another writer may prune other cells of the state update, but its states are the same.
        let (own_root, root) = (root_of(&own), root_of(&context));
        for part in [0, 1, 3] {
            assert_eq!(own_root.reference(part).unwrap(), root.reference(part).unwrap());
        }
        let new_state =
            |root: &Cell| root.reference(2).unwrap().reference(1).unwrap().hash(0).clone();
        assert_eq!(new_state(&own_root), new_state(&root));
        let before = created_before(&described(&context).2);
        let coins = |amount: u64| CurrencyCollection::with_coins(amount);
        let all = u64::try_from(collected.coins.as_u128()).unwrap();
        let mut other = created.clone();
        other.set_other(7, 1).unwrap();
        for (name, created, accepted) in [
            ("own", None, true),
            ("nothing_in_the_last", Some(before), !burns),
            ("all_fees", Some(coins(all)), true),
            ("one_more_than_the_fees", Some(coins(all + 1)), false),
            ("another_currency", Some(other), false),
        ] {
            let context = created.map_or(own.clone(), |created| declaring(&context, &created));
            cases.push(Case { name: format!("{source}:{name}"), context, accepted });
        }
    }
    cases
}

#[test]
#[ignore]
fn write_created_fees_contexts() {
    let out = std::env::var("CREATED_FEES_CONTEXTS").unwrap();
    let (mut contexts, mut names) = (String::new(), String::new());
    for case in cases().into_iter().chain(wrong_totals()) {
        contexts.push_str(&format!("{}\n", case.context));
        names.push_str(&format!("{} {}\n", case.name, case.accepted));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_block_that_imports_more_created_than_collected_fees_is_refused() {
    check(cases()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_block_that_imports_more_than_its_shard_blocks_collected_is_refused() {
    check(wrong_totals()).await
}

async fn check(cases: Vec<Case>) {
    let mut differences = vec![];
    for case in cases {
        let outcome = match run(request(&case.context, &Map::new())).await.unwrap() {
            Outcome::Accepted(_) => Ok(()),
            Outcome::Failed(e) => Err(e.to_string()),
        };
        println!("{}: {outcome:?}", case.name);
        if outcome.is_ok() != case.accepted {
            differences.push(format!("{}: {outcome:?}", case.name));
        }
    }
    assert!(differences.is_empty(), "differences:\n{}", differences.join("\n"));
}

/// Removes from the configuration of the request's masterchain state what it says about burning
/// fees.
fn forget_burning(request: &mut Request) {
    let id = request.top_masterchain.clone();
    let (_, root) = request.states.iter_mut().find(|(served, _)| *served == id).unwrap();
    let mut state = ShardStateUnsplit::construct_from_cell(root.clone()).unwrap();
    let mut extra = state.read_custom().unwrap().unwrap();
    let key = 5u32.write_to_bitstring().unwrap();
    assert!(extra.config.config_params.remove(key).unwrap().is_some());
    assert!(extra.config.config(5).unwrap().is_none());
    state.write_custom(Some(&extra)).unwrap();
    *root = state.serialize().unwrap();
}

/// The collator is offered the shard block of each case. The source without parameter 5 lacks a
/// state that collating needs, so its place is taken by another source without the parameter.
#[tokio::test(flavor = "multi_thread")]
async fn no_block_is_collated_on_more_created_than_collected_fees() {
    let mut offers = vec![];
    for case in cases().into_iter().filter(|case| !case.name.starts_with(SOURCES[0].1)) {
        if case.name.starts_with(SOURCES[1].1) {
            offers.push((format!("{}:absent", case.name), case.context.clone(), true));
        }
        offers.push((case.name, case.context, false));
    }
    assert_eq!(offers.len(), 15);
    let mut differences = vec![];
    for (name, context, absent) in offers {
        let mut request = request(&context, &Map::new());
        if absent {
            forget_burning(&mut request);
        }
        let (_, _, descr) = described(&context);
        let id = descr.proof_for().clone();
        let offered = Arc::new(TopBlockDescrStuff::new(descr, &id, true, false).unwrap());
        let block = Block::construct_from_bytes(&request.candidate.data).unwrap();
        let info = block.read_info().unwrap();
        let seed = block.read_extra().unwrap().rand_seed().clone();
        let now_ms = u64::from(info.gen_utime()) * 1000 + 999;
        let config = CollatorConfig::default();
        let outcome = match collate_on(&request, now_ms, seed, vec![], config, vec![offered]).await
        {
            Ok(CollateResult::Ok { candidate, .. }) => {
                let block = Block::construct_from_bytes(&candidate.data).unwrap();
                let extra = block.read_extra().unwrap().read_custom().unwrap().unwrap();
                let shard = extra.shards().get_shard(id.shard()).unwrap().unwrap();
                assert_eq!(shard.block_id(), &id);
                Ok(())
            }
            Ok(CollateResult::Err { err, .. }) | Err(err) => Err(err.to_string()),
        };
        println!("collated on {name}: {outcome:?}");
        let excess = name.contains("one_more_than_the_fees") || name.contains("another_currency");
        let as_expected = match &outcome {
            Ok(()) => !excess,
            Err(reason) => excess && reason.contains("smaller than imported created fees"),
        };
        if !as_expected {
            differences.push(format!("{name}: {outcome:?}"));
        }
    }
    assert!(differences.is_empty(), "differences:\n{}", differences.join("\n"));
}
