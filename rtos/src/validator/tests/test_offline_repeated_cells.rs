// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Dictionaries of a new state in which a few cells stand for any number of entries.
//!
//! A fork may have one cell as both of its children, so that `n` cells hold `2^n` entries. A block
//! names such cells by their hash when a message has brought them into the old state, and they are
//! then not counted when the block is read. Each candidate here has one such dictionary. The
//! validator has to refuse it for the first entry that does not fit, and so in a time that does
//! not depend on the number of entries. `export_repeated_cell_contexts` writes the candidates
//! with fewer entries for the reference validator.
use super::{
    super::{account_blocks_tests::family_rows, block_schema_tests::replace},
    processed_record_form::{leading_to_by_hash, with_update_of},
    state_cells::{
        busy, carrier, collated, deferred, named, queue_info, starting_anywhere,
        with_dispatch_queue, with_queue_info,
    },
    *,
};
use rtos_block::{
    config_param_schema::{tlb_type_pass, TlbProfile, TlbType},
    hm_label, Account, AccountDispatchQueue, AccountId, BuilderData, CellType, ConfigParam12,
    CurrencyCollection, DepthBalanceInfo, EmptyValue, ExtraCurrencyCollection, IBitstring,
    LabelReader, LibDescr, McStateExtra, MerkleProof, Publishers, ShardAccount, ShardDescr,
    ShardHashes, SliceData, VarUInteger32, Workchains,
};
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

/// As many entries as take minutes one by one, and still fit into 32-bit keys.
const DEPTH: usize = 30;

/// Far more than a refusal at the first entry takes, which is milliseconds, even where the code is
/// not optimized and the host is busy, and still less than all entries take.
const LIMIT: Duration = Duration::from_secs(60);

/// The visits after which the check of the whole block ends. This is not the constant of the
/// validator, so that the tests see it when that one grows.
const WHOLE_BLOCK_VISITS: u32 = 10_000_000;

/// The validator may take this many times as long as the visits above take on the same host at the
/// same time. All entries of a dictionary here are more than 200 times as many visits.
const WHOLE_BLOCK_FACTOR: u32 = 20;

/// The refusal by the check that has a budget for all cells of the block.
pub(super) const WHOLE_BLOCK_IS_REFUSED: &str = "failed to pass automated validity checks";

/// 2^`depth` entries below keys of `bits` bits, all of them one cell.
fn repeated(value: &BuilderData, extra: &BuilderData, bits: usize, depth: usize) -> Cell {
    let rest = bits - depth;
    let zeros = BuilderData::with_raw(vec![0; rest.div_ceil(8)], rest).unwrap();
    let mut entry = hm_label(&SliceData::load_bitstring(zeros).unwrap(), rest).unwrap();
    entry.append_builder(value).unwrap();
    let mut node = entry.into_cell().unwrap();
    for _ in 0..depth {
        let mut fork = BuilderData::new();
        fork.append_bits(0, 2).unwrap();
        fork.checked_append_reference(node.clone()).unwrap();
        fork.checked_append_reference(node).unwrap();
        fork.append_builder(extra).unwrap();
        node = fork.into_cell().unwrap();
    }
    node
}

/// The top of the repeated cells in a state.
fn repeated_in(state: &Cell) -> Cell {
    let (mut found, mut seen, mut pending) = (None, HashSet::new(), vec![state.clone()]);
    while let Some(cell) = pending.pop() {
        if !seen.insert(cell.repr_hash().clone()) {
            continue;
        }
        let children: Vec<_> =
            (0..cell.references_count()).map(|i| cell.reference(i).unwrap()).collect();
        let deeper = |other: &Cell| cell.repr_depth() > other.repr_depth();
        if matches!(&children[..], [a, b] if a == b) && found.as_ref().map_or(true, deeper) {
            found = Some(cell);
        }
        pending.extend(children);
    }
    found.unwrap()
}

/// The dictionary with the entry of this key, which the block has added, replaced by many. The
/// sum of the entry's extra with itself must be the extra.
pub(super) fn with_many(
    root: &Cell,
    key: SliceData,
    extra: &impl Serializable,
    depth: usize,
) -> Cell {
    let (mut cell, mut rest) = (root.clone(), key);
    loop {
        let mut body = SliceData::load_cell_ref(&cell).unwrap();
        let bits = rest.remaining_bits();
        let label = LabelReader::read_label(&mut body, bits).unwrap();
        rest.move_by(label.remaining_bits()).unwrap();
        if rest.remaining_bits() == 0 {
            let (value, extra) = (body.as_builder().unwrap(), extra.write_to_new_cell().unwrap());
            return replace(root, cell.repr_hash(), &repeated(&value, &extra, bits, depth));
        }
        let next = rest.get_next_bit().unwrap();
        cell = body.reference(usize::from(next)).unwrap();
    }
}

fn currencies(depth: usize) -> CurrencyCollection {
    let one = VarUInteger32::from(7u32).write_to_new_cell().unwrap();
    let mut result = CurrencyCollection::with_coins(1);
    let cells = repeated(&one, &BuilderData::new(), 32, depth);
    result.other = ExtraCurrencyCollection::with_hashmap(Some(cells));
    result
}

fn edited(state: &Cell, change: impl FnOnce(&mut ShardStateUnsplit)) -> Cell {
    let mut state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
    change(&mut state);
    state.serialize().unwrap()
}

fn many_queued(state: &Cell, depth: usize) -> Cell {
    with_queue_info(state, |info| {
        let mut queue = info.out_queue().clone();
        let mut found = None;
        queue
            .iterate_with_keys_and_aug(|key: OutMsgQueueKey, value, lt| {
                found = Some((key, value, lt));
                Ok(true)
            })
            .unwrap();
        let (key, value, lt) = found.unwrap();
        let key = OutMsgQueueKey { prefix: !key.prefix, ..key };
        queue.set(&key, &value, &lt).unwrap();
        let key = key.write_to_bitstring().unwrap();
        *queue.data_mut() = Some(with_many(queue.data().unwrap(), key, &lt, depth));
        OutMsgQueueInfo::with_params(queue, info.proc_info().clone(), info.extra().clone())
    })
}

fn many_deferred(state: &Cell, last: &MsgEnqueueStuff, depth: usize) -> Cell {
    const LT: u64 = 216_000_000;
    let mut waiting = AccountDispatchQueue::default();
    waiting.insert(LT, deferred(last, account(0x91), LT).inner()).unwrap();
    with_dispatch_queue(state, |queue| {
        let key = account(0xe1).address().clone();
        queue.set(&key, &waiting, &LT).unwrap();
        *queue.data_mut() = Some(with_many(queue.data().unwrap(), key, &LT, depth));
    })
}

fn many_accounts(state: &Cell, depth: usize) -> Cell {
    edited(state, |state| {
        let mut accounts = state.read_accounts().unwrap();
        let none = ShardAccount::with_params(&Account::default(), UInt256::default(), 0).unwrap();
        let nothing = DepthBalanceInfo::default();
        let key = account(0x77).address().clone();
        accounts.set(&key, &none, &nothing).unwrap();
        *accounts.data_mut() = Some(with_many(accounts.data().unwrap(), key, &nothing, depth));
        state.write_accounts(&accounts).unwrap();
    })
}

/// The sum of the accounts claims many currencies, which the refusal names.
fn many_currencies_in_accounts(state: &Cell, depth: usize) -> Cell {
    edited(state, |state| {
        let mut accounts = state.read_accounts().unwrap();
        accounts.set_root_extra(DepthBalanceInfo::new(0, &currencies(depth)).unwrap());
        state.write_accounts(&accounts).unwrap();
    })
}

fn many_currencies_in_fees(state: &Cell, depth: usize) -> Cell {
    edited(state, |state| state.set_total_validator_fees(currencies(depth)))
}

fn many_processed_records(state: &Cell, depth: usize) -> Cell {
    with_queue_info(state, |mut info| {
        let record = ProcessedUpto {
            last_msg_lt: 1,
            last_msg_hash: UInt256::default(),
            original_shard: None,
        };
        let mut processed = ProcessedInfo::default();
        // The records differ in the masterchain block that they name.
        processed.set(&ProcessedInfoKey::with_params(WHOLE, 0), &record).unwrap();
        let root = processed.root().unwrap().clone();
        let mut value = SliceData::load_cell_ref(&root).unwrap();
        LabelReader::read_label(&mut value, 96).unwrap();
        let below = repeated(&value.as_builder().unwrap(), &BuilderData::new(), 32, depth);
        let mut below = SliceData::load_cell_ref(&below).unwrap();
        assert_eq!(LabelReader::read_label(&mut below, 32).unwrap().remaining_bits(), 0);
        let shard = WHOLE.write_to_bitstring().unwrap();
        let mut root = hm_label(&shard, 96).unwrap();
        root.append_builder(&below.as_builder().unwrap()).unwrap();
        info.set_proc_info(ProcessedInfo::with_hashmap(Some(root.into_cell().unwrap())));
        info
    })
}

fn many_previous_blocks(state: &Cell, depth: usize) -> Cell {
    edited(state, |state| {
        let mut extra: McStateExtra = state.read_custom().unwrap().unwrap();
        let blocks = &mut extra.prev_blocks;
        let (latest, _) = blocks.get_max(false).unwrap().unwrap();
        let (value, kept) = blocks.get_with_aug(&latest).unwrap().unwrap();
        let key = 1u32 << 31;
        blocks.set(&key, &value, &kept).unwrap();
        let key = key.write_to_bitstring().unwrap();
        *blocks.data_mut() = Some(with_many(blocks.data().unwrap(), key, &kept, depth));
        state.write_custom(Some(&extra)).unwrap();
    })
}

fn many_publishers(state: &Cell, depth: usize) -> Cell {
    edited(state, |state| {
        let library = BuilderData::with_raw(vec![0x17], 8).unwrap().into_cell().unwrap();
        let mut descr = LibDescr::from_lib_data_by_publisher(library.clone(), AccountId::ZERO_ID);
        let nothing = EmptyValue.write_to_new_cell().unwrap();
        let cells = repeated(&nothing, &BuilderData::new(), 256, depth);
        *descr.publishers_mut() = Publishers::with_hashmap(Some(cells));
        state.libraries_mut().set(library.repr_hash(), &descr).unwrap();
    })
}

/// Workchains that are not active, so that the validator asks nothing more of them.
fn many_workchains(state: &Cell, depth: usize) -> Cell {
    edited(state, |state| {
        let mut extra: McStateExtra = state.read_custom().unwrap().unwrap();
        let mut workchains = extra.config.workchains().unwrap();
        let mut idle = workchains.get(&0).unwrap().unwrap();
        idle.active = false;
        let key = i32::MIN;
        workchains.set(&key, &idle).unwrap();
        let (key, nothing) = (key.write_to_bitstring().unwrap(), EmptyValue);
        let many = with_many(workchains.root().unwrap(), key, &nothing, depth);
        let workchains = Workchains::with_hashmap(Some(many));
        extra
            .config
            .set_config(ConfigParamEnum::ConfigParam12(ConfigParam12 { workchains }))
            .unwrap();
        state.write_custom(Some(&extra)).unwrap();
    })
}

/// Checks that this candidate is refused for this reason, and without a walk over all entries. A
/// validator that does walk over them is not waited for.
pub(super) async fn check_refused_early(name: &str, world: World, refusal: &str) {
    let limit = if refusal == WHOLE_BLOCK_IS_REFUSED {
        let block = world.block().serialize().unwrap();
        let start = Instant::now();
        let pass = tlb_type_pass(TlbType::Block, TlbProfile::Generated, block, WHOLE_BLOCK_VISITS);
        assert_eq!((pass.accepted, pass.visits), (false, WHOLE_BLOCK_VISITS), "{name}");
        LIMIT.max(start.elapsed() * WHOLE_BLOCK_FACTOR)
    } else {
        LIMIT
    };
    // A thread of its own, as the walk never yields and the end of a runtime waits for its tasks.
    let (send, verdict) = tokio::sync::oneshot::channel();
    let start = Instant::now();
    std::thread::spawn(move || {
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build();
        // Nobody receives a verdict that comes too late.
        let _ = send.send(runtime.unwrap().block_on(world.verdict()));
    });
    let Ok(verdict) = tokio::time::timeout(limit, verdict).await else {
        panic!("{name}: no verdict in {limit:?}, expected {refusal:?}");
    };
    let verdict = verdict.unwrap();
    println!("{name}: {:?} of {limit:?} {verdict:?}", start.elapsed());
    assert!(
        verdict.as_ref().is_err_and(|e| e.contains(refusal)),
        "{name}: expected {refusal:?}, got {verdict:?}"
    );
}

struct Repeated {
    name: &'static str,
    world: World,
    refusal: &'static str,
}

/// The message with this cell in its body, waiting in the queue of the shard that sent it.
fn holding(template: &MsgEnqueueStuff, shard: ShardIdent, cells: &Cell) -> MsgEnqueueStuff {
    let mut msg = template.message().clone();
    let mut body = BuilderData::default();
    body.checked_append_reference(cells.clone()).unwrap();
    msg.set_body(SliceData::load_builder(body).unwrap());
    let fee = msg.int_header().unwrap().fwd_fee;
    let cell = msg.serialize().unwrap();
    MsgEnqueueStuff::new(msg, cell, &shard, fee, true, None).unwrap()
}

type Change = Box<dyn Fn(&Cell) -> Cell>;

async fn in_a_workchain(depth: usize) -> Vec<Repeated> {
    let (world, last) = busy();
    let message = last.clone();
    let changes: [(&str, Change, &str); 6] = [
        ("queue", Box::new(move |s| many_queued(s, depth)), "no OutMsgDescr corresponding"),
        (
            "dispatch",
            Box::new(move |s| many_deferred(s, &message, depth)),
            "was not sent by this account",
        ),
        ("accounts", Box::new(move |s| many_accounts(s, depth)), "contains no AccountBlock"),
        (
            "account_currencies",
            Box::new(move |s| many_currencies_in_accounts(s, depth)),
            "cannot extract total account balance",
        ),
        (
            "fee_currencies",
            Box::new(move |s| many_currencies_in_fees(s, depth)),
            "cannot unpack total_balance and total_validator_fees",
        ),
        (
            "processed",
            Box::new(move |s| many_processed_records(s, depth)),
            "has more than 512 records",
        ),
    ];
    let mut cases = Vec::new();
    let plain = collated(&world.queued(0, RIGHT, &[&carrier(&last, None)])).await;
    for (name, change, refusal) in changes {
        // The message brings the cells into the old state.
        let cells = repeated_in(&change(&plain.new_state()));
        let base = collated(&world.queued(0, RIGHT, &[&carrier(&last, Some(&cells))])).await;
        let new = change(&base.new_state());
        let name = named([name, "repeated", "by_hash"]);
        cases.push(Repeated { name, world: leading_to_by_hash(&base, &new), refusal });
    }
    // The block carries the cells itself and is read with a budget.
    let state = plain.new_state();
    for (name, new) in [
        ("queue:repeated:carried", many_queued(&state, depth)),
        ("dispatch:repeated:carried", many_deferred(&state, &last, depth)),
        ("accounts:repeated:carried", many_accounts(&state, depth)),
    ] {
        let refusal = WHOLE_BLOCK_IS_REFUSED;
        cases.push(Repeated { name, world: starting_anywhere(&plain, &new), refusal });
    }
    assert!(!queue_info(&plain.new_state()).out_queue().is_empty());
    cases
}

/// What stands for a cell in an update when the old state has it.
fn named_by_hash(cell: &Cell) -> Cell {
    let mut pruned = BuilderData::new();
    pruned.set_type(CellType::PrunedBranch);
    pruned.append_raw(&[u8::from(CellType::PrunedBranch), 1], 16).unwrap();
    pruned.append_raw(cell.repr_hash().as_slice(), 256).unwrap();
    pruned.append_raw(&cell.repr_depth().to_be_bytes(), 16).unwrap();
    pruned.into_cell().unwrap()
}

/// `root` with these cells named by their hash wherever they are used.
fn without(root: &Cell, cells: &Cell, done: &mut HashMap<UInt256, Cell>) -> Cell {
    if root == cells {
        return named_by_hash(cells);
    }
    if root.cell_type() != CellType::Ordinary {
        return root.clone();
    }
    if let Some(cell) = done.get(root.repr_hash()) {
        return cell.clone();
    }
    let mut builder = BuilderData::from_cell(root).unwrap();
    for i in 0..root.references_count() {
        builder.replace_reference_cell(i, without(&root.reference(i).unwrap(), cells, done));
    }
    let cell = builder.into_cell().unwrap();
    done.insert(root.repr_hash().clone(), cell.clone());
    cell
}

/// The context has only a proof of the old state, and the update has only what the block changed.
fn in_the_masterchain(depth: usize) -> Vec<Repeated> {
    let (rows, blobs) = family_rows("native-v17-nonempty-candidates");
    let row = rows.iter().find(|row| row["metadata"]["fixture_id"] == "mc-62").unwrap();
    let archived = World(resolve(&row["context"], &blobs));
    let (_, last) = World::new();
    let old = MerkleProof::construct_from_cell(archived.state(-1, WHOLE)).unwrap().proof;
    // It does not show the libraries, which the block does not use.
    let old = edited(&old, |state| *state.libraries_mut() = Default::default());
    let new = archived.block().read_state_update().unwrap().new;
    // The block leaves the queue and the configuration as they were.
    let over = |old: &Cell| {
        let old = ShardStateUnsplit::construct_from_cell(old.clone()).unwrap();
        let queue = old.read_out_msg_queue_info().unwrap();
        let config = old.read_custom().unwrap().unwrap().config;
        let new = with_queue_info(&new, |info| {
            OutMsgQueueInfo::with_params(
                queue.out_queue().clone(),
                info.proc_info().clone(),
                queue.extra().clone(),
            )
        });
        edited(&new, |state| {
            let extra: McStateExtra = state.read_custom().unwrap().unwrap();
            state.write_custom(Some(&McStateExtra { config, ..extra })).unwrap();
            *state.libraries_mut() = Default::default();
        })
    };
    let changes: [(&str, fn(&Cell, usize) -> Cell, &str); 3] = [
        ("workchains", many_workchains, "has more than 512 workchains"),
        ("previous_blocks", many_previous_blocks, "while the only new entry must be"),
        ("publishers", many_publishers, "as a publisher without a transaction"),
    ];
    let mut cases = Vec::new();
    let mut add = |name, change: &dyn Fn(&Cell) -> Cell, refusal| {
        let cells = repeated_in(&change(&over(&old)));
        let message = holding(&last, ShardIdent::masterchain(), &cells);
        let old = with_queue(&old, &[], &[&message]);
        // The block shows the cells neither in the message nor in the dictionary.
        let hidden = |state: &Cell| without(state, &cells, &mut HashMap::new());
        let new = hidden(&change(&over(&old)));
        let (old_hash, old_depth) = (old.hash(0).clone(), old.depth(0));
        let (new_hash, new_depth) = (new.hash(0).clone(), new.depth(0));
        let proof = MerkleProof { hash: old_hash.clone(), depth: old_depth, proof: old.clone() };
        let mut world = archived.clone();
        world.set_state(-1, WHOLE, &proof.serialize().unwrap());
        let old = hidden(&old);
        let update = MerkleUpdate { old_hash, new_hash, old_depth, new_depth, old, new };
        let request = request(&world.0, &serde_json::Map::new());
        let (_, old) = request.states.iter().find(|(id, _)| *id == request.prev[0]).unwrap();
        cases.push(Repeated { name, world: with_update_of(&world, old, &update), refusal });
    };
    for (name, change, refusal) in changes {
        add(named([name, "repeated", "by_hash"]), &|state| change(state, depth), refusal);
    }
    cases
}

/// Workchains that become active, one or with a depth many, each with its new shard that says it
/// has created these funds. The block carries the cells itself.
pub(super) fn with_new_shards(depth: Option<usize>, funds: &CurrencyCollection) -> World {
    let (rows, blobs) = family_rows("native-v17-nonempty-candidates");
    let row = rows.iter().find(|row| row["metadata"]["fixture_id"] == "mc-62").unwrap();
    let archived = World(resolve(&row["context"], &blobs));
    let old = MerkleProof::construct_from_cell(archived.state(-1, WHOLE)).unwrap().proof;
    let state = ShardStateUnsplit::construct_from_cell(old.clone()).unwrap();
    let mut config = state.read_custom().unwrap().unwrap().config;
    let key = 1i32 << 30;
    let bits = key.write_to_bitstring().unwrap();

    let mut workchains = config.workchains().unwrap();
    let mut started = workchains.get(&0).unwrap().unwrap();
    started.active = true;
    // Its entry must not be the same cell as that of workchain 0, which stays as it is.
    started.zerostate_file_hash = UInt256::from([9; 32]);
    workchains.set(&key, &started).unwrap();
    if let Some(depth) = depth {
        let many = with_many(workchains.root().unwrap(), bits.clone(), &EmptyValue, depth);
        workchains = Workchains::with_hashmap(Some(many));
    }
    config.set_config(ConfigParamEnum::ConfigParam12(ConfigParam12 { workchains })).unwrap();

    let mut block = archived.block();
    let seqno = block.read_info().unwrap().seq_no();
    let mut extra = block.read_extra().unwrap();
    let mut custom = extra.read_custom().unwrap().unwrap();
    let (root, file) = (started.zerostate_root_hash, started.zerostate_file_hash);
    custom.shards_mut().add_workchain(key, seqno, root, file).unwrap();
    let shard = ShardIdent::with_workchain_id(key).unwrap();
    let created = |mut descr: ShardDescr| {
        descr.funds_created = funds.clone();
        Ok(descr)
    };
    custom.shards_mut().update_shard(&shard, created).unwrap();
    if let Some(depth) = depth {
        let many = with_many(custom.shards().root().unwrap(), bits, &EmptyValue, depth);
        *custom.shards_mut() = ShardHashes::with_hashmap(Some(many));
    }
    let shards = custom.shards().clone();
    extra.write_custom(&custom).unwrap();
    block.write_extra(&extra).unwrap();

    let new = edited(&archived.block().read_state_update().unwrap().new, |state| {
        let extra: McStateExtra = state.read_custom().unwrap().unwrap();
        state.write_custom(Some(&McStateExtra { config, shards, ..extra })).unwrap();
    });
    let update = MerkleUpdate {
        old_hash: old.hash(0).clone(),
        new_hash: new.hash(0).clone(),
        old_depth: old.depth(0),
        new_depth: new.depth(0),
        old,
        new,
    };
    let request = request(&archived.0, &serde_json::Map::new());
    let (_, before) = request.states.iter().find(|(id, _)| *id == request.prev[0]).unwrap();
    with_update_of(&archived.with_block(&block), before, &update)
}

/// Every shard is right, so that the scan of the shards finds nothing to refuse.
fn many_new_shards(depth: usize) -> Repeated {
    Repeated {
        name: "workchains_and_shards:repeated:carried",
        world: with_new_shards(Some(depth), &CurrencyCollection::default()),
        refusal: "ShardHashes of the new masterchain block is invalid",
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn many_entries_in_a_few_cells_are_refused_at_the_first() {
    let mut cases = in_a_workchain(DEPTH).await;
    cases.extend(in_the_masterchain(DEPTH));
    cases.push(many_new_shards(DEPTH));
    for Repeated { name, world, refusal } in cases {
        check_refused_early(name, world, refusal).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_repeated_cell_contexts() {
    let out = std::env::var("REPEATED_CELL_CONTEXTS").unwrap();
    let mut cases = in_a_workchain(12).await;
    cases.extend(in_the_masterchain(12));
    cases.push(many_new_shards(12));
    let (mut contexts, mut names) = (String::new(), String::new());
    for Repeated { name, world, .. } in cases {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} false\n"));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}

#[path = "test_offline_shard_table.rs"]
mod shard_table;
