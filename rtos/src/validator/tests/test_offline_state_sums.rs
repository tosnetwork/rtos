// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Sums that the dictionaries of a state keep, against what they are the sums of.
//!
//! Four dictionaries of a state keep a value beside every entry and in every fork: the balances
//! of accounts, the times of queued messages, the times of deferred messages and the latest time
//! of the previous blocks. The reference recomputes each one that a block changes. The candidates
//! here are whole blocks with one of these values changed; `export_state_sum_contexts` writes
//! them for the reference validator and the expected verdicts are the ones it gives. For a few of
//! the refused ones its tool stops with an error before that, as it cannot read the state at all.
use super::{
    super::{account_blocks_tests::family_rows, block_schema_tests::replace},
    processed_record_form::collect,
    state_cells::{busy, collated, deferred, with_dispatch_queue},
    *,
};
use rtos_block::{
    dictionary::LabelReader, AccountDispatchQueue, AccountId, Augmentable, BuilderData, CellType,
    Coins, CurrencyCollection, DepthBalanceInfo, IBitstring, KeyMaxLt, McStateExtra, MerkleProof,
    ShardAccounts, SliceData, ValueFlow,
};
use std::{collections::HashSet, time::Instant};

#[path = "test_offline_block_sums.rs"]
mod block_sums;
#[path = "test_offline_raw_routes.rs"]
mod raw_routes;

const TRANSITIONS: &str = "native-shard-transitions";
const FIVE: u64 = 5_000_000_000;

fn fixture(family: &str, id: &str) -> World {
    let (rows, blobs) = family_rows(family);
    let row = rows.iter().find(|row| row["metadata"]["fixture_id"] == id).unwrap();
    assert_eq!(row["effects"]["outcome"], "accepted");
    World(resolve(&row["context"], &blobs))
}

/// All candidates of a family that both validators accept.
fn accepted(family: &str) -> Vec<World> {
    let (rows, blobs) = family_rows(family);
    rows.iter()
        .filter(|row| row["effects"]["outcome"] == "accepted")
        .map(|row| World(resolve(&row["context"], &blobs)))
        .collect()
}

/// The state that the block's update starts from, after a merge the pair of both.
fn before(world: &World) -> Cell {
    let request = request(&world.0, &serde_json::Map::new());
    let state = |id| request.states.iter().find(|(of, _)| of == id).unwrap().1.clone();
    match &request.prev[..] {
        [one] => state(one),
        [left, right] => ShardStateStuff::construct_split_root(state(left), state(right)).unwrap(),
        other => panic!("{} previous blocks", other.len()),
    }
}

fn after(world: &World) -> Cell {
    world.block().read_state_update().unwrap().apply_for(&before(world)).unwrap().0
}

fn unpacked(state: &Cell) -> ShardStateUnsplit {
    ShardStateUnsplit::construct_from_cell(state.clone()).unwrap()
}

/// The context with one state changed, which may be there as a proof of its parts.
fn over_state(
    world: &World,
    workchain: i64,
    shard: u64,
    change: impl FnOnce(&Cell) -> Cell,
) -> World {
    let mut result = world.clone();
    let state = world.state(workchain, shard);
    let state = if state.cell_type() == CellType::MerkleProof {
        let proof = change(&MerkleProof::construct_from_cell(state).unwrap().proof);
        let (hash, depth) = (proof.hash(0).clone(), proof.depth(0));
        MerkleProof { hash, depth, proof }.serialize().unwrap()
    } else {
        change(&state)
    };
    result.set_state(workchain, shard, &state);
    result
}

fn ending_in(world: &World, new: &ShardStateUnsplit) -> World {
    let mut block = world.block();
    let update = MerkleUpdate::create(&before(world), &new.serialize().unwrap()).unwrap();
    block.write_state_update(&update).unwrap();
    world.with_block(&block)
}

/// The nodes that are not in `known`, from the root down.
#[derive(Default)]
struct Nodes {
    /// Each with the length of the keys below it.
    forks: Vec<(Cell, usize)>,
    /// Each with its key and the same length.
    entries: Vec<(SliceData, Cell, usize)>,
}

fn nodes(root: &Cell, bits: usize, known: &HashSet<UInt256>) -> Nodes {
    let mut found = Nodes::default();
    let mut pending = vec![(root.clone(), bits, BuilderData::new())];
    while let Some((cell, bits, mut key)) = pending.pop() {
        if known.contains(cell.repr_hash()) || cell.is_pruned() {
            continue;
        }
        let mut slice = SliceData::load_cell_ref(&cell).unwrap();
        let label = LabelReader::read_label(&mut slice, bits).unwrap();
        key.append_bytestring(&label).unwrap();
        let length = label.remaining_bits();
        if length == bits {
            found.entries.push((SliceData::load_builder(key).unwrap(), cell, bits));
            continue;
        }
        for i in [1, 0] {
            let mut key = key.clone();
            key.append_bit_bool(i == 1).unwrap();
            pending.push((cell.reference(i).unwrap(), bits - length - 1, key));
        }
        found.forks.push((cell, bits));
    }
    found
}

/// The fork or the entry with another value.
fn fork_with<Y: Augmentable>((cell, bits): &(Cell, usize), change: impl Fn(&Y) -> Y) -> Cell {
    let mut body = SliceData::load_cell_ref(cell).unwrap();
    let all = body.remaining_bits();
    let is_fork = LabelReader::read_label(&mut body, *bits).unwrap().remaining_bits() < *bits;
    let label = all - body.remaining_bits();
    let mut result = BuilderData::new();
    let mut whole = SliceData::load_cell_ref(cell).unwrap();
    for _ in 0..label {
        result.append_bit_bool(whole.get_next_bit().unwrap()).unwrap();
    }
    for _ in 0..if is_fork { 2 } else { 0 } {
        result.checked_append_reference(body.checked_drain_reference().unwrap()).unwrap();
    }
    change(&Y::construct_from(&mut body).unwrap()).write_to(&mut result).unwrap();
    result.append_builder(&body.as_builder().unwrap()).unwrap();
    result.into_cell().unwrap()
}

/// The dictionary with one kept value changed, in every place that may hold it.
pub(super) fn with_false_values<K, X, Y, D>(
    old: &D,
    new: &D,
    change: impl Fn(&Y) -> Y,
) -> Vec<(&'static str, D)>
where
    K: Clone + Deserializable + Serializable,
    X: Deserializable + Serializable + Augmentation<Y>,
    Y: Augmentable + PartialEq,
    D: HashmapAugType<K, X, Y> + Clone,
{
    let mut known = HashSet::new();
    if let Some(root) = old.data() {
        collect(root, &mut known);
    }
    let root = new.data().unwrap();
    let Nodes { forks, entries } = nodes(root, new.bit_len(), &known);
    let with_root = |root: Cell| {
        let mut dictionary = new.clone();
        *dictionary.data_mut() = Some(root);
        dictionary
    };
    let mut total = new.clone();
    total.set_root_extra(change(new.root_extra()));
    let fork = with_root(fork_with(&forks[0], &change));
    let mut fork_and_total = fork.clone();
    fork_and_total.set_root_extra(change(new.root_extra()));
    // The forks above a false entry hold the sum of what stands below them.
    // An entry whose label alone was cut is an old one.
    let key = entries
        .iter()
        .map(|(key, ..)| K::construct_from(&mut key.clone()).unwrap())
        .find(|key| old.get_raw(key).unwrap() != new.get_raw(key).unwrap())
        .expect("no changed entry");
    let (value, kept) = new.get_with_aug(&key).unwrap().unwrap();
    let mut entry = new.clone();
    entry.set(&key, &value, &change(&kept)).unwrap();
    let mut cases = vec![
        ("total", total),
        ("fork", fork),
        ("fork_and_total", fork_and_total),
        ("entry", entry),
    ];
    if let Some(child) = forks.get(1) {
        let child = replace(root, child.0.repr_hash(), &fork_with(child, &change));
        cases.push(("child", with_root(child)));
    }
    cases
}

/// The node with its label in another form, if a cell has the space for one.
fn with_other_label(cell: &Cell, bits: usize) -> Option<Cell> {
    let mut body = SliceData::load_cell_ref(cell).unwrap();
    let label = LabelReader::read_label(&mut body, bits).unwrap();
    let size = label.remaining_bits();
    let mut long = BuilderData::new();
    long.append_bits(0b10, 2).unwrap();
    long.append_bits(size, (usize::BITS - bits.leading_zeros()) as usize).unwrap();
    long.append_bytestring(&label).unwrap();
    let mut short = BuilderData::new();
    short.append_bit_zero().unwrap();
    for _ in 0..size {
        short.append_bit_one().unwrap();
    }
    short.append_bit_zero().unwrap();
    [Some(long), short.append_bytestring(&label).is_ok().then_some(short)]
        .into_iter()
        .flatten()
        .filter_map(|mut node| {
            node.append_builder(&body.as_builder().unwrap()).ok()?;
            node.into_cell().ok()
        })
        .find(|node| node != cell)
}

/// The dictionary with one label written in another form, in an entry and in a fork that are not
/// in `old`.
pub(super) fn with_other_labels<K, X, Y, D>(old: &D, new: &D) -> Vec<(&'static str, D)>
where
    K: Deserializable + Serializable,
    X: Deserializable + Serializable + Augmentation<Y>,
    Y: Augmentable,
    D: HashmapAugType<K, X, Y> + Clone,
{
    let mut known = HashSet::new();
    if let Some(root) = old.data() {
        collect(root, &mut known);
    }
    let root = new.data().unwrap();
    let nodes = nodes(root, new.bit_len(), &known);
    let entry = nodes
        .entries
        .iter()
        .find_map(|(_, cell, bits)| Some((cell, with_other_label(cell, *bits)?)));
    let fork =
        nodes.forks.iter().find_map(|(cell, bits)| Some((cell, with_other_label(cell, *bits)?)));
    [("label_of_entry", entry), ("label_of_fork", fork)]
        .into_iter()
        .filter_map(|(name, node)| {
            let (cell, other) = node?;
            let mut dictionary = new.clone();
            *dictionary.data_mut() = Some(replace(root, cell.repr_hash(), &other));
            Some((name, dictionary))
        })
        .collect()
}

fn richer(info: &DepthBalanceInfo, by: u64) -> DepthBalanceInfo {
    let mut balance = info.balance().clone();
    assert!(balance.coins.add_checked(&Coins::from(by)));
    with_balance(info, balance)
}

fn poorer(info: &DepthBalanceInfo, by: u64) -> DepthBalanceInfo {
    let mut balance = info.balance().clone();
    assert!(balance.coins.sub_checked(&Coins::from(by)));
    with_balance(info, balance)
}

fn with_balance(info: &DepthBalanceInfo, balance: CurrencyCollection) -> DepthBalanceInfo {
    let mut info = info.clone();
    info.set_balance(balance);
    info
}

/// The state whose left half of the accounts holds 5 more than its sum. The total is right.
fn left_half_claims_more(state: &Cell) -> Cell {
    let mut state = unpacked(state);
    let mut accounts = state.read_accounts().unwrap();
    let root = accounts.data().unwrap().clone();
    let left = root.reference(0).unwrap();
    let forks = nodes(&root, accounts.bit_len(), &HashSet::new()).forks;
    let fork = forks.iter().find(|(cell, _)| *cell == left).expect("the half is a fork");
    let with = fork_with(fork, |info: &DepthBalanceInfo| richer(info, FIVE));
    *accounts.data_mut() = Some(replace(&root, left.repr_hash(), &with));
    state.write_accounts(&accounts).unwrap();
    state.serialize().unwrap()
}

/// The accounts with something moved from one kept balance to another, so that the total is
/// right: between two changed entries, and between the two children of a changed fork, where the
/// block has such.
fn with_moved_balances(
    old: &ShardAccounts,
    new: &ShardAccounts,
) -> Vec<(&'static str, ShardAccounts)> {
    const MOVED: u64 = 1_000;
    let mut known = HashSet::new();
    collect(old.data().unwrap(), &mut known);
    let root = new.data().unwrap();
    let changed = nodes(root, new.bit_len(), &known);
    let mut cases = Vec::new();
    let balances: Vec<_> = changed
        .entries
        .iter()
        .map(|(key, ..)| {
            let key = AccountId::construct_from(&mut key.clone()).unwrap();
            let (value, kept) = new.get_with_aug(&key).unwrap().unwrap();
            (key, value, kept)
        })
        .collect();
    let from = balances.iter().position(|(_, _, k)| k.balance().coins >= Coins::from(MOVED));
    let to = (0..balances.len()).find(|i| Some(*i) != from);
    if let (Some(from), Some(to)) = (from, to) {
        let mut entries = new.clone();
        for (index, by) in [(from, poorer as fn(&_, u64) -> _), (to, richer)] {
            let (key, value, kept) = &balances[index];
            entries.set(key, value, &by(kept, MOVED)).unwrap();
        }
        assert_eq!(entries.root_extra(), new.root_extra());
        cases.push(("moved_between_entries", entries));
    }
    let all = nodes(root, new.bit_len(), &HashSet::new()).forks;
    let child = |cell: &Cell, i| {
        let child = cell.reference(i).unwrap();
        all.iter().find(|(fork, _)| *fork == child)
    };
    let children = changed.forks.iter().find_map(|(cell, _)| child(cell, 0).zip(child(cell, 1)));
    if let Some((left, right)) = children {
        let by_left = fork_with(left, |info| richer(info, MOVED));
        let by_right = fork_with(right, |info| poorer(info, MOVED));
        let root = replace(root, left.0.repr_hash(), &by_left);
        let mut forks = new.clone();
        *forks.data_mut() = Some(replace(&root, right.0.repr_hash(), &by_right));
        cases.push(("moved_between_forks", forks));
    }
    assert!(!cases.is_empty());
    cases
}

struct SumCase {
    name: String,
    world: World,
    /// What the refusal says, if the candidate is refused.
    refusal: Option<&'static str>,
}

fn sum_case(name: impl Into<String>, world: World, refusal: Option<&'static str>) -> SumCase {
    SumCase { name: name.into(), world, refusal }
}

const ACCOUNTS: &str = "invalid ShardAccounts dictionary in the new state";
const QUEUE: &str = "invalid OutMsgQueue dictionary in the new state";
const DISPATCH: &str = "invalid DispatchQueue dictionary in the new state";
const PREVIOUS_BLOCKS: &str = "invalid previous block dictionary in the new state";

fn accounts_of(world: &World, old: &Cell, name: &str) -> Vec<SumCase> {
    let old = unpacked(old).read_accounts().unwrap();
    let new = unpacked(&after(world));
    let accounts = new.read_accounts().unwrap();
    let false_values = with_false_values(&old, &accounts, |info| richer(info, FIVE));
    let moved = with_moved_balances(&old, &accounts);
    let labels = with_other_labels(&old, &accounts);
    assert_eq!(labels.len(), 2);
    false_values
        .into_iter()
        .chain(moved)
        .chain(labels)
        .map(|(kind, accounts)| {
            // Another total is seen in the value flow before the dictionary is checked.
            let total = matches!(kind, "total" | "fork_and_total" | "entry");
            let refusal = if total { "declares to_next_blk" } else { ACCOUNTS };
            let refusal = (!kind.starts_with("label")).then_some(refusal);
            let mut state = new.clone();
            state.write_accounts(&accounts).unwrap();
            sum_case(format!("{name}:accounts:{kind}"), ending_in(world, &state), refusal)
        })
        .collect()
}

fn queues_of(world: &World, old: &Cell) -> Vec<SumCase> {
    let info = |state: &ShardStateUnsplit| state.read_out_msg_queue_info().unwrap();
    let new = unpacked(&after(world));
    let (old, kept) = (info(&unpacked(old)), info(&new));
    let with = |queue: &_, extra: &_| {
        let mut state = new.clone();
        let info = OutMsgQueueInfo::with_params(
            Clone::clone(queue),
            kept.proc_info().clone(),
            Clone::clone(extra),
        );
        state.write_out_msg_queue_info(&info).unwrap();
        ending_in(world, &state)
    };
    let mut cases = Vec::new();
    for (change, how) in [((|lt| lt + 1) as fn(&u64) -> u64, "later"), (|_| 0, "zero")] {
        for (kind, queue) in with_false_values(old.out_queue(), kept.out_queue(), change) {
            let world = with(&queue, kept.extra());
            cases.push(sum_case(format!("queue:{kind}:{how}"), world, Some(QUEUE)));
        }
        let queues = [&old, &kept].map(|info| &info.extra().dispatch_queue);
        for (kind, dispatch_queue) in with_false_values(queues[0], queues[1], change) {
            let mut extra = kept.extra().clone();
            extra.dispatch_queue = dispatch_queue;
            let world = with(kept.out_queue(), &extra);
            cases.push(sum_case(format!("dispatch:{kind}:{how}"), world, Some(DISPATCH)));
        }
    }
    for (kind, queue) in with_other_labels(old.out_queue(), kept.out_queue()) {
        let world = with(&queue, kept.extra());
        cases.push(sum_case(format!("queue:{kind}"), world, Some("node label is not canonical")));
    }
    let queues = [&old, &kept].map(|info| &info.extra().dispatch_queue);
    for (kind, dispatch_queue) in with_other_labels(queues[0], queues[1]) {
        let mut extra = kept.extra().clone();
        extra.dispatch_queue = dispatch_queue;
        cases.push(sum_case(format!("dispatch:{kind}"), with(kept.out_queue(), &extra), None));
    }
    cases
}

fn previous_blocks() -> Vec<SumCase> {
    let world = fixture("native-v17-nonempty-candidates", "mc-62");
    let extra = |state: &Cell| -> McStateExtra { unpacked(state).read_custom().unwrap().unwrap() };
    let (old, new) = (extra(&before(&world)), extra(&after(&world)));
    let with = |world: &World, extra: &McStateExtra| {
        let mut state = unpacked(&after(world));
        state.write_custom(Some(extra)).unwrap();
        ending_in(world, &state)
    };
    let mut cases = vec![sum_case("previous_blocks:same", with(&world, &new), None)];
    let later = |kept: &KeyMaxLt| KeyMaxLt { key: kept.key, max_end_lt: kept.max_end_lt + 1 };
    let key = |kept: &KeyMaxLt| KeyMaxLt { key: !kept.key, max_end_lt: kept.max_end_lt };
    for (change, how) in [(&later as &dyn Fn(&_) -> _, "later"), (&key, "key")] {
        for (kind, prev_blocks) in with_false_values(&old.prev_blocks, &new.prev_blocks, change) {
            let extra = McStateExtra { prev_blocks, ..new.clone() };
            let name = format!("previous_blocks:{kind}:{how}");
            cases.push(sum_case(name, with(&world, &extra), Some(PREVIOUS_BLOCKS)));
        }
    }
    for (kind, prev_blocks) in with_other_labels(&old.prev_blocks, &new.prev_blocks) {
        let extra = McStateExtra { prev_blocks, ..new.clone() };
        cases.push(sum_case(format!("previous_blocks:{kind}"), with(&world, &extra), None));
    }
    // The old state itself holds a false value where the block changes the dictionary.
    let known = HashSet::new();
    for (name, total) in [("old_fork", false), ("old_fork_and_total", true)] {
        let after = unpacked(&after(&world));
        let over = over_state(&world, -1, WHOLE, |state| {
            let mut state = unpacked(state);
            let mut extra: McStateExtra = state.read_custom().unwrap().unwrap();
            let root = extra.prev_blocks.data().unwrap();
            let top = &nodes(root, extra.prev_blocks.bit_len(), &known).forks[0];
            *extra.prev_blocks.data_mut() = Some(fork_with(top, later));
            if total {
                extra.prev_blocks.update_root_extra().unwrap();
            }
            state.write_custom(Some(&extra)).unwrap();
            state.serialize().unwrap()
        });
        let name = format!("previous_blocks:{name}");
        cases.push(sum_case(name, ending_in(&over, &after), Some(PREVIOUS_BLOCKS)));
    }
    cases
}

/// A message that the block queues and that names no time of its own, kept under the time 0. The
/// forks above agree with it.
fn queued_without_a_time() -> Vec<SumCase> {
    let mut cases = Vec::new();
    for (family, id) in [
        ("native-roundtrip-queue", "control-enqueue-mc-4"),
        ("native-cross-workchain-transit", "local-source-wc0-28"),
    ] {
        let world = fixture(family, id);
        let info = |state: &Cell| unpacked(state).read_out_msg_queue_info().unwrap();
        let (old, new) = (info(&before(&world)), after(&world));
        let kept = info(&new);
        let mut known = HashSet::new();
        if let Some(root) = old.out_queue().data() {
            collect(root, &mut known);
        }
        let root = kept.out_queue().data().unwrap();
        let entries = nodes(root, kept.out_queue().bit_len(), &known).entries;
        let key = OutMsgQueueKey::construct_from(&mut entries[0].0.clone()).unwrap();
        let (value, _) = kept.out_queue().get_with_aug(&key).unwrap().unwrap();
        assert!(value.read_envelope_msg().unwrap().emitted_lt_opt().is_none());
        let mut queue = kept.out_queue().clone();
        queue.set(&key, &value, &0).unwrap();
        let info =
            OutMsgQueueInfo::with_params(queue, kept.proc_info().clone(), kept.extra().clone());
        let mut state = unpacked(&new);
        state.write_out_msg_queue_info(&info).unwrap();
        cases.push(sum_case(format!("{id}:queued:zero"), ending_in(&world, &state), Some(QUEUE)));
    }
    cases
}

/// Two messages stay in the queue and one is dequeued; two accounts have deferred messages.
async fn queues() -> Vec<SumCase> {
    let (mut world, last) = busy();
    let state = with_dispatch_queue(&world.state(0, RIGHT), |dispatch| {
        let mut queue = AccountDispatchQueue::default();
        for lt in [216_000_001, 216_000_011] {
            queue.insert(lt, deferred(&last, account(0xb1), lt).inner()).unwrap();
        }
        dispatch.set_augmentable(&account(0xb1).address().clone(), &queue).unwrap();
    });
    world.set_state(0, RIGHT, &state);
    let waiting: Vec<_> = [(0x81, 215_100_000), (0x91, 215_200_000), (0xe1, 215_300_000)]
        .into_iter()
        .map(|(source, lt)| {
            message(&last, state_cells::right(), lt, Some((account(source), account(0x82))))
        })
        .collect();
    let world = collated(&world.queued(0, RIGHT, &waiting.iter().collect::<Vec<_>>())).await;
    let mut cases = vec![sum_case("queues:same", world.clone(), None)];
    cases.extend(accounts_of(&world, &world.state(0, RIGHT), "after_merge"));
    cases.extend(queues_of(&world, &world.state(0, RIGHT)));
    cases.extend(queued_without_a_time());
    cases
}

fn with_flow(world: &World, change: impl Fn(&mut ValueFlow)) -> World {
    let mut block = world.block();
    let mut flow = block.read_value_flow().unwrap();
    change(&mut flow);
    block.write_value_flow(&flow).unwrap();
    world.with_block(&block)
}

fn five_more(value: &mut CurrencyCollection) {
    assert!(value.coins.add_checked(&Coins::from(FIVE)));
}

/// The state whose accounts claim 5 more than they have, in the top fork and in every total.
fn claiming_more(state: &Cell) -> Cell {
    let mut state = unpacked(state);
    let mut accounts = state.read_accounts().unwrap();
    let nodes = nodes(accounts.data().unwrap(), accounts.bit_len(), &HashSet::new());
    *accounts.data_mut() = Some(fork_with(&nodes.forks[0], |info| richer(info, FIVE)));
    accounts.update_root_extra().unwrap();
    state.write_accounts(&accounts).unwrap();
    let mut total = state.total_balance().clone();
    five_more(&mut total);
    state.set_total_balance(total);
    state.serialize().unwrap()
}

/// The block after a state that claims 5 more, with the claim kept in the new state.
fn claim_carried_on(archived: &World, over: &World) -> World {
    let state = claiming_more(&after(archived));
    with_flow(&ending_in(over, &unpacked(&state)), |flow| {
        five_more(&mut flow.from_prev_blk);
        five_more(&mut flow.to_next_blk);
    })
}

/// A block before a split that lets the left half claim more than it has, and what a half could
/// make of such a claim.
fn split() -> Vec<SumCase> {
    let last = fixture(TRANSITIONS, "before-split-4000000000000000-610");
    let honest = after(&last);
    let mut cases = accounts_of(&last, &before(&last), "before_split");
    let forged = unpacked(&left_half_claims_more(&honest));
    cases.push(sum_case("before_split:same", ending_in(&last, &unpacked(&honest)), None));
    cases.push(sum_case("before_split:left_half", ending_in(&last, &forged), Some(ACCOUNTS)));

    // The first block of the half changes no account, so that it makes no node to check: the claim
    // would become the balance of the half.
    let archived = fixture(TRANSITIONS, "after-split-2000000000000000-611");
    let over = over_state(&archived, 0, LEFT, left_half_claims_more);
    cases.push(sum_case("left:archived", archived.clone(), None));
    cases.push(sum_case("left:carried_on", claim_carried_on(&archived, &over), None));

    // A later block of a half that changes accounts, over a state with such a claim.
    let archived = last;
    let over = over_state(&archived, 0, LEFT, claiming_more);
    let honest = ending_in(&over, &unpacked(&after(&archived)));
    let spent = with_flow(&honest, |flow| five_more(&mut flow.from_prev_blk));
    cases.push(sum_case("later:archived", archived.clone(), None));
    cases.push(sum_case("later:unclaimed", honest, Some("from_prev_blk")));
    cases.push(sum_case("later:nowhere", spent.clone(), Some("ValueFlow")));
    for (name, field, refusal) in [
        (
            "later:fees",
            (|flow| &mut flow.fees_collected) as fn(&mut ValueFlow) -> &mut _,
            "fees_collected",
        ),
        ("later:burned", |flow| &mut flow.burned, "ValueFlow"),
        ("later:exported", |flow| &mut flow.exported, "ValueFlow"),
    ] {
        let world = with_flow(&spent, |flow| five_more(field(flow)));
        cases.push(sum_case(name, world, Some(refusal)));
    }
    cases.push(sum_case("later:carried_on", claim_carried_on(&archived, &over), Some(ACCOUNTS)));
    cases
}

/// The state with 5 more in one place below the root of the accounts. The total is right.
/// Nothing if the state shows only the root.
fn part_claims_more(state: &Cell) -> Option<Cell> {
    let mut state = unpacked(state);
    let mut accounts = state.read_accounts().unwrap();
    let root = accounts.data().unwrap().clone();
    let Nodes { forks, entries } = nodes(&root, accounts.bit_len(), &HashSet::new());
    let entry = entries.first().map(|(_, cell, bits)| (cell.clone(), *bits));
    let part = forks.get(1).cloned().or(entry)?;
    let with = fork_with(&part, |info| richer(info, FIVE));
    *accounts.data_mut() = Some(replace(&root, part.0.repr_hash(), &with));
    state.write_accounts(&accounts).unwrap();
    Some(state.serialize().unwrap())
}

/// The first block after a merge, over a half that claims more than it has: either in a part of its
/// accounts alone, or in all of its sums.
fn merge() -> Vec<SumCase> {
    let mut cases = Vec::new();
    for (family, id, halves) in [
        (TRANSITIONS, "after-merge-c000000000000000-1204", [0xa << 60, 0xe << 60]),
        (TRANSITIONS, "after-merge-4000000000000000-1206", [0x2 << 60, 0x6 << 60]),
        (TRANSITIONS, "after-merge-8000000000000000-1480", [LEFT, RIGHT]),
        (FAMILY, "rtos-collated-wc218", [LEFT, RIGHT]),
    ] {
        let archived = fixture(family, id);
        let honest = unpacked(&after(&archived));
        for (side, half) in halves.into_iter().enumerate() {
            let name = format!("{id}:{}", ["left", "right"][side]);
            // The block sets right what it changes, and leaves the rest.
            let mut shown = true;
            let over = over_state(&archived, 0, half, |state| {
                let part = part_claims_more(state);
                shown = part.is_some();
                part.unwrap_or_else(|| state.clone())
            });
            if shown {
                let put_right = ending_in(&over, &honest);
                cases.push(sum_case(format!("{name}:put_right"), put_right, None));
            }
            let over = over_state(&archived, 0, half, claiming_more);
            let unclaimed = ending_in(&over, &honest);
            cases.push(sum_case(format!("{name}:unclaimed"), unclaimed, Some("from_prev_blk")));
            // The claim stays in the half and is counted in the fork that joins both.
            let mut state = honest.clone();
            let mut accounts = state.read_accounts().unwrap();
            let root = accounts.data().unwrap().clone();
            let forks = nodes(&root, accounts.bit_len(), &HashSet::new()).forks;
            let child = root.reference(side).unwrap();
            let Some(fork) = forks.iter().find(|(cell, _)| *cell == child) else {
                continue;
            };
            let with = fork_with(fork, |info: &DepthBalanceInfo| richer(info, FIVE));
            let root = replace(&root, child.repr_hash(), &with);
            let top = (root, accounts.bit_len());
            *accounts.data_mut() = Some(fork_with(&top, |info| richer(info, FIVE)));
            accounts.update_root_extra().unwrap();
            state.write_accounts(&accounts).unwrap();
            let mut total = state.total_balance().clone();
            five_more(&mut total);
            state.set_total_balance(total);
            let carried = with_flow(&ending_in(&over, &state), |flow| {
                five_more(&mut flow.from_prev_blk);
                five_more(&mut flow.to_next_blk);
            });
            // Only one of these blocks changes an account of the half.
            let touched = id == "rtos-collated-wc218" && side == 0;
            let refusal = touched.then_some(ACCOUNTS);
            cases.push(sum_case(format!("{name}:carried_on"), carried, refusal));
        }
    }
    for kind in ["put_right", "unclaimed", "carried_on"] {
        assert!(cases.iter().any(|case| case.name.ends_with(kind)), "no case {kind}");
    }
    cases
}

pub(super) async fn check_sums(cases: Vec<SumCase>) {
    let mut wrong = Vec::new();
    for SumCase { name, world, refusal } in cases {
        let verdict = world.verdict().await;
        println!("{name}: {verdict:?}");
        let expected = match (&verdict, refusal) {
            (Ok(()), None) => true,
            (Err(e), Some(reason)) => e.contains(reason),
            _ => false,
        };
        if !expected {
            wrong.push(format!("{name}: expected {refusal:?}, got {verdict:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_false_time_in_the_queues_is_refused() {
    check_sums(queues().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_false_time_of_the_previous_blocks_is_refused() {
    check_sums(previous_blocks()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_false_balance_makes_no_money_after_a_split() {
    check_sums(split()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_false_balance_makes_no_money_after_a_merge() {
    check_sums(merge()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_kept_in_a_block_is_that_of_what_stands_below_it() {
    check_sums(block_sums::cases()).await
}

/// The block carries the cells itself and is read with a budget.
#[tokio::test(flavor = "multi_thread")]
async fn many_fees_in_a_few_cells_are_refused() {
    let start = Instant::now();
    let refusal = Some("failed to pass automated validity checks");
    check_sums(vec![sum_case("shard_fees:repeated", block_sums::repeated_fees(30), refusal)]).await;
    assert!(start.elapsed() < repeated_cells::LIMIT, "{:?}", start.elapsed());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_state_sum_contexts() {
    let out = std::env::var("STATE_SUM_CONTEXTS").unwrap();
    let mut cases = queues().await;
    cases.extend(previous_blocks());
    cases.extend(split());
    cases.extend(merge());
    cases.extend(block_sums::cases());
    let (mut contexts, mut names) = (String::new(), String::new());
    for SumCase { name, world, refusal } in cases {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {}\n", refusal.is_none()));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
