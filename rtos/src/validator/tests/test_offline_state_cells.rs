// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Cells of a state that hold more, or something else, than their type.
//!
//! The reference reads the header of a state, its queues and every entry a block changes
//! exactly. Each candidate here has one such cell changed, once carried by the block and once
//! taken from the old state by its hash, or has it in the old state or the state of a neighbor.
//! `export_state_cell_contexts` writes the candidates for the reference validator; the expected
//! verdicts are the ones it gives.
use super::{
    super::block_schema_tests::{replace, rewrite},
    processed_record_form::{collect, leading_to, leading_to_by_hash, with_update},
    *,
};
use rtos_block::{
    AccountDispatchQueue, AccountId, BuilderData, CellType, DispatchQueue, MerkleProof, SliceData,
};
use std::collections::HashSet;

/// `cell` with one bit or one reference after its data.
fn followed(cell: &Cell, reference: bool) -> Cell {
    let mut builder = BuilderData::from_cell(cell).unwrap();
    if reference {
        builder.checked_append_reference(Cell::default()).unwrap();
    } else {
        builder.append_raw(&[0x80], 1).unwrap();
    }
    builder.into_cell().unwrap()
}

/// `cell` with its bit `from_end` flipped, the last bit being 1.
fn flipped(cell: &Cell, from_end: usize) -> Cell {
    rewrite(cell, |bits| {
        let index = bits.len() - from_end;
        bits[index] = !bits[index];
    })
}

pub(super) fn queue_info(state: &Cell) -> OutMsgQueueInfo {
    ShardStateUnsplit::construct_from_cell(state.clone())
        .unwrap()
        .read_out_msg_queue_info()
        .unwrap()
}

pub(super) fn with_queue_info(
    state: &Cell,
    edit: impl FnOnce(OutMsgQueueInfo) -> OutMsgQueueInfo,
) -> Cell {
    let info = edit(queue_info(state));
    let mut state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
    state.write_out_msg_queue_info(&info).unwrap();
    state.serialize().unwrap()
}

pub(super) fn with_dispatch_queue(state: &Cell, edit: impl FnOnce(&mut DispatchQueue)) -> Cell {
    with_queue_info(state, |info| {
        let mut extra = info.extra().clone();
        edit(&mut extra.dispatch_queue);
        OutMsgQueueInfo::with_params(info.out_queue().clone(), info.proc_info().clone(), extra)
    })
}

/// The first cell of a dictionary whose entries hold one reference each that `known` does not
/// have: an entry or a fork.
fn new_node(root: &Cell, known: &HashSet<UInt256>, fork: bool) -> Cell {
    fn walk(cell: &Cell, known: &HashSet<UInt256>, fork: bool) -> Option<Cell> {
        if known.contains(cell.repr_hash()) {
            return None;
        }
        let is_fork = cell.references_count() == 2;
        if is_fork == fork {
            return Some(cell.clone());
        }
        (0..if is_fork { 2 } else { 0 })
            .find_map(|i| walk(&cell.reference(i).unwrap(), known, fork))
    }
    walk(root, known, fork).unwrap()
}

/// The cells under test, found in a state. `known` are the cells of the state before.
#[derive(Clone, Copy, Debug)]
enum Place {
    Root,
    Balances,
    Accounts,
    QueueInfo,
    Account,
    AccountFork,
    Queued,
    QueueFork,
    Dispatch,
    DispatchFork,
    Deferred,
}

impl Place {
    fn find(self, state: &Cell, known: &HashSet<UInt256>) -> Cell {
        let accounts = || {
            let state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
            state.read_accounts().unwrap().data().unwrap().clone()
        };
        let queue = || queue_info(state).out_queue().data().unwrap().clone();
        let dispatch = || queue_info(state).extra().dispatch_queue.data().unwrap().clone();
        match self {
            Self::Root => state.clone(),
            Self::Balances => state.reference(2).unwrap(),
            Self::Accounts => state.reference(1).unwrap(),
            Self::QueueInfo => state.reference(0).unwrap(),
            Self::Account => new_node(&accounts(), known, false),
            Self::AccountFork => new_node(&accounts(), known, true),
            Self::Queued => new_node(&queue(), known, false),
            Self::QueueFork => new_node(&queue(), known, true),
            Self::Dispatch => new_node(&dispatch(), known, false),
            Self::DispatchFork => new_node(&dispatch(), known, true),
            Self::Deferred => {
                let entry = new_node(&dispatch(), known, false);
                new_node(&entry.reference(0).unwrap(), known, false)
            }
        }
    }
}

const RIGHT_HALF: [u8; 2] = [0x81, 0x82];

pub(super) fn right() -> ShardIdent {
    ShardIdent::with_tagged_prefix(0, RIGHT).unwrap()
}

/// A message of the right half that the masterchain has processed, so that the block only
/// removes it from the queue. It brings `cell` into the old state.
pub(super) fn carrier(last: &MsgEnqueueStuff, cell: Option<&Cell>) -> MsgEnqueueStuff {
    let between = (account(RIGHT_HALF[0]), account(RIGHT_HALF[1]));
    let mut msg = message(last, right(), 215_000_000, Some(between)).message().clone();
    if let Some(cell) = cell {
        let mut body = BuilderData::default();
        body.checked_append_reference(cell.clone()).unwrap();
        msg.set_body(SliceData::load_builder(body).unwrap());
    }
    let header = msg.int_header_mut().unwrap();
    header.set_dst(MsgAddressInt::standard(-1, [0x55; 32]));
    let fee = header.fwd_fee;
    let cell = msg.serialize().unwrap();
    MsgEnqueueStuff::new(msg, cell, &right(), fee, true, None).unwrap()
}

/// A message to the masterchain that waits in the dispatch queue of `source`.
pub(super) fn deferred(last: &MsgEnqueueStuff, source: MsgAddressInt, lt: u64) -> MsgEnqueueStuff {
    let mut msg = last.message().clone();
    let header = msg.int_header_mut().unwrap();
    header.created_lt = lt;
    header.set_src(source);
    header.set_dst(MsgAddressInt::standard(-1, [0x55; 32]));
    let fee = header.fwd_fee;
    let cell = msg.serialize().unwrap();
    let mut msg = MsgEnqueueStuff::new(msg, cell, &right(), fee, true, None).unwrap();
    msg.clear_routing().unwrap();
    msg
}

/// Two accounts with two deferred messages, one with a single one, and a message the block
/// imports.
pub(super) fn busy() -> (World, MsgEnqueueStuff) {
    let (mut world, last) = World::new();
    let state = with_dispatch_queue(&world.state(0, RIGHT), |dispatch| {
        let two = vec![216_000_000, 216_000_010];
        for (source, times) in [(0x91, two.clone()), (0xa1, vec![216_000_005]), (0xc1, two)] {
            let mut queue = AccountDispatchQueue::default();
            for lt in times {
                queue.insert(lt, deferred(&last, account(source), lt).inner()).unwrap();
            }
            dispatch.set_augmentable(&account(source).address().clone(), &queue).unwrap();
        }
    });
    world.set_state(0, RIGHT, &state);
    (world.queued(-1, WHOLE, &[&last]), last)
}

/// The block takes only one message of each account from the dispatch queue.
pub(super) async fn collated(world: &World) -> World {
    let config = CollatorConfig {
        dispatch_phase_2_max_total: 0,
        dispatch_phase_3_max_total: 0,
        ..Default::default()
    };
    world.collated_with(config).await
}

pub(super) fn cells(root: &Cell) -> HashSet<UInt256> {
    let mut found = HashSet::new();
    collect(root, &mut found);
    found
}

/// Whether the new side of the block's update has the cell itself.
fn carries(world: &World, cell: &Cell) -> bool {
    fn walk(cell: &Cell, hash: &UInt256) -> bool {
        cell.cell_type() == CellType::Ordinary
            && (cell.hash(0) == hash
                || (0..cell.references_count()).any(|i| walk(&cell.reference(i).unwrap(), hash)))
    }
    walk(&world.block().read_state_update().unwrap().new, cell.repr_hash())
}

/// The same candidate with an update that carries the whole new state and of the old state only
/// its root.
pub(super) fn starting_anywhere(world: &World, new: &Cell) -> World {
    let old = world.old_state();
    let pruned = MerkleProof::create(&old, |hash| hash == old.repr_hash()).unwrap().proof;
    let update = MerkleUpdate {
        old_hash: old.repr_hash().clone(),
        new_hash: new.repr_hash().clone(),
        old_depth: old.repr_depth(),
        new_depth: new.repr_depth(),
        old: pruned,
        new: new.clone(),
    };
    with_update(world, &update)
}

type Edit = fn(&Cell) -> Cell;

/// The candidate whose new state has the edited cell, carried or taken by hash.
async fn new_state_with(place: Place, edit: Edit, by_hash: bool) -> World {
    let (world, last) = busy();
    let plain = collated(&world.queued(0, RIGHT, &[&carrier(&last, None)])).await;
    let known = cells(&plain.old_state());
    let target = place.find(&plain.new_state(), &known);
    let changed = edit(&target);
    let base = if by_hash {
        collated(&world.queued(0, RIGHT, &[&carrier(&last, Some(&changed))])).await
    } else {
        plain
    };
    let new = replace(&base.new_state(), target.repr_hash(), &changed);
    if !by_hash {
        let result = leading_to(&base, &new);
        assert!(carries(&result, &changed));
        return result;
    }
    let result = leading_to_by_hash(&base, &new);
    assert!(!carries(&result, &changed));
    result
}

const NODES: [(Place, &str); 10] = [
    (Place::Balances, "balances"),
    (Place::Accounts, "accounts"),
    (Place::QueueInfo, "queue_info"),
    (Place::Account, "account"),
    (Place::AccountFork, "account_fork"),
    (Place::Queued, "queued"),
    (Place::QueueFork, "queue_fork"),
    (Place::Dispatch, "dispatch"),
    (Place::DispatchFork, "dispatch_fork"),
    (Place::Deferred, "deferred"),
];

pub(super) fn named(parts: [&str; 3]) -> &'static str {
    Box::leak(parts.join(":").into_boxed_str())
}

async fn new_state_cells() -> Vec<Case> {
    let mut cases = Vec::new();
    for by_hash in [false, true] {
        let source = if by_hash { "by_hash" } else { "carried" };
        let same = new_state_with(Place::QueueInfo, |cell| cell.clone(), false);
        if !by_hash {
            cases.push(case("unchanged:carried", same.await, true));
        }
        for (place, name) in NODES {
            let edits: [(&str, Edit); 2] =
                [("bit", |cell| followed(cell, false)), ("reference", |cell| followed(cell, true))];
            for (edit, change) in edits {
                let world = new_state_with(place, change, by_hash).await;
                cases.push(case(named([name, edit, source]), world, false));
            }
        }
        // The last bit of a queue's sum is one of its time, that of a balance is an empty option.
        for (place, name, change) in [
            (Place::AccountFork, "account_fork", (|cell| flipped(cell, 2)) as Edit),
            (Place::QueueFork, "queue_fork", |cell| flipped(cell, 1)),
            (Place::DispatchFork, "dispatch_fork", |cell| flipped(cell, 1)),
        ] {
            let world = new_state_with(place, change, by_hash).await;
            cases.push(case(named([name, "another_sum", source]), world, false));
        }
    }
    let (world, last) = busy();
    let plain = collated(&world.queued(0, RIGHT, &[&carrier(&last, None)])).await;
    // The sum beside a dictionary is not that of its root.
    let state = plain.new_state();
    let queue = with_queue_info(&state, |info| {
        let mut queue = info.out_queue().clone();
        queue.set_root_extra(queue.root_extra() + 1);
        OutMsgQueueInfo::with_params(queue, info.proc_info().clone(), info.extra().clone())
    });
    cases.push(case("queue:another_total:carried", leading_to(&plain, &queue), false));
    let dispatch = with_dispatch_queue(&state, |queue| {
        queue.set_root_extra(queue.root_extra() + 1);
    });
    cases.push(case("dispatch:another_total:carried", leading_to(&plain, &dispatch), false));
    for (edit, change) in [("bit", false), ("reference", true)] {
        let new = followed(&plain.new_state(), change);
        cases.push(case(named(["root", edit, "carried"]), leading_to(&plain, &new), false));
    }
    cases
}

/// Entries of the dispatch queue that hold no message or count none.
async fn dispatch_counts() -> Vec<Case> {
    let (world, _) = busy();
    let block = collated(&world).await;
    let emptied = account(0xa1).address().clone();
    let left = account(0x91).address().clone();
    let new = block.new_state();
    let queue = queue_info(&new).extra().dispatch_queue.clone();
    assert!(queue.get(&emptied).unwrap().is_none());
    let one = queue.get(&left).unwrap().unwrap();
    assert_eq!(one.len(), 1);
    let entry = |queue: &AccountDispatchQueue, count: u64| {
        let mut entry = BuilderData::new();
        queue.messages().write_to(&mut entry).unwrap();
        entry.append_raw(&(count << 16).to_be_bytes(), 48).unwrap();
        AccountDispatchQueue::construct_from_cell(entry.into_cell().unwrap()).unwrap()
    };
    let none = AccountDispatchQueue::default();
    let with = |state: &Cell, account: &AccountId, entry: &AccountDispatchQueue, lt: u64| {
        with_dispatch_queue(state, |queue| queue.set(account, entry, &lt).unwrap())
    };
    let mut cases = vec![
        case("one_message_left", block.clone(), true),
        case("empty_entry", leading_to(&block, &with(&new, &emptied, &none, 0)), false),
        case(
            "empty_entry_counts_one",
            leading_to(&block, &with(&new, &emptied, &entry(&none, 1), 0)),
            false,
        ),
        case(
            "entry_of_another_time",
            leading_to(&block, &with(&new, &left, &one, 216_000_011)),
            false,
        ),
    ];
    // The old entry has two messages and counts one; the new one has one and counts none.
    let mut world = world.clone();
    let old = world.state(0, RIGHT);
    let two = queue_info(&old).extra().dispatch_queue.get(&left).unwrap().unwrap();
    world.set_state(0, RIGHT, &with(&old, &left, &entry(&two, 1), 216_000_000));
    let mut moved = block.clone();
    moved.0["states"] = world.0["states"].clone();
    let new = with(&new, &left, &entry(&one, 0), 216_000_010);
    cases.push(case("one_message_counted_as_none", leading_to(&moved, &new), false));
    cases
}

/// The same places in the states the block starts from or reads its neighbor from.
async fn earlier_state_cells() -> Vec<Case> {
    let (world, _) = busy();
    let block = collated(&world).await;
    let known = HashSet::new();
    let mut cases = vec![];
    for (neighbor, source) in [(false, "old"), (true, "neighbor")] {
        let (workchain, shard) = if neighbor { (-1, WHOLE) } else { (0, RIGHT) };
        let state = world.state(workchain, shard);
        let places: &[(Place, &str)] = if neighbor {
            &[
                (Place::Root, "root"),
                (Place::Balances, "balances"),
                (Place::QueueInfo, "queue_info"),
                (Place::Queued, "queued"),
            ]
        } else {
            &[
                (Place::Root, "root"),
                (Place::Balances, "balances"),
                (Place::Accounts, "accounts"),
                (Place::QueueInfo, "queue_info"),
                (Place::Dispatch, "dispatch"),
                (Place::Deferred, "deferred"),
            ]
        };
        for (place, name) in places {
            let target = place.find(&state, &known);
            for (edit, reference) in [("bit", false), ("reference", true)] {
                if reference && target.references_count() == 4 {
                    continue; // a masterchain state has no room for one
                }
                let changed = followed(&target, reference);
                let mut over = block.clone();
                over.set_state(workchain, shard, &replace(&state, target.repr_hash(), &changed));
                let over =
                    if neighbor { over } else { starting_anywhere(&over, &block.new_state()) };
                // An entry of a neighbor's queue is not read exactly.
                let accepted = neighbor && matches!(place, Place::Queued);
                cases.push(case(named([name, edit, source]), over, accepted));
            }
        }
    }
    cases
}

/// A message that the block only removes from the queue: its old entry or envelope holds more.
async fn dequeued_messages() -> Vec<Case> {
    let (world, last) = busy();
    let message = carrier(&last, None);
    let world = world.queued(0, RIGHT, &[&message]);
    let block = collated(&world).await;
    let state = world.state(0, RIGHT);
    let known = HashSet::new();
    let entry = Place::Queued.find(&state, &known);
    let mut cases = vec![case("plain_message_dequeued", block.clone(), true)];
    for (name, target) in
        [("dequeued_entry", entry), ("dequeued_envelope", message.envelope_cell().cell())]
    {
        for (edit, reference) in [("bit", false), ("reference", true)] {
            let changed = replace(&state, target.repr_hash(), &followed(&target, reference));
            let mut over = block.clone();
            over.set_state(0, RIGHT, &changed);
            let over = starting_anywhere(&over, &block.new_state());
            cases.push(case(named([name, edit, "old"]), over, false));
        }
    }
    cases
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_state_cell_that_holds_more_than_its_type_is_refused() {
    check(new_state_cells().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_entry_of_the_dispatch_queue_without_messages_is_refused() {
    check(dispatch_counts().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_state_cell_that_holds_more_than_its_type_is_refused() {
    check(earlier_state_cells().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dequeued_message_that_holds_more_than_its_type_is_refused() {
    check(dequeued_messages().await).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_state_cell_contexts() {
    let out = std::env::var("STATE_CELL_CONTEXTS").unwrap();
    let mut cases = new_state_cells().await;
    cases.extend(dispatch_counts().await);
    cases.extend(earlier_state_cells().await);
    cases.extend(dequeued_messages().await);
    let (mut contexts, mut names) = (String::new(), String::new());
    for Case { name, world, accepted } in cases {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {accepted}\n"));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
