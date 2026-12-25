// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Messages a neighbor has already taken when two shards merge.
//!
//! The first block after a merge must dequeue every such message of the two old queues. The
//! candidates are whole blocks over the states of the inbound queue tests, where the
//! masterchain has processed messages up to a later time than either half of the workchain.
//! `export_delivered_contexts` writes them for the reference validator; the expected verdicts
//! are the ones it gives.
use super::inbound_queue_tests::{
    account, case, check, entries, message, with_moved_entry, with_queue, Case, World, LEFT, RIGHT,
    WHOLE,
};
use crate::{config::CollatorConfig, types::messages::MsgEnqueueStuff};
use rtos_block::{
    base64_encode, write_boc, Cell, ChildCell, Deserializable, HashmapAugType, HashmapType,
    MerkleUpdate, MsgAddressInt, OutMsg, OutMsgQueueInfo, OutMsgQueueKey, ProcessedInfo,
    Serializable, ShardIdent, ShardStateUnsplit,
};

/// Both halves have taken each other's messages of this time.
const TAKEN_BY_BOTH: u64 = 100_000_000;
/// The masterchain has taken messages of this time, the halves have not.
const TAKEN_BY_MASTERCHAIN: u64 = 215_000_000;
/// Nobody has taken messages of this time.
const WAITING: u64 = 218_000_000;

fn masterchain_account() -> MsgAddressInt {
    MsgAddressInt::standard(-1, [0x55; 32])
}

struct Messages {
    template: MsgEnqueueStuff,
}

impl Messages {
    fn new() -> (World, Self) {
        let (world, template) = World::new();
        let latest = |world: &World, workchain, shard| {
            entries(&world.state(workchain, shard))
                .iter()
                .map(|(_, v)| v.last_msg_lt)
                .max()
                .unwrap()
        };
        for half in [LEFT, RIGHT] {
            assert!((TAKEN_BY_BOTH..TAKEN_BY_MASTERCHAIN).contains(&latest(&world, 0, half)));
        }
        assert!((TAKEN_BY_MASTERCHAIN..WAITING).contains(&latest(&world, -1, WHOLE)));
        (world, Self { template })
    }

    fn sent(&self, half: u64, lt: u64, to: MsgAddressInt) -> MsgEnqueueStuff {
        let from = account(if half == LEFT { 0x01 } else { 0x81 });
        let shard = ShardIdent::with_tagged_prefix(0, half).unwrap();
        message(&self.template, shard, lt, Some((from, to)))
    }

    fn to_left(&self, lt: u64) -> MsgEnqueueStuff {
        self.sent(RIGHT, lt, account(0x02))
    }

    fn to_right(&self, lt: u64) -> MsgEnqueueStuff {
        self.sent(LEFT, lt, account(0x82))
    }

    fn to_masterchain(&self, lt: u64) -> MsgEnqueueStuff {
        self.sent(RIGHT, lt, masterchain_account())
    }
}

/// The same states where the masterchain has processed messages only up to `lt`.
fn masterchain_processed(world: &World, lt: u64) -> World {
    let mut state = ShardStateUnsplit::construct_from_cell(world.state(-1, WHOLE)).unwrap();
    let mut info = state.read_out_msg_queue_info().unwrap();
    let mut processed = ProcessedInfo::default();
    for (key, mut value) in entries(&world.state(-1, WHOLE)) {
        value.last_msg_lt = lt;
        processed.set(&key, &value).unwrap();
    }
    info.set_proc_info(processed);
    state.write_out_msg_queue_info(&info).unwrap();
    let mut world = world.clone();
    world.set_state(-1, WHOLE, &state.serialize().unwrap());
    world
}

/// The same candidate without the dequeue record of `message`, which stays in the queue.
fn leaving(world: &World, message: &MsgEnqueueStuff) -> World {
    let hash = message.message_hash();
    let mut block = world.block();
    let mut extra = block.read_extra().unwrap();
    let mut records = extra.read_out_msg_descr().unwrap();
    assert!(records.get(&hash).unwrap().is_some());
    records.del(&hash).unwrap();
    extra.write_out_msg_descr(&records).unwrap();
    block.write_extra(&extra).unwrap();
    let state = with_queue(&world.new_state(), &[], &[message]);
    let update = MerkleUpdate::create(&world.old_state(), &state).unwrap();
    block.write_state_update(&update).unwrap();
    world.with_block(&block)
}

/// The states after the candidate, for the block that follows it.
fn after(world: &World) -> World {
    let mut next = world.clone();
    let id = world.0["block_id"].clone();
    let state = serde_json::json!({
        "block": id,
        "state": base64_encode(write_boc(&world.new_state()).unwrap()),
    });
    next.0["states"].as_array_mut().unwrap().push(state);
    next.0["prev"] = serde_json::json!([id]);
    next.0["min_masterchain"] = world.0["top_masterchain"].clone();
    next
}

fn dequeued(world: &World, message: &MsgEnqueueStuff) -> bool {
    matches!(
        world.out_record(&message.message_hash()),
        Some(OutMsg::Dequeue(_) | OutMsg::DequeueShort(_))
    )
}

/// Blocks that dequeue what was taken, and the same blocks with one message left.
async fn taken_messages() -> Vec<Case> {
    let (empty, messages) = Messages::new();
    let to_left = messages.to_left(TAKEN_BY_BOTH);
    let to_right = messages.to_right(TAKEN_BY_BOTH);
    let to_masterchain = messages.to_masterchain(TAKEN_BY_MASTERCHAIN);
    let mut cases = Vec::new();
    // The merged shard stands for one half in the list of neighbors and the other half is
    // disabled, so one of the first two messages went to a disabled neighbor.
    for (message, whole, left) in [
        (&to_left, "taken_by_the_left_half", "taken_by_the_left_half_and_left"),
        (&to_right, "taken_by_the_right_half", "taken_by_the_right_half_and_left"),
        (&to_masterchain, "taken_by_the_masterchain", "taken_by_the_masterchain_and_left"),
    ] {
        let half = if std::ptr::eq(message, &to_right) { LEFT } else { RIGHT };
        let world = empty.queued(0, half, &[message]).collated().await;
        assert!(dequeued(&world, message), "{whole}");
        cases.push(case(left, leaving(&world, message), false));
        cases.push(case(whole, world, true));
    }
    let long = empty.queued(0, RIGHT, &[&to_left]).without_short_dequeue().collated().await;
    assert!(matches!(long.out_record(&to_left.message_hash()), Some(OutMsg::Dequeue(_))));
    cases.push(case("long_record", long.clone(), true));
    cases.push(case("long_record_and_left", leaving(&long, &to_left), false));
    cases
}

/// A candidate no part of which was rewritten: the masterchain took the message after the
/// state its collator saw.
async fn taken_after_collation() -> Vec<Case> {
    let (empty, messages) = Messages::new();
    let message = messages.to_masterchain(TAKEN_BY_MASTERCHAIN);
    let now = empty.queued(0, RIGHT, &[&message]);
    let before = masterchain_processed(&now, TAKEN_BY_MASTERCHAIN - 1).collated().await;
    assert!(before.out_record(&message.message_hash()).is_none());
    // The next block is not the first one after the merge and may leave the message.
    let next = after(&before).collated().await;
    assert!(next.out_record(&message.message_hash()).is_none());
    vec![
        case("not_yet_taken", before.clone(), true),
        case("taken_since", before.over(&now), false),
        case("next_block_not_yet_taken", next.clone(), true),
        case("next_block_taken_since", next.over(&after(&before.over(&now))), true),
    ]
}

/// Messages nobody took, one of them under another key or time.
async fn waiting_messages() -> Vec<Case> {
    let (empty, messages) = Messages::new();
    let message = messages.to_masterchain(WAITING);
    let idle = empty.collated().await;
    let good = empty.queued(0, RIGHT, &[&message]).collated().await;
    assert!(good.out_record(&message.message_hash()).is_none());
    let key = message.out_msg_key();
    let mut other_hash = key.clone();
    other_hash.hash = rtos_block::UInt256::with_array([3; 32]);
    let mut other_prefix = key.clone();
    other_prefix.prefix ^= 1;
    let mut cases = vec![case("nobody_took_it", good.clone(), true)];
    for (name, key, lt) in [
        ("key_with_another_hash", &other_hash, WAITING),
        ("key_with_another_prefix", &other_prefix, WAITING),
        ("another_creation_time", &key, WAITING - 1),
    ] {
        let mut world = good.clone();
        let old = with_moved_entry(&empty.state(0, RIGHT), &message, key, lt);
        world.set_state(0, RIGHT, &old);
        let mut block = world.block();
        let new = with_moved_entry(&idle.new_state(), &message, key, lt);
        let update = MerkleUpdate::create(&world.old_state(), &new).unwrap();
        block.write_state_update(&update).unwrap();
        cases.push(case(name, world.with_block(&block), false));
    }
    cases
}

/// Another kind of record cannot stand for the dequeue record.
async fn other_records() -> Vec<Case> {
    let (empty, messages) = Messages::new();
    let taken = messages.to_masterchain(TAKEN_BY_MASTERCHAIN);
    let import = message(&messages.template, ShardIdent::masterchain(), 220_000_000, None);
    let world = empty.queued(-1, WHOLE, &[&import]).queued(0, RIGHT, &[&taken]).collated().await;
    assert_eq!(world.imports(), [import.message_hash()]);
    let descr = world.block().read_extra().unwrap().read_in_msg_descr().unwrap();
    let import = descr.get(&import.message_hash()).unwrap().unwrap();
    let record =
        OutMsg::dequeue_immediate(taken.envelope_cell(), ChildCell::with_struct(&import).unwrap());
    let hash = taken.message_hash();
    vec![
        case("with_an_import", world.clone(), true),
        case("immediate_dequeue_record", world.with_out_record(&hash, &record), false),
    ]
}

/// What the node's own collator produces when it is short of time or space.
async fn collated() -> Vec<Case> {
    let (empty, messages) = Messages::new();
    let to_left = messages.to_left(TAKEN_BY_BOTH);
    let to_masterchain = messages.to_masterchain(TAKEN_BY_MASTERCHAIN);
    let two = empty.queued(0, RIGHT, &[&to_left, &to_masterchain]);
    let no_time = CollatorConfig { cutoff_timeout_ms: 0, ..Default::default() };
    let no_share = CollatorConfig { clean_timeout_percentage_points: 0, ..Default::default() };
    let many: Vec<_> = (0..300).map(|i| messages.to_left(TAKEN_BY_BOTH + i)).collect();
    let full = empty.queued(0, RIGHT, &many.iter().collect::<Vec<_>>());
    let mut cases = Vec::new();
    for (name, world, config) in [
        ("collated_with_default_limits", &two, CollatorConfig::default()),
        ("collated_without_time", &two, no_time),
        ("collated_without_a_share_of_time", &two, no_share),
        ("collated_past_the_block_limits", &full, CollatorConfig::default()),
    ] {
        cases.push(case(name, world.collated_with(config).await, true));
    }
    cases
}

#[tokio::test(flavor = "multi_thread")]
async fn a_taken_message_leaves_the_queue_after_a_merge() {
    check(taken_messages().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_first_block_after_a_merge_must_dequeue_everything() {
    check(taken_after_collation().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_misplaced_entry_of_the_old_queue_is_refused_after_a_merge() {
    check(waiting_messages().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn another_record_does_not_stand_for_a_dequeue() {
    check(other_records().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_collator_dequeues_every_taken_message_after_a_merge() {
    check(collated().await).await
}

/// Writes every candidate above, one validate context per line, to DELIVERED_OUT and its name
/// and expected verdict to DELIVERED_OUT.names.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_delivered_contexts() {
    let out = std::env::var("DELIVERED_OUT").unwrap();
    let mut cases = taken_messages().await;
    cases.extend(taken_after_collation().await);
    cases.extend(waiting_messages().await);
    cases.extend(other_records().await);
    cases.extend(collated().await);
    let mut contexts = String::new();
    let mut names = String::new();
    for Case { name, world, accepted } in cases {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {accepted}\n"));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
