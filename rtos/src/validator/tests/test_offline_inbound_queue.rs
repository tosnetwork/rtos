// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! What a candidate claims to have taken from the inbound queues, against what it took.
//!
//! Every candidate is a whole first after-merge workchain block over the complete states of the
//! `native-first-merge-rtos-collated` family. The queues of those states are filled here, the
//! node's own collator produces the block, and where an honest collator cannot produce the
//! wanted claim the block's new state is rewritten and its state update rebuilt.
//! `export_inbound_queue_contexts` writes the same candidates for the reference validator; the
//! expected verdicts below are the ones it gives.
use super::{
    first_merge_tests::{collate_with, id_json, provenance, SEED},
    tests::{family, request},
    Outcome,
};
use crate::{
    config::CollatorConfig,
    shard_state::ShardStateStuff,
    types::messages::MsgEnqueueStuff,
    validator::{collator::CollateResult, BlockCandidate},
};
use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, write_boc, Augmentation, Block, BlockIdExt,
    Cell, ChildCell, ConfigParam8, ConfigParamEnum, Deserializable, GlobalCapabilities,
    HashmapAugType, HashmapType, InMsg, MerkleUpdate, Message, MsgAddressInt, OutMsg,
    OutMsgQueueExtra, OutMsgQueueInfo, OutMsgQueueKey, ProcessedInfo, ProcessedInfoKey,
    ProcessedUpto, Serializable, ShardIdent, ShardStateUnsplit, UInt256,
};
use serde_json::Value;

const FAMILY: &str = "native-first-merge-rtos-collated";
pub(super) const LEFT: u64 = 0x4000_0000_0000_0000;
pub(super) const RIGHT: u64 = 0xc000_0000_0000_0000;
pub(super) const WHOLE: u64 = 0x8000_0000_0000_0000;

fn resolve(value: &Value, blobs: &serde_json::Map<String, Value>) -> Value {
    match value {
        Value::Object(o) if o.len() == 1 && o.contains_key("blob") => {
            blobs[o["blob"].as_str().unwrap()].clone()
        }
        Value::Object(o) => {
            Value::Object(o.iter().map(|(k, v)| (k.clone(), resolve(v, blobs))).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| resolve(v, blobs)).collect()),
        other => other.clone(),
    }
}

/// A validate context: the candidate and the states both validators read.
#[derive(Clone)]
pub(super) struct World(pub(super) Value);

pub(super) type Entries = Vec<(ProcessedInfoKey, ProcessedUpto)>;

pub(super) fn entries(state: &Cell) -> Entries {
    let state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
    let mut result = Vec::new();
    state
        .read_out_msg_queue_info()
        .unwrap()
        .proc_info()
        .iterate_with_keys(|key: ProcessedInfoKey, value| {
            result.push((key, value));
            Ok(true)
        })
        .unwrap();
    result
}

pub(super) fn with_queue(
    state: &Cell,
    remove: &[OutMsgQueueKey],
    add: &[&MsgEnqueueStuff],
) -> Cell {
    let mut state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
    let info = state.read_out_msg_queue_info().unwrap();
    let mut queue = info.out_queue().clone();
    for key in remove {
        queue.del(key).unwrap();
    }
    for msg in add {
        queue.set(&msg.out_msg_key(), msg.inner(), &msg.lt()).unwrap();
    }
    let extra = OutMsgQueueExtra {
        dispatch_queue: info.extra().dispatch_queue.clone(),
        out_queue_size: info.extra().out_queue_size + add.len() - remove.len(),
    };
    let recorded = info.has_recorded_queue_size();
    let mut info = OutMsgQueueInfo::with_params(queue, info.proc_info().clone(), extra);
    if !recorded {
        info.omit_queue_size();
    }
    state.write_out_msg_queue_info(&info).unwrap();
    state.serialize().unwrap()
}

impl World {
    pub(super) fn archived(id: &str) -> Self {
        let (rows, blobs) = family(FAMILY);
        let row = rows.iter().find(|r| r["metadata"]["fixture_id"] == id).unwrap();
        Self(resolve(&row["context"], &blobs))
    }

    /// The archived context with no message for the workchain left in the masterchain queue, and
    /// the message that was there.
    pub(super) fn new() -> (Self, MsgEnqueueStuff) {
        let mut world = Self::archived("rtos-collated-wc218");
        let masterchain = world.state(-1, WHOLE);
        let queue = ShardStateUnsplit::construct_from_cell(masterchain.clone())
            .unwrap()
            .read_out_msg_queue_info()
            .unwrap()
            .out_queue()
            .clone();
        let mut found = Vec::new();
        queue
            .iterate_with_keys_and_aug(|key: OutMsgQueueKey, enq, lt| {
                if key.workchain_id == 0 {
                    found.push((key, MsgEnqueueStuff::from_enqueue(enq, lt)?));
                }
                Ok(true)
            })
            .unwrap();
        assert_eq!(found.len(), 1);
        let (key, message) = found.remove(0);
        world.set_state(-1, WHOLE, &with_queue(&masterchain, &[key], &[]));
        (world, message)
    }

    /// The newest supplied state of the shard.
    pub(super) fn state_index(&self, workchain: i64, shard: u64) -> usize {
        let states = self.0["states"].as_array().unwrap();
        (0..states.len())
            .filter(|i| {
                states[*i]["block"]["workchain"] == workchain
                    && states[*i]["block"]["shard"] == format!("{shard:016x}")
            })
            .max_by_key(|i| states[*i]["block"]["seqno"].as_u64())
            .unwrap()
    }

    pub(super) fn state(&self, workchain: i64, shard: u64) -> Cell {
        let item = &self.0["states"][self.state_index(workchain, shard)];
        read_single_root_boc(&base64_decode(item["state"].as_str().unwrap()).unwrap()).unwrap()
    }

    pub(super) fn set_state(&mut self, workchain: i64, shard: u64, state: &Cell) {
        let index = self.state_index(workchain, shard);
        self.0["states"][index]["state"] = base64_encode(write_boc(state).unwrap()).into();
    }

    pub(super) fn queued(&self, workchain: i64, shard: u64, messages: &[&MsgEnqueueStuff]) -> Self {
        let mut world = self.clone();
        world.set_state(
            workchain,
            shard,
            &with_queue(&world.state(workchain, shard), &[], messages),
        );
        world
    }

    /// The same states under a configuration that keeps dequeue records in their long form.
    pub(super) fn without_short_dequeue(&self) -> Self {
        let mut state = ShardStateUnsplit::construct_from_cell(self.state(-1, WHOLE)).unwrap();
        let mut custom = state.read_custom().unwrap().unwrap();
        let mut version = custom.config.get_global_version().unwrap();
        let short = GlobalCapabilities::CapShortDequeue as u64;
        assert_ne!(version.capabilities & short, 0);
        version.capabilities &= !short;
        let param = ConfigParam8 { global_version: version };
        custom.config.set_config(ConfigParamEnum::ConfigParam8(param)).unwrap();
        state.write_custom(Some(&custom)).unwrap();
        let mut world = self.clone();
        world.set_state(-1, WHOLE, &state.serialize().unwrap());
        world
    }

    pub(super) fn block(&self) -> Block {
        let bytes = base64_decode(self.0["block"].as_str().unwrap()).unwrap();
        Block::construct_from_bytes(&bytes).unwrap()
    }

    pub(super) fn with_candidate(&self, id: &BlockIdExt, data: &[u8], collated: &[u8]) -> Self {
        let mut world = self.clone();
        world.0["block_id"] = id_json(id);
        world.0["block"] = base64_encode(data).into();
        world.0["collated_data"] = base64_encode(collated).into();
        world
    }

    pub(super) fn with_block(&self, block: &Block) -> Self {
        let data = block.write_to_bytes().unwrap();
        let info = block.read_info().unwrap();
        let id = BlockIdExt::with_params(
            info.shard().clone(),
            info.seq_no(),
            block.serialize().unwrap().repr_hash().clone(),
            UInt256::calc_file_hash(&data),
        );
        let collated = base64_decode(self.0["collated_data"].as_str().unwrap()).unwrap();
        self.with_candidate(&id, &data, &collated)
    }

    /// The same candidate, judged over the states of `other`.
    pub(super) fn over(&self, other: &World) -> Self {
        let mut world = self.clone();
        world.0["states"] = other.0["states"].clone();
        world
    }

    pub(super) async fn collated_with(&self, config: CollatorConfig) -> Self {
        let now_ms = provenance()["collation"]["now_ms"].as_u64().unwrap();
        let request = request(&self.0, &serde_json::Map::new());
        match collate_with(&request, now_ms, SEED, Vec::new(), config).await.unwrap() {
            CollateResult::Ok { candidate, .. } => {
                let BlockCandidate { block_id, data, collated_data, .. } = candidate;
                self.with_candidate(&block_id, &data, &collated_data)
            }
            CollateResult::Err { err, .. } => panic!("collation refused: {err:?}"),
        }
    }

    pub(super) async fn collated(&self) -> Self {
        self.collated_with(CollatorConfig::default()).await
    }

    pub(super) fn old_state(&self) -> Cell {
        ShardStateStuff::construct_split_root(self.state(0, LEFT), self.state(0, RIGHT)).unwrap()
    }

    pub(super) fn new_state(&self) -> Cell {
        let update = self.block().read_state_update().unwrap();
        update.apply_for(&self.old_state()).unwrap().0
    }

    /// The same candidate whose new state holds these ProcessedInfo records.
    pub(super) fn claiming(&self, records: &[(ProcessedInfoKey, ProcessedUpto)]) -> Self {
        let mut state = ShardStateUnsplit::construct_from_cell(self.new_state()).unwrap();
        let mut info = state.read_out_msg_queue_info().unwrap();
        let mut processed = ProcessedInfo::default();
        for (key, value) in records {
            processed.set(key, value).unwrap();
        }
        info.set_proc_info(processed);
        state.write_out_msg_queue_info(&info).unwrap();
        let mut block = self.block();
        let mut header = block.read_info().unwrap();
        let oldest = records
            .iter()
            .map(|(key, _)| key.mc_seqno)
            .chain([header.read_master_id().unwrap().seq_no])
            .min()
            .unwrap();
        state.set_min_ref_mc_seqno(oldest);
        header.set_min_ref_mc_seqno(oldest);
        block.write_info(&header).unwrap();
        let state = state.serialize().unwrap();
        let update = MerkleUpdate::create(&self.old_state(), &state).unwrap();
        block.write_state_update(&update).unwrap();
        self.with_block(&block)
    }

    /// The same candidate claiming everything up to this message, with one record for the shard.
    pub(super) fn claiming_up_to(&self, message: &MsgEnqueueStuff) -> Self {
        let mc_seqno = self.0["top_masterchain"]["seqno"].as_u64().unwrap() as u32;
        self.claiming(&[(
            ProcessedInfoKey::with_params(WHOLE, mc_seqno),
            ProcessedUpto {
                last_msg_lt: message.lt(),
                last_msg_hash: message.message_hash(),
                original_shard: None,
            },
        )])
    }

    pub(super) fn with_out_record(&self, hash: &UInt256, record: &OutMsg) -> Self {
        let mut block = self.block();
        let mut extra = block.read_extra().unwrap();
        let mut records = extra.read_out_msg_descr().unwrap();
        assert!(records.get(hash).unwrap().is_some());
        records.set(hash, record, &record.aug().unwrap()).unwrap();
        extra.write_out_msg_descr(&records).unwrap();
        block.write_extra(&extra).unwrap();
        self.with_block(&block)
    }

    pub(super) fn out_record(&self, hash: &UInt256) -> Option<OutMsg> {
        self.block().read_extra().unwrap().read_out_msg_descr().unwrap().get(hash).unwrap()
    }

    /// Hashes of the messages the block imports from a queue.
    pub(super) fn imports(&self) -> Vec<UInt256> {
        let mut result = Vec::new();
        self.block()
            .read_extra()
            .unwrap()
            .read_in_msg_descr()
            .unwrap()
            .iterate_with_keys(|key: UInt256, msg| {
                if matches!(msg, InMsg::Final(_) | InMsg::Transit(_)) {
                    result.push(key);
                }
                Ok(true)
            })
            .unwrap();
        result
    }

    /// The latest (lt, hash) the block claims to have processed for the merged shard.
    pub(super) fn claim(&self) -> Option<(u64, UInt256)> {
        entries(&self.new_state())
            .into_iter()
            .find(|(key, _)| key.shard == WHOLE)
            .map(|(_, value)| (value.last_msg_lt, value.last_msg_hash))
    }

    pub(super) async fn verdict(&self) -> Result<(), String> {
        match super::run(request(&self.0, &serde_json::Map::new())).await {
            Ok(Outcome::Accepted(_)) => Ok(()),
            Ok(Outcome::Failed(e)) => Err(format!("{e:#}")),
            // A state that cannot be read ends the validation before it starts.
            Err(e) => Err(format!("cannot start: {e:#}")),
        }
    }
}

/// `template` as another message, sent at `lt` and queued by `shard`.
pub(super) fn message(
    template: &MsgEnqueueStuff,
    shard: ShardIdent,
    lt: u64,
    between: Option<(MsgAddressInt, MsgAddressInt)>,
) -> MsgEnqueueStuff {
    let mut msg: Message = template.message().clone();
    let header = msg.int_header_mut().unwrap();
    header.created_lt = lt;
    if let Some((src, dst)) = between {
        header.set_src(src);
        header.set_dst(dst);
    }
    let fee = header.fwd_fee;
    let cell = msg.serialize().unwrap();
    MsgEnqueueStuff::new(msg, cell, &shard, fee, true, None).unwrap()
}

/// Three masterchain messages for the workchain, in the order the queues are read.
fn three(world: &World, last: &MsgEnqueueStuff) -> [MsgEnqueueStuff; 3] {
    let start = last.lt() - 2;
    for shard in [LEFT, RIGHT] {
        for (_, value) in entries(&world.state(0, shard)) {
            assert!(value.last_msg_lt < start, "{} is already processed", start);
        }
    }
    [0, 1, 2].map(|i| message(last, ShardIdent::masterchain(), start + i, None))
}

/// The states with `count` messages of the right half that the left half has processed.
fn with_processed(empty: &World, last: &MsgEnqueueStuff, count: u64) -> World {
    let right = ShardIdent::with_tagged_prefix(0, RIGHT).unwrap();
    let messages: Vec<_> = (0..count)
        .map(|i| {
            message(last, right.clone(), last.lt() / 4 + i, Some((account(0x81), account(0x02))))
        })
        .collect();
    empty.queued(0, RIGHT, &messages.iter().collect::<Vec<_>>())
}

pub(super) struct Case {
    pub(super) name: &'static str,
    pub(super) world: World,
    pub(super) accepted: bool,
}

pub(super) fn case(name: &'static str, world: World, accepted: bool) -> Case {
    Case { name, world, accepted }
}

/// Claims that no message was imported for.
async fn claims_without_imports() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, b, _] = three(&empty, &last);
    let idle = empty.collated().await;
    assert!(idle.imports().is_empty());
    let one = empty.queued(-1, WHOLE, &[&a]);
    let two = empty.queued(-1, WHOLE, &[&a, &b]);
    // An honest empty block claims the whole masterchain block it saw.
    assert!(idle.claim().unwrap().0 > a.lt());
    // The archived native block left its message queued and claims nothing new.
    let native =
        World::archived("native-first-slot-wc218").over(&World::archived("rtos-collated-wc218"));
    assert!(native.imports().is_empty() && native.claim().is_none());
    vec![
        case("native_block_leaves_its_message", native.clone(), true),
        case("native_block_claims_the_message_it_left", native.claiming_up_to(&last), false),
        case("empty_queues_claimed", idle.clone(), true),
        case("empty_queues_claimed_over_one_message", idle.over(&one), false),
        case("claim_of_the_first_of_two", idle.over(&two).claiming_up_to(&a), false),
        case("claim_of_both", idle.over(&two).claiming_up_to(&b), false),
    ]
}

/// Claims that cover the block's imports and more.
async fn claims_past_the_last_import() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, b, c] = three(&empty, &last);
    let first = empty.queued(-1, WHOLE, &[&a]).collated().await;
    assert_eq!(first.imports(), [a.message_hash()]);
    let outer = empty.queued(-1, WHOLE, &[&a, &c]).collated().await;
    assert_eq!(outer.imports().len(), 2);
    let all = empty.queued(-1, WHOLE, &[&a, &b, &c]);
    let two = empty.queued(-1, WHOLE, &[&a, &b]);
    vec![
        case("skipped_between_two_imports", outer.over(&all), false),
        case("skipped_after_the_last_import", first.over(&two).claiming_up_to(&b), false),
        case("two_skipped_after_the_last_import", first.over(&all).claiming_up_to(&c), false),
    ]
}

/// The first bytes put an account into the left or the right half of the workchain.
pub(super) fn account(half: u8) -> MsgAddressInt {
    let mut address = [0x11; 32];
    address[0] = half;
    MsgAddressInt::standard(0, address)
}

/// Imports the claim does not cover.
async fn imports_not_counted() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, b, _] = three(&empty, &last);
    let two = empty.queued(-1, WHOLE, &[&a, &b]).collated().await;
    assert_eq!(two.imports().len(), 2);
    // A message the left half queued for itself: after the merge it comes from our own queue.
    let left = ShardIdent::with_tagged_prefix(0, LEFT).unwrap();
    let ours = message(&last, left, a.lt(), Some((account(0x01), account(0x02))));
    let own = empty.queued(0, LEFT, &[&ours]).collated().await;
    assert_eq!(own.imports(), [ours.message_hash()]);
    assert!(matches!(own.out_record(&ours.message_hash()), Some(OutMsg::DequeueImmediate(_))));
    let mut before = entries(&own.state(0, LEFT));
    before.extend(entries(&own.state(0, RIGHT)));
    vec![
        case("second_import_not_claimed", two.claiming_up_to(&a), false),
        case("own_message_imported", own.clone(), true),
        case("own_message_imported_without_a_claim", own.claiming(&before), false),
    ]
}

/// Blocks an honest collator produces.
async fn honest() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, b, c] = three(&empty, &last);
    let all = empty.queued(-1, WHOLE, &[&a, &b, &c]);
    let first = empty.queued(-1, WHOLE, &[&a]).collated().await;
    let second = empty.queued(-1, WHOLE, &[&a, &b]).collated().await;
    let whole = all.collated().await;
    assert_eq!(whole.imports().len(), 3);
    assert_eq!(whole.claim(), Some((c.lt(), c.message_hash())));
    vec![
        case("everything_imported", whole, true),
        // The same block as one that was full after its first or second import.
        case("stopped_after_one_import", first.over(&all), true),
        case("stopped_after_two_imports", second.over(&all), true),
    ]
}

/// Dequeue records of a message the other half had processed before the merge.
async fn already_processed_own_message() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, _, _] = three(&empty, &last);
    let processed = entries(&empty.state(0, LEFT))
        .into_iter()
        .map(|(_, value)| value.last_msg_lt)
        .max()
        .unwrap();
    let right = ShardIdent::with_tagged_prefix(0, RIGHT).unwrap();
    // Old enough to be in a block of the right half that the record's masterchain block knows.
    let old = message(&last, right, processed / 2, Some((account(0x81), account(0x02))));
    let hash = old.message_hash();
    let queued = empty.queued(-1, WHOLE, &[&a]).queued(0, RIGHT, &[&old]);
    let world = queued.collated().await;
    assert_eq!(world.imports(), [a.message_hash()]);
    let record = world.out_record(&hash);
    let Some(OutMsg::DequeueShort(short)) = &record else {
        panic!("a short dequeue record expected, got {record:?}")
    };
    let long = OutMsg::dequeue_long(old.envelope_cell(), short.import_block_lt);
    // The same block where the network does not use short records.
    let long_world = queued.without_short_dequeue().collated().await;
    assert_eq!(long_world.imports(), [a.message_hash()]);
    assert!(matches!(long_world.out_record(&hash), Some(OutMsg::Dequeue(_))));
    let mut other = short.clone();
    other.msg_env_hash = UInt256::with_array([1; 32]);
    let descr = world.block().read_extra().unwrap().read_in_msg_descr().unwrap();
    let import = descr.get(&a.message_hash()).unwrap().unwrap();
    let immediate =
        OutMsg::dequeue_immediate(old.envelope_cell(), ChildCell::with_struct(&import).unwrap());
    vec![
        case("processed_own_message_short_dequeue", world.clone(), true),
        case(
            "long_dequeue_where_short_ones_are_required",
            world.with_out_record(&hash, &long),
            false,
        ),
        case("processed_own_message_long_dequeue", long_world, true),
        case(
            "processed_own_message_other_envelope",
            world.with_out_record(&hash, &OutMsg::DequeueShort(other)),
            false,
        ),
        case(
            "processed_own_message_immediate_dequeue",
            world.with_out_record(&hash, &immediate),
            false,
        ),
    ]
}

/// A ProcessedInfo record for a shard outside the one that holds it.
async fn records_of_other_shards() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, _, _] = three(&empty, &last);
    let world = empty.queued(-1, WHOLE, &[&a]).collated().await;
    let mut records = entries(&world.new_state());
    let (key, value) = records[0].clone();
    records.push((ProcessedInfoKey::with_params(0, key.mc_seqno), value));
    vec![case("record_of_the_zero_shard", world.claiming(&records), false)]
}

/// The collator's intake cutoff passes before it takes the only queued message.
async fn cutoff_before_the_only_message() -> Case {
    let (empty, last) = World::new();
    let [a, _, _] = three(&empty, &last);
    let config = CollatorConfig { cutoff_timeout_ms: 0, ..Default::default() };
    let world = empty.queued(-1, WHOLE, &[&a]).collated_with(config).await;
    assert!(world.imports().is_empty(), "the cutoff did not pass in time");
    case("cutoff_before_the_only_message", world, true)
}

/// Blocks of a collator that has more processed messages to dequeue than time or space.
async fn whole_queue_cleaned() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, _, _] = three(&empty, &last);
    let no_time = CollatorConfig {
        clean_timeout_percentage_points: 0,
        max_secondary_clean_timeout_percentage_points: 0,
        ..Default::default()
    };
    let mut cases = Vec::new();
    for (name, count, config, imports) in [
        ("many_processed_messages", 500, CollatorConfig::default(), 0),
        ("one_processed_message_without_time", 1, no_time, 1),
    ] {
        let queued = with_processed(&empty.queued(-1, WHOLE, &[&a]), &last, count);
        let world = queued.collated_with(config).await;
        // Dequeuing many of them fills the block, which then leaves the waiting message.
        assert_eq!(world.imports().len(), imports, "{name}");
        cases.push(case(name, world, true));
    }
    cases
}

/// How many messages the new state of the block keeps in the outbound queue.
fn left_in_queue(world: &World) -> usize {
    let state = ShardStateUnsplit::construct_from_cell(world.new_state()).unwrap();
    state.read_out_msg_queue_info().unwrap().out_queue().len().unwrap()
}

/// The queue entry of `message` under another key or time.
pub(super) fn with_moved_entry(
    state: &Cell,
    message: &MsgEnqueueStuff,
    key: &OutMsgQueueKey,
    lt: u64,
) -> Cell {
    let state = with_queue(state, &[], &[message]);
    let mut state = ShardStateUnsplit::construct_from_cell(state).unwrap();
    let info = state.read_out_msg_queue_info().unwrap();
    let mut queue = info.out_queue().clone();
    queue.del(&message.out_msg_key()).unwrap();
    queue.set(key, message.inner(), &lt).unwrap();
    let info = OutMsgQueueInfo::with_params(queue, info.proc_info().clone(), info.extra().clone());
    state.write_out_msg_queue_info(&info).unwrap();
    state.serialize().unwrap()
}

/// An honest block over a masterchain queue that also holds a message processed long ago, the
/// entry of which does not agree with the message.
async fn misplaced_neighbor_entries() -> Vec<Case> {
    let (empty, last) = World::new();
    let [a, _, _] = three(&empty, &last);
    let one = empty.queued(-1, WHOLE, &[&a]);
    let block = one.collated().await;
    let lt = last.lt() / 4;
    let old = message(&last, ShardIdent::masterchain(), lt, None);
    let key = old.out_msg_key();
    let mut other_hash = key.clone();
    other_hash.hash = UInt256::with_array([3; 32]);
    let mut other_prefix = key.clone();
    other_prefix.prefix ^= 1;
    [
        ("processed_entry_in_its_place", &key, lt, true),
        ("processed_entry_with_another_hash", &other_hash, lt, false),
        ("processed_entry_with_another_prefix", &other_prefix, lt, false),
        ("processed_entry_with_another_time", &key, lt - 1, false),
    ]
    .into_iter()
    .map(|(name, key, lt, accepted)| {
        let mut world = one.clone();
        let state = with_moved_entry(&one.state(-1, WHOLE), &old, key, lt);
        world.set_state(-1, WHOLE, &state);
        case(name, block.over(&world), accepted)
    })
    .collect()
}

/// The neighbor's own ProcessedInfo has a record of a shard outside it.
async fn neighbor_record_of_the_zero_shard() -> Case {
    let (empty, last) = World::new();
    let [a, _, _] = three(&empty, &last);
    let one = empty.queued(-1, WHOLE, &[&a]);
    let mut state = ShardStateUnsplit::construct_from_cell(one.state(-1, WHOLE)).unwrap();
    let mut info = state.read_out_msg_queue_info().unwrap();
    let mut records = info.proc_info().clone();
    let (key, value) = entries(&one.state(-1, WHOLE)).remove(0);
    records.set(&ProcessedInfoKey::with_params(0, key.mc_seqno), &value).unwrap();
    info.set_proc_info(records);
    state.write_out_msg_queue_info(&info).unwrap();
    let mut world = one.clone();
    world.set_state(-1, WHOLE, &state.serialize().unwrap());
    case("neighbor_record_of_the_zero_shard", one.collated().await.over(&world), false)
}

pub(super) async fn check(cases: Vec<Case>) {
    let mut wrong = Vec::new();
    for Case { name, world, accepted } in cases {
        let verdict = world.verdict().await;
        println!("{name}: {verdict:?}");
        if verdict.is_ok() != accepted {
            wrong.push((name, verdict));
        }
    }
    assert!(wrong.is_empty(), "not judged like the reference: {wrong:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_claim_without_imports_is_refused_when_a_message_waits() {
    check(claims_without_imports().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_claim_past_the_last_import_is_refused_when_a_message_waits() {
    check(claims_past_the_last_import().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_import_the_claim_does_not_cover_is_refused() {
    check(imports_not_counted().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn honest_blocks_are_accepted_wherever_they_stop() {
    check(honest().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_processed_message_of_our_own_queue_leaves_by_a_dequeue_record() {
    check(already_processed_own_message().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_processed_info_record_stays_inside_its_shard() {
    check(records_of_other_shards().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_collator_does_not_claim_the_message_its_cutoff_left() {
    let case = cutoff_before_the_only_message().await;
    assert_eq!(case.world.claim(), None, "the block claims a message it did not import");
    check(vec![case]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_collator_dequeues_every_processed_message_after_a_merge() {
    let cases = whole_queue_cleaned().await;
    for case in &cases {
        assert_eq!(left_in_queue(&case.world), 0, "{}", case.name);
    }
    check(cases).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_misplaced_entry_of_a_neighbor_queue_is_refused() {
    check(misplaced_neighbor_entries().await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_neighbor_record_stays_inside_the_neighbor() {
    check(vec![neighbor_record_of_the_zero_shard().await]).await
}

/// Writes every candidate above, one validate context per line, to INBOUND_QUEUE_OUT and its
/// name and expected verdict to INBOUND_QUEUE_OUT.names.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_inbound_queue_contexts() {
    let out = std::env::var("INBOUND_QUEUE_OUT").unwrap();
    let mut cases = claims_without_imports().await;
    cases.extend(claims_past_the_last_import().await);
    cases.extend(imports_not_counted().await);
    cases.extend(honest().await);
    cases.extend(already_processed_own_message().await);
    cases.extend(records_of_other_shards().await);
    cases.push(cutoff_before_the_only_message().await);
    cases.extend(whole_queue_cleaned().await);
    cases.extend(misplaced_neighbor_entries().await);
    cases.push(neighbor_record_of_the_zero_shard().await);
    let mut contexts = String::new();
    let mut names = String::new();
    for Case { name, world, accepted } in cases {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {accepted}\n"));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}

#[path = "test_offline_processed_record_form.rs"]
mod processed_record_form;

#[path = "test_offline_seed_and_fees.rs"]
mod seed_and_fees;

#[path = "test_offline_state_cells.rs"]
mod state_cells;

#[path = "test_offline_repeated_cells.rs"]
mod repeated_cells;

#[path = "test_offline_state_sums.rs"]
mod state_sums;
