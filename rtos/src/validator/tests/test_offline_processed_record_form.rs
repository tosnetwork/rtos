// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! ProcessedInfo records whose size is not that of a (lt, hash) pair.
//!
//! The block schema covers only the cells a block carries. A new state may also take a cell
//! from the old state by its hash, and anyone can put any cell there in the body of a message.
//! `export_processed_record_contexts` writes the candidates for the reference validator; the
//! expected verdicts are the ones it gives.
use super::*;
use rtos_block::{BuilderData, IBitstring, MerkleProof, SliceData};
use std::collections::HashSet;

const MASTERCHAIN_BLOCK: u32 = 102;

/// A record with `extra` after its lt and hash, and a reference if `cell`.
fn record(value: &ProcessedUpto, extra: &[u8], bits: usize, cell: bool) -> BuilderData {
    let mut record = value.write_to_new_cell().unwrap();
    assert_eq!(record.length_in_bits(), 320);
    record.append_raw(extra, bits).unwrap();
    if cell {
        record.checked_append_reference(Cell::default()).unwrap();
    }
    record
}

fn records_of(items: &[(ProcessedInfoKey, BuilderData)]) -> ProcessedInfo {
    let mut records = ProcessedInfo::default();
    for (key, value) in items {
        records.set_raw(key.write_to_bitstring().unwrap(), value).unwrap();
    }
    records
}

fn with_records(state: &Cell, records: ProcessedInfo) -> Cell {
    let mut state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
    let mut info = state.read_out_msg_queue_info().unwrap();
    info.set_proc_info(records);
    state.write_out_msg_queue_info(&info).unwrap();
    state.serialize().unwrap()
}

fn with_oldest_block(state: &Cell, seqno: u32) -> Cell {
    let mut state = ShardStateUnsplit::construct_from_cell(state.clone()).unwrap();
    state.set_min_ref_mc_seqno(seqno);
    state.serialize().unwrap()
}

/// The same candidate with this update of the state.
pub(super) fn with_update(world: &World, update: &MerkleUpdate) -> World {
    with_update_of(world, &world.old_state(), update)
}

/// The same for a candidate that starts from this state.
pub(super) fn with_update_of(world: &World, old: &Cell, update: &MerkleUpdate) -> World {
    let mut block = world.block();
    let mut header = block.read_info().unwrap();
    let new = update.apply_for(old).unwrap().0;
    // A state that cannot be read keeps the oldest block that the header names already.
    if let Ok(new) = ShardStateUnsplit::construct_from_cell(new) {
        header.set_min_ref_mc_seqno(new.min_ref_mc_seqno());
    }
    block.write_info(&header).unwrap();
    block.write_state_update(update).unwrap();
    world.with_block(&block)
}

pub(super) fn leading_to(world: &World, new: &Cell) -> World {
    with_update(world, &MerkleUpdate::create(&world.old_state(), new).unwrap())
}

pub(super) fn collect(cell: &Cell, found: &mut HashSet<UInt256>) {
    if found.insert(cell.repr_hash().clone()) {
        for i in 0..cell.references_count() {
            collect(&cell.reference(i).unwrap(), found);
        }
    }
}

/// `leading_to` with an update that carries the whole old state and nothing of the new state
/// that the old one has.
pub(super) fn leading_to_by_hash(world: &World, new: &Cell) -> World {
    let old = world.old_state();
    let mut known = HashSet::new();
    collect(&old, &mut known);
    let pruned = MerkleProof::create(new, |hash| !known.contains(hash)).unwrap().proof;
    let update = MerkleUpdate {
        old_hash: old.repr_hash().clone(),
        new_hash: new.repr_hash().clone(),
        old_depth: old.repr_depth(),
        new_depth: new.repr_depth(),
        old,
        new: pruned,
    };
    with_update(world, &update)
}

/// The forms of a record, with whether the reference reads them.
fn forms() -> [(&'static str, &'static [u8], usize, bool, bool); 6] {
    [
        ("exact", &[], 0, false, true),
        ("one_bit_more", &[0x80], 1, false, false),
        ("empty_option_and_64_bits", &[0; 9], 65, false, false),
        ("64_bits_more", &[0x80, 0, 0, 0, 0, 0, 0, 0], 64, false, false),
        ("reference", &[], 0, true, false),
        ("one_bit_and_reference", &[0], 1, true, false),
    ]
}

/// A message that waits for the masterchain and brings the cell into the old state.
fn carrying(template: &MsgEnqueueStuff, cell: &Cell) -> MsgEnqueueStuff {
    let shard = ShardIdent::with_tagged_prefix(0, RIGHT).unwrap();
    let mut msg = template.message().clone();
    let mut body = BuilderData::default();
    body.checked_append_reference(cell.clone()).unwrap();
    msg.set_body(SliceData::load_builder(body).unwrap());
    let header = msg.int_header_mut().unwrap();
    header.created_lt = 218_000_000;
    header.set_src(MsgAddressInt::standard(0, [0x81; 32]));
    header.set_dst(MsgAddressInt::standard(-1, [0x55; 32]));
    let fee = header.fwd_fee;
    let cell = msg.serialize().unwrap();
    MsgEnqueueStuff::new(msg, cell, &shard, fee, true, None).unwrap()
}

/// The new state holds the record.
async fn new_state_records(by_hash: bool) -> Vec<Case> {
    let (empty, last) = World::new();
    let key = ProcessedInfoKey::with_params(WHOLE, MASTERCHAIN_BLOCK);
    let mut cases = Vec::new();
    for (name, extra, bits, cell, accepted) in forms() {
        let value = ProcessedUpto::with_params(last.lt(), UInt256::MAX, None);
        let records = records_of(&[(key.clone(), record(&value, extra, bits, cell))]);
        let world = if by_hash {
            let carrier = carrying(&last, records.root().unwrap());
            empty.queued(0, RIGHT, &[&carrier]).collated().await
        } else {
            empty.collated().await
        };
        let new = with_oldest_block(&with_records(&world.new_state(), records), MASTERCHAIN_BLOCK);
        let world =
            if by_hash { leading_to_by_hash(&world, &new) } else { leading_to(&world, &new) };
        cases.push(case(name, world, accepted));
    }
    cases
}

/// The old state of our shard or the state of its neighbor holds the record.
async fn earlier_state_records(neighbor: bool) -> Vec<Case> {
    let (empty, _) = World::new();
    let block = empty.collated().await;
    let (workchain, shard) = if neighbor { (-1, WHOLE) } else { (0, LEFT) };
    let state = empty.state(workchain, shard);
    let (key, value) = entries(&state).remove(0);
    let mut cases = Vec::new();
    for (name, extra, bits, cell, accepted) in forms() {
        let records = records_of(&[(key.clone(), record(&value, extra, bits, cell))]);
        let mut world = block.clone();
        world.set_state(workchain, shard, &with_records(&state, records));
        let world = if neighbor { world } else { leading_to(&world, &block.new_state()) };
        cases.push(case(name, world, accepted));
    }
    cases
}

/// Records of the right size under a key the shard cannot have.
async fn record_keys() -> Vec<Case> {
    let (empty, last) = World::new();
    let block = empty.collated().await;
    let value = ProcessedUpto::with_params(last.lt(), UInt256::MAX, None);
    [
        ("key_of_the_shard", WHOLE, MASTERCHAIN_BLOCK, true),
        ("key_of_the_zero_shard", 0, MASTERCHAIN_BLOCK, false),
        ("key_of_one_half", LEFT, MASTERCHAIN_BLOCK, false),
        ("key_of_the_deepest_shard", 1, MASTERCHAIN_BLOCK, false),
        ("key_with_no_block", WHOLE, 0, false),
        ("key_with_an_earlier_block", WHOLE, 99, false),
        ("key_with_a_later_block", WHOLE, MASTERCHAIN_BLOCK + 1, false),
    ]
    .into_iter()
    .map(|(name, shard, seqno, accepted)| {
        let key = ProcessedInfoKey::with_params(shard, seqno);
        let records = records_of(&[(key, record(&value, &[], 0, false))]);
        let new = with_records(&block.new_state(), records);
        let new = with_oldest_block(&new, seqno.min(MASTERCHAIN_BLOCK));
        case(name, leading_to(&block, &new), accepted)
    })
    .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_record_of_another_size_is_refused() {
    check(new_state_records(false).await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_record_of_another_size_is_refused_when_the_block_only_names_it() {
    check(new_state_records(true).await).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_record_of_another_size_is_refused() {
    let mut cases = earlier_state_records(false).await;
    cases.extend(earlier_state_records(true).await);
    check(cases).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_record_under_a_key_the_shard_cannot_have_is_refused() {
    check(record_keys().await).await
}

/// Writes every candidate above, one validate context per line, to PROCESSED_RECORD_OUT and
/// its name and expected verdict to PROCESSED_RECORD_OUT.names.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_processed_record_contexts() {
    let out = std::env::var("PROCESSED_RECORD_OUT").unwrap();
    let mut contexts = String::new();
    let mut names = String::new();
    for (group, cases) in [
        ("new", new_state_records(false).await),
        ("new_by_hash", new_state_records(true).await),
        ("old", earlier_state_records(false).await),
        ("neighbor", earlier_state_records(true).await),
        ("key", record_keys().await),
    ] {
        for Case { name, world, accepted } in cases {
            contexts.push_str(&format!("{}\n", world.0));
            names.push_str(&format!("{group}:{name} {accepted}\n"));
        }
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
