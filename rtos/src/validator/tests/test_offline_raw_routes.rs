// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Fields of a block that must have one form, with another one in their place.
//!
//! An envelope says how far a message has come and where it goes next by numbers of bits of its
//! destination. Many numbers can give the same two places, and only those of the routing are
//! allowed. `export_raw_route_contexts` writes the candidates for the reference validator and the
//! expected verdicts are the ones it gives.
use super::{super::repeated_cells::with_new_shards, *};
use rtos_block::{
    BlockExtra, InMsg, IntermediateAddress, IntermediateAddressExt, IntermediateAddressSimple,
    MsgEnvelope, OutMsg,
};
use std::collections::{BTreeMap, HashMap};

/// The ordinary cells below `root` with one of them changed wherever it is used.
fn swapped(root: &Cell, of: &UInt256, with: &Cell, done: &mut HashMap<UInt256, Cell>) -> Cell {
    if root.repr_hash() == of {
        return with.clone();
    }
    if root.cell_type() != CellType::Ordinary {
        return root.clone();
    }
    if let Some(cell) = done.get(root.repr_hash()) {
        return cell.clone();
    }
    let mut builder = BuilderData::from_cell(root).unwrap();
    for i in 0..root.references_count() {
        builder.replace_reference_cell(i, swapped(&root.reference(i).unwrap(), of, with, done));
    }
    let cell = builder.into_cell().unwrap();
    done.insert(root.repr_hash().clone(), cell.clone());
    cell
}

/// The candidate with another envelope, in the block and in its new state.
fn with_envelope(world: &World, old: &MsgEnvelope, new: &Cell) -> World {
    let old = old.serialize().unwrap();
    let swap = |root: &Cell| swapped(root, old.repr_hash(), new, &mut HashMap::new());
    let mut block = world.block();
    let extra = swap(&block.read_extra().unwrap().serialize().unwrap());
    block.write_extra(&BlockExtra::construct_from_cell(extra).unwrap()).unwrap();
    let update = MerkleUpdate::create(&before(world), &swap(&after(world))).unwrap();
    block.write_state_update(&update).unwrap();
    world.with_block(&block)
}

/// What stands for the same two places as the envelope, once with another first number and once
/// with another second one. A deferred message has not started, and has other forms of nothing.
fn others(kind: &str, envelope: &MsgEnvelope) -> Vec<(&'static str, MsgEnvelope)> {
    let (cur, next) = (envelope.cur_addr(), envelope.next_addr());
    let with = |cur: &IntermediateAddress, next: &IntermediateAddress| {
        MsgEnvelope::with_routing(
            envelope.message().clone(),
            *envelope.fwd_fee_remaining(),
            cur.clone(),
            next.clone(),
            envelope.emitted_lt(),
            envelope.metadata().cloned(),
        )
    };
    if kind == "deferred" {
        let simple = IntermediateAddress::Simple(IntermediateAddressSimple::with_addr(5, 0));
        let ext = IntermediateAddress::Ext(IntermediateAddressExt::with_addr(500, 0));
        return vec![("cur", with(&simple, next)), ("next", with(cur, &ext))];
    }
    let places = envelope.calc_cur_next_prefix().unwrap();
    let same = |other: &MsgEnvelope| other.calc_cur_next_prefix().unwrap() == places;
    let bits = || (0..=96).map(|bits| IntermediateAddress::use_dest_bits(bits).unwrap());
    let first = bits().filter(|bits| bits != cur).map(|bits| with(&bits, next)).find(same);
    let second = bits().filter(|bits| bits != next).map(|bits| with(cur, &bits)).find(same);
    let named = |name, found: Option<MsgEnvelope>| found.map(|envelope| (name, envelope));
    named("cur", first).into_iter().chain(named("next", second)).collect()
}

fn routes() -> Vec<SumCase> {
    const EACH: usize = 3;
    let mut cases = vec![];
    let mut found: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for family in [
        "native-v17-nonempty-candidates",
        TRANSITIONS,
        "native-cross-workchain-transit",
        "native-finalized-short-dequeue",
    ] {
        for (row, world) in accepted(family).into_iter().enumerate() {
            let messages = world.block().read_extra().unwrap().read_out_msg_descr().unwrap();
            messages
                .iterate_with_keys(|key: UInt256, message: OutMsg| {
                    let (kind, refusal) = match &message {
                        OutMsg::New(_) => ("new", "new message with hash"),
                        OutMsg::Immediate(_) => ("immediate", "msg_export_imm OutMsg record"),
                        OutMsg::Transit(_) => ("transit", "InMsg for transit message"),
                        OutMsg::DeferredTransit(_) => {
                            ("deferred_transit", "InMsg for transit message")
                        }
                        OutMsg::NewDefer(_) => ("deferred", "in DispatchQueue must be zero"),
                        _ => return Ok(true),
                    };
                    let envelope = message.read_msg_envelope()?.unwrap();
                    for (which, other) in others(kind, &envelope) {
                        let found = found.entry((kind, which)).or_default();
                        if *found < EACH {
                            *found += 1;
                            let world = with_envelope(&world, &envelope, &other.serialize()?);
                            let name = format!("{family}:{row}:{kind}:{which}:{key:x}");
                            cases.push(sum_case(name, world, Some(refusal)));
                        }
                    }
                    Ok(true)
                })
                .unwrap();
        }
    }
    println!("{found:?}");
    cases
}

/// The same envelope in the form that can tell a time and an origin, and tells neither.
fn in_the_second_form(envelope: &MsgEnvelope) -> Cell {
    let mut cell = BuilderData::new();
    cell.append_bits(5, 4).unwrap();
    envelope.cur_addr().write_to(&mut cell).unwrap();
    envelope.next_addr().write_to(&mut cell).unwrap();
    envelope.fwd_fee_remaining().write_to(&mut cell).unwrap();
    cell.checked_append_reference(envelope.message_cell()).unwrap();
    cell.append_bits(0, 2).unwrap();
    cell.into_cell().unwrap()
}

fn second_forms() -> Vec<SumCase> {
    const FAMILY: &str = "native-roundtrip-queue";
    let refusal = Some("has to be of the first form");
    let mut cases = vec![];
    for (row, world) in accepted(FAMILY).into_iter().enumerate() {
        let messages = world.block().read_extra().unwrap().read_in_msg_descr().unwrap();
        messages
            .iterate_with_keys(|key: UInt256, message: InMsg| {
                if let InMsg::Immediate(message) = &message {
                    let envelope = message.read_envelope_message()?;
                    let plain =
                        envelope.metadata().is_none() && envelope.emitted_lt_opt().is_none();
                    if plain && cases.len() < 3 {
                        let world =
                            with_envelope(&world, &envelope, &in_the_second_form(&envelope));
                        cases.push(sum_case(
                            format!("{FAMILY}:{row}:form:{key:x}"),
                            world,
                            refusal,
                        ));
                    }
                }
                Ok(true)
            })
            .unwrap();
    }
    assert_eq!(cases.len(), 3);
    cases
}

/// A shard that is there for the first time has created nothing. The contract of the configuration
/// does not know the new workchain here, so that a block with a right shard is refused later.
fn new_shards() -> Vec<SumCase> {
    let nothing = CurrencyCollection::default();
    let some = CurrencyCollection::with_coins(1);
    let mut empty_entry = nothing.clone();
    empty_entry.set_other(7, 0).unwrap();
    let funds = Some("non-zero funds_created");
    let later = Some("different from that stored in the persistent data");
    vec![
        sum_case("new_shard:nothing", with_new_shards(None, &nothing), later),
        sum_case("new_shard:funds", with_new_shards(None, &some), funds),
        sum_case("new_shard:entry_of_nothing", with_new_shards(None, &empty_entry), funds),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_numbers_of_the_routing_are_taken() {
    check_sums(routes()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_envelope_has_one_form() {
    check_sums(second_forms()).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_shard_has_created_nothing() {
    check_sums(new_shards()).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn export_raw_route_contexts() {
    let out = std::env::var("RAW_ROUTE_CONTEXTS").unwrap();
    let (mut contexts, mut names) = (String::new(), String::new());
    for SumCase { name, world, refusal } in
        routes().into_iter().chain(second_forms()).chain(new_shards())
    {
        contexts.push_str(&format!("{}\n", world.0));
        names.push_str(&format!("{name} {}\n", refusal.is_none()));
    }
    std::fs::write(&out, contexts).unwrap();
    std::fs::write(format!("{out}.names"), names).unwrap();
}
