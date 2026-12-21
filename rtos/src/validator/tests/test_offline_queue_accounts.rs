// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Values of a real candidate's new state that the reference checks with
//! its handwritten validators before anything else reads them: the changed
//! account (`tlb ShardAccount.validate_csr(10000)`) and the EnqueuedMsg the
//! block adds to the outbound queue (`tlb EnqueuedMsg.validate_csr`).
//!
//! Each row is an accepted native candidate with one such value of the new
//! state in its Merkle update re-encoded in a form the generated schema
//! admits and the handwritten validator does not, and the update's new hash
//! recomputed. The ignored `write_queue_account_fixtures` writes them as
//! validate contexts, which the shared runner fills from the clean reference
//! validator as the `native-queue-account-mutants` family.
use super::{block_schema_tests::replace, run, tests::family_contexts, Outcome};
use rtos_block::{
    base64_decode, base64_encode, config_param_schema::block_schema_pass, read_single_root_boc,
    write_boc, Block, BuilderData, Cell, CellType, Coins, CurrencyCollection, Deserializable,
    HashmapAugType, HashmapType, IBitstring, IntermediateAddress, MerkleUpdate, MsgAddressInt,
    OutMsg, Serializable, SliceData, StorageInfo, UInt256,
};
use serde_json::{json, Map, Value};
use std::{fs, path::PathBuf};

const FIXTURES: &str = "tests/data/conformance/validate/fixtures";
/// The accepted candidate whose changed account is re-encoded.
const ACCOUNT_SOURCE: (&str, &str) = ("native-v17-nonempty-candidates", "base-88");
/// The accepted candidate whose new outbound message is re-encoded in the
/// queue.
const QUEUE_SOURCE: (&str, &str) = ("native-cross-workchain-transit", "local-source-wc0-28");
const MUTANTS: &str = "native-queue-account-mutants";

fn resolve(value: &Value, blobs: &Map<String, Value>) -> Value {
    match value {
        Value::Object(object) if object.len() == 1 && object.contains_key("blob") => {
            blobs[object["blob"].as_str().unwrap()].clone()
        }
        Value::Object(object) => {
            Value::Object(object.iter().map(|(k, v)| (k.clone(), resolve(v, blobs))).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| resolve(v, blobs)).collect()),
        other => other.clone(),
    }
}

fn source_context((family, id): (&str, &str)) -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let blobs = match fs::read_to_string(dir.join(format!("{family}.blobs.json"))) {
        Ok(text) => match serde_json::from_str(&text).unwrap() {
            Value::Object(map) => map,
            other => panic!("blobs must be an object, got {other}"),
        },
        Err(_) => Map::new(),
    };
    let text = fs::read_to_string(dir.join(format!("{family}.jsonl"))).unwrap();
    let row: Value = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["metadata"]["fixture_id"] == id)
        .unwrap();
    assert_eq!(row["effects"]["outcome"], "accepted");
    resolve(&row["context"], &blobs)
}

fn source_block(source: (&str, &str)) -> Cell {
    let context = source_context(source);
    read_single_root_boc(base64_decode(context["block"].as_str().unwrap()).unwrap()).unwrap()
}

/// The block with the new state of its Merkle update rebuilt by `edit`.
fn with_new_state(block: &Cell, edit: impl FnOnce(&Cell) -> Cell) -> Cell {
    let update_cell = block.reference(2).unwrap();
    let mut update = MerkleUpdate::construct_from_cell(update_cell).unwrap();
    let new = edit(&update.new);
    update.new_hash = new.hash(0).clone();
    update.new_depth = new.depth(0);
    update.new = new;
    let mut builder = BuilderData::from_cell(block).unwrap();
    builder.replace_reference_cell(2, update.serialize().unwrap());
    builder.into_cell().unwrap()
}

/// The ordinary cell of the tree with this representation hash.
fn find(root: &Cell, hash: &UInt256) -> Option<Cell> {
    let mut stack = vec![root.clone()];
    while let Some(cell) = stack.pop() {
        if cell.repr_hash() == hash {
            return Some(cell);
        }
        if cell.cell_type() != CellType::Ordinary {
            continue;
        }
        for index in 0..cell.references_count() {
            stack.push(cell.reference(index).unwrap());
        }
    }
    None
}

/// `VarUInteger 32` with a length and raw bytes, minimal or not.
fn var32(bytes: &[u8]) -> BuilderData {
    let mut b = BuilderData::new();
    b.append_bits(bytes.len(), 5).unwrap();
    for byte in bytes {
        b.append_u8(*byte).unwrap();
    }
    b
}

/// The account cell with extra currency 7 of its balance set to raw bytes.
fn account_with_extra(account: &Cell, raw: &[u8]) -> Cell {
    let mut slice = SliceData::load_cell_ref(account).unwrap();
    assert!(slice.get_next_bit().unwrap(), "account$1");
    MsgAddressInt::construct_from(&mut slice).unwrap();
    StorageInfo::construct_from(&mut slice).unwrap();
    slice.move_by(64).unwrap();
    let from = account.bit_length() - slice.remaining_bits();
    let refs = account.references_count() - slice.remaining_references();
    let balance = CurrencyCollection::construct_from(&mut slice).unwrap();
    let old_refs = account.references_count() - refs - slice.remaining_references();
    let mut dict = balance.other.clone().inner();
    dict.set_builder(
        SliceData::load_builder(7u32.write_to_new_cell().unwrap()).unwrap(),
        &var32(raw),
    )
    .unwrap();
    let mut b = BuilderData::new();
    let mut head = SliceData::load_cell_ref(account).unwrap();
    for _ in 0..from {
        b.append_bit_bool(head.get_next_bit().unwrap()).unwrap();
    }
    for index in 0..refs {
        b.checked_append_reference(account.reference(index).unwrap()).unwrap();
    }
    balance.coins.write_to(&mut b).unwrap();
    dict.write_hashmap_data(&mut b).unwrap();
    while let Ok(bit) = slice.get_next_bit() {
        b.append_bit_bool(bit).unwrap();
    }
    for index in refs + old_refs..account.references_count() {
        b.checked_append_reference(account.reference(index).unwrap()).unwrap();
    }
    b.into_cell().unwrap()
}

/// The envelope cell with its forwarding fee written with a leading zero
/// byte.
fn envelope_with_long_fee(envelope: &Cell) -> Cell {
    let mut slice = SliceData::load_cell_ref(envelope).unwrap();
    slice.move_by(4).unwrap();
    IntermediateAddress::construct_from(&mut slice).unwrap();
    IntermediateAddress::construct_from(&mut slice).unwrap();
    let from = envelope.bit_length() - slice.remaining_bits();
    let fee = Coins::construct_from(&mut slice).unwrap().as_u128();
    let bytes = fee.to_be_bytes();
    let skip = bytes.iter().take_while(|byte| **byte == 0).count();
    let mut long = vec![0];
    long.extend_from_slice(&bytes[skip..]);
    let mut b = BuilderData::new();
    let mut head = SliceData::load_cell_ref(envelope).unwrap();
    for _ in 0..from {
        b.append_bit_bool(head.get_next_bit().unwrap()).unwrap();
    }
    b.append_bits(long.len(), 4).unwrap();
    for byte in &long {
        b.append_u8(*byte).unwrap();
    }
    // The message reference, then emitted_lt and metadata as they were.
    while let Ok(bit) = slice.get_next_bit() {
        b.append_bit_bool(bit).unwrap();
    }
    for index in 0..envelope.references_count() {
        b.checked_append_reference(envelope.reference(index).unwrap()).unwrap();
    }
    b.into_cell().unwrap()
}

/// Every changed block by name, with its source.
fn blocks() -> Vec<(&'static str, (&'static str, &'static str), Cell)> {
    let block = source_block(ACCOUNT_SOURCE);
    let extra = Block::construct_from_cell(block.clone()).unwrap().read_extra().unwrap();
    let mut account = None;
    extra
        .read_account_blocks()
        .unwrap()
        .iterate_objects(|account_block| {
            account = Some(account_block.read_state_update()?.new_hash);
            Ok(false)
        })
        .unwrap();
    let account = account.expect("an account block");
    let state = MerkleUpdate::construct_from_cell(block.reference(2).unwrap()).unwrap().new;
    let account_cell = find(&state, &account).expect("the new account is in the update");
    let account_edit = |raw: &[u8]| {
        let changed = account_with_extra(&account_cell, raw);
        with_new_state(&block, |root| replace(root, &account, &changed))
    };

    let queue_block = source_block(QUEUE_SOURCE);
    let extra = Block::construct_from_cell(queue_block.clone()).unwrap().read_extra().unwrap();
    let mut envelope = None;
    extra
        .read_out_msg_descr()
        .unwrap()
        .iterate_objects(|msg| {
            if let OutMsg::New(new) = msg {
                envelope = Some(new.out_message_cell());
                return Ok(false);
            }
            Ok(true)
        })
        .unwrap();
    let envelope = envelope.expect("a new outbound message");
    let state = MerkleUpdate::construct_from_cell(queue_block.reference(2).unwrap()).unwrap().new;
    assert!(find(&state, envelope.repr_hash()).is_some(), "the queue holds the envelope");
    vec![
        ("account_extra_zero_amount", ACCOUNT_SOURCE, account_edit(&[])),
        ("account_extra_leading_zero_byte", ACCOUNT_SOURCE, account_edit(&[0, 1])),
        (
            "enqueued_fee_leading_zero_byte",
            QUEUE_SOURCE,
            with_new_state(&queue_block, |root| {
                replace(root, envelope.repr_hash(), &envelope_with_long_fee(&envelope))
            }),
        ),
    ]
}

/// Writes the changed blocks as validate contexts into
/// `QUEUE_ACCOUNT_CONTEXTS`.
#[test]
#[ignore]
fn write_queue_account_fixtures() {
    let mut contexts = String::new();
    for (name, source, root) in blocks() {
        let context = source_context(source);
        let boc = write_boc(&root).unwrap();
        println!("{name} {:?}", block_schema_pass(root.clone()));
        let mut changed = context.clone();
        changed["block"] = json!(base64_encode(&boc));
        changed["block_id"]["root_hash"] = json!(root.repr_hash().to_hex_string().to_uppercase());
        changed["block_id"]["file_hash"] =
            json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
        let entry = json!({
            "fixture_id": format!("{}:{name}", source.1),
            "context": changed,
            "note": format!("{name}; new state of accepted {}/{} changed", source.0, source.1),
        });
        contexts.push_str(&serde_json::to_string(&entry).unwrap());
        contexts.push('\n');
    }
    fs::write(std::env::var("QUEUE_ACCOUNT_CONTEXTS").unwrap(), contexts).unwrap();
}

/// The message the Rust refusal is expected to carry.
fn expected_refusal(name: &str) -> &'static str {
    match name {
        "account_extra_zero_amount" | "account_extra_leading_zero_byte" => {
            "failed to pass hand-written validity checks for ShardAccount"
        }
        "enqueued_fee_leading_zero_byte" => "failed to pass hand-written validity checks",
        other => panic!("unexpected case {other}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn queue_account_verdicts_match_the_reference() {
    let rows = family_contexts(MUTANTS);
    assert_eq!(rows.len(), blocks().len());
    let mut differences = vec![];
    for (id, effects, request) in rows {
        let name = id.rsplit(':').next().unwrap();
        assert_eq!(effects["outcome"], "rejected", "{id}");
        match run(request).await.unwrap() {
            Outcome::Accepted(_) => differences.push(format!("{id}: accepted")),
            Outcome::Failed(e) if e.to_string().contains(expected_refusal(name)) => {}
            Outcome::Failed(e) => differences.push(format!("{id}: refused: {e}")),
        }
    }
    assert!(differences.is_empty(), "differences from the reference:\n{}", differences.join("\n"));
}

#[test]
fn generated_schema_admits_the_changed_values() {
    for (name, _, root) in blocks() {
        assert!(block_schema_pass(root).accepted, "{name}");
    }
}

/// Prints, for each source candidate, the visits and time of the
/// per-AccountBlock generated pass over all its account blocks: the cost the
/// AccountBlock check adds to a real block.
#[test]
#[ignore]
fn print_real_account_block_cost() {
    use rtos_block::{
        config_param_schema::{tlb_slice_pass, TlbProfile, TlbType},
        AccountBlock,
    };
    for source in [ACCOUNT_SOURCE, QUEUE_SOURCE] {
        let block = Block::construct_from_cell(source_block(source)).unwrap();
        let blocks = block.read_extra().unwrap().read_account_blocks().unwrap();
        let mut cells = vec![];
        blocks
            .iterate_objects(|account_block: AccountBlock| {
                cells.push(account_block.serialize()?);
                Ok(true)
            })
            .unwrap();
        let rounds = 1000u32;
        let start = std::time::Instant::now();
        let mut visits = 0;
        for _ in 0..rounds {
            visits = 0;
            for cell in &cells {
                let slice = SliceData::load_cell(cell.clone()).unwrap();
                let pass = tlb_slice_pass(
                    TlbType::AccountBlock,
                    TlbProfile::Generated,
                    slice,
                    1_000_000,
                    false,
                );
                assert!(pass.accepted);
                visits += pass.visits;
            }
        }
        let us = start.elapsed().as_secs_f64() * 1e6 / f64::from(rounds);
        println!(
            "COST real_account_blocks {} blocks={} visits={visits} us={us:.1}",
            source.1,
            cells.len()
        );
    }
}
