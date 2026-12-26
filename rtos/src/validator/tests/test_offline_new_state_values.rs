// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Values of the new masterchain state the reference reads with its own
//! validity checks: the currency collections of the state header and the
//! global balance (`CurrencyCollection::validate_unpack`), and the new
//! previous-blocks entry (KeyMaxLt and KeyExtBlkRef read exactly).
//!
//! Each row is the accepted native candidate mc-62 with one value of the new
//! state in its Merkle update changed and the update's new hash recomputed.
//! The ignored `write_new_state_value_fixtures` writes them as validate
//! contexts, which the shared runner fills from the clean reference
//! validator as the `native-new-state-value-mutants` family, and as `block_*`
//! cells for `ci/conformance/descr_record_budget_reference.py`.
use super::{
    block_schema_tests::{replace, rewrite},
    run,
    tests::family_contexts,
    Outcome,
};
use rtos_block::{
    base64_decode, base64_encode, config_param_schema::block_schema_pass, read_single_root_boc,
    write_boc, Block, BuilderData, Cell, CellType, CurrencyCollection, Deserializable,
    HashmapAugType, HashmapType, IBitstring, LabelReader, McStateExtra, MerkleUpdate, Serializable,
    ShardStateUnsplit, SliceData, UInt256,
};
use serde_json::{json, Map, Value};
use std::{fs, path::PathBuf};

const FIXTURES: &str = "tests/data/conformance/validate/fixtures";
const SOURCE_FAMILY: &str = "native-v17-nonempty-candidates";
const SOURCE_ID: &str = "mc-62";
const MUTANTS: &str = "native-new-state-value-mutants";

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

/// The context of an accepted row of the source family.
pub(super) fn source_context(id: &str) -> Value {
    accepted_context(SOURCE_FAMILY, id)
}

/// The context of an accepted row of `family`.
pub(super) fn accepted_context(family: &str, id: &str) -> Value {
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

fn source_block() -> Cell {
    let context = source_context(SOURCE_ID);
    read_single_root_boc(base64_decode(context["block"].as_str().unwrap()).unwrap()).unwrap()
}

/// `VarUInteger 32` with a length and raw bytes, minimal or not.
pub(super) fn var32(bytes: &[u8]) -> BuilderData {
    let mut b = BuilderData::new();
    b.append_bits(bytes.len(), 5).unwrap();
    for byte in bytes {
        b.append_u8(*byte).unwrap();
    }
    b
}

/// The serialization of `value` with extra currency 7 set to raw bytes.
fn with_extra(value: &CurrencyCollection, raw: &[u8]) -> BuilderData {
    let mut dict = value.other.clone().inner();
    dict.set_builder(
        SliceData::load_builder(7u32.write_to_new_cell().unwrap()).unwrap(),
        &var32(raw),
    )
    .unwrap();
    let mut b = BuilderData::new();
    value.coins.write_to(&mut b).unwrap();
    dict.write_hashmap_data(&mut b).unwrap();
    b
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

/// `cell` with its slice from bit `from` on replaced: the first `refs`
/// references kept, then `tail`'s bits and references, then the references
/// the old tail used beyond `old_refs`.
fn splice(cell: &Cell, from: usize, refs: usize, old_refs: usize, tail: &BuilderData) -> Cell {
    let mut slice = SliceData::load_cell_ref(cell).unwrap();
    let mut b = BuilderData::new();
    for _ in 0..from {
        b.append_bit_bool(slice.get_next_bit().unwrap()).unwrap();
    }
    for index in 0..refs {
        b.checked_append_reference(cell.reference(index).unwrap()).unwrap();
    }
    b.append_builder(tail).unwrap();
    for index in refs + old_refs..cell.references_count() {
        b.checked_append_reference(cell.reference(index).unwrap()).unwrap();
    }
    b.into_cell().unwrap()
}

/// The size in bits and references of a CurrencyCollection at `slice`.
fn currency_size(slice: &mut SliceData) -> (usize, usize) {
    let (bits, refs) = (slice.remaining_bits(), slice.remaining_references());
    CurrencyCollection::construct_from(slice).unwrap();
    (bits - slice.remaining_bits(), refs - slice.remaining_references())
}

/// The new state's header with total_balance (`second` false) or
/// total_validator_fees (`second` true) given extra currency 7 = `raw`.
fn header_currency(root: &Cell, second: bool, raw: &[u8]) -> Cell {
    let aux = root.reference(2).unwrap();
    let mut slice = SliceData::load_cell_ref(&aux).unwrap();
    slice.move_by(128).unwrap();
    let (tb_bits, tb_refs) = currency_size(&mut slice);
    let mut at = SliceData::load_cell_ref(&aux).unwrap();
    at.move_by(128).unwrap();
    let (from, refs, value) = if second {
        at.move_by(tb_bits).unwrap();
        for _ in 0..tb_refs {
            at.checked_drain_reference().unwrap();
        }
        (128 + tb_bits, tb_refs, CurrencyCollection::construct_from(&mut at.clone()).unwrap())
    } else {
        (128, 0, CurrencyCollection::construct_from(&mut at.clone()).unwrap())
    };
    let mut size_slice = at.clone();
    let (old_bits, old_refs) = currency_size(&mut size_slice);
    let mut tail = with_extra(&value, raw);
    // The rest of the aux cell's bits after the changed value.
    let mut rest = SliceData::load_cell_ref(&aux).unwrap();
    rest.move_by(from + old_bits).unwrap();
    while let Ok(bit) = rest.get_next_bit() {
        tail.append_bit_bool(bit).unwrap();
    }
    let changed = splice(&aux, from, refs, old_refs, &tail);
    let mut builder = BuilderData::from_cell(root).unwrap();
    builder.replace_reference_cell(2, changed);
    builder.into_cell().unwrap()
}

/// The new state with its McStateExtra global_balance given extra currency
/// 7 = `raw`.
fn global_balance(root: &Cell, raw: &[u8]) -> Cell {
    let extra = root.reference(3).unwrap();
    let mut slice = SliceData::load_cell_ref(&extra).unwrap();
    slice.move_by(16).unwrap();
    let shard_hashes = slice.get_next_bit().unwrap();
    let from = 16 + 1 + 256;
    let refs = usize::from(shard_hashes) + 2;
    let mut at = SliceData::load_cell_ref(&extra).unwrap();
    at.move_by(from).unwrap();
    for _ in 0..refs {
        at.checked_drain_reference().unwrap();
    }
    let value = CurrencyCollection::construct_from(&mut at.clone()).unwrap();
    let (_, old_refs) = currency_size(&mut at.clone());
    let changed = splice(&extra, from, refs, old_refs, &with_extra(&value, raw));
    let mut builder = BuilderData::from_cell(root).unwrap();
    builder.replace_reference_cell(3, changed);
    builder.into_cell().unwrap()
}

/// The new state with a trailing bit after the previous-blocks entry the
/// block adds.
fn prev_blocks_leaf(root: &Cell, seqno: u32) -> Cell {
    let state = ShardStateUnsplit::construct_from_cell(root.clone()).unwrap();
    let extra: McStateExtra = state.read_custom().unwrap().unwrap();
    let (value, _) = extra.prev_blocks.get_with_aug(&seqno).unwrap().unwrap();
    let mut b = BuilderData::new();
    value.write_to(&mut b).unwrap();
    let wanted = SliceData::load_builder(b).unwrap();
    let mut found = None;
    let mut stack = vec![root.clone()];
    while let Some(cell) = stack.pop() {
        if cell.cell_type() != CellType::Ordinary {
            continue;
        }
        if cell.references_count() == 0 && cell.bit_length() >= wanted.remaining_bits() {
            let mut slice = SliceData::load_cell_ref(&cell).unwrap();
            slice.move_by(cell.bit_length() - wanted.remaining_bits()).unwrap();
            if slice.get_bytestring(0) == wanted.get_bytestring(0) {
                assert!(found.is_none(), "one leaf");
                found = Some(cell.clone());
            }
        }
        for index in 0..cell.references_count() {
            stack.push(cell.reference(index).unwrap());
        }
    }
    let leaf = found.expect("the new previous-blocks leaf is in the update");
    replace(root, leaf.repr_hash(), &rewrite(&leaf, |bits| bits.push(false)))
}

/// Every changed block by name.
fn blocks() -> Vec<(&'static str, Cell)> {
    let block = source_block();
    let prev = Block::construct_from_cell(block.clone()).unwrap().read_info().unwrap().seq_no() - 1;
    vec![
        (
            "total_balance_zero_extra",
            with_new_state(&block, |root| header_currency(root, false, &[])),
        ),
        (
            "total_validator_fees_zero_extra",
            with_new_state(&block, |root| header_currency(root, true, &[])),
        ),
        (
            "total_validator_fees_leading_zero_byte",
            with_new_state(&block, |root| header_currency(root, true, &[0])),
        ),
        ("global_balance_zero_extra", with_new_state(&block, |root| global_balance(root, &[]))),
        (
            "global_balance_leading_zero_byte",
            with_new_state(&block, |root| global_balance(root, &[0, 1])),
        ),
        (
            "prev_blocks_leaf_trailing_bit",
            with_new_state(&block, |root| prev_blocks_leaf(root, prev)),
        ),
    ]
}

/// Writes the changed blocks as validate contexts into
/// `NEW_STATE_VALUE_CONTEXTS` and as `block_*` cells into
/// `NEW_STATE_VALUE_FIXTURES`.
#[test]
#[ignore]
fn write_new_state_value_fixtures() {
    let dir = PathBuf::from(std::env::var("NEW_STATE_VALUE_FIXTURES").unwrap());
    fs::create_dir_all(&dir).unwrap();
    let context = source_context(SOURCE_ID);
    let mut contexts = String::new();
    for (name, root) in blocks() {
        let boc = write_boc(&root).unwrap();
        fs::write(dir.join(format!("block_{name}.boc")), &boc).unwrap();
        println!("{name} {:?}", block_schema_pass(root.clone()));
        let mut changed = context.clone();
        changed["block"] = json!(base64_encode(&boc));
        changed["block_id"]["root_hash"] = json!(root.repr_hash().to_hex_string().to_uppercase());
        changed["block_id"]["file_hash"] =
            json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
        let entry = json!({
            "fixture_id": format!("{SOURCE_ID}:{name}"),
            "context": changed,
            "note": format!("{name}; new state of accepted {SOURCE_FAMILY}/{SOURCE_ID} changed"),
        });
        contexts.push_str(&serde_json::to_string(&entry).unwrap());
        contexts.push('\n');
    }
    fs::write(std::env::var("NEW_STATE_VALUE_CONTEXTS").unwrap(), contexts).unwrap();
}

/// The message the Rust refusal is expected to carry.
fn expected_refusal(name: &str) -> &'static str {
    match name {
        "total_balance_zero_extra" => "cannot unpack total_balance and total_validator_fees",
        // The fees are coins alone, whatever the amount of another currency.
        "total_validator_fees_zero_extra" | "total_validator_fees_leading_zero_byte" => {
            "cannot unpack total_validator_fees of the new state"
        }
        "global_balance_zero_extra" | "global_balance_leading_zero_byte" => {
            "cannot unpack global_balance in the new masterchain state"
        }
        // The whole-block schema pass reads the leaf exactly first.
        "prev_blocks_leaf_trailing_bit" => "failed to pass automated validity checks",
        other => panic!("unexpected case {other}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn new_state_value_verdicts_match_the_reference() {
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
fn schema_pass_refuses_a_trailing_bit_in_the_new_previous_blocks_leaf() {
    for (name, root) in blocks() {
        let pass = block_schema_pass(root);
        assert_eq!(pass.accepted, name != "prev_blocks_leaf_trailing_bit", "{name}");
    }
}

/// The previous blocks with another time beside the entry of this key, the latest one, and in all
/// forks above it.
fn with_another_time(node: &Cell, mut key: SliceData) -> Cell {
    let mut body = SliceData::load_cell_ref(node).unwrap();
    let label = LabelReader::read_label(&mut body, key.remaining_bits()).unwrap();
    key.move_by(label.remaining_bits()).unwrap();
    let start = node.bit_length() - body.remaining_bits();
    let mut node = node.clone();
    if key.remaining_bits() > 0 {
        let next = usize::from(key.get_next_bit().unwrap());
        let mut fork = BuilderData::from_cell(&node).unwrap();
        fork.replace_reference_cell(next, with_another_time(&node.reference(next).unwrap(), key));
        node = fork.into_cell().unwrap();
    }
    // A flag stands before the 64 bits of the time.
    rewrite(&node, |bits| bits[start + 64] = !bits[start + 64])
}

/// Blocks whose dictionary of previous blocks does not hold the latest time of its entries.
fn wrong_previous_block_sums() -> Vec<(&'static str, Value)> {
    let edit = |change: fn(&mut McStateExtra)| {
        with_new_state(&source_block(), |root| {
            let mut state = ShardStateUnsplit::construct_from_cell(root.clone()).unwrap();
            let mut extra: McStateExtra = state.read_custom().unwrap().unwrap();
            change(&mut extra);
            state.write_custom(Some(&extra)).unwrap();
            state.serialize().unwrap()
        })
    };
    let later = |extra: &mut McStateExtra| {
        let mut sum = extra.prev_blocks.root_extra().clone();
        sum.max_end_lt += 1;
        extra.prev_blocks.set_root_extra(sum);
    };
    // The time stands at the end of a fork.
    let fork = |extra: &mut McStateExtra| {
        let node = extra.prev_blocks.data().unwrap().clone();
        assert_eq!(node.references_count(), 2);
        *extra.prev_blocks.data_mut() = Some(rewrite(&node, |bits| {
            let last = bits.last_mut().unwrap();
            *last = !*last;
        }));
        let mut sum = extra.prev_blocks.root_extra().clone();
        sum.max_end_lt ^= 1;
        extra.prev_blocks.set_root_extra(sum);
    };
    // The time beside the new entry is not that of its block, and all forks agree with it.
    let entry = |extra: &mut McStateExtra| {
        let (latest, _) = extra.prev_blocks.get_max(false).unwrap().unwrap();
        let root = extra.prev_blocks.data().unwrap().clone();
        *extra.prev_blocks.data_mut() =
            Some(with_another_time(&root, latest.write_to_bitstring().unwrap()));
        let mut sum = extra.prev_blocks.root_extra().clone();
        sum.max_end_lt ^= 1;
        extra.prev_blocks.set_root_extra(sum);
    };
    [("prev_blocks:same", edit(|_| ())), ("prev_blocks:total", edit(later))]
        .into_iter()
        .chain([("prev_blocks:fork", edit(fork)), ("prev_blocks:entry", edit(entry))])
        .map(|(name, root)| {
            let boc = write_boc(&root).unwrap();
            let mut changed = source_context(SOURCE_ID);
            changed["block"] = json!(base64_encode(&boc));
            changed["block_id"]["root_hash"] =
                json!(root.repr_hash().to_hex_string().to_uppercase());
            changed["block_id"]["file_hash"] =
                json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
            (name, changed)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_previous_blocks_dictionary_with_a_wrong_sum_is_refused() {
    let mut contexts = String::new();
    let mut names = String::new();
    for (name, context) in wrong_previous_block_sums() {
        let accepted = name == "prev_blocks:same";
        contexts.push_str(&format!("{context}\n"));
        names.push_str(&format!("{name} {accepted}\n"));
        match run(super::tests::request(&context, &Map::new())).await.unwrap() {
            Outcome::Accepted(_) => assert!(accepted, "{name}"),
            Outcome::Failed(e) => {
                let e = e.to_string();
                let reason = match name {
                    "prev_blocks:total" => "extra of a dictionary is not that of its root",
                    "prev_blocks:fork" => "a fork does not hold exactly the sum of its children",
                    _ => "a value kept beside an entry is not that of the entry",
                };
                assert!(
                    !accepted && e.contains("previous block dictionary") && e.contains(reason),
                    "{name}: {e}"
                )
            }
        }
    }
    // For the reference validator, on request.
    if let Ok(out) = std::env::var("PREVIOUS_BLOCK_CONTEXTS") {
        fs::write(&out, contexts).unwrap();
        fs::write(format!("{out}.names"), names).unwrap();
    }
}
