// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The reference's automated validity checks: one generated-schema pass over
//! the whole candidate, with one budget of 10,000,000 reference visits,
//! before every handwritten check.
//!
//! The blocks below are a real native candidate with one part changed. The
//! ignored `write_block_schema_fixtures` writes them, for the native probe
//! `ci/conformance/descr_record_budget_reference.py`, and the same changes as
//! validate contexts, which the shared runner fills from the clean reference
//! validator as the `native-block-schema-mutants` family.
use super::{run, tests::family_contexts, Outcome};
use crate::{
    error::NodeError,
    validator::descr_augmentation::tests::record_budget::{fixtures, in_descr},
};
use rtos_block::{
    base64_decode, base64_encode,
    config_param_schema::{
        block_schema_pass, tlb_type_pass, SchemaPass, TlbProfile, TlbType,
        BLOCK_SCHEMA_VISIT_BUDGET,
    },
    read_single_root_boc, write_boc, Block, BuilderData, Cell, CellType, Deserializable,
    HashmapAugType, IBitstring, OutMsg, Serializable, SliceData, Transaction, UInt256,
};
use serde_json::{json, Map, Value};
use std::{fs, path::PathBuf};

const FIXTURES: &str = "tests/data/conformance/validate/fixtures";
/// The accepted native candidate every change starts from.
const SOURCE_FAMILY: &str = "native-v17-nonempty-candidates";
const SOURCE_ID: &str = "base-88";
const MUTANTS: &str = "native-block-schema-mutants";
/// The native probe's unlimited budget.
const UNLIMITED: u32 = 1 << 30;

pub(super) fn source_context() -> Value {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let blobs = match fs::read_to_string(dir.join(format!("{SOURCE_FAMILY}.blobs.json"))) {
        Ok(text) => match serde_json::from_str(&text).unwrap() {
            Value::Object(map) => map,
            other => panic!("blobs must be an object, got {other}"),
        },
        Err(_) => Map::new(),
    };
    let text = fs::read_to_string(dir.join(format!("{SOURCE_FAMILY}.jsonl"))).unwrap();
    let row: Value = text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["metadata"]["fixture_id"] == SOURCE_ID)
        .unwrap();
    assert_eq!(row["effects"]["outcome"], "accepted");
    resolve(&row["context"], &blobs)
}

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

pub(super) fn source_block() -> Cell {
    let context = source_context();
    read_single_root_boc(base64_decode(context["block"].as_str().unwrap()).unwrap()).unwrap()
}

/// `root` with the first cell of hash `target` (depth first, ordinary cells
/// only) replaced by `with`; every cell on the path is rebuilt.
pub(super) fn replace(root: &Cell, target: &UInt256, with: &Cell) -> Cell {
    fn walk(cell: &Cell, target: &UInt256, with: &Cell) -> Option<Cell> {
        if cell.repr_hash() == target {
            return Some(with.clone());
        }
        if cell.cell_type() != CellType::Ordinary {
            return None;
        }
        for index in 0..cell.references_count() {
            if let Some(child) = walk(&cell.reference(index).unwrap(), target, with) {
                let mut builder = BuilderData::from_cell(cell).unwrap();
                builder.replace_reference_cell(index, child);
                return Some(builder.into_cell().unwrap());
            }
        }
        None
    }
    walk(root, target, with).expect("target cell is in the block")
}

/// `cell` with its data bits rewritten by `edit`, references kept.
pub(super) fn rewrite(cell: &Cell, edit: impl FnOnce(&mut Vec<bool>)) -> Cell {
    let mut slice = SliceData::load_cell_ref(cell).unwrap();
    let mut bits = (0..slice.remaining_bits()).map(|_| slice.get_next_bit().unwrap()).collect();
    edit(&mut bits);
    let mut builder = BuilderData::new();
    for bit in bits {
        builder.append_bit_bool(bit).unwrap();
    }
    for index in 0..cell.references_count() {
        builder.checked_append_reference(cell.reference(index).unwrap()).unwrap();
    }
    builder.into_cell().unwrap()
}

fn set_bits(bits: &mut [bool], offset: usize, width: usize, value: usize) {
    for i in 0..width {
        bits[offset + i] = (value >> (width - 1 - i)) & 1 == 1;
    }
}

fn with_child(root: &Cell, index: usize, child: Cell) -> Cell {
    let mut builder = BuilderData::from_cell(root).unwrap();
    builder.replace_reference_cell(index, child);
    builder.into_cell().unwrap()
}

/// The block with its InMsgDescr (`index` 0) or OutMsgDescr (`index` 1)
/// cell replaced.
fn with_descr(root: &Cell, index: usize, descr: Cell) -> Cell {
    let extra = root.reference(3).unwrap();
    with_child(root, 3, with_child(&extra, index, descr))
}

/// The first transaction of the block with an internal inbound message.
fn first_transaction(root: &Cell) -> Transaction {
    let block = Block::construct_from_cell(root.clone()).unwrap();
    let mut found = None;
    block
        .read_extra()
        .unwrap()
        .read_account_blocks()
        .unwrap()
        .iterate_objects(|account_block| {
            account_block.transaction_iterate(|tx| {
                let internal = tx
                    .in_msg_cell()
                    .is_some_and(|msg| !SliceData::load_cell(msg).unwrap().get_bit(0).unwrap());
                if internal {
                    found = Some(tx);
                }
                Ok(found.is_none())
            })?;
            Ok(found.is_none())
        })
        .unwrap();
    found.unwrap()
}

/// The first outbound record's envelope.
fn first_envelope(root: &Cell) -> Cell {
    let block = Block::construct_from_cell(root.clone()).unwrap();
    let mut found = None;
    block
        .read_extra()
        .unwrap()
        .read_out_msg_descr()
        .unwrap()
        .iterate_objects(|msg: OutMsg| {
            found = msg.msg_envelope_cell();
            Ok(found.is_none())
        })
        .unwrap();
    found.unwrap()
}

fn unlimited(root: &Cell) -> SchemaPass {
    tlb_type_pass(TlbType::Block, TlbProfile::Generated, root.clone(), UNLIMITED)
}

/// The block whose InMsgDescr is the record-budget descriptor sized so the
/// whole block costs exactly `target` schema visits.
fn at_total(root: &Cell, target: u32) -> Cell {
    let base = unlimited(&with_descr(root, 0, in_descr(1, false)));
    assert!(base.accepted);
    let rest = usize::try_from(target - (base.visits - 1)).unwrap();
    let block = if rest % 2 == 1 {
        with_descr(root, 0, in_descr(rest, false))
    } else {
        with_descr(root, 0, in_descr(rest - 1, true))
    };
    assert_eq!(unlimited(&block), SchemaPass { accepted: true, visits: target });
    block
}

/// Every changed block by name.
fn blocks() -> Vec<(&'static str, Cell)> {
    let root = source_block();
    let descr = fixtures();
    let descr = |name: &str| descr.iter().find(|(n, _)| *n == name).unwrap().1.clone();
    let tx = first_transaction(&root);
    let tx_cell = tx.serialize().unwrap();
    let info = root.reference(0).unwrap();
    let value_flow = root.reference(1).unwrap();
    let extra = root.reference(3).unwrap();
    let envelope = first_envelope(&root);
    let in_msg = tx.in_msg_cell().unwrap();
    // The same transaction with its last reference, the description, removed.
    let no_description = {
        let mut slice = SliceData::load_cell_ref(&tx_cell).unwrap();
        let mut b = BuilderData::new();
        while let Ok(bit) = slice.get_next_bit() {
            b.append_bit_bool(bit).unwrap();
        }
        for index in 0..tx_cell.references_count() - 1 {
            b.checked_append_reference(tx_cell.reference(index).unwrap()).unwrap();
        }
        b.into_cell().unwrap()
    };
    vec![
        ("source", root.clone()),
        ("in_descr_small", with_descr(&root, 0, descr("in_small"))),
        // Descriptors the handwritten pass accepts at exactly its budget.
        ("in_descr_record_budget", with_descr(&root, 0, descr("in_under"))),
        ("out_descr_record_budget", with_descr(&root, 1, descr("out_under"))),
        ("schema_budget_at_limit", at_total(&root, BLOCK_SCHEMA_VISIT_BUDGET)),
        ("schema_budget_one_over", at_total(&root, BLOCK_SCHEMA_VISIT_BUDGET + 1)),
        // flags:(## 8) { flags <= 1 }
        (
            "info_flags_two",
            replace(&root, &info.repr_hash(), &rewrite(&info, |b| set_bits(b, 72, 8, 2))),
        ),
        // shard_pfx_bits:(#<= 60)
        (
            "info_shard_prefix_61",
            replace(&root, &info.repr_hash(), &rewrite(&info, |b| set_bits(b, 146, 6, 61))),
        ),
        // { vert_seqno_incr <= vert_seq_no }
        (
            "info_vert_seqno_incr_over_vert_seqno",
            replace(&root, &info.repr_hash(), &rewrite(&info, |b| b[71] = true)),
        ),
        (
            "value_flow_tag",
            replace(&root, &value_flow.repr_hash(), &rewrite(&value_flow, |b| b[31] = !b[31])),
        ),
        (
            "extra_trailing_bit",
            replace(&root, &extra.repr_hash(), &rewrite(&extra, |b| b.push(true))),
        ),
        (
            "tx_description_trailing_bit",
            replace(
                &root,
                &tx.description_cell().repr_hash(),
                &rewrite(&tx.description_cell(), |b| b.push(false)),
            ),
        ),
        ("tx_description_missing", replace(&root, &tx_cell.repr_hash(), &no_description)),
        (
            "tx_hash_update_tag",
            replace(
                &root,
                &tx.state_update_cell().repr_hash(),
                &rewrite(&tx.state_update_cell(), |b| set_bits(b, 0, 8, 0x73)),
            ),
        ),
        // anycast_info$_ depth:(#<= 30) { depth >= 1 }: a zero depth anycast
        // in the inbound message source.
        (
            "in_msg_anycast_depth_zero",
            replace(
                &root,
                &in_msg.repr_hash(),
                &rewrite(&in_msg, |b| {
                    // int_msg_info$0 and three flags, then addr_std$10 anycast:nothing.
                    assert!(!b[0] && b[4] && !b[5] && !b[6]);
                    b.splice(6..7, [true, false, false, false, false, false]);
                }),
            ),
        ),
        // interm_addr_regular$0 use_dest_bits:(#<= 96)
        (
            "envelope_use_dest_bits_97",
            replace(
                &root,
                &envelope.repr_hash(),
                &rewrite(&envelope, |b| {
                    assert!(!b[4], "regular intermediate address");
                    set_bits(b, 5, 7, 97);
                }),
            ),
        ),
    ]
}

/// The native probe on `write_block_schema_fixtures` at TOS 36126bf18: the
/// block's SHA-256, then the verdict and visits within the validator's budget
/// and without one. Visits after a constraint failure depend on the visit
/// order and are not compared.
const NATIVE: [(&str, &str, bool, u32, bool, u32); 16] = [
    (
        "source",
        "94370c9f7df77397af1a1cd4f5dfc50390e170eeae9978ebc61b22ddf2aacef6",
        true,
        88,
        true,
        88,
    ),
    (
        "in_descr_small",
        "7120ed775fbd4fd7a8d2d2a236553ebf36a9872702903cc098f474dd38b517f2",
        true,
        187,
        true,
        187,
    ),
    (
        "in_descr_record_budget",
        "96fde60da83c598eed3a3feb5d9e52f251e81c486fdb77579ee48f7a1218854c",
        false,
        10_000_000,
        true,
        10_000_074,
    ),
    (
        "out_descr_record_budget",
        "94e31e7f3e9f24313e3d1faaef17faf541d2bbc8f24e16205e45f5635989d437",
        false,
        10_000_000,
        true,
        10_000_075,
    ),
    (
        "schema_budget_at_limit",
        "eaf8497c99ded5a62e35583ee2a4c913444a223b1ef48583cd8566dfe9aae9fd",
        true,
        10_000_000,
        true,
        10_000_000,
    ),
    (
        "schema_budget_one_over",
        "95c3f2c2e79035060b0895d4a66ae08314434938db3bf611054d202cf49a3257",
        false,
        10_000_000,
        true,
        10_000_001,
    ),
    (
        "info_flags_two",
        "ecf4be8eb57f6588d3171c5c9ed344a1acb5a4543a06e20d4323474e57dc0b84",
        false,
        2,
        false,
        2,
    ),
    (
        "info_shard_prefix_61",
        "a3bb66b7397dd84735371d6040f1395e1bc08ae6944f0c05815995243e820e82",
        false,
        2,
        false,
        2,
    ),
    (
        "info_vert_seqno_incr_over_vert_seqno",
        "12794d05be087edd26ecac2b61415e5ddf0bc3a51e6d098882072d6085e028a1",
        false,
        2,
        false,
        2,
    ),
    (
        "value_flow_tag",
        "3e58bc7199cc5dfed31fde9e2dfe9fa919ae93a724407d1b94cd555d5765803a",
        false,
        5,
        false,
        5,
    ),
    (
        "extra_trailing_bit",
        "9dded5afc48ffaec44651f57fbaf56e70f88580a3339fd4c3a88560359dd4cd6",
        false,
        88,
        false,
        88,
    ),
    (
        "tx_description_trailing_bit",
        "8cb3e5dc512001cd603d92311f0d5822f669c5ef6ab1e40688f1f420c316d0a9",
        false,
        32,
        false,
        32,
    ),
    (
        "tx_description_missing",
        "2828ba5e57b77c77d3d831974c91a79ad5168cc860d5bf9a2671c01aeee8b664",
        false,
        29,
        false,
        29,
    ),
    (
        "tx_hash_update_tag",
        "430615e4899a4625ccef968d65b31f291b4c052765429732aa6f47aa13210928",
        false,
        29,
        false,
        29,
    ),
    (
        "in_msg_anycast_depth_zero",
        "a7e80db7ca5cb2e44b0b834027fd02b9e1d64bc500846b3ddd5fb4d65371eb70",
        false,
        25,
        false,
        25,
    ),
    (
        "envelope_use_dest_bits_97",
        "c6d16e5f7d2ca1f40a3507c69cf83a1128e4ed5de9c25261a04f501632198b3d",
        false,
        24,
        false,
        24,
    ),
];

fn verdict_matches(name: &str, root: &Cell, native: (bool, u32, bool, u32)) {
    let (accepted, budgeted, unlimited_accepted, visits) = native;
    let pass = block_schema_pass(root.clone());
    let free = unlimited(root);
    assert_eq!(pass.accepted, accepted, "{name}");
    assert_eq!(free.accepted, unlimited_accepted, "{name}");
    if accepted || budgeted == BLOCK_SCHEMA_VISIT_BUDGET {
        assert_eq!(pass.visits, budgeted, "{name}");
    }
    if unlimited_accepted {
        assert_eq!(free.visits, visits, "{name}");
    }
}

#[test]
fn whole_block_schema_pass_matches_the_reference() {
    let blocks = blocks();
    assert_eq!(blocks.len(), NATIVE.len());
    for ((name, root), (native_name, sha256, accepted, budgeted, free, visits)) in
        blocks.into_iter().zip(NATIVE)
    {
        assert_eq!(name, native_name);
        let boc = write_boc(&root).unwrap();
        assert_eq!(UInt256::calc_file_hash(&boc).as_hex_string(), sha256, "{name}");
        verdict_matches(name, &root, (accepted, budgeted, free, visits));
    }
}

/// Writes the blocks for the native probe into `BLOCK_SCHEMA_FIXTURES` and
/// the validate contexts for the shared runner into `BLOCK_SCHEMA_CONTEXTS`.
#[test]
#[ignore]
fn write_block_schema_fixtures() {
    let dir = PathBuf::from(std::env::var("BLOCK_SCHEMA_FIXTURES").unwrap());
    fs::create_dir_all(&dir).unwrap();
    let context = source_context();
    let mut contexts = String::new();
    for (name, root) in blocks() {
        let boc = write_boc(&root).unwrap();
        fs::write(dir.join(format!("block_{name}.boc")), &boc).unwrap();
        let pass = block_schema_pass(root.clone());
        let free = unlimited(&root);
        println!("{name} {pass:?} {free:?}");
        if name == "source" {
            continue;
        }
        let mut changed = context.clone();
        changed["block"] = json!(base64_encode(&boc));
        changed["block_id"]["root_hash"] = json!(root.repr_hash().to_hex_string().to_uppercase());
        changed["block_id"]["file_hash"] =
            json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
        let entry = json!({
            "fixture_id": format!("{SOURCE_ID}:{name}"),
            "context": changed,
            "note": format!("{name}; derived from accepted {SOURCE_FAMILY}/{SOURCE_ID}"),
        });
        contexts.push_str(&serde_json::to_string(&entry).unwrap());
        contexts.push('\n');
    }
    fs::write(std::env::var("BLOCK_SCHEMA_CONTEXTS").unwrap(), contexts).unwrap();
}

async fn rejection(request: super::Request) -> String {
    match run(request).await.unwrap() {
        Outcome::Accepted(_) => panic!("candidate accepted"),
        Outcome::Failed(e) => {
            assert!(
                matches!(e.downcast_ref::<NodeError>(), Some(NodeError::ValidatorReject(_))),
                "not a validator rejection: {e:?}"
            );
            e.to_string()
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn schema_pass_refusals_come_before_handwritten_checks() {
    let rows = family_contexts(MUTANTS);
    assert_eq!(rows.len(), NATIVE.len() - 1);
    for (id, effects, request) in rows {
        let message = rejection(request).await;
        let name = id.rsplit(':').next().unwrap();
        let expected = match name {
            // Within the budget the record checks decide.
            "in_descr_small" | "schema_budget_at_limit" => "invalid InMsg",
            // The header's generated decoders run before the schema pass.
            "info_flags_two" | "info_shard_prefix_61" | "info_vert_seqno_incr_over_vert_seqno" => {
                "cannot unpack block header"
            }
            _ => "failed to pass automated validity checks",
        };
        assert!(message.contains(expected), "{id}: {message}");
        assert_eq!(effects["outcome"], "rejected", "{id}");
        let reason = if expected == "invalid InMsg" { "message_invalid" } else { "unclassified" };
        assert_eq!(effects["reason"], reason, "{id}");
    }
}
