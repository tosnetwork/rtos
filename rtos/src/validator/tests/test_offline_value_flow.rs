// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The encoding of a candidate's ValueFlow. The reference unpacks each of its
//! ten values with `CurrencyCollection::validate_unpack`: minimal coins, and
//! extra currencies that are each a positive amount in minimal encoding,
//! within 1024 cell visits. The cells of the flow hold nothing else.
//!
//! Each case is an accepted native candidate with only its ValueFlow cell
//! rebuilt. The ignored `write_value_flow_contexts` writes the cases as
//! validate contexts for the shared runner; `reference_refusal` holds the
//! verdicts and reasons of the clean reference validator.
use super::{
    new_state_value_tests::{source_context, var32},
    run,
    tests::{family_contexts, request},
    Outcome,
};
use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, write_boc, Block, BuilderData, Cell,
    CurrencyCollection, Deserializable, HashmapType, IBitstring, Serializable, SliceData, UInt256,
    ValueFlow,
};
use serde_json::{json, Map, Value};

const FLOW_TAG: u32 = 0xb8e48dfb;
const FLOW_TAG_V2: u32 = 0x3ebf98b7;

const FROM_PREV: usize = 0;
const TO_NEXT: usize = 1;
const IMPORTED: usize = 2;
const EXPORTED: usize = 3;
const FEES_COLLECTED: usize = 4;
const BURNED: usize = 5;
const FEES_IMPORTED: usize = 6;
const RECOVERED: usize = 7;
const CREATED: usize = 8;
const MINTED: usize = 9;

/// The serialized values of a ValueFlow in schema order, and data appended to
/// its root cell and its two child cells.
struct RawFlow {
    tag: u32,
    values: Vec<BuilderData>,
    tails: [BuilderData; 3],
}

fn value(coins: BuilderData, value: &CurrencyCollection, extra: &[(u32, Vec<u8>)]) -> BuilderData {
    value_with_leaves(coins, value, extra.iter().map(|(id, raw)| (*id, var32(raw))))
}

/// `value` with raw coins and the given extra-currency leaves set.
fn value_with_leaves(
    coins: BuilderData,
    value: &CurrencyCollection,
    leaves: impl IntoIterator<Item = (u32, BuilderData)>,
) -> BuilderData {
    let mut dict = value.other.clone().inner();
    for (id, leaf) in leaves {
        dict.set_builder(SliceData::load_builder(id.write_to_new_cell().unwrap()).unwrap(), &leaf)
            .unwrap();
    }
    let mut b = coins;
    dict.write_hashmap_data(&mut b).unwrap();
    b
}

fn coins(value: &CurrencyCollection) -> BuilderData {
    value.coins.write_to_new_cell().unwrap()
}

fn bit() -> BuilderData {
    let mut b = BuilderData::new();
    b.append_bit_one().unwrap();
    b
}

fn reference() -> BuilderData {
    let mut b = BuilderData::new();
    b.checked_append_reference(Cell::default()).unwrap();
    b
}

fn fields(flow: &ValueFlow) -> [&CurrencyCollection; 10] {
    [
        &flow.from_prev_blk,
        &flow.to_next_blk,
        &flow.imported,
        &flow.exported,
        &flow.fees_collected,
        &flow.burned,
        &flow.fees_imported,
        &flow.recovered,
        &flow.created,
        &flow.minted,
    ]
}

impl RawFlow {
    fn new(flow: &ValueFlow) -> Self {
        Self {
            tag: if flow.burned.is_zero().unwrap() { FLOW_TAG } else { FLOW_TAG_V2 },
            values: fields(flow).iter().map(|v| v.write_to_new_cell().unwrap()).collect(),
            tails: Default::default(),
        }
    }

    fn cell(&self) -> Cell {
        let quad = |from: usize, tail: &BuilderData| {
            let mut b = BuilderData::new();
            for value in &self.values[from..from + 4] {
                b.append_builder(value).unwrap();
            }
            b.append_builder(tail).unwrap();
            b.into_cell().unwrap()
        };
        let mut b = BuilderData::new();
        b.append_u32(self.tag).unwrap();
        b.checked_append_reference(quad(FROM_PREV, &self.tails[1])).unwrap();
        b.append_builder(&self.values[FEES_COLLECTED]).unwrap();
        if self.tag == FLOW_TAG_V2 {
            b.append_builder(&self.values[BURNED]).unwrap();
        }
        b.checked_append_reference(quad(FEES_IMPORTED, &self.tails[2])).unwrap();
        b.append_builder(&self.tails[0]).unwrap();
        b.into_cell().unwrap()
    }
}

/// The ValueFlow cells of every case for a block's own flow.
fn flows(flow: &ValueFlow) -> Vec<(String, Cell)> {
    let mut cases = vec![];
    let mut case = |name: &str, tag: u32, changes: &[(usize, &[(u32, Vec<u8>)])]| {
        let mut raw = RawFlow::new(flow);
        raw.tag = tag;
        for (field, extra) in changes {
            let old = fields(flow)[*field];
            raw.values[*field] = value(coins(old), old, extra);
        }
        cases.push((name.to_string(), raw.cell()));
    };
    let own = RawFlow::new(flow).tag;
    let zero: &[(u32, Vec<u8>)] = &[(5, vec![])];
    let zero_byte: &[(u32, Vec<u8>)] = &[(5, vec![0])];
    case("unchanged", own, &[]);
    case("v2_tag", FLOW_TAG_V2, &[]);
    case(
        "zero_in_fees_imported_recovered_fees_collected",
        own,
        &[(FEES_IMPORTED, zero), (RECOVERED, zero), (FEES_COLLECTED, zero)],
    );
    case(
        "zero_byte_in_fees_imported",
        own,
        &[(FEES_IMPORTED, zero_byte), (RECOVERED, zero), (FEES_COLLECTED, zero)],
    );
    case("zero_in_minted_burned", FLOW_TAG_V2, &[(MINTED, zero), (BURNED, zero)]);
    case("zero_byte_in_minted_burned", FLOW_TAG_V2, &[(MINTED, zero_byte), (BURNED, zero_byte)]);
    for (name, field) in [
        ("from_prev_blk", FROM_PREV),
        ("imported", IMPORTED),
        ("fees_imported", FEES_IMPORTED),
        ("recovered", RECOVERED),
        ("created", CREATED),
    ] {
        case(&format!("zero_in_{name}_burned"), FLOW_TAG_V2, &[(field, zero), (BURNED, zero)]);
    }
    for (name, field) in
        [("to_next_blk", TO_NEXT), ("exported", EXPORTED), ("fees_collected", FEES_COLLECTED)]
    {
        case(&format!("zero_in_{name}_minted"), own, &[(field, zero), (MINTED, zero)]);
    }
    // 512 currencies take 1023 dictionary cells, 513 take 1025.
    let many = |count: u32| (1..=count).map(|id| (id, vec![1])).collect::<Vec<_>>();
    let (at_limit, over_limit) = (many(512), many(513));
    case("currencies_512", FLOW_TAG_V2, &[(MINTED, &at_limit), (BURNED, &at_limit)]);
    case("currencies_513", FLOW_TAG_V2, &[(MINTED, &over_limit), (BURNED, &over_limit)]);

    let mut raw = RawFlow::new(flow);
    raw.values[RECOVERED] = value(var16(&[0]), &flow.recovered, &[]);
    cases.push(("coins_leading_zero_byte".to_string(), raw.cell()));

    let mut leaf = var32(&[1]);
    leaf.append_bit_one().unwrap();
    let mut raw = RawFlow::new(flow);
    raw.values[MINTED] = value_with_leaves(coins(&flow.minted), &flow.minted, [(5, leaf)]);
    cases.push(("currency_leaf_trailing_bit".to_string(), raw.cell()));

    for (index, name) in ["root", "first_child", "second_child"].into_iter().enumerate() {
        for (kind, tail) in [("bit", bit()), ("reference", reference())] {
            let mut raw = RawFlow::new(flow);
            raw.tails[index] = tail;
            cases.push((format!("trailing_{kind}_in_{name}"), raw.cell()));
        }
    }
    cases
}

/// `VarUInteger 16` from raw bytes, minimal or not.
fn var16(bytes: &[u8]) -> BuilderData {
    let mut b = BuilderData::new();
    b.append_bits(bytes.len(), 4).unwrap();
    for byte in bytes {
        b.append_u8(*byte).unwrap();
    }
    b
}

/// Every case of an accepted candidate as a validate context.
fn contexts(source: &str) -> Vec<(String, Value)> {
    let context = source_context(source);
    let original = base64_decode(context["block"].as_str().unwrap()).unwrap();
    let block = read_single_root_boc(original).unwrap();
    let flow = Block::construct_from_cell(block.clone()).unwrap().read_value_flow().unwrap();
    flows(&flow)
        .into_iter()
        .map(|(name, cell)| {
            if name == "unchanged" {
                assert_eq!(cell, block.reference(1).unwrap(), "the encoder keeps {source}");
            }
            let mut builder = BuilderData::from_cell(&block).unwrap();
            builder.replace_reference_cell(1, cell);
            let root = builder.into_cell().unwrap();
            let boc = write_boc(&root).unwrap();
            let mut changed = context.clone();
            changed["block"] = json!(base64_encode(&boc));
            changed["block_id"]["root_hash"] =
                json!(root.repr_hash().to_hex_string().to_uppercase());
            changed["block_id"]["file_hash"] =
                json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
            (name, changed)
        })
        .collect()
}

/// Writes every case into `VALUE_FLOW_CONTEXTS`.
#[test]
#[ignore]
fn write_value_flow_contexts() {
    let mut lines = String::new();
    for source in SOURCES {
        for (name, context) in contexts(source) {
            let entry = json!({
                "fixture_id": format!("{source}:{name}"),
                "context": context,
                "note": format!("{name}; ValueFlow of accepted {source} re-encoded"),
            });
            lines.push_str(&serde_json::to_string(&entry).unwrap());
            lines.push('\n');
        }
    }
    std::fs::write(std::env::var("VALUE_FLOW_CONTEXTS").unwrap(), lines).unwrap();
}

/// A workchain and a masterchain candidate.
const SOURCES: [&str; 2] = ["base-39", "mc-62"];

/// Prints the verdict and reason of every case.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn print_value_flow_verdicts() {
    for source in SOURCES {
        for (name, context) in contexts(source) {
            match run(request(&context, &Map::new())).await.unwrap() {
                Outcome::Accepted(_) => println!("VERDICT {source}:{name} ACCEPTED"),
                Outcome::Failed(e) => println!("VERDICT {source}:{name} refused: {e}"),
            }
        }
    }
}

/// Why the reference refuses a case; `None` when it accepts it.
fn reference_refusal(source: &str, name: &str) -> Option<&'static str> {
    match name {
        // A version 2 flow may declare zero burned fees.
        "unchanged" | "v2_tag" => None,
        // The whole-block schema pass reads every cell and leaf exactly.
        "currency_leaf_trailing_bit" => Some("failed to pass automated validity checks"),
        name if name.starts_with("trailing_") => Some("failed to pass automated validity checks"),
        // Within the visit budget: read, then refused for its amounts.
        "currencies_512" if source.starts_with("mc-") => Some("there is no mint InMsg"),
        "currencies_512" => Some("non-zero minted value in a non-masterchain block"),
        _ => Some("cannot unpack ValueFlow of the new block"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn value_flow_verdicts_match_the_reference() {
    let mut differences = vec![];
    for source in SOURCES {
        for (name, context) in contexts(source) {
            let outcome = run(request(&context, &Map::new())).await.unwrap();
            match (reference_refusal(source, &name), outcome) {
                (None, Outcome::Accepted(_)) => {}
                (None, Outcome::Failed(e)) => {
                    differences.push(format!("{source}:{name}: refused: {e}"))
                }
                (Some(_), Outcome::Accepted(_)) => {
                    differences.push(format!("{source}:{name}: accepted"))
                }
                (Some(reason), Outcome::Failed(e)) if e.to_string().contains(reason) => {}
                (Some(_), Outcome::Failed(e)) => {
                    differences.push(format!("{source}:{name}: other reason: {e}"))
                }
            }
        }
    }
    assert!(differences.is_empty(), "differences from the reference:\n{}", differences.join("\n"));
}

/// Real candidates whose flows carry positive extra currencies.
#[tokio::test(flavor = "multi_thread")]
async fn flows_with_extra_currencies_stay_accepted() {
    let mut carried = 0;
    for (id, effects, request) in family_contexts("native-minted-currency-workchain") {
        if effects["outcome"] != "accepted" {
            continue;
        }
        let block = Block::construct_from_bytes(&request.candidate.data).unwrap();
        let flow = block.read_value_flow().unwrap();
        carried += usize::from(fields(&flow).iter().any(|value| !value.other.is_empty()));
        match run(request).await.unwrap() {
            Outcome::Accepted(_) => {}
            Outcome::Failed(e) => panic!("{id}: refused: {e}"),
        }
    }
    assert!(carried > 0, "no flow with an extra currency");
}
