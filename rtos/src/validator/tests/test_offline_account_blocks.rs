// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The reference's handwritten ShardAccountBlocks pass: every AccountBlock
//! leaf carries the total fees of its transactions dictionary, every
//! transaction leaf the transaction's total fees, and every fork, at both
//! levels, the sum of its children, within a budget of 10,000,000 visits.
//!
//! The blocks below are real native candidates with their account blocks
//! changed. The ignored `write_account_blocks_fixtures` writes them, and two
//! ShardAccountBlocks dictionaries at the budget boundary, for the native
//! probe `ci/conformance/descr_record_budget_reference.py`, and the changed
//! blocks as validate contexts, which the shared runner fills from the clean
//! reference validator as the `native-account-blocks-aug-mutants` family.
use super::{run, tests::family_contexts, Outcome};
use crate::{
    error::NodeError,
    validator::descr_augmentation::{
        account_blocks_pass, check_account_blocks, tests::record_budget, DescrCheck,
    },
};
use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, write_boc, BuilderData, Cell, Coins,
    CurrencyCollection, Deserializable, ExtraCurrencyCollection, IBitstring, LabelReader,
    Serializable, SliceData, UInt256, VarUInteger32,
};
use serde_json::{json, Map, Value};
use std::{fs, path::PathBuf};

const FIXTURES: &str = "tests/data/conformance/validate/fixtures";
const MUTANTS: &str = "native-account-blocks-aug-mutants";
/// The reference's budget of the pass.
const BUDGET: usize = 10_000_000;
/// The native probe's unlimited budget.
const UNLIMITED: usize = 1 << 30;
/// Bits of an AccountBlock before its transactions: tag and address.
const ACCOUNT_BLOCK_HEAD_BITS: usize = 4 + 256;

pub(super) fn family_rows(family: &str) -> (Vec<Value>, Map<String, Value>) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let rows = fs::read_to_string(dir.join(format!("{family}.jsonl")))
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let blobs = match fs::read_to_string(dir.join(format!("{family}.blobs.json"))) {
        Ok(text) => match serde_json::from_str(&text).unwrap() {
            Value::Object(map) => map,
            other => panic!("blobs must be an object, got {other}"),
        },
        Err(_) => Map::new(),
    };
    (rows, blobs)
}

pub(super) fn resolve(value: &Value, blobs: &Map<String, Value>) -> Value {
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

/// The context of an accepted native candidate.
pub(super) fn source_context(family: &str, fixture: &str) -> Value {
    let (rows, blobs) = family_rows(family);
    let row = rows.into_iter().find(|row| row["metadata"]["fixture_id"] == fixture).unwrap();
    assert_eq!(row["effects"]["outcome"], "accepted", "{family}/{fixture}");
    resolve(&row["context"], &blobs)
}

pub(super) fn block_of(context: &Value) -> Cell {
    read_single_root_boc(base64_decode(context["block"].as_str().unwrap()).unwrap()).unwrap()
}

pub(super) fn with_child(cell: &Cell, index: usize, child: Cell) -> Cell {
    let mut builder = BuilderData::from_cell(cell).unwrap();
    builder.replace_reference_cell(index, child);
    builder.into_cell().unwrap()
}

/// The block's ShardAccountBlocks cell: the third reference of BlockExtra.
fn account_blocks(root: &Cell) -> Cell {
    root.reference(3).unwrap().reference(2).unwrap()
}

fn with_account_blocks(root: &Cell, blocks: Cell) -> Cell {
    let extra = root.reference(3).unwrap();
    with_child(root, 3, with_child(&extra, 2, blocks))
}

/// One dictionary node: its label bits, its children if it is a fork, its
/// extra and, for a leaf, its value.
#[derive(Clone)]
struct Node {
    label: SliceData,
    label_len: usize,
    children: Option<(Cell, Cell)>,
    extra: CurrencyCollection,
    value: SliceData,
}

/// Reads the node at the front of `slice` with `bits` key bits. A leaf value
/// of `value_refs` references and no bits is taken alone (an inline root);
/// otherwise the value is the rest of the slice.
fn read_node(slice: &mut SliceData, bits: usize, value_refs: Option<usize>) -> Node {
    let start = slice.clone();
    let label_len = LabelReader::read_label(slice, bits).unwrap().remaining_bits();
    let mut label = start.clone();
    label.shrink_data(..start.remaining_bits() - slice.remaining_bits());
    label.clear_all_references();
    if label_len == bits {
        let extra = CurrencyCollection::construct_from(slice).unwrap();
        let value = match value_refs {
            Some(refs) => {
                let mut value = BuilderData::new();
                for _ in 0..refs {
                    value
                        .checked_append_reference(slice.checked_drain_reference().unwrap())
                        .unwrap();
                }
                SliceData::load_builder(value).unwrap()
            }
            None => std::mem::take(slice),
        };
        return Node { label, label_len, children: None, extra, value };
    }
    let left = slice.checked_drain_reference().unwrap();
    let right = slice.checked_drain_reference().unwrap();
    let extra = CurrencyCollection::construct_from(slice).unwrap();
    Node { label, label_len, children: Some((left, right)), extra, value: SliceData::default() }
}

fn write_node(node: &Node) -> BuilderData {
    let mut builder = node.label.as_builder().unwrap();
    match &node.children {
        Some((left, right)) => {
            builder.checked_append_reference(left.clone()).unwrap();
            builder.checked_append_reference(right.clone()).unwrap();
            node.extra.write_to(&mut builder).unwrap();
        }
        None => {
            node.extra.write_to(&mut builder).unwrap();
            builder.checked_append_references_and_data(&node.value).unwrap();
        }
    }
    builder
}

fn node_of(cell: &Cell, bits: usize) -> Node {
    read_node(&mut SliceData::load_cell_ref(cell).unwrap(), bits, None)
}

/// The inner transactions root of an AccountBlock leaf value, and what
/// follows it.
fn transactions(value: &SliceData) -> (Node, SliceData) {
    let mut slice = value.clone();
    slice.move_by(ACCOUNT_BLOCK_HEAD_BITS).unwrap();
    let root = read_node(&mut slice, 64, Some(1));
    (root, slice)
}

fn with_transactions(value: &SliceData, root: &Node) -> SliceData {
    let (_, rest) = transactions(value);
    let mut head = value.clone();
    head.shrink_data(..ACCOUNT_BLOCK_HEAD_BITS);
    head.clear_all_references();
    let mut builder = head.as_builder().unwrap();
    builder.append_builder(&write_node(root)).unwrap();
    builder.checked_append_references_and_data(&rest).unwrap();
    SliceData::load_builder(builder).unwrap()
}

/// The first leaf (left first) of the node `cell` that `pick` selects, changed
/// by `edit`; `fork` changes the extra of every fork on its path.
fn edit_first(
    cell: &Cell,
    bits: usize,
    pick: &dyn Fn(&Node) -> bool,
    edit: &dyn Fn(Node) -> Node,
    fork: &dyn Fn(&mut CurrencyCollection),
) -> Option<Cell> {
    let mut node = node_of(cell, bits);
    let Some((left, right)) = node.children.clone() else {
        return pick(&node).then(|| write_node(&edit(node)).into_cell().unwrap());
    };
    let rest = bits - node.label_len - 1;
    let children = if let Some(left) = edit_first(&left, rest, pick, edit, fork) {
        (left, right)
    } else {
        (left, edit_first(&right, rest, pick, edit, fork)?)
    };
    node.children = Some(children);
    fork(&mut node.extra);
    Some(write_node(&node).into_cell().unwrap())
}

/// The ShardAccountBlocks `blocks` with its root node replaced by `root`
/// and its total changed by `total`.
fn with_root(blocks: &Cell, root: Cell, total: &dyn Fn(&mut CurrencyCollection)) -> Cell {
    let mut slice = SliceData::load_cell_ref(blocks).unwrap();
    assert!(slice.get_next_bit().unwrap());
    slice.checked_drain_reference().unwrap();
    let mut extra = CurrencyCollection::construct_from(&mut slice).unwrap();
    total(&mut extra);
    let mut builder = BuilderData::new();
    builder.append_bit_one().unwrap();
    builder.checked_append_reference(root).unwrap();
    extra.write_to(&mut builder).unwrap();
    builder.into_cell().unwrap()
}

fn add_one(value: &mut CurrencyCollection) {
    assert!(value.coins.add_checked(&Coins::one()));
}

/// A one-entry extra-currency dictionary: currency 7 holding 1.
fn extra_currency() -> Cell {
    let mut key = BuilderData::new();
    key.append_bits(7, 32).unwrap();
    let mut leaf = rtos_block::hm_label(&SliceData::load_builder(key).unwrap(), 32).unwrap();
    VarUInteger32::from_two_u128(0, 1).unwrap().write_to(&mut leaf).unwrap();
    leaf.into_cell().unwrap()
}

fn add_extra_currency(value: &mut CurrencyCollection) {
    assert!(value.other.is_empty(), "the path already holds extra currencies");
    value.other = ExtraCurrencyCollection::with_hashmap(Some(extra_currency()));
}

/// Changes the first AccountBlock leaf that `pick` selects with `edit` and
/// every fork extra on its path, and the dictionary total, with `path`.
fn edit_account(
    root: &Cell,
    pick: &dyn Fn(&Node) -> bool,
    edit: &dyn Fn(Node) -> Node,
    path: &dyn Fn(&mut CurrencyCollection),
) -> Cell {
    let blocks = account_blocks(root);
    let dict_root = blocks.reference(0).unwrap();
    let new_root = edit_first(&dict_root, 256, pick, edit, path).unwrap();
    with_account_blocks(root, with_root(&blocks, new_root, path))
}

/// Swaps the extras of the first sibling leaves with different extras.
fn swap(cell: &Cell, bits: usize) -> Option<Cell> {
    let node = node_of(cell, bits);
    let (left, right) = node.children.clone()?;
    let rest = bits - node.label_len - 1;
    let (mut a, mut b) = (node_of(&left, rest), node_of(&right, rest));
    if a.children.is_none() && b.children.is_none() && a.extra != b.extra {
        std::mem::swap(&mut a.extra, &mut b.extra);
        let mut node = node;
        node.children =
            Some((write_node(&a).into_cell().unwrap(), write_node(&b).into_cell().unwrap()));
        return Some(write_node(&node).into_cell().unwrap());
    }
    for index in 0..2 {
        let child = if index == 0 { &left } else { &right };
        if let Some(changed) = swap(child, rest) {
            let mut node = node;
            node.children = Some(if index == 0 { (changed, right) } else { (left, changed) });
            return Some(write_node(&node).into_cell().unwrap());
        }
    }
    None
}

fn swapped(root: &Cell) -> Cell {
    let blocks = account_blocks(root);
    let new_root = swap(&blocks.reference(0).unwrap(), 256).unwrap();
    with_account_blocks(root, with_root(&blocks, new_root, &|_| ()))
}

fn single_transaction(node: &Node) -> bool {
    transactions(&node.value).0.children.is_none()
}

fn several_transactions(node: &Node) -> bool {
    !single_transaction(node)
}

/// The leaf's AccountBlock with its transactions root changed by `edit`, and
/// its own extra changed by `extra`.
fn edit_transactions(
    node: Node,
    edit: &dyn Fn(&mut Node),
    extra: &dyn Fn(&mut CurrencyCollection),
) -> Node {
    let (mut inner, _) = transactions(&node.value);
    edit(&mut inner);
    let mut node = Node { value: with_transactions(&node.value, &inner), ..node };
    extra(&mut node.extra);
    node
}

/// A changed block and the candidate it comes from.
struct Mutant {
    name: &'static str,
    family: &'static str,
    fixture: &'static str,
    note: &'static str,
    build: fn(&Cell) -> Cell,
}

const CP5: (&str, &str) = ("native-critical-cp5-three-wins", "mc-16");
const ROUNDTRIP: (&str, &str) = ("native-roundtrip", "mc-16");

fn mutants() -> Vec<Mutant> {
    vec![
        Mutant {
            name: "cp5_sibling_leaves_swapped",
            family: CP5.0,
            fixture: CP5.1,
            note: "the extras of two sibling AccountBlock leaves swapped; every fork sum and the total unchanged",
            build: swapped,
        },
        Mutant {
            name: "roundtrip_sibling_leaves_swapped",
            family: ROUNDTRIP.0,
            fixture: ROUNDTRIP.1,
            note: "the extras of two sibling AccountBlock leaves swapped; every fork sum and the total unchanged",
            build: swapped,
        },
        Mutant {
            name: "root_fork_sum_plus_one",
            family: CP5.0,
            fixture: CP5.1,
            note: "the root fork's extra and the dictionary total one more than the sum of its children",
            build: |root| {
                let blocks = account_blocks(root);
                let mut node = node_of(&blocks.reference(0).unwrap(), 256);
                assert!(node.children.is_some());
                add_one(&mut node.extra);
                let new_root = write_node(&node).into_cell().unwrap();
                with_account_blocks(root, with_root(&blocks, new_root, &add_one))
            },
        },
        Mutant {
            name: "account_leaf_plus_one",
            family: CP5.0,
            fixture: CP5.1,
            note: "an AccountBlock leaf's extra one more than its transactions total; the forks above it and the total follow",
            build: |root| edit_account(root, &|_| true, &|node| edit_transactions(node, &|_| (), &add_one), &add_one),
        },
        Mutant {
            name: "transaction_leaf_plus_one",
            family: CP5.0,
            fixture: CP5.1,
            note: "the only transaction leaf of an AccountBlock one more than the transaction's total fees; the AccountBlock leaf, the forks above it and the total follow",
            build: |root| {
                edit_account(
                    root,
                    &single_transaction,
                    &|node| edit_transactions(node, &|inner| add_one(&mut inner.extra), &add_one),
                    &add_one,
                )
            },
        },
        Mutant {
            name: "transactions_fork_sum_plus_one",
            family: CP5.0,
            fixture: CP5.1,
            note: "the root fork of an AccountBlock's transactions one more than the sum of its children; the AccountBlock leaf, the forks above it and the total follow",
            build: |root| {
                edit_account(
                    root,
                    &several_transactions,
                    &|node| edit_transactions(node, &|inner| add_one(&mut inner.extra), &add_one),
                    &add_one,
                )
            },
        },
        Mutant {
            name: "account_leaf_extra_currency",
            family: CP5.0,
            fixture: CP5.1,
            note: "an AccountBlock leaf's extra with an extra currency its transactions do not hold; the forks above it and the total follow",
            build: |root| {
                edit_account(
                    root,
                    &|_| true,
                    &|node| edit_transactions(node, &|_| (), &add_extra_currency),
                    &add_extra_currency,
                )
            },
        },
    ]
}

/// The candidate `mutant` changes, its changed block and the context with
/// the block and its id replaced.
fn mutant_context(mutant: &Mutant) -> (Cell, Value) {
    let context = source_context(mutant.family, mutant.fixture);
    let root = (mutant.build)(&block_of(&context));
    let boc = write_boc(&root).unwrap();
    let mut changed = context;
    changed["block"] = json!(base64_encode(&boc));
    changed["block_id"]["root_hash"] = json!(root.repr_hash().to_hex_string().to_uppercase());
    changed["block_id"]["file_hash"] =
        json!(UInt256::calc_file_hash(&boc).to_hex_string().to_uppercase());
    (root, changed)
}

/// The block of every accepted fixture of every validate family.
pub(super) fn accepted_blocks() -> Vec<(String, Cell)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let mut names = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".jsonl"))
        .collect::<Vec<_>>();
    names.sort();
    let mut blocks = Vec::new();
    for name in names {
        let family = name.trim_end_matches(".jsonl");
        let (rows, blobs) = family_rows(family);
        for row in rows {
            if row["effects"]["outcome"] != "accepted" {
                continue;
            }
            let Some(block) = row["context"].get("block") else { continue };
            let Value::String(text) = resolve(block, &blobs) else { continue };
            let id = row["metadata"]["fixture_id"].as_str().unwrap();
            blocks.push((
                format!("{family}/{id}"),
                read_single_root_boc(base64_decode(&text).unwrap()).unwrap(),
            ));
        }
    }
    blocks
}

#[test]
fn every_accepted_fixture_block_passes() {
    let blocks = accepted_blocks();
    assert!(blocks.len() > 100, "{}", blocks.len());
    for (id, root) in blocks {
        assert_eq!(check_account_blocks(&account_blocks(&root)), DescrCheck::Valid, "{id}");
    }
}

/// Prints the pass over every `.boc` block under `ACCOUNT_BLOCKS_CORPUS` in
/// the native probe's shape, with the median time of `ACCOUNT_BLOCKS_REPEAT`
/// budgeted runs.
#[test]
#[ignore]
fn print_account_blocks_passes() {
    fn collect(path: &std::path::Path, out: &mut Vec<PathBuf>) {
        if path.is_dir() {
            let mut entries =
                fs::read_dir(path).unwrap().map(|e| e.unwrap().path()).collect::<Vec<_>>();
            entries.sort();
            for entry in entries {
                collect(&entry, out);
            }
        } else if path.extension().is_some_and(|ext| ext == "boc") {
            out.push(path.to_path_buf());
        }
    }
    let repeat: usize =
        std::env::var("ACCOUNT_BLOCKS_REPEAT").map(|value| value.parse().unwrap()).unwrap_or(1);
    let mut files = Vec::new();
    for path in std::env::var("ACCOUNT_BLOCKS_CORPUS").unwrap().split(':') {
        collect(std::path::Path::new(path), &mut files);
    }
    for file in files {
        let root = read_single_root_boc(fs::read(&file).unwrap()).unwrap();
        let name = file.file_name().unwrap().to_str().unwrap();
        let blocks = if name.starts_with("accounts_") { root } else { account_blocks(&root) };
        let mut times = Vec::with_capacity(repeat);
        let mut budgeted = account_blocks_pass(&blocks, BUDGET);
        for _ in 0..repeat {
            let started = std::time::Instant::now();
            budgeted = account_blocks_pass(&blocks, BUDGET);
            times.push(started.elapsed().as_nanos());
        }
        times.sort_unstable();
        let free = account_blocks_pass(&blocks, UNLIMITED);
        println!(
            "{}",
            json!({
                "fixture": name,
                "account_blocks": {
                    "accepted": budgeted.0 == DescrCheck::Valid,
                    "budgeted_visits": budgeted.1.min(BUDGET),
                    "unlimited_accepted": free.0 == DescrCheck::Valid,
                    "visits": free.1,
                },
                "median_ns": times[times.len() / 2],
            })
        );
    }
}

/// Writes the blocks and ShardAccountBlocks dictionaries for the native probe
/// into `ACCOUNT_BLOCKS_FIXTURES` and the validate contexts for the shared
/// runner into `ACCOUNT_BLOCKS_CONTEXTS`.
#[test]
#[ignore]
fn write_account_blocks_fixtures() {
    let dir = PathBuf::from(std::env::var("ACCOUNT_BLOCKS_FIXTURES").unwrap());
    fs::create_dir_all(&dir).unwrap();
    for (name, (family, fixture)) in [("source_cp5", CP5), ("source_roundtrip", ROUNDTRIP)] {
        let root = block_of(&source_context(family, fixture));
        fs::write(dir.join(format!("block_{name}.boc")), write_boc(&root).unwrap()).unwrap();
    }
    let mut contexts = String::new();
    for mutant in mutants() {
        let (root, context) = mutant_context(&mutant);
        fs::write(dir.join(format!("block_{}.boc", mutant.name)), write_boc(&root).unwrap())
            .unwrap();
        let entry = json!({
            "fixture_id": format!("{}/{}:{}", mutant.family, mutant.fixture, mutant.name),
            "context": context,
            "note": format!("{}; derived from accepted {}/{}", mutant.note, mutant.family, mutant.fixture),
        });
        contexts.push_str(&serde_json::to_string(&entry).unwrap());
        contexts.push('\n');
    }
    for (name, cell) in record_budget::account_fixtures() {
        fs::write(dir.join(format!("{name}.boc")), write_boc(&cell).unwrap()).unwrap();
    }
    fs::write(std::env::var("ACCOUNT_BLOCKS_CONTEXTS").unwrap(), contexts).unwrap();
}

pub(super) async fn rejection(request: super::Request) -> String {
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

#[test]
fn family_blocks_are_the_mutants() {
    let (rows, blobs) = family_rows(MUTANTS);
    let mutants = mutants();
    assert_eq!(rows.len(), mutants.len());
    for (row, mutant) in rows.iter().zip(&mutants) {
        let id = format!("{}/{}:{}", mutant.family, mutant.fixture, mutant.name);
        assert_eq!(row["metadata"]["fixture_id"], id.as_str());
        let (_, context) = mutant_context(mutant);
        assert_eq!(resolve(&row["context"], &blobs), context, "{id}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn account_blocks_mutants_are_refused_by_the_handwritten_pass() {
    let rows = family_contexts(MUTANTS);
    assert_eq!(rows.len(), mutants().len());
    for (id, effects, request) in rows {
        let message = rejection(request).await;
        assert!(
            message.contains(
                "ShardAccountBlocks of the new block failed to pass handwritten validity tests"
            ),
            "{id}: {message}"
        );
        assert_eq!(effects["outcome"], "rejected", "{id}");
        assert_eq!(effects["reason"], "account_update_invalid", "{id}");
    }
}

/// The reference's verdicts, from `ci/conformance/descr_record_budget_reference.py`
/// at TOS 36126bf18: the fixture, the SHA-256 of its bag of cells, whether
/// the handwritten ShardAccountBlocks pass accepts it within the budget, the
/// visits it charged then, and the visits without a budget. The blocks all
/// pass the whole-block schema pass. A refused pass stops at the first
/// failure, so its visit counts are compared only at the budget.
const NATIVE: [(&str, &str, bool, usize, usize); 17] = [
    (
        "account_leaf_extra_currency",
        "b293c03bb98209e87116df9126bb07472a96651f1acedd032b0776b69c68936e",
        false,
        17,
        17,
    ),
    (
        "account_leaf_plus_one",
        "0b7d18fb92a6c4779d0395036071e69ddf06dbda920761a23744970419c5307a",
        false,
        16,
        16,
    ),
    (
        "accounts_addr_var_workchain_zero",
        "6dd6f0ceba324d54077de4b037d7c707411bd902f0956dff4473a2bb81c01213",
        false,
        5,
        5,
    ),
    (
        "accounts_non_minimal_fee",
        "a49804063b0ba999310518da523da44d8ec9ebd7d205ccbb9caf29ed5524a4c2",
        false,
        6,
        6,
    ),
    (
        "accounts_over",
        "201e191afb3fbfbc401f5d34857b35156686e33bb3f514f935d20d1813e8e2e7",
        false,
        10_000_000,
        10_000_001,
    ),
    (
        "accounts_small",
        "34ae6aed0b97702eed069413e49e3178ab47753a9957a9080355d63c996c9646",
        true,
        53,
        53,
    ),
    (
        "accounts_split_info_valid",
        "86e30906712ab1ac0bb4fab3088adb64b5a2834dd0ffcc3fcc344e7f4862f98e",
        true,
        11,
        11,
    ),
    (
        "accounts_split_other_bit",
        "f6a96b40eb4a7ee6fa7ea3654fbe2a8a1af33fd61efdf91499cb941d4e05e158",
        false,
        6,
        6,
    ),
    (
        "accounts_split_prefix_at_depth",
        "eb8406b6f833bb7cbf603c20b6f63c62d88b7a1fa28141aeced75ce23439c3e4",
        false,
        6,
        6,
    ),
    (
        "accounts_under",
        "7fd1a4fc7cf4bd7ea2f7c59fa2a96b0b5bf0afec1615f2878731bfd9cac2d6d0",
        true,
        10_000_000,
        10_000_000,
    ),
    (
        "cp5_sibling_leaves_swapped",
        "84d650a6e92afedf017237deab1a9e6c722b43173c0eb2c8f7b270596a22c486",
        false,
        37,
        37,
    ),
    (
        "root_fork_sum_plus_one",
        "24f69ec1a56513678953535c4d2480ad33f45447b662e518e897f57becafc5bf",
        false,
        151,
        151,
    ),
    (
        "roundtrip_sibling_leaves_swapped",
        "e53b5486c0c48da6f8e7bd0c03126ab0881e350e75fff313852200a176ca28eb",
        false,
        29,
        29,
    ),
    (
        "source_cp5",
        "851fd36698e279354da04abf714166e2be6e565c09ecc454802a4484f306bccb",
        true,
        151,
        151,
    ),
    (
        "source_roundtrip",
        "c13690ab845f5065220d53034c675de801f2c2dc6447aa2288e5cfe5276dcdbb",
        true,
        54,
        54,
    ),
    (
        "transaction_leaf_plus_one",
        "30a7ac89d431a0998ca4b64210248d0a7cd3e5c1dfeda456de9765089aa45c75",
        false,
        27,
        27,
    ),
    (
        "transactions_fork_sum_plus_one",
        "39bdfcc87ba0bc5876e0129df71ff6c89d3939fd48fca63ef2170bba48103fc7",
        false,
        15,
        15,
    ),
];

/// Every fixture the native probe ran, by name, with its ShardAccountBlocks
/// cell and whether it is a whole block.
fn probe_fixtures() -> Vec<(String, Cell, Option<Cell>)> {
    let mut fixtures = Vec::new();
    for (name, (family, fixture)) in [("source_cp5", CP5), ("source_roundtrip", ROUNDTRIP)] {
        let root = block_of(&source_context(family, fixture));
        fixtures.push((name.to_string(), account_blocks(&root), Some(root)));
    }
    for mutant in mutants() {
        let (root, _) = mutant_context(&mutant);
        fixtures.push((mutant.name.to_string(), account_blocks(&root), Some(root)));
    }
    for (name, cell) in record_budget::account_fixtures() {
        fixtures.push((name.to_string(), cell.clone(), None));
    }
    fixtures
}

#[test]
fn account_blocks_pass_matches_the_reference() {
    let mut fixtures = probe_fixtures();
    fixtures.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(fixtures.len(), NATIVE.len());
    for ((name, blocks, block), (native_name, sha256, accepted, budgeted, visits)) in
        fixtures.into_iter().zip(NATIVE)
    {
        assert_eq!(name, native_name);
        let bag = block.clone().unwrap_or_else(|| blocks.clone());
        let boc = write_boc(&bag).unwrap();
        assert_eq!(UInt256::calc_file_hash(&boc).as_hex_string(), sha256, "{name}");
        if let Some(root) = block {
            assert!(rtos_block::config_param_schema::block_schema_pass(root).accepted, "{name}");
        }
        let (check, spent) = account_blocks_pass(&blocks, BUDGET);
        assert_eq!(check == DescrCheck::Valid, accepted, "{name}");
        if accepted || budgeted == BUDGET {
            assert_eq!(spent.min(BUDGET), budgeted, "{name}");
            assert_eq!(account_blocks_pass(&blocks, UNLIMITED).1, visits, "{name}");
        }
    }
}
