// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Codec contexts that mutate real cells of every typed carrier.
//!
//! `codec_schema_mutations <codec-corpus.jsonl> <contract-corpus.jsonl>
//! <new-contexts.jsonl>` takes real samples of each TL-B type the codec
//! harness decodes and writes, for each sample, the sample itself and a fixed
//! set of single mutations of its cells:
//!
//! - `canonical`: the sample as it is;
//! - `trailing-bit`: one zero bit appended to the root;
//! - `trailing-ref`: an empty reference appended to the root;
//! - `tag-flip`: the root's first bit inverted (the constructor tag, for a
//!   tagged type);
//! - `truncated`: the root's last bit removed;
//! - `nested-trailing-bit`: one zero bit appended to the root's first child;
//! - `nested-truncated`: the first child's last bit removed;
//! - `ref-swap`: the root's first two references exchanged (field order);
//! - `extra-root`: the sample and an empty cell as a two-root bag.
//!
//! A mutation that does not apply (no bit to flip, no room for a bit or a
//! reference, fewer than two distinct references) is skipped and counted.
//!
//! Samples come from two places. The shared codec corpus gives its accepted
//! blocks, block infos, transactions, messages, shard states and shard
//! accounts. The `contract-corpus` txn family gives the v17 configuration of a
//! same-Genesis mixed run, with every parameter in its dictionary as
//! `ConfigParam` n, the current validator set and its first descriptor, and
//! real accounts and messages. Their state inits, addresses, values, storage
//! use and storage are also taken. The contexts are inline, as `conformance.py
//! create` takes them.
use anyhow::{anyhow, bail, ensure, Context, Result};
use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, write_boc, BocWriter, BuilderData, Cell,
    CellType, ConfigParams, Deserializable, HashmapType, IBitstring, Message, MsgAddressInt,
    Serializable, ShardAccount, ShardStateUnsplit, SliceData, StorageInfo,
};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// Samples taken per type.
const PER_TYPE: usize = 5;
/// Samples taken per type of a bag larger than `LARGE_BOC` bytes; every
/// mutation of such a sample is its own large bag.
const PER_LARGE_TYPE: usize = 2;
const LARGE_BOC: usize = 16 * 1024;
/// Maximum bits of an ordinary cell.
const MAX_BITS: usize = 1023;
/// Maximum references of a cell.
const MAX_REFS: usize = 4;

const MUTATIONS: &[&str] = &[
    "canonical",
    "trailing-bit",
    "trailing-ref",
    "tag-flip",
    "truncated",
    "nested-trailing-bit",
    "nested-truncated",
    "ref-swap",
    "extra-root",
];

fn read_family(path: &Path) -> Result<(Vec<Value>, BTreeMap<String, String>)> {
    let text = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    let rows =
        text.lines().map(serde_json::from_str).collect::<std::result::Result<Vec<Value>, _>>()?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".jsonl"))
        .ok_or_else(|| anyhow!("{}: not a .jsonl family", path.display()))?;
    let sidecar = path.with_file_name(format!("{name}.blobs.json"));
    let blobs = if sidecar.exists() {
        serde_json::from_slice(&std::fs::read(&sidecar)?)?
    } else {
        BTreeMap::new()
    };
    Ok((rows, blobs))
}

fn boc_of(value: &Value, blobs: &BTreeMap<String, String>) -> Result<Vec<u8>> {
    let text = match value {
        Value::Object(map) => {
            let key = map.get("blob").and_then(Value::as_str).ok_or_else(|| anyhow!("blob"))?;
            blobs.get(key).ok_or_else(|| anyhow!("missing blob {key}"))?
        }
        Value::String(text) => text,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) => {
            bail!("not a BOC value")
        }
    };
    Ok(base64_decode(text)?)
}

/// A sample: its codec type, extra context fields and root cell.
struct Sample {
    label: String,
    kind: &'static str,
    extra: Map<String, Value>,
    root: Cell,
}

struct Samples {
    list: Vec<Sample>,
    per_type: BTreeMap<String, usize>,
    seen: BTreeSet<(String, String)>,
}

impl Samples {
    fn add(
        &mut self,
        label: String,
        kind: &'static str,
        extra: Map<String, Value>,
        root: Cell,
    ) -> Result<()> {
        let key = format!("{kind}{}", serde_json::to_string(&extra)?);
        let hash = format!("{:x}", root.repr_hash());
        if !self.seen.insert((key.clone(), hash)) {
            return Ok(());
        }
        let limit = if write_boc(&root)?.len() > LARGE_BOC { PER_LARGE_TYPE } else { PER_TYPE };
        let count = self.per_type.entry(key).or_insert(0);
        if *count >= limit {
            return Ok(());
        }
        *count = count.saturating_add(1);
        self.list.push(Sample { label, kind, extra, root });
        Ok(())
    }
}

fn kind_name(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "Block" => "Block",
        "BlockInfo" => "BlockInfo",
        "Transaction" => "Transaction",
        "Message" => "Message",
        "ShardStateUnsplit" => "ShardStateUnsplit",
        "ShardState" => "ShardState",
        "ShardAccount" => "ShardAccount",
        _ => return None,
    })
}

fn bag(roots: &[Cell]) -> Result<String> {
    let mut bytes = Vec::new();
    BocWriter::with_roots(roots.to_vec())?.write(&mut bytes)?;
    Ok(base64_encode(&bytes))
}

fn with_bits(
    cell: &Cell,
    f: impl FnOnce(&mut BuilderData) -> Result<bool>,
) -> Result<Option<Cell>> {
    if cell.cell_type() != CellType::Ordinary {
        return Ok(None);
    }
    let mut builder = BuilderData::from_cell(cell)?;
    if !f(&mut builder)? {
        return Ok(None);
    }
    Ok(Some(builder.into_cell()?))
}

fn trailing_bit(cell: &Cell) -> Result<Option<Cell>> {
    with_bits(cell, |b| {
        if cell.bit_length() >= MAX_BITS {
            return Ok(false);
        }
        b.append_bit_zero()?;
        Ok(true)
    })
}

fn truncated(cell: &Cell) -> Result<Option<Cell>> {
    let bits = cell.bit_length();
    with_bits(cell, |b| {
        let Some(shorter) = bits.checked_sub(1) else {
            return Ok(false);
        };
        b.trunc(shorter)?;
        Ok(true)
    })
}

fn tag_flip(cell: &Cell) -> Result<Option<Cell>> {
    if cell.cell_type() != CellType::Ordinary || cell.bit_length() == 0 {
        return Ok(None);
    }
    let mut data = cell.data().to_vec();
    let first = data.first_mut().ok_or_else(|| anyhow!("cell without data"))?;
    *first ^= 0x80;
    let mut builder = BuilderData::with_raw(data, cell.bit_length())?;
    for child in cell.clone_references()? {
        builder.checked_append_reference(child)?;
    }
    Ok(Some(builder.into_cell()?))
}

fn mutate(root: &Cell, mutation: &str) -> Result<Option<Vec<Cell>>> {
    let one = |cell: Option<Cell>| cell.map(|cell| vec![cell]);
    Ok(match mutation {
        "canonical" => Some(vec![root.clone()]),
        "trailing-bit" => one(trailing_bit(root)?),
        "trailing-ref" => one(with_bits(root, |b| {
            if root.references_count() >= MAX_REFS {
                return Ok(false);
            }
            b.checked_append_reference(Cell::default())?;
            Ok(true)
        })?),
        "tag-flip" => one(tag_flip(root)?),
        "truncated" => one(truncated(root)?),
        "nested-trailing-bit" | "nested-truncated" => {
            if root.references_count() == 0 {
                return Ok(None);
            }
            let child = root.reference(0)?;
            let changed = if mutation == "nested-trailing-bit" {
                trailing_bit(&child)?
            } else {
                truncated(&child)?
            };
            match changed {
                Some(child) => one(with_bits(root, |b| {
                    b.replace_reference_cell(0, child);
                    Ok(true)
                })?),
                None => None,
            }
        }
        "ref-swap" => {
            if root.references_count() < 2 {
                return Ok(None);
            }
            let (first, second) = (root.reference(0)?, root.reference(1)?);
            if first.repr_hash() == second.repr_hash() {
                return Ok(None);
            }
            one(with_bits(root, |b| {
                b.replace_reference_cell(0, second);
                b.replace_reference_cell(1, first);
                Ok(true)
            })?)
        }
        "extra-root" => Some(vec![root.clone(), Cell::default()]),
        other => bail!("unknown mutation {other}"),
    })
}

/// The AccountStorage of an `account$1` cell: what follows its address and
/// storage info, as one cell.
fn account_storage(account: &Cell) -> Result<Cell> {
    let mut slice = SliceData::load_cell_ref(account)?;
    ensure!(slice.get_next_bit()?, "not an account$1 cell");
    MsgAddressInt::construct_from(&mut slice)?;
    StorageInfo::construct_from(&mut slice)?;
    let mut builder = BuilderData::new();
    builder.append_bytestring(&slice)?;
    while slice.remaining_references() > 0 {
        builder.checked_append_reference(slice.checked_drain_reference()?)?;
    }
    Ok(builder.into_cell()?)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [corpus, family, output] = args.as_slice() else {
        bail!("usage: codec_schema_mutations <codec-corpus.jsonl> <contract-corpus.jsonl> <new.jsonl>");
    };
    let output = Path::new(output);
    ensure!(!output.exists(), "the output must be a new file");
    let mut samples =
        Samples { list: Vec::new(), per_type: BTreeMap::new(), seen: BTreeSet::new() };

    // The shared corpus: accepted single-root samples without a path.
    let (rows, blobs) = read_family(Path::new(corpus))?;
    for row in &rows {
        let context = &row["context"];
        if row["effects"]["outcome"] != "accepted"
            || context.get("path").is_some()
            || context.get("proof_child").is_some()
        {
            continue;
        }
        let Some(kind) = context["type"].as_str().and_then(kind_name) else {
            continue;
        };
        let root = read_single_root_boc(boc_of(&context["boc"], &blobs)?)?;
        let label = row["metadata"]["fixture_id"].as_str().unwrap_or("corpus").to_string();
        if kind == "Block" && root.references_count() > 0 {
            samples.add(format!("{label}-info"), "BlockInfo", Map::new(), root.reference(0)?)?;
        }
        samples.add(label, kind, Map::new(), root)?;
    }

    // The mixed run's configuration, accounts and messages.
    let (rows, blobs) = read_family(Path::new(family))?;
    let first = rows.first().ok_or_else(|| anyhow!("empty contract-corpus family"))?;
    let config_root = read_single_root_boc(boc_of(&first["context"]["config"], &blobs)?)?;
    let config = ConfigParams::with_root(config_root)?;
    let mut params = Vec::new();
    config.config_params.iterate_slices(|mut key, value| {
        let index = key.get_next_u32()?;
        params.push((index, value.reference(0)?));
        Ok(true)
    })?;
    ensure!(!params.is_empty(), "the configuration has no parameters");
    for (index, cell) in &params {
        let mut extra = Map::new();
        extra.insert("n".into(), Value::from(*index));
        samples.add(format!("config-param-{index}"), "ConfigParam", extra, cell.clone())?;
    }
    let validators = params
        .iter()
        .find(|(index, _)| *index == 34)
        .map(|(_, cell)| cell.clone())
        .ok_or_else(|| anyhow!("the configuration has no current validator set"))?;
    samples.add("validator-set-34".into(), "ValidatorSet", Map::new(), validators.clone())?;
    let set = config.validator_set()?;
    if let Some(descr) = set.list().first() {
        samples.add(
            "validator-descr-0".into(),
            "ValidatorDescr",
            Map::new(),
            descr.serialize()?,
        )?;
    }
    for row in &rows {
        if row["metadata"]["source"] != "replay" {
            continue;
        }
        let context = &row["context"];
        let id = row["metadata"]["fixture_id"].as_str().unwrap_or("row").to_string();
        let shard_cell = read_single_root_boc(boc_of(&context["shard_account"], &blobs)?)?;
        let shard = ShardAccount::construct_from_cell(shard_cell.clone())?;
        let account = shard.read_account()?;
        if !account.is_none() {
            samples.add(format!("{id}-shard-account"), "ShardAccount", Map::new(), shard_cell)?;
            samples.add(format!("{id}-account"), "Account", Map::new(), shard.account_cell())?;
            if let Some(init) = account.state_init() {
                samples.add(
                    format!("{id}-state-init"),
                    "StateInit",
                    Map::new(),
                    init.serialize()?,
                )?;
            }
            if let Some(info) = account.storage_info() {
                samples.add(
                    format!("{id}-storage-used"),
                    "StorageUsed",
                    Map::new(),
                    info.used().serialize()?,
                )?;
            }
            samples.add(
                format!("{id}-account-storage"),
                "AccountStorage",
                Map::new(),
                account_storage(&shard.account_cell())?,
            )?;
            samples.add(
                format!("{id}-balance"),
                "CurrencyCollection",
                Map::new(),
                account.balance_checked().serialize()?,
            )?;
            samples.add(
                format!("{id}-coins"),
                "Coins",
                Map::new(),
                account.balance_checked().coins.serialize()?,
            )?;
            if let Some(address) = account.get_addr() {
                samples.add(
                    format!("{id}-address"),
                    "MsgAddressInt",
                    Map::new(),
                    address.serialize()?,
                )?;
            }
        }
        if let Some(value) = context.get("message") {
            let cell = read_single_root_boc(boc_of(value, &blobs)?)?;
            let message = Message::construct_from_cell(cell.clone())?;
            let class = format!(
                "{}{}{}",
                if message.int_header().is_some() { "int" } else { "ext" },
                if message.state_init().is_some() { "-init" } else { "" },
                if message.body().is_some() { "-body" } else { "" }
            );
            samples.add(format!("{id}-message-{class}"), "Message", Map::new(), cell)?;
        }
    }
    // A masterchain state's extra, from the corpus's states.
    let states: Vec<Cell> = samples
        .list
        .iter()
        .filter(|sample| sample.kind == "ShardStateUnsplit")
        .map(|sample| sample.root.clone())
        .collect();
    for (index, cell) in states.iter().enumerate() {
        let state = ShardStateUnsplit::construct_from_cell(cell.clone())?;
        if let Some(extra) = state.read_custom()? {
            samples.add(
                format!("state-{index}-mc-extra"),
                "McStateExtra",
                Map::new(),
                extra.serialize()?,
            )?;
        }
    }

    // Write every applicable mutation of every sample.
    let mut lines = String::new();
    let mut written: BTreeMap<String, u64> = BTreeMap::new();
    let mut skipped: BTreeMap<String, u64> = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for (index, sample) in samples.list.iter().enumerate() {
        for mutation in MUTATIONS {
            let tally = match mutate(&sample.root, mutation)? {
                Some(roots) => {
                    let mut context = sample.extra.clone();
                    context.insert("type".into(), Value::from(sample.kind));
                    context.insert("boc".into(), Value::from(bag(&roots)?));
                    let id = format!("{index:03}-{}-{mutation}", sample.kind.to_lowercase());
                    ensure!(ids.insert(id.clone()), "duplicate id {id}");
                    let note = format!("{mutation} of {} ({})", sample.label, sample.kind);
                    lines.push_str(&serde_json::to_string(
                        &json!({"fixture_id": id, "note": note, "context": context}),
                    )?);
                    lines.push('\n');
                    &mut written
                }
                None => &mut skipped,
            };
            let entry = tally.entry((*mutation).to_string()).or_insert(0);
            *entry = entry.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
        }
    }
    std::fs::write(output, lines)?;
    let types: BTreeMap<&str, usize> = samples.list.iter().fold(BTreeMap::new(), |mut map, s| {
        let entry = map.entry(s.kind).or_insert(0usize);
        *entry = entry.saturating_add(1);
        map
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "samples": samples.list.len(),
            "samples_by_type": types,
            "config_params": params.len(),
            "contexts_by_mutation": written,
            "not_applicable_by_mutation": skipped,
        }))?
    );
    Ok(())
}
