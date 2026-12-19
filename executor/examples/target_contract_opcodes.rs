// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Code cells of the target network's contracts and of the differential
//! vectors, for `ci/conformance/target_contract_opcodes.py`.
//!
//! `target_contract_opcodes <out> zerostate|code <boc>... -- <vector.jsonl>...`
//! writes every account code of each zero state and every plain code BOC to
//! `<out>/target/<hash>.boc`, with the owning accounts, the zero state
//! libraries and the vector files in `<out>/targets.json`. Every code cell a
//! vector row names (VM and get-method `code`, transaction account states,
//! resolved through `.blobs.json` sidecars) goes to `<out>/vector/<hash>.boc`.
use anyhow::{anyhow, bail, Context, Result};
use rtos_block::{
    base64_decode, read_single_root_boc, write_boc, Account, Cell, CellType, Deserializable,
    HashmapAugType, LibDescr, ShardAccount, ShardStateUnsplit, UInt256,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// Special cells (library references, pruned branches) in a cell tree.
fn special_cells(root: &Cell) -> Result<usize> {
    let mut seen = BTreeSet::new();
    let mut queue = vec![root.clone()];
    let mut special = 0usize;
    while let Some(cell) = queue.pop() {
        if !seen.insert(cell.repr_hash().clone()) {
            continue;
        }
        if cell.cell_type() != CellType::Ordinary {
            special = special.saturating_add(1);
        }
        for index in 0..cell.references_count() {
            queue.push(cell.reference(index).map_err(|e| anyhow!("{e}"))?);
        }
    }
    Ok(special)
}

fn boc(value: &str) -> Result<Cell> {
    let bytes = base64_decode(value).map_err(|e| anyhow!("{e}"))?;
    read_single_root_boc(bytes).map_err(|e| anyhow!("{e}"))
}

fn account_code(cell: Cell) -> Option<Cell> {
    match ShardAccount::construct_from_cell(cell.clone()) {
        Ok(shard) => shard.read_account().ok().and_then(|account| account.get_code()),
        Err(_) => Account::construct_from_cell(cell).ok().and_then(|account| account.get_code()),
    }
}

fn vector_codes(path: &str, codes: &mut BTreeMap<String, Cell>) -> Result<usize> {
    let text = std::fs::read_to_string(path).with_context(|| path.to_string())?;
    let blobs: Value = match path.strip_suffix(".jsonl").map(|stem| format!("{stem}.blobs.json")) {
        Some(sidecar) if Path::new(&sidecar).exists() => {
            serde_json::from_str(&std::fs::read_to_string(&sidecar)?)?
        }
        Some(_) | None => json!({}),
    };
    let resolve = |value: &Value| -> Option<String> {
        match value {
            Value::String(text) => Some(text.clone()),
            Value::Object(map) => map
                .get("blob")
                .and_then(Value::as_str)
                .and_then(|key| blobs.get(key))
                .and_then(Value::as_str)
                .map(str::to_string),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) => None,
        }
    };
    let mut rows = 0usize;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).with_context(|| path.to_string())?;
        rows = rows.saturating_add(1);
        let context = &row["context"];
        let mut cells = Vec::new();
        for key in ["code", "account_code"] {
            if let Some(cell) = context.get(key).and_then(&resolve).and_then(|t| boc(&t).ok()) {
                cells.push(cell);
            }
        }
        for key in ["shard_account", "account"] {
            if let Some(cell) = context.get(key).and_then(&resolve).and_then(|t| boc(&t).ok()) {
                cells.extend(account_code(cell));
            }
        }
        for cell in cells {
            codes.insert(cell.repr_hash().as_hex_string(), cell);
        }
    }
    Ok(rows)
}

fn write_cells(dir: &Path, cells: &BTreeMap<String, Cell>) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    for (hash, cell) in cells {
        let bytes = write_boc(cell).map_err(|e| anyhow!("{e}"))?;
        std::fs::write(dir.join(format!("{hash}.boc")), bytes)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (out, rest) = args.split_first().ok_or_else(|| anyhow!("missing output directory"))?;
    let out = Path::new(out);
    let split = rest.iter().position(|arg| arg == "--").ok_or_else(|| anyhow!("missing --"))?;
    let (targets, vectors) = (&rest[..split], &rest[split.saturating_add(1)..]);
    if targets.len() % 2 != 0 {
        bail!("targets are kind/path pairs");
    }
    let mut target_cells = BTreeMap::new();
    let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut libraries = Vec::new();
    let mut accounts = Vec::new();
    for pair in targets.chunks(2) {
        let (kind, path) = (pair[0].as_str(), &pair[1]);
        let root = read_single_root_boc(std::fs::read(path).with_context(|| path.clone())?)
            .map_err(|e| anyhow!("{e}"))?;
        match kind {
            "zerostate" => {
                let state =
                    ShardStateUnsplit::construct_from_cell(root).map_err(|e| anyhow!("{e}"))?;
                state
                    .read_accounts()
                    .map_err(|e| anyhow!("{e}"))?
                    .iterate_with_keys(|key, shard| {
                        let account = shard.read_account()?;
                        if let Some(init) = account.state_init() {
                            let special_code = match &init.code {
                                Some(code) => {
                                    special_cells(code).map_err(|e| rtos_block::error!("{e}"))?
                                }
                                None => 0,
                            };
                            let special_data = match &init.data {
                                Some(data) => {
                                    special_cells(data).map_err(|e| rtos_block::error!("{e}"))?
                                }
                                None => 0,
                            };
                            accounts.push(json!({
                                "zerostate": path,
                                "account": key.as_hex_string(),
                                "code": init.code.as_ref().map(|c| c.repr_hash().as_hex_string()),
                                "special_code_cells": special_code,
                                "special_data_cells": special_data,
                                "libraries": init.library.len()?,
                            }));
                        }
                        if let Some(code) = account.get_code() {
                            let hash = code.repr_hash().as_hex_string();
                            owners.entry(hash.clone()).or_default().insert(key.as_hex_string());
                            target_cells.insert(hash, code);
                        }
                        Ok(true)
                    })
                    .map_err(|e| anyhow!("{e}"))?;
                state
                    .libraries()
                    .iterate_with_keys(|key: UInt256, descr: LibDescr| {
                        libraries.push(json!({
                            "zerostate": path,
                            "hash": key.as_hex_string(),
                            "bits": descr.lib().bit_length(),
                            "refs": descr.lib().references_count(),
                            "publishers": descr.publishers().len()?,
                        }));
                        Ok(true)
                    })
                    .map_err(|e| anyhow!("{e}"))?;
            }
            "code" => {
                let hash = root.repr_hash().as_hex_string();
                owners.entry(hash.clone()).or_default().insert(path.clone());
                target_cells.insert(hash, root);
            }
            other => bail!("unknown target kind {other}"),
        }
    }
    let mut vector_cells = BTreeMap::new();
    let mut vector_files = BTreeMap::new();
    for path in vectors {
        vector_files.insert(path.clone(), vector_codes(path, &mut vector_cells)?);
    }
    write_cells(&out.join("target"), &target_cells)?;
    write_cells(&out.join("vector"), &vector_cells)?;
    std::fs::write(
        out.join("targets.json"),
        serde_json::to_string_pretty(&json!({
            "owners": owners,
            "libraries": libraries,
            "accounts": accounts,
            "vector_files": vector_files,
            "vector_codes": vector_cells.len(),
        }))?,
    )?;
    println!("{} target codes, {} vector codes", target_cells.len(), vector_cells.len());
    Ok(())
}
