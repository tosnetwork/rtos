// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Replay every transaction of a captured window of real masterchain blocks.
//!
//! Input is the directory written by `ci/conformance/local_network_txn_capture.py`:
//! the blocks of the window, the configuration before it and, for every
//! account that transacts in it, the account state at the block before its
//! first transaction. Each block BOC must match the file hash and root hash of
//! its id. Configuration changes only in key blocks, which carry the new
//! configuration.
//!
//! Every transaction becomes one `txn` conformance context: the configuration
//! in force, the account before the transaction, the inbound message or the
//! tick/tock kind, the block time, the transaction's logical time and the
//! block's random seed. The context is executed with the transaction
//! conformance target, and its transaction hash must equal the hash of the
//! transaction in the block; the resulting account then feeds the account's
//! next transaction. A context whose execution differs from the block stops
//! the replay of that account and is reported.
//!
//! Output: `contexts.jsonl` (one row per transaction, large values as blob
//! references, with the account and the phases of the block's transaction),
//! `contexts.blobs.json` and `summary.json`.
#[allow(dead_code)]
#[path = "txn_conformance.rs"]
mod txn;
#[path = "support/txn_phases.rs"]
mod txn_phases;

use anyhow::{anyhow, bail, ensure, Context, Result};
use rtos_block::{
    base64_encode, read_single_root_boc, sha256_digest, write_boc, Account, Block, Cell,
    ConfigParams, Deserializable, HashmapAugType, Message, Serializable, ShardAccount, SliceData,
    Transaction, TransactionDescr, TransactionTickTock, UInt256,
};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

const MAX_CELL_DEPTH: usize = 1024;

/// Rebuild a cell from the lite-client's recursive print.
fn tree_cell(node: &Value, depth: usize) -> Result<Cell> {
    ensure!(depth <= MAX_CELL_DEPTH, "account cell tree too deep");
    let bits = node["bits"].as_str().ok_or_else(|| anyhow!("cell without bits"))?;
    let mut builder = SliceData::from_string(bits)?.as_builder()?;
    let refs = node["refs"].as_array().ok_or_else(|| anyhow!("cell without refs"))?;
    ensure!(refs.len() <= 4, "cell with more than four references");
    for child in refs {
        builder.checked_append_reference(tree_cell(child, depth + 1)?)?;
    }
    builder.into_cell()
}

fn parse_hash(text: &str) -> Result<UInt256> {
    ensure!(text.len() == 64, "hash must be 64 hex digits");
    text.parse::<UInt256>().map_err(|e| anyhow!("invalid hash {text}: {e}"))
}

/// `(-1,8000000000000000,SEQNO):ROOT:FILE` -> (seqno, root hash, file hash).
fn parse_id(id: &str) -> Result<(u32, UInt256, UInt256)> {
    let (head, hashes) = id.split_once("):").ok_or_else(|| anyhow!("invalid block id {id}"))?;
    let seqno = head.rsplit(',').next().ok_or_else(|| anyhow!("invalid block id {id}"))?;
    let (root, file) = hashes.split_once(':').ok_or_else(|| anyhow!("invalid block id {id}"))?;
    ensure!(head.starts_with("(-1,8000000000000000,"), "not a masterchain block id: {id}");
    Ok((seqno.parse()?, parse_hash(root)?, parse_hash(file)?))
}

#[derive(Default)]
struct Blobs(BTreeMap<String, String>);

impl Blobs {
    fn add(&mut self, cell: &Cell) -> Result<Value> {
        let bytes = write_boc(cell)?;
        let key = hex(&sha256_digest(&bytes));
        self.0.entry(key.clone()).or_insert_with(|| base64_encode(&bytes));
        Ok(json!({ "blob": key }))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn inline(cell: &Cell) -> Result<Value> {
    Ok(Value::from(base64_encode(write_boc(cell)?)))
}

fn main() -> Result<()> {
    rtos_vm::run_with_execution_stack("local-network-txn-replay", replay)?
}

fn replay() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        bail!("usage: local_network_txn_replay <capture-dir> <new-output-dir>");
    };
    let (input, output) = (Path::new(input), Path::new(output));
    ensure!(!output.exists(), "output must be a new directory");
    let manifest: Value = serde_json::from_slice(&std::fs::read(input.join("manifest.json"))?)?;
    let config_file = manifest["config"].as_str().ok_or_else(|| anyhow!("missing config"))?;
    let mut config =
        ConfigParams::with_root(read_single_root_boc(std::fs::read(input.join(config_file))?)?)?;
    let mut accounts: HashMap<UInt256, ShardAccount> = HashMap::new();
    let listed = manifest["accounts"].as_object().ok_or_else(|| anyhow!("missing accounts"))?;
    for (address, state) in listed {
        let account = if state["empty"].as_bool() == Some(true) {
            Account::default()
        } else {
            Account::construct_from_cell(tree_cell(&state["account"], 0)?)?
        };
        let last_hash = match state["last_trans_hash"].as_str() {
            Some(hash) => parse_hash(hash)?,
            None => UInt256::default(),
        };
        let last_lt = state["last_trans_lt"].as_u64().unwrap_or(0);
        accounts
            .insert(parse_hash(address)?, ShardAccount::with_params(&account, last_hash, last_lt)?);
    }

    let mut blobs = Blobs::default();
    let mut rows = Vec::new();
    let mut stopped: BTreeMap<String, Value> = BTreeMap::new();
    let (mut matched, mut key_blocks, mut ordinary) = (0u64, 0u64, 0u64);
    let blocks = manifest["blocks"].as_array().ok_or_else(|| anyhow!("missing blocks"))?;
    for entry in blocks {
        let id = entry["id"].as_str().ok_or_else(|| anyhow!("block without id"))?;
        let (seqno, root_hash, file_hash) = parse_id(id)?;
        let file = entry["file"].as_str().ok_or_else(|| anyhow!("block without file"))?;
        let bytes = std::fs::read(input.join(file)).with_context(|| file.to_owned())?;
        ensure!(UInt256::from(sha256_digest(&bytes)) == file_hash, "block {seqno}: file hash");
        let root = read_single_root_boc(&bytes)?;
        ensure!(*root.repr_hash() == root_hash, "block {seqno}: root hash");
        let block = Block::construct_from_cell(root)?;
        let info = block.read_info()?;
        let extra = block.read_extra()?;
        let seed = format!("{:x}", extra.rand_seed());
        let config_cell = config.root().ok_or_else(|| anyhow!("configuration root"))?.clone();
        let config_value = blobs.add(&config_cell)?;

        // Transactions of one account run in logical time order.
        let mut transactions: Vec<(UInt256, u64, Cell)> = Vec::new();
        extra.read_account_blocks()?.iterate_objects(|account_block| {
            let address = UInt256::from_slice(&account_block.account_addr().get_bytestring(0));
            account_block.transaction_iterate_full(|lt, cell, _| {
                transactions.push((address.clone(), lt, cell));
                Ok(true)
            })?;
            Ok(true)
        })?;
        let mut block_has_ordinary = false;
        for (address, lt, cell) in transactions {
            let key = format!("{address:x}");
            if stopped.contains_key(&key) {
                continue;
            }
            let shard = accounts
                .get(&address)
                .ok_or_else(|| anyhow!("block {seqno}: account {key} was not captured"))?
                .clone();
            let transaction = Transaction::construct_from_cell(cell.clone())?;
            ensure!(transaction.logical_time() == lt, "block {seqno}: transaction key");
            let mut context = Map::new();
            context.insert("config".into(), config_value.clone());
            context.insert("shard_account".into(), blobs.add(&shard.serialize()?)?);
            context.insert("now".into(), Value::from(info.gen_utime()));
            context.insert("lt".into(), Value::from(lt));
            context.insert("rand_seed".into(), Value::from(seed.clone()));
            let mut inbound = Value::Null;
            let kind = match transaction.read_description()? {
                TransactionDescr::Ordinary(_) => {
                    let message = transaction
                        .in_msg_cell()
                        .ok_or_else(|| anyhow!("ordinary without message"))?;
                    let header = Message::construct_from_cell(message.clone())?;
                    inbound = match header.int_header() {
                        Some(int) => json!({"kind": "internal", "bounced": int.bounced}),
                        None => json!({"kind": "external"}),
                    };
                    context.insert("message".into(), inline(&message)?);
                    block_has_ordinary = true;
                    "ordinary"
                }
                TransactionDescr::TickTock(tt) => {
                    let kind = match tt.tt {
                        TransactionTickTock::Tick => "tick",
                        TransactionTickTock::Tock => "tock",
                    };
                    context.insert("tick_tock".into(), Value::from(kind));
                    kind
                }
                other => bail!("block {seqno}: unsupported transaction kind {other:?}"),
            };
            let context = Value::Object(context);
            let expanded = expand(&context, &blobs)?;
            let outcome = txn::execute_context(&expanded)?;
            let txn::Outcome::Accepted { transaction: replayed, shard_account, account_hash } =
                outcome
            else {
                stopped.insert(key, json!({"seqno": seqno, "lt": lt, "reason": "not accepted"}));
                continue;
            };
            if replayed.repr_hash() != cell.repr_hash() {
                stopped.insert(
                    key,
                    json!({
                        "seqno": seqno, "lt": lt, "reason": "transaction differs",
                        "block_transaction": format!("{:X}", cell.repr_hash()),
                        "replayed_transaction": format!("{:X}", replayed.repr_hash()),
                    }),
                );
                continue;
            }
            matched = matched.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
            let mut next = ShardAccount::construct_from_cell(shard_account.clone())?;
            // An account that does not exist after its transaction (a bounce
            // or credit refused by a missing account, or a deletion) is not
            // kept in the shard state, so its next transaction starts from
            // the empty account with no previous transaction.
            if next.read_account()?.is_none() {
                next = ShardAccount::with_params(&Account::default(), UInt256::default(), 0)?;
            }
            accounts.insert(address, next);
            rows.push(json!({
                "context": context,
                "effects": {
                    "outcome": "accepted",
                    "transaction_hash": format!("{:X}", replayed.repr_hash()),
                    "account_hash": format!("{account_hash:X}"),
                    "shard_account_hash": format!("{:X}", shard_account.repr_hash()),
                },
                "block": {"seqno": seqno, "key_block": info.key_block(), "kind": kind},
                "account": key,
                "inbound": inbound,
                "phases": txn_phases::phases(&cell)?,
            }));
        }
        if block_has_ordinary {
            ordinary = ordinary.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
        }
        // A key block carries the configuration of its own state, which is
        // the one the next block runs under.
        if info.key_block() {
            key_blocks = key_blocks.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
            let custom = extra.read_custom()?.ok_or_else(|| anyhow!("key block without extra"))?;
            config = custom
                .config()
                .ok_or_else(|| anyhow!("block {seqno}: key block without configuration"))?
                .clone();
        }
    }

    std::fs::create_dir_all(output)?;
    let mut lines = String::new();
    for row in &rows {
        lines.push_str(&serde_json::to_string(row)?);
        lines.push('\n');
    }
    std::fs::write(output.join("contexts.jsonl"), lines)?;
    std::fs::write(output.join("contexts.blobs.json"), serde_json::to_string(&blobs.0)?)?;
    let summary = json!({
        "blocks": blocks.len(),
        "key_blocks": key_blocks,
        "blocks_with_ordinary_transactions": ordinary,
        "transactions_matching_the_blocks": matched,
        "stopped_accounts": stopped,
    });
    std::fs::write(output.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    println!("{summary}");
    ensure!(stopped.is_empty(), "some accounts differ from the blocks");
    Ok(())
}

/// Replace blob references by their BOCs.
fn expand(context: &Value, blobs: &Blobs) -> Result<Value> {
    let mut out = context.clone();
    let object = out.as_object_mut().ok_or_else(|| anyhow!("context is not an object"))?;
    for value in object.values_mut() {
        if let Some(key) = value.get("blob").and_then(Value::as_str) {
            let boc = blobs.0.get(key).ok_or_else(|| anyhow!("missing blob {key}"))?;
            *value = Value::from(boc.clone());
        }
    }
    Ok(out)
}
