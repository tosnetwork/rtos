// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Transactions of the target-contract corpus that a live run cannot reach.
//!
//! `contract_corpus_variants <family.jsonl> <new-output-dir>` reads the
//! `contract-corpus` txn family: real masterchain transactions of a
//! same-Genesis mixed run, each with the configuration in force and the
//! account state before it. It builds contexts on those captured states for
//! three paths the run could not take:
//!
//! - a successful election stake through the single-nominator pool. The stake
//!   order is signed with the harness validator's own post-quantum consensus
//!   key (the deterministic seed of `ci/interop/mixed_matrix.py`), run on the
//!   pool, and the order the pool forwards is run on the elector's real state
//!   during the open election. The elector's confirmation then reaches the
//!   pool, and a second stake under the same key from another account is
//!   refused;
//! - the Task Escrow dispute fallback, at and before the dispute deadline
//!   (seven days after the dispute), with too little attached for its fees,
//!   and a resolution after the deadline;
//! - the Task Escrow submitted-result timeout, at and before the review
//!   deadline, for a task without a verifier (paid to the agent) and with one
//!   (refunded), and the settlement and dispute after the review deadline.
//!
//! The block time of each context is moved to the deadline it tests; the
//! configuration, account state, logical time and seed stay those of the real
//! transaction the context is built on. Every context runs through the Rust
//! transaction target, and the output has the shape of
//! `local_network_txn_variants`, so `local_network_txn_reference.py
//! --variants` can require identical native effects.
#[allow(dead_code)]
#[path = "txn_conformance.rs"]
mod txn;
#[path = "support/txn_phases.rs"]
mod txn_phases;

use anyhow::{anyhow, bail, ensure, Context, Result};
use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, sha256_digest, write_boc, BuilderData,
    Cell, ConfigParamEnum, ConfigParams, CurrencyCollection, Deserializable, GetRepresentationHash,
    IBitstring, InternalMessageHeader, Message, MsgAddressInt, Serializable, ShardAccount,
    SliceData, Transaction,
};
use rtos_pq_consensus::ConsensusKeyStore;
use rtos_pq_crypto::elector::stake_preimage;
use serde_json::{json, Map, Value};
use std::{collections::BTreeMap, path::Path};
use txn_phases::phases;

const ONE_TOS: u64 = 1_000_000_000;
const ESCROW_CODE: &str = "0b39a86f1d2974981b4669981b17f9aff285e10d19c007292cac7dae920d2be5";
const POOL_CODE: &str = "b5d248787a09c019271f6c475f67a1a96def5eb0187cbf4461c3ab2bdd531755";
const ELECTOR: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const NEW_STAKE: u32 = 0x4e73_744b;
const STAKE_CONFIRMATION: u32 = 0xf374_484c;
const STAKE_RETURN: u32 = 0xee6f_454c;
const ESCROW_TIMEOUT: u32 = 0x5441_5305;
const ESCROW_SETTLE: u32 = 0x5441_5303;
const ESCROW_DISPUTE: u32 = 0x5441_5308;
const ESCROW_RESOLVE: u32 = 0x5441_5309;
const ESCROW_DISPUTE_TIMEOUT: u32 = 0x5441_530c;
const STATUS_SUBMITTED: u8 = 2;
const STATUS_DISPUTED: u8 = 7;
/// The query id of the forwarded stake in the corpus run.
const FORWARDED_QUERY: u64 = 4;
/// ML-DSA-44, the suite of harness validators 0 and 1.
const MLDSA44: u16 = 1;
const MLDSA44_PUBLIC_BYTES: usize = 1312;
const MLDSA44_SIGNATURE_BYTES: usize = 2420;
/// Bytes per cell of a stored post-quantum byte chain.
const CHUNK: usize = 127;
/// A factor of one, as the elector encodes it.
const FACTOR_ONE: u32 = 0x10000;
/// The fallback share of the escrow deployed for the fallback split.
const SHARE_BPS: u16 = 2_500;

struct Blobs(BTreeMap<String, String>);

impl Blobs {
    fn add(&mut self, cell: &Cell) -> Result<Value> {
        let bytes = write_boc(cell)?;
        let key: String = sha256_digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        self.0.entry(key.clone()).or_insert_with(|| base64_encode(&bytes));
        Ok(json!({ "blob": key }))
    }
    fn get(&self, value: &Value) -> Result<Cell> {
        let text = match value {
            Value::Object(map) => {
                let key = map.get("blob").and_then(Value::as_str).ok_or_else(|| anyhow!("blob"))?;
                self.0.get(key).ok_or_else(|| anyhow!("missing blob {key}"))?.clone()
            }
            Value::String(text) => text.clone(),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) => {
                bail!("not a BOC value")
            }
        };
        read_single_root_boc(base64_decode(&text)?)
    }
    fn expand(&self, context: &Value) -> Result<Value> {
        let mut out = Map::new();
        for (key, value) in context.as_object().ok_or_else(|| anyhow!("context"))? {
            let value = match value {
                Value::Object(map) if map.contains_key("blob") => {
                    Value::from(base64_encode(write_boc(&self.get(value)?)?))
                }
                other => other.clone(),
            };
            out.insert(key.clone(), value);
        }
        Ok(Value::Object(out))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn account_hex(address: &MsgAddressInt) -> String {
    hex(&address.address().get_bytestring(0))
}

fn effects(outcome: &txn::Outcome) -> Value {
    match outcome {
        txn::Outcome::Accepted { transaction, shard_account, account_hash } => json!({
            "outcome": "accepted",
            "transaction_hash": format!("{:X}", transaction.repr_hash()),
            "account_hash": format!("{account_hash:X}"),
            "shard_account_hash": format!("{:X}", shard_account.repr_hash()),
        }),
        txn::Outcome::Rejected(code) => json!({"outcome": "rejected", "vm_exit_code": code}),
        txn::Outcome::Error(_) => json!({"outcome": "error"}),
    }
}

fn combination(phases: &Value) -> String {
    let field = |key: &str| phases.get(key).map(|v| v.to_string()).unwrap_or_default();
    match phases.get("kind").and_then(Value::as_str) {
        Some("ordinary") => format!(
            "storage={} compute={} action={} bounce={} aborted={} status={}",
            field("storage"),
            field("compute"),
            field("action"),
            field("bounce"),
            field("aborted"),
            field("status")
        )
        .replace('"', ""),
        Some(_) | None => {
            format!("{} compute={}", field("kind"), field("compute")).replace('"', "")
        }
    }
}

/// A real row of the family: its context, inbound message and account.
struct Row {
    context: Value,
    message: Option<Message>,
    address: Option<MsgAddressInt>,
    code_hash: Option<String>,
    data: Option<Cell>,
}

impl Row {
    fn lt(&self) -> Result<u64> {
        self.context["lt"].as_u64().ok_or_else(|| anyhow!("lt"))
    }
    fn now(&self) -> Result<u32> {
        self.context["now"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| anyhow!("now"))
    }
    fn body_head(&self) -> Option<(u32, u64)> {
        let mut body = self.message.as_ref()?.body()?.clone();
        let op = body.get_next_u32().ok()?;
        let query = body.get_next_u64().ok()?;
        Some((op, query))
    }
    fn src(&self) -> Option<MsgAddressInt> {
        self.message.as_ref()?.src()
    }
}

fn read_row(row: &Value, blobs: &Blobs) -> Result<Row> {
    let context = row["context"].clone();
    let message = match context.get("message") {
        Some(value) => Some(Message::construct_from_cell(blobs.get(value)?)?),
        None => None,
    };
    let account =
        ShardAccount::construct_from_cell(blobs.get(&context["shard_account"])?)?.read_account()?;
    Ok(Row {
        context,
        message,
        address: account.get_addr().cloned(),
        code_hash: account.get_code().map(|code| hex(code.repr_hash().as_slice())),
        data: account.get_data(),
    })
}

/// The fields of a Task Escrow the timeouts depend on.
struct Escrow {
    creator: rtos_block::MsgAddress,
    agent: rtos_block::MsgAddress,
    has_verifier: bool,
    verifier: rtos_block::MsgAddress,
    budget: u128,
    status: u8,
    review_deadline: u64,
    fallback_bps: u16,
    dispute_deadline: u64,
}

fn read_escrow(data: &Cell) -> Result<Escrow> {
    let mut ds = SliceData::load_cell_ref(data)?;
    let creator = rtos_block::MsgAddress::construct_from(&mut ds)?;
    let _has_agent = ds.get_next_bit()?;
    let agent = rtos_block::MsgAddress::construct_from(&mut ds)?;
    let has_verifier = ds.get_next_bit()?;
    let verifier = rtos_block::MsgAddress::construct_from(&mut ds)?;
    let budget = rtos_block::Coins::construct_from(&mut ds)?.as_u128();
    let _deadline = ds.get_next_u64()?;
    let status = u8::try_from(ds.get_next_int(8)?)?;
    let mut hashes = SliceData::load_cell(ds.checked_drain_reference()?)?;
    for _ in 0..3 {
        hashes.get_next_hash()?;
    }
    let _review_period = hashes.get_next_u32()?;
    let review_deadline = hashes.get_next_u64()?;
    let mut permission = SliceData::load_cell(hashes.checked_drain_reference()?)?;
    permission.get_next_hash()?;
    permission.get_next_hash()?;
    let fallback_bps = permission.get_next_u16()?;
    let dispute_deadline = permission.get_next_u64()?;
    Ok(Escrow {
        creator,
        agent,
        has_verifier,
        verifier,
        budget,
        status,
        review_deadline,
        fallback_bps,
        dispute_deadline,
    })
}

/// The open election of an elector's data: (elect_at, min_stake, total_stake).
fn read_election(data: &Cell) -> Result<Option<(u32, u128, u128)>> {
    let mut ds = SliceData::load_cell_ref(data)?;
    let Some(elect) = ds.get_next_dictionary()? else {
        return Ok(None);
    };
    let mut es = SliceData::load_cell(elect)?;
    let elect_at = es.get_next_u32()?;
    let _elect_close = es.get_next_u32()?;
    let min_stake = rtos_block::Coins::construct_from(&mut es)?.as_u128();
    let total_stake = rtos_block::Coins::construct_from(&mut es)?.as_u128();
    Ok(Some((elect_at, min_stake, total_stake)))
}

/// A post-quantum byte string stored as the elector reads it: its length and
/// a chain of full 127-byte cells ending in a shorter, nonempty one.
fn stored_bytes(bytes: &[u8]) -> Result<Cell> {
    ensure!(!bytes.is_empty(), "empty stored bytes");
    let mut chunks: Vec<&[u8]> = bytes.chunks(CHUNK).collect();
    let mut next: Option<Cell> = None;
    while let Some(chunk) = chunks.pop() {
        let mut builder = BuilderData::new();
        builder.append_raw(chunk, chunk.len().checked_mul(8).ok_or_else(|| anyhow!("size"))?)?;
        if let Some(cell) = next.take() {
            builder.checked_append_reference(cell)?;
        }
        next = Some(builder.into_cell()?);
    }
    let chain = next.ok_or_else(|| anyhow!("empty chain"))?;
    let mut root = BuilderData::new();
    root.append_u32(u32::try_from(bytes.len())?)?;
    root.checked_append_reference(chain)?;
    root.into_cell()
}

/// A NEW_STAKE order signed by a harness validator, with the stake amount
/// the pool reads (`pool_amount`) or as the elector reads it (`None`).
struct Stake<'a> {
    signer: &'a ConsensusKeyStore,
    global_id: i32,
    query_id: u64,
    pool_amount: Option<u64>,
    stake_at: u32,
    source: &'a MsgAddressInt,
    adnl: [u8; 32],
}

fn stake_body(stake: Stake<'_>) -> Result<SliceData> {
    let source: [u8; 32] = stake
        .source
        .address()
        .get_bytestring(0)
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("staking account is not a standard address"))?;
    let preimage =
        stake_preimage(stake.global_id, stake.stake_at, FACTOR_ONE, &source, &stake.adnl);
    let signature =
        stake.signer.sign_election(&preimage).map_err(|e| anyhow!("election signature: {e}"))?;
    let key = stake.signer.consensus_key();
    ensure!(signature.algorithm_id == MLDSA44, "the harness key is not ML-DSA-44");
    ensure!(key.public_key.len() == MLDSA44_PUBLIC_BYTES, "public key length");
    ensure!(signature.bytes.len() == MLDSA44_SIGNATURE_BYTES, "signature length");
    let mut builder = BuilderData::new();
    builder.append_u32(NEW_STAKE)?;
    builder.append_u64(stake.query_id)?;
    if let Some(amount) = stake.pool_amount {
        rtos_block::Coins::from(amount).write_to(&mut builder)?;
    }
    builder.append_u16(MLDSA44)?;
    builder.checked_append_reference(stored_bytes(&key.public_key)?)?;
    builder.append_u32(stake.stake_at)?;
    builder.append_u32(FACTOR_ONE)?;
    builder.append_raw(&stake.adnl, 256)?;
    builder.checked_append_reference(stored_bytes(&signature.bytes)?)?;
    SliceData::load_builder(builder)
}

fn internal(
    src: &MsgAddressInt,
    dst: &MsgAddressInt,
    value: u64,
    body: SliceData,
    lt: u64,
    now: u32,
) -> Result<Cell> {
    let mut header = InternalMessageHeader::with_addresses_and_bounce(
        src.clone(),
        dst.clone(),
        CurrencyCollection::with_coins(value),
        true,
    );
    header.created_lt = lt.checked_sub(1_000).ok_or_else(|| anyhow!("logical time too small"))?;
    header.created_at = now;
    let mut message = Message::with_int_header(header);
    message.set_body(body);
    message.serialize()
}

fn op_body(op: u32, query_id: u64, coins: Option<u128>) -> Result<SliceData> {
    let mut builder = BuilderData::new();
    builder.append_u32(op)?;
    builder.append_u64(query_id)?;
    if let Some(coins) = coins {
        rtos_block::Coins::from(u64::try_from(coins)?).write_to(&mut builder)?;
    }
    SliceData::load_builder(builder)
}

/// Task Escrow data as `task-escrow-code.fc` stores it, for an open task with
/// an assigned agent and a verifier.
fn escrow_data(
    creator: &MsgAddressInt,
    agent: &MsgAddressInt,
    verifier: &MsgAddressInt,
    budget: u64,
    deadline: u64,
    review_period: u32,
    fallback_bps: u16,
) -> Result<Cell> {
    let mut permission = BuilderData::new();
    permission.append_raw(&sha256_digest(b"rtos-contract-corpus-v1:share permission"), 256)?;
    permission.append_raw(&[0; 32], 256)?;
    permission.append_u16(fallback_bps)?;
    permission.append_u64(0)?;
    let mut attestation = BuilderData::new();
    attestation.append_bit_zero()?;
    attestation.append_raw(&[0; 32], 256)?;
    let mut hashes = BuilderData::new();
    hashes.append_raw(&[0; 32], 256)?;
    hashes.append_raw(&[0; 32], 256)?;
    hashes.append_raw(&sha256_digest(b"rtos-contract-corpus-v1:share policy"), 256)?;
    hashes.append_u32(review_period)?;
    hashes.append_u64(0)?;
    hashes.checked_append_reference(permission.into_cell()?)?;
    hashes.checked_append_reference(attestation.into_cell()?)?;
    let mut data = BuilderData::new();
    creator.write_to(&mut data)?;
    data.append_bit_one()?;
    agent.write_to(&mut data)?;
    data.append_bit_one()?;
    verifier.write_to(&mut data)?;
    rtos_block::Coins::from(budget).write_to(&mut data)?;
    data.append_u64(deadline)?;
    data.append_u8(0)?;
    data.checked_append_reference(hashes.into_cell()?)?;
    data.into_cell()
}

fn standard(address: &rtos_block::MsgAddress, what: &str) -> Result<MsgAddressInt> {
    match address {
        rtos_block::MsgAddress::AddrStd(std) => Ok(MsgAddressInt::AddrStd(std.clone())),
        other => bail!("the {what} is not a standard address: {other}"),
    }
}

fn global_id(row: &Row, blobs: &Blobs) -> Result<i32> {
    let config = ConfigParams::with_root(blobs.get(&row.context["config"])?)?;
    match config.config(19)? {
        Some(ConfigParamEnum::ConfigParam19(id)) => Ok(i32::from_be_bytes(id.to_be_bytes())),
        Some(_) | None => bail!("the configuration has no global id"),
    }
}

/// A chained escrow step: id, note, sender, value, body (none for the
/// deployment) and the seconds since the previous step.
type Step = (&'static str, String, MsgAddressInt, u64, Option<SliceData>, u32);

/// A case: the context it runs in and what it shows.
struct Case {
    id: &'static str,
    note: String,
    context: Value,
}

fn with(
    base: &Row,
    message: &Cell,
    now: Option<u32>,
    shard: Option<&Cell>,
    lt: Option<u64>,
) -> Result<Value> {
    let mut context = base.context.as_object().ok_or_else(|| anyhow!("context"))?.clone();
    context.remove("tick_tock");
    context.insert("message".into(), Value::from(base64_encode(write_boc(message)?)));
    if let Some(now) = now {
        context.insert("now".into(), Value::from(now));
    }
    if let Some(shard) = shard {
        context.insert("shard_account".into(), Value::from(base64_encode(write_boc(shard)?)));
    }
    if let Some(lt) = lt {
        context.insert("lt".into(), Value::from(lt));
    }
    Ok(Value::Object(context))
}

fn run(blobs: &Blobs, context: &Value) -> Result<txn::Outcome> {
    let mut expanded = Map::new();
    for (key, value) in context.as_object().ok_or_else(|| anyhow!("context"))? {
        let value = match value {
            Value::Object(map) if map.contains_key("blob") => {
                Value::from(base64_encode(write_boc(&blobs.get(value)?)?))
            }
            other => other.clone(),
        };
        expanded.insert(key.clone(), value);
    }
    txn::execute_context(&Value::Object(expanded))
}

fn accepted(outcome: &txn::Outcome, what: &str) -> Result<(Transaction, Cell)> {
    match outcome {
        txn::Outcome::Accepted { transaction, shard_account, .. } => {
            Ok((Transaction::construct_from_cell(transaction.clone())?, shard_account.clone()))
        }
        txn::Outcome::Rejected(code) => bail!("{what} was rejected with exit {code}"),
        txn::Outcome::Error(_) => bail!("{what} failed"),
    }
}

fn first_out(transaction: &Transaction, what: &str) -> Result<Message> {
    ensure!(transaction.msg_count() >= 1, "{what} sent nothing");
    transaction.get_out_msg(0)?.ok_or_else(|| anyhow!("{what} has no first message"))
}

fn body_head(message: &Message) -> Result<(u32, u64)> {
    let mut body = message.body().ok_or_else(|| anyhow!("message without a body"))?.clone();
    Ok((body.get_next_u32()?, body.get_next_u64()?))
}

/// What each case must produce: a part of its phase combination and, for an
/// elector answer, the first outbound message's op and its 32-bit argument.
/// A case id, a part of its phase combination, and the expected answer.
type Expectation = (&'static str, &'static str, Option<(u32, u32)>);

const EXPECT: &[Expectation] = &[
    ("elector-tick-announces-election", "tick compute=vm:ok:exit0", None),
    ("pool-deposit-for-minimum-stake", "exit0 action=ok:0msgs", None),
    ("pool-signed-stake-order", "exit0 action=ok:1msgs", Some((NEW_STAKE, MLDSA44 as u32))),
    ("elector-pool-stake-accepted", "exit0 action=ok:1msgs", Some((STAKE_CONFIRMATION, 0))),
    ("pool-receives-stake-confirmation", "exit0 action=ok:0msgs", None),
    ("elector-same-key-other-account", "exit0 action=ok:1msgs", Some((STAKE_RETURN, 4))),
    ("elector-pool-stake-other-election", "exit0 action=ok:1msgs", Some((STAKE_RETURN, 3))),
    ("escrow-review-timeout-pays-agent", "exit0 action=ok:2msgs", None),
    ("escrow-review-timeout-early", "vm:fail:exit109", None),
    ("escrow-settle-after-review", "vm:fail:exit118", None),
    ("escrow-review-timeout-verifier-refund", "exit0 action=ok:1msgs", None),
    ("escrow-review-timeout-verifier-early", "vm:fail:exit109", None),
    ("escrow-dispute-after-review", "vm:fail:exit122", None),
    ("escrow-dispute-timeout-split", "exit0 action=ok:1msgs", None),
    ("escrow-dispute-timeout-later", "exit0 action=ok:1msgs", None),
    ("escrow-dispute-timeout-early", "vm:fail:exit136", None),
    ("escrow-dispute-timeout-fee-unpaid", "vm:fail:exit138", None),
    ("escrow-dispute-timeout-fee-exact", "exit0 action=ok:1msgs", None),
    ("escrow-resolve-after-dispute-deadline", "vm:fail:exit137", None),
    ("escrow-resolve-before-dispute-deadline", "exit0 action=ok:2msgs", None),
    ("escrow-share-deploy", "vm:ok:exit0:activated action=ok:0msgs", None),
    ("escrow-share-accept", "exit0 action=ok:0msgs", None),
    ("escrow-share-result", "exit0 action=ok:0msgs", None),
    ("escrow-share-dispute", "exit0 action=ok:0msgs", None),
    ("escrow-share-dispute-timeout", "exit0 action=ok:2msgs", None),
];

fn check_expectation(id: &str, combination: &str, outcome: &txn::Outcome) -> Result<()> {
    let (_, part, reply) = EXPECT
        .iter()
        .find(|(name, _, _)| *name == id)
        .ok_or_else(|| anyhow!("case {id} has no expectation"))?;
    ensure!(combination.contains(part), "case {id}: {combination} lacks {part}");
    if let Some((op, argument)) = reply {
        let (transaction, _) = accepted(outcome, id)?;
        let message = first_out(&transaction, id)?;
        let mut body = message.body().ok_or_else(|| anyhow!("{id}: reply without a body"))?.clone();
        let got_op = body.get_next_u32()?;
        let _query = body.get_next_u64()?;
        // A forwarded stake order carries the algorithm (16 bits) next; an
        // elector answer carries its 32-bit reason or comment.
        let got = if got_op == NEW_STAKE {
            u32::from(body.get_next_u16()?)
        } else {
            body.get_next_u32()?
        };
        ensure!(
            got_op == *op && got == *argument,
            "case {id}: answer {got_op:#x}/{got} instead of {op:#x}/{argument}"
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    rtos_vm::run_with_execution_stack("contract-corpus-variants", serve)?
}

fn serve() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [family, output] = args.as_slice() else {
        bail!("usage: contract_corpus_variants <contract-corpus.jsonl> <new-output-dir>");
    };
    let (family, output) = (Path::new(family), Path::new(output));
    ensure!(!output.exists(), "output must be a new directory");
    let text = std::fs::read_to_string(family).context("family file")?;
    let rows: Vec<Value> =
        text.lines().map(serde_json::from_str).collect::<std::result::Result<_, _>>()?;
    ensure!(!rows.is_empty(), "empty family");
    let stem = family
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".jsonl"))
        .ok_or_else(|| anyhow!("the family file must end in .jsonl"))?;
    let sidecar = family.with_file_name(format!("{stem}.blobs.json"));
    let mut blobs = Blobs(serde_json::from_slice(&std::fs::read(&sidecar).context("blobs")?)?);

    // Every real row must still reproduce its recorded effects. Authored rows
    // (these variants, once frozen into the family) are not a base.
    let mut real: BTreeMap<String, u64> = BTreeMap::new();
    let mut read = Vec::with_capacity(rows.len());
    for (index, row) in rows.iter().enumerate() {
        match row["metadata"]["source"].as_str() {
            Some("replay") => {}
            Some("authored") => continue,
            other => bail!("row {index} has an unexpected source {other:?}"),
        }
        let outcome = txn::execute_context(&blobs.expand(&row["context"])?)?;
        ensure!(effects(&outcome) == row["effects"], "real row {index} differs");
        if let txn::Outcome::Accepted { transaction, .. } = &outcome {
            let entry = real.entry(combination(&phases(transaction)?)).or_insert(0);
            *entry = entry.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
        }
        read.push(read_row(row, &blobs)?);
    }

    let code = |row: &Row, hash: &str| row.code_hash.as_deref() == Some(hash);
    let mut cases: Vec<Case> = Vec::new();

    // (a) A signed stake through the pool, accepted by the elector.
    let pool_row = read
        .iter()
        .find(|row| code(row, POOL_CODE) && row.body_head() == Some((NEW_STAKE, FORWARDED_QUERY)))
        .ok_or_else(|| anyhow!("no forwarded stake order on the pool"))?;
    let pool = pool_row.address.clone().ok_or_else(|| anyhow!("pool address"))?;
    let controller = pool_row.src().ok_or_else(|| anyhow!("stake order without a sender"))?;
    let elector_row = read
        .iter()
        .find(|row| {
            row.address.as_ref().map(account_hex).as_deref() == Some(ELECTOR)
                && row.src().as_ref() == Some(&pool)
                && row.body_head() == Some((NEW_STAKE, FORWARDED_QUERY))
        })
        .ok_or_else(|| anyhow!("no forwarded stake on the elector"))?;
    // The run's bootstrap validator set is valid far beyond the window, so the
    // elector holds no election there. Its own tick at the first second of the
    // election period announces one on its real state and configuration.
    let elector_data = elector_row.data.as_ref().ok_or_else(|| anyhow!("elector data"))?;
    ensure!(
        read_election(elector_data)?.is_none(),
        "the captured elector already holds an election"
    );
    let config = ConfigParams::with_root(blobs.get(&elector_row.context["config"])?)?;
    let begin_before = match config.config(15)? {
        Some(ConfigParamEnum::ConfigParam15(timing)) => timing.elections_start_before,
        Some(_) | None => bail!("the configuration has no election timing"),
    };
    let election_start = config
        .validator_set()?
        .utime_until()
        .checked_sub(begin_before)
        .ok_or_else(|| anyhow!("the election period starts before the epoch"))?;
    ensure!(election_start > elector_row.now()?, "the election period began in the window");
    let tick_lt = elector_row.lt()?;
    let mut tick = elector_row.context.as_object().ok_or_else(|| anyhow!("context"))?.clone();
    tick.remove("message");
    tick.insert("tick_tock".into(), Value::from("tick"));
    tick.insert("now".into(), Value::from(election_start));
    let tick = Value::Object(tick);
    let (_, elector_ticked) = accepted(&run(&blobs, &tick)?, "the elector's tick")?;
    let ticked_data = ShardAccount::construct_from_cell(elector_ticked.clone())?
        .read_account()?
        .get_data()
        .ok_or_else(|| anyhow!("elector data after the tick"))?;
    let (elect_at, min_stake, total_stake) =
        read_election(&ticked_data)?.ok_or_else(|| anyhow!("the tick announced no election"))?;
    cases.push(Case {
        id: "elector-tick-announces-election",
        note: format!(
            "the elector's tick at the first second of the election period ({election_start}, \
             the validator set's end less elections_start_before): election {elect_at} opens"
        ),
        context: tick,
    });
    let stake_now = election_start.checked_add(5).ok_or_else(|| anyhow!("now"))?;
    let stake_lt = tick_lt.checked_add(10).ok_or_else(|| anyhow!("lt"))?;
    let global = global_id(pool_row, &blobs)?;
    eprintln!(
        "election {elect_at}: min stake {min_stake}, total {total_stake}; global id {global}"
    );
    let seed = sha256_digest(b"n6-validator-seed-0");
    let signer = ConsensusKeyStore::from_seed(&seed, u32::MAX)
        .map_err(|e| anyhow!("harness validator key: {e}"))?;
    let adnl: [u8; 32] = sha256_digest(b"rtos-contract-corpus-v1:pool stake adnl");
    let real_order = pool_row.message.as_ref().ok_or_else(|| anyhow!("order"))?;
    let order_value = real_order
        .int_header()
        .map(|h| h.value.coins.as_u128())
        .ok_or_else(|| anyhow!("the stake order is not internal"))?;
    let order_value = u64::try_from(order_value)?;
    // The run's pool holds about 100 TOS, below the configured minimum stake.
    // A plain deposit from the Genesis wallet tops it up first.
    let deposit = u64::try_from(min_stake)?
        .checked_add(10 * ONE_TOS)
        .ok_or_else(|| anyhow!("deposit overflow"))?;
    let genesis_wallet = MsgAddressInt::standard(-1, [0u8; 32]);
    let credit = {
        let mut header = InternalMessageHeader::with_addresses_and_bounce(
            genesis_wallet,
            pool.clone(),
            CurrencyCollection::with_coins(deposit),
            false,
        );
        header.created_lt =
            pool_row.lt()?.checked_sub(1_000).ok_or_else(|| anyhow!("logical time too small"))?;
        header.created_at = pool_row.now()?;
        Message::with_int_header(header).serialize()?
    };
    let credit_context = with(pool_row, &credit, None, None, None)?;
    let (_, pool_funded) = accepted(&run(&blobs, &credit_context)?, "the pool deposit")?;
    cases.push(Case {
        id: "pool-deposit-for-minimum-stake",
        note: format!(
            "a plain deposit of {deposit} nanotons from the Genesis wallet to the run's pool, \
             which held less than the minimum stake ({min_stake})"
        ),
        context: credit_context,
    });
    let order_lt = pool_row.lt()?.checked_add(10).ok_or_else(|| anyhow!("lt"))?;
    let pool_balance = u64::try_from(
        ShardAccount::construct_from_cell(pool_funded.clone())?
            .read_account()?
            .balance_checked()
            .coins
            .as_u128(),
    )?;
    // The largest stake the pool admits, keeping its storage reserve.
    let stake_amount = pool_balance
        .checked_sub(ONE_TOS)
        .and_then(|left| left.checked_sub(ONE_TOS))
        .ok_or_else(|| anyhow!("the pool cannot stake"))?;
    ensure!(u128::from(stake_amount) >= min_stake, "the pool holds less than the minimum stake");
    let order = |query_id: u64, stake_at: u32| -> Result<Cell> {
        internal(
            &controller,
            &pool,
            order_value,
            stake_body(Stake {
                signer: &signer,
                global_id: global,
                query_id,
                pool_amount: Some(stake_amount),
                stake_at,
                source: &pool,
                adnl,
            })?,
            order_lt,
            pool_row.now()?,
        )
    };
    let signed_order = order(FORWARDED_QUERY, elect_at)?;
    let pool_context = with(pool_row, &signed_order, None, Some(&pool_funded), Some(order_lt))?;
    let (pool_txn, pool_after) = accepted(&run(&blobs, &pool_context)?, "the signed pool order")?;
    let forwarded = first_out(&pool_txn, "the pool")?;
    ensure!(
        body_head(&forwarded)? == (NEW_STAKE, FORWARDED_QUERY),
        "the pool forwarded another body"
    );
    cases.push(Case {
        id: "pool-signed-stake-order",
        note: format!(
            "the controller orders a stake of {stake_amount} nanotons for election {elect_at}, \
             signed with harness validator 0's ML-DSA-44 consensus key over the pool's address: \
             the pool forwards it to the elector"
        ),
        context: pool_context,
    });
    let elector_context = with(
        elector_row,
        &forwarded.serialize()?,
        Some(stake_now),
        Some(&elector_ticked),
        Some(stake_lt),
    )?;
    let (elector_txn, elector_after) =
        accepted(&run(&blobs, &elector_context)?, "the forwarded signed stake")?;
    let confirmation = first_out(&elector_txn, "the elector")?;
    let (reply_op, reply_query) = body_head(&confirmation)?;
    ensure!(
        reply_op == STAKE_CONFIRMATION && reply_query == FORWARDED_QUERY,
        "the elector answered {reply_op:#x} instead of confirming the stake"
    );
    ensure!(
        read_election(&{
            ShardAccount::construct_from_cell(elector_after.clone())?
                .read_account()?
                .get_data()
                .ok_or_else(|| anyhow!("elector data after the stake"))?
        })?
        .map(|(_, _, total)| total > total_stake)
            == Some(true),
        "the elector's total stake did not grow"
    );
    cases.push(Case {
        id: "elector-pool-stake-accepted",
        note: "the pool's forwarded order on the elector's state after the announcing tick, \
               five seconds into the election: the signature verifies, the pool becomes a member \
               and the elector confirms"
            .into(),
        context: elector_context,
    });
    let reply_lt = stake_lt.checked_add(10).ok_or_else(|| anyhow!("lt"))?;
    let reply_now = stake_now.checked_add(5).ok_or_else(|| anyhow!("now"))?;
    let pool_lt = order_lt.checked_add(10).ok_or_else(|| anyhow!("lt"))?;
    let pool_now = pool_row.now()?.checked_add(5).ok_or_else(|| anyhow!("now"))?;
    cases.push(Case {
        id: "pool-receives-stake-confirmation",
        note: "the elector's confirmation delivered to the pool after its forward, at the \
               pool's own block time"
            .into(),
        context: with(
            pool_row,
            &confirmation.serialize()?,
            Some(pool_now),
            Some(&pool_after),
            Some(pool_lt),
        )?,
    });
    let same_key_other_account = internal(
        &controller,
        &elector_row.address.clone().ok_or_else(|| anyhow!("elector address"))?,
        stake_amount,
        stake_body(Stake {
            signer: &signer,
            global_id: global,
            query_id: 21,
            pool_amount: None,
            stake_at: elect_at,
            source: &controller,
            adnl: sha256_digest(b"rtos-contract-corpus-v1:direct stake adnl"),
        })?,
        reply_lt,
        reply_now,
    )?;
    cases.push(Case {
        id: "elector-same-key-other-account",
        note: "after the pool's stake, the controller stakes directly under the same key with a \
               valid signature: one key stakes from one account only, the stake is returned (4)"
            .into(),
        context: with(
            elector_row,
            &same_key_other_account,
            Some(reply_now),
            Some(&elector_after),
            Some(reply_lt),
        )?,
    });
    let wrong_election =
        order(FORWARDED_QUERY, elect_at.checked_add(1).ok_or_else(|| anyhow!("elect_at"))?)?;
    let pool_context = with(pool_row, &wrong_election, None, Some(&pool_funded), Some(order_lt))?;
    let (pool_txn, _) = accepted(&run(&blobs, &pool_context)?, "the order for another election")?;
    let forwarded = first_out(&pool_txn, "the pool")?;
    cases.push(Case {
        id: "elector-pool-stake-other-election",
        note: "a validly signed pool stake naming another election: the stake is returned (3)"
            .into(),
        context: with(
            elector_row,
            &forwarded.serialize()?,
            Some(stake_now),
            Some(&elector_ticked),
            Some(stake_lt),
        )?,
    });

    // (b) and (c) The escrow timeouts on captured escrow states.
    let escrow_rows: Vec<(&Row, Escrow)> = read
        .iter()
        .filter(|row| code(row, ESCROW_CODE))
        .map(|row| {
            let data = row.data.as_ref().ok_or_else(|| anyhow!("escrow without data"))?;
            Ok((row, read_escrow(data)?))
        })
        .collect::<Result<_>>()?;
    let find = |status: u8, verifier: bool| {
        escrow_rows
            .iter()
            .find(|(_, e)| e.status == status && e.has_verifier == verifier)
            .ok_or_else(|| anyhow!("no escrow with status {status} (verifier {verifier})"))
    };
    let caller_of = |row: &Row| row.src().ok_or_else(|| anyhow!("escrow row without a sender"));
    let at = |deadline: u64, delta: i64| -> Result<u32> {
        let shifted = if delta >= 0 {
            deadline.checked_add(delta.unsigned_abs())
        } else {
            deadline.checked_sub(delta.unsigned_abs())
        };
        Ok(u32::try_from(shifted.ok_or_else(|| anyhow!("deadline overflow"))?)?)
    };

    // (c) The submitted-result timeout.
    for (verifier, label) in [(false, "without"), (true, "with")] {
        let (row, escrow) = find(STATUS_SUBMITTED, verifier)?;
        ensure!(u64::from(row.now()?) < escrow.review_deadline, "the captured review has ended");
        let caller = caller_of(row)?;
        let dst = row.address.clone().ok_or_else(|| anyhow!("escrow address"))?;
        let timeout = |now: u32| {
            internal(&caller, &dst, ONE_TOS, op_body(ESCROW_TIMEOUT, 31, None)?, row.lt()?, now)
        };
        let deadline = escrow.review_deadline;
        let (at_id, before_id, outcome) = if verifier {
            (
                "escrow-review-timeout-verifier-refund",
                "escrow-review-timeout-verifier-early",
                "the budget returns to the creator and the task expires",
            )
        } else {
            (
                "escrow-review-timeout-pays-agent",
                "escrow-review-timeout-early",
                "the budget is paid to the agent and the task is settled",
            )
        };
        cases.push(Case {
            id: at_id,
            note: format!(
                "timeout of a submitted result {label} a verifier at its review deadline \
                 ({deadline}): {outcome}"
            ),
            context: with(row, &timeout(at(deadline, 0)?)?, Some(at(deadline, 0)?), None, None)?,
        });
        cases.push(Case {
            id: before_id,
            note: format!(
                "timeout of a submitted result {label} a verifier one second before its review \
                 deadline: refused (109)"
            ),
            context: with(row, &timeout(at(deadline, -1)?)?, Some(at(deadline, -1)?), None, None)?,
        });
        if !verifier {
            let creator = standard(&escrow.creator, "creator")?;
            let settle = internal(
                &creator,
                &dst,
                ONE_TOS,
                op_body(ESCROW_SETTLE, 32, Some(escrow.budget))?,
                row.lt()?,
                at(deadline, 0)?,
            )?;
            cases.push(Case {
                id: "escrow-settle-after-review",
                note: "the creator settles at the review deadline: the window has closed (118)"
                    .into(),
                context: with(row, &settle, Some(at(deadline, 0)?), None, None)?,
            });
        } else {
            let mut body = BuilderData::new();
            body.append_u32(ESCROW_DISPUTE)?;
            body.append_u64(33)?;
            body.append_raw(&sha256_digest(b"rtos-contract-corpus-v1:late dispute"), 256)?;
            let dispute = internal(
                &standard(&escrow.creator, "creator")?,
                &dst,
                ONE_TOS,
                SliceData::load_builder(body)?,
                row.lt()?,
                at(deadline, 0)?,
            )?;
            cases.push(Case {
                id: "escrow-dispute-after-review",
                note: "the creator disputes at the review deadline: the window has closed (122)"
                    .into(),
                context: with(row, &dispute, Some(at(deadline, 0)?), None, None)?,
            });
        }
    }

    // (b) The dispute fallback.
    let (row, escrow) = find(STATUS_DISPUTED, true)?;
    let deadline = escrow.dispute_deadline;
    ensure!(u64::from(row.now()?) < deadline, "the captured dispute has ended");
    let caller = caller_of(row)?;
    let dst = row.address.clone().ok_or_else(|| anyhow!("escrow address"))?;
    let fallback = |value: u64, now: u32| {
        internal(&caller, &dst, value, op_body(ESCROW_DISPUTE_TIMEOUT, 41, None)?, row.lt()?, now)
    };
    cases.push(Case {
        id: "escrow-dispute-timeout-split",
        note: format!(
            "the dispute fallback at the dispute deadline ({deadline}, seven days after the \
             dispute) carrying 1 TOS for its fees: the agent receives {} basis points of the \
             budget and the creator the rest; the task is settled",
            escrow.fallback_bps
        ),
        context: with(
            row,
            &fallback(ONE_TOS, at(deadline, 0)?)?,
            Some(at(deadline, 0)?),
            None,
            None,
        )?,
    });
    cases.push(Case {
        id: "escrow-dispute-timeout-later",
        note: "the dispute fallback a day after the dispute deadline".into(),
        context: with(
            row,
            &fallback(ONE_TOS, at(deadline, 86_400)?)?,
            Some(at(deadline, 86_400)?),
            None,
            None,
        )?,
    });
    cases.push(Case {
        id: "escrow-dispute-timeout-early",
        note: "the dispute fallback one second before the dispute deadline: the window is open \
               (136)"
            .into(),
        context: with(
            row,
            &fallback(ONE_TOS, at(deadline, -1)?)?,
            Some(at(deadline, -1)?),
            None,
            None,
        )?,
    });
    // The fee dispute_timeout charges: its gas and two masterchain forwards.
    let config = ConfigParams::with_root(blobs.get(&row.context["config"])?)?;
    let forward = config.fwd_prices(true)?.calc_fwd_fee(0, 0);
    let fee = config
        .gas_prices(true)?
        .calc_gas_fee(20_000)?
        .checked_add(forward)
        .and_then(|fee| fee.checked_add(forward))
        .ok_or_else(|| anyhow!("fee overflow"))?;
    let fee = u64::try_from(fee)?;
    let short = fee.checked_sub(1).ok_or_else(|| anyhow!("zero fee"))?;
    cases.push(Case {
        id: "escrow-dispute-timeout-fee-unpaid",
        note: format!(
            "the dispute fallback at the deadline carrying {short} nanotons, one less than its \
             fees ({fee}: 20000 gas and two masterchain forwards): refused (138)"
        ),
        context: with(
            row,
            &fallback(short, at(deadline, 0)?)?,
            Some(at(deadline, 0)?),
            None,
            None,
        )?,
    });
    cases.push(Case {
        id: "escrow-dispute-timeout-fee-exact",
        note: format!(
            "the dispute fallback at the deadline carrying exactly its fees ({fee} nanotons)"
        ),
        context: with(row, &fallback(fee, at(deadline, 0)?)?, Some(at(deadline, 0)?), None, None)?,
    });
    ensure!(escrow.has_verifier, "the disputed escrow has no verifier");
    let verifier = standard(&escrow.verifier, "verifier")?;
    let resolve = internal(
        &verifier,
        &dst,
        ONE_TOS,
        op_body(ESCROW_RESOLVE, 42, Some(escrow.budget))?,
        row.lt()?,
        at(deadline, 0)?,
    )?;
    cases.push(Case {
        id: "escrow-resolve-after-dispute-deadline",
        note: "the verifier resolves at the dispute deadline: only the fallback may end the \
               dispute (137)"
            .into(),
        context: with(row, &resolve, Some(at(deadline, 0)?), None, None)?,
    });
    let resolve_before = internal(
        &verifier,
        &dst,
        ONE_TOS,
        op_body(ESCROW_RESOLVE, 43, Some(escrow.budget))?,
        row.lt()?,
        at(deadline, -1)?,
    )?;
    cases.push(Case {
        id: "escrow-resolve-before-dispute-deadline",
        note: "the verifier resolves the whole budget one second before the dispute deadline: \
               paid to the agent, settled"
            .into(),
        context: with(row, &resolve_before, Some(at(deadline, -1)?), None, None)?,
    });

    // The run deployed every escrow with no fallback share, so its fallback
    // pays the agent nothing. The same code, deployed by the same creator for
    // the same agent and verifier with a 25% share, is driven from deployment
    // through acceptance, result and dispute to the fallback, each step on the
    // account the previous one left.
    let code_cell = {
        let account = ShardAccount::construct_from_cell(blobs.get(&row.context["shard_account"])?)?
            .read_account()?;
        account.get_code().ok_or_else(|| anyhow!("escrow code"))?
    };
    let creator = standard(&escrow.creator, "creator")?;
    let agent = standard(&escrow.agent, "agent")?;
    let budget = 10 * ONE_TOS;
    let review_period: u32 = 3_600;
    let start = row.now()?;
    let task_deadline =
        u64::from(start).checked_add(86_400).ok_or_else(|| anyhow!("deadline overflow"))?;
    let data =
        escrow_data(&creator, &agent, &verifier, budget, task_deadline, review_period, SHARE_BPS)?;
    let init = rtos_block::StateInit::with_code_and_data(code_cell, data);
    let shared = MsgAddressInt::standard(-1, init.hash()?.as_slice());
    let mut lt = row.lt()?.checked_add(100).ok_or_else(|| anyhow!("lt"))?;
    let mut now = start;
    let mut account = ShardAccount::default().serialize()?;
    let steps: [Step; 5] = [
        (
            "escrow-share-deploy",
            format!(
                "the creator deploys an escrow of the run's code with a {SHARE_BPS} basis \
                     point fallback share for the run's agent and verifier"
            ),
            creator.clone(),
            budget.checked_add(2 * ONE_TOS).ok_or_else(|| anyhow!("value"))?,
            None,
            0,
        ),
        (
            "escrow-share-accept",
            "the assigned agent accepts".into(),
            agent.clone(),
            ONE_TOS,
            Some(op_body(0x5441_5301, 51, None)?),
            5,
        ),
        (
            "escrow-share-result",
            "the agent submits its result".into(),
            agent.clone(),
            ONE_TOS,
            Some({
                let mut body = BuilderData::new();
                body.append_u32(0x5441_5302)?;
                body.append_u64(52)?;
                body.append_raw(&sha256_digest(b"rtos-contract-corpus-v1:share result"), 256)?;
                body.append_raw(&sha256_digest(b"rtos-contract-corpus-v1:share evidence"), 256)?;
                SliceData::load_builder(body)?
            }),
            5,
        ),
        (
            "escrow-share-dispute",
            "the creator disputes the result".into(),
            creator.clone(),
            ONE_TOS,
            Some({
                let mut body = BuilderData::new();
                body.append_u32(ESCROW_DISPUTE)?;
                body.append_u64(53)?;
                body.append_raw(&sha256_digest(b"rtos-contract-corpus-v1:share dispute"), 256)?;
                SliceData::load_builder(body)?
            }),
            5,
        ),
        (
            "escrow-share-dispute-timeout",
            format!(
                "the fallback at the dispute deadline, seven days later, carrying its fees \
                     ({fee} nanotons): the agent receives {SHARE_BPS} basis points of the budget \
                     and the creator the rest"
            ),
            agent.clone(),
            fee,
            Some(op_body(ESCROW_DISPUTE_TIMEOUT, 54, None)?),
            604_800,
        ),
    ];
    for (id, note, src, value, body, delay) in steps {
        now = now.checked_add(delay).ok_or_else(|| anyhow!("now"))?;
        lt = lt.checked_add(10).ok_or_else(|| anyhow!("lt"))?;
        let mut header = InternalMessageHeader::with_addresses_and_bounce(
            src,
            shared.clone(),
            CurrencyCollection::with_coins(value),
            body.is_some(),
        );
        header.created_lt = lt.checked_sub(1_000).ok_or_else(|| anyhow!("lt"))?;
        header.created_at = now;
        let mut message = Message::with_int_header(header);
        match body {
            Some(body) => message.set_body(body),
            None => message.set_state_init(init.clone()),
        }
        let context = with(row, &message.serialize()?, Some(now), Some(&account), Some(lt))?;
        let (_, after) = accepted(&run(&blobs, &context)?, id)?;
        account = after;
        cases.push(Case { id, note, context });
    }

    // Run every case.
    let mut out_rows = Vec::new();
    let mut variants: BTreeMap<String, u64> = BTreeMap::new();
    for case in cases {
        let mut stored = Map::new();
        for (key, value) in case.context.as_object().ok_or_else(|| anyhow!("context"))? {
            let value = match (key.as_str(), value) {
                ("message" | "shard_account" | "config", Value::String(text)) => {
                    blobs.add(&read_single_root_boc(base64_decode(text)?)?)?
                }
                _ => value.clone(),
            };
            stored.insert(key.clone(), value);
        }
        let stored = Value::Object(stored);
        let outcome = run(&blobs, &stored)?;
        let described = match &outcome {
            txn::Outcome::Accepted { transaction, .. } => phases(transaction)?,
            txn::Outcome::Rejected(code) => {
                json!({"kind": "rejected", "compute": format!("exit{code}")})
            }
            txn::Outcome::Error(_) => json!({"kind": "error"}),
        };
        let entry = variants.entry(combination(&described)).or_insert(0);
        *entry = entry.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
        eprintln!("{}: {}", case.id, combination(&described));
        check_expectation(case.id, &combination(&described), &outcome)?;
        out_rows.push(json!({
            "id": case.id, "note": case.note, "context": stored,
            "effects": effects(&outcome), "phases": described,
        }));
    }

    std::fs::create_dir_all(output)?;
    let mut lines = String::new();
    for row in &out_rows {
        lines.push_str(&serde_json::to_string(row)?);
        lines.push('\n');
    }
    std::fs::write(output.join("contexts.jsonl"), lines)?;
    std::fs::write(output.join("contexts.blobs.json"), serde_json::to_string(&blobs.0)?)?;
    let new: Vec<&String> = variants.keys().filter(|k| !real.contains_key(*k)).collect();
    let summary = json!({
        "real_rows": read.len(),
        "real_combinations": real,
        "variants": out_rows.len(),
        "variant_combinations": variants,
        "combinations_not_in_the_window": new,
    });
    std::fs::write(output.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
