// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Transaction variants on the real accounts of a replayed local-network window.
//!
//! `local_network_txn_variants <replay-dir> <new-output-dir>` reads the output
//! of `local_network_txn_replay` and builds contexts the window itself does
//! not contain, on the same configuration, accounts, block time, logical time
//! and seed as real transactions: messages to the elector and the
//! configuration contract that take their refusal, reply, exception and
//! bounce paths, wallet externals with a bad signature or a used sequence
//! number, credits, deployments and messages to accounts that do not exist,
//! a late storage phase, and too little value for gas or for the bounce.
//!
//! Every context runs through the Rust transaction target. `contexts.jsonl`
//! keeps the context, its effects and the phases of the resulting
//! transaction (credit, storage, compute, action and bounce, with exit and
//! result codes, fees and status change); `summary.json` counts the phase
//! combinations of the variants and of the real window. The native reference
//! check (`ci/conformance/local_network_txn_reference.py --variants`) then
//! requires identical effects.
#[allow(dead_code)]
#[path = "txn_conformance.rs"]
mod txn;

use anyhow::{anyhow, bail, ensure, Context, Result};
use rtos_block::{
    base64_decode, base64_encode, ed25519_create_private_key, ed25519_create_public_key,
    ed25519_expand_private_key, ed25519_sign_with_secret, read_single_root_boc, sha256_digest,
    write_boc, AccountStatus, BuilderData, Cell, Coins, CurrencyCollection, Deserializable,
    ExternalInboundMessageHeader, GetRepresentationHash, IBitstring, InternalMessageHeader,
    Message, MsgAddressExt, MsgAddressInt, Serializable, ShardAccount, SliceData, StateInit,
    TrBouncePhase, TrComputePhase, Transaction, TransactionDescr, UInt256,
};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

const ELECTOR: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const CONFIG: &str = "5555555555555555555555555555555555555555555555555555555555555555";
const ONE_TOS: u64 = 1_000_000_000;
/// Three years of storage at the network's prices.
const LATE_STORAGE_SECONDS: u32 = 3 * 365 * 24 * 3600;
/// A block time decades after the window, for storage debt.
const LATE_NOW: u32 = 4_000_000_000;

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

fn address(hex: &str) -> Result<MsgAddressInt> {
    let id: UInt256 = hex.parse().map_err(|e| anyhow!("address {hex}: {e}"))?;
    Ok(MsgAddressInt::standard(-1, id))
}

fn body(op: Option<u32>, query_id: Option<u64>, tail_bits: &[(u64, usize)]) -> Result<SliceData> {
    let mut builder = BuilderData::new();
    if let Some(op) = op {
        builder.append_u32(op)?;
    }
    if let Some(query_id) = query_id {
        builder.append_u64(query_id)?;
    }
    for (value, bits) in tail_bits {
        builder.append_bits(*value as usize, *bits)?;
    }
    SliceData::load_builder(builder)
}

struct Internal<'a> {
    src: &'a MsgAddressInt,
    dst: &'a MsgAddressInt,
    value: u64,
    bounce: bool,
    bounced: bool,
    body: Option<SliceData>,
    init: Option<StateInit>,
}

fn internal(spec: Internal<'_>, lt: u64, now: u32) -> Result<Cell> {
    let mut header = InternalMessageHeader::with_addresses_and_bounce(
        spec.src.clone(),
        spec.dst.clone(),
        CurrencyCollection::with_coins(spec.value),
        spec.bounce,
    );
    header.bounced = spec.bounced;
    header.created_lt = lt.checked_sub(1_000).ok_or_else(|| anyhow!("logical time too small"))?;
    header.created_at = now;
    let mut message = Message::with_int_header(header);
    if let Some(body) = spec.body {
        message.set_body(body);
    }
    if let Some(init) = spec.init {
        message.set_state_init(init);
    }
    message.serialize()
}

fn external(dst: &MsgAddressInt, body: Option<SliceData>, init: Option<StateInit>) -> Result<Cell> {
    let header = ExternalInboundMessageHeader {
        src: MsgAddressExt::default(),
        dst: dst.clone(),
        import_fee: Coins::zero(),
    };
    let mut message = Message::with_ext_in_header(header);
    if let Some(body) = body {
        message.set_body(body);
    }
    if let Some(init) = init {
        message.set_state_init(init);
    }
    message.serialize()
}

fn status(status: &AccountStatus) -> &'static str {
    match status {
        AccountStatus::AccStateUninit => "uninit",
        AccountStatus::AccStateFrozen => "frozen",
        AccountStatus::AccStateActive => "active",
        AccountStatus::AccStateNonexist => "nonexist",
    }
}

/// The phases of a transaction, as a stable description.
fn phases(cell: &Cell) -> Result<Value> {
    let transaction = Transaction::construct_from_cell(cell.clone())?;
    let statuses =
        format!("{}->{}", status(&transaction.orig_status), status(&transaction.end_status));
    let out_msgs = transaction.msg_count();
    Ok(match transaction.read_description()? {
        TransactionDescr::Ordinary(descr) => {
            let compute = match &descr.compute_ph {
                TrComputePhase::Skipped(skipped) => format!("skipped:{:?}", skipped.reason),
                TrComputePhase::Vm(vm) => format!(
                    "vm:{}:exit{}{}",
                    if vm.success { "ok" } else { "fail" },
                    vm.exit_code,
                    if vm.account_activated { ":activated" } else { "" }
                ),
            };
            let action = match &descr.action {
                None => "none".to_string(),
                Some(action) if action.success => {
                    format!("ok:{}msgs", action.msgs_created)
                }
                Some(action) => format!(
                    "fail:{}{}{}",
                    action.result_code,
                    if action.no_funds { ":nofunds" } else { "" },
                    if action.valid { "" } else { ":invalid" }
                ),
            };
            let bounce = match &descr.bounce {
                None => "none",
                Some(TrBouncePhase::Negfunds) => "negfunds",
                Some(TrBouncePhase::Nofunds(_)) => "nofunds",
                Some(TrBouncePhase::Ok(_)) => "ok",
            };
            let storage = match &descr.storage_ph {
                None => "none".to_string(),
                Some(storage) => format!(
                    "{}{}:{:?}",
                    if storage.storage_fees_collected.is_zero() { "free" } else { "fees" },
                    if storage.storage_fees_due.is_some() { ":due" } else { "" },
                    storage.status_change
                ),
            };
            json!({
                "kind": "ordinary",
                "credit_first": descr.credit_first,
                "credit": descr.credit_ph.is_some(),
                "storage": storage,
                "compute": compute,
                "action": action,
                "bounce": bounce,
                "aborted": descr.aborted,
                "destroyed": descr.destroyed,
                "out_msgs": out_msgs,
                "status": statuses,
            })
        }
        TransactionDescr::TickTock(descr) => {
            let compute = match &descr.compute_ph {
                TrComputePhase::Skipped(skipped) => format!("skipped:{:?}", skipped.reason),
                TrComputePhase::Vm(vm) => {
                    format!("vm:{}:exit{}", if vm.success { "ok" } else { "fail" }, vm.exit_code)
                }
            };
            json!({
                "kind": format!("{:?}", descr.tt).to_lowercase(),
                "compute": compute,
                "action": descr.action.as_ref().map(|a| a.success),
                "aborted": descr.aborted,
                "out_msgs": out_msgs,
                "status": statuses,
            })
        }
        other => bail!("unexpected transaction kind {other:?}"),
    })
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
        txn::Outcome::Error => json!({"outcome": "error"}),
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

struct Base {
    context: Value,
    message: Option<Message>,
}

fn row_base(row: &Value, blobs: &Blobs) -> Result<Base> {
    let context = row["context"].clone();
    let message = match context.get("message") {
        Some(value) => Some(Message::construct_from_cell(blobs.get(value)?)?),
        None => None,
    };
    Ok(Base { context, message })
}

fn dst_hex(message: &Message) -> Option<String> {
    message
        .dst_ref()
        .map(|dst| format!("{:x}", UInt256::from_slice(&dst.address().get_bytestring(0))))
}

fn main() -> Result<()> {
    rtos_vm::run_with_execution_stack("local-network-txn-variants", variants)?
}

fn variants() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        bail!("usage: local_network_txn_variants <replay-dir> <new-output-dir>");
    };
    let (input, output) = (Path::new(input), Path::new(output));
    ensure!(!output.exists(), "output must be a new directory");
    let text = std::fs::read_to_string(input.join("contexts.jsonl")).context("contexts.jsonl")?;
    let rows: Vec<Value> =
        text.lines().map(serde_json::from_str).collect::<std::result::Result<_, _>>()?;
    let mut blobs =
        Blobs(serde_json::from_slice(&std::fs::read(input.join("contexts.blobs.json"))?)?);
    ensure!(!rows.is_empty(), "empty replay");

    // The phase combinations of the real window, and the base contexts.
    let mut real: BTreeMap<String, u64> = BTreeMap::new();
    let mut elector_stake = None;
    let mut config_tick = None;
    let mut wallet_rows: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, row) in rows.iter().enumerate() {
        let base = row_base(row, &blobs)?;
        let outcome = txn::execute_context(&blobs.expand(&base.context)?)?;
        let txn::Outcome::Accepted { transaction, .. } = &outcome else {
            bail!("real row {index} is not accepted");
        };
        ensure!(effects(&outcome) == row["effects"], "real row {index} differs");
        let entry = real.entry(combination(&phases(transaction)?)).or_insert(0);
        *entry = entry.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
        match &base.message {
            Some(message) => {
                let dst = dst_hex(message).ok_or_else(|| anyhow!("message without destination"))?;
                if dst == ELECTOR && message.int_header().is_some() && message.body().is_some() {
                    elector_stake = Some(base);
                } else if dst != ELECTOR && dst != CONFIG && message.ext_in_header().is_some() {
                    wallet_rows.entry(dst).or_default().push(index);
                }
            }
            None => {
                let shard =
                    ShardAccount::construct_from_cell(blobs.get(&base.context["shard_account"])?)?;
                let account = shard.read_account()?;
                let hex = account
                    .get_addr()
                    .map(|a| format!("{:x}", UInt256::from_slice(&a.address().get_bytestring(0))));
                if hex.as_deref() == Some(CONFIG) {
                    config_tick = Some(base);
                }
            }
        }
    }
    let elector = elector_stake.ok_or_else(|| anyhow!("no stake message to the elector"))?;
    // The wallet with the most externals in the window, from its first one.
    let wallet_indices = wallet_rows
        .values()
        .max_by_key(|indices| indices.len())
        .ok_or_else(|| anyhow!("no wallet external"))?;
    let wallet = row_base(&rows[wallet_indices[0]], &blobs)?;
    let wallet_after = wallet_indices.get(1).map(|i| rows[*i]["context"]["shard_account"].clone());
    let config_base = config_tick.ok_or_else(|| anyhow!("no configuration tick or tock"))?;
    let stake = elector.message.clone().ok_or_else(|| anyhow!("stake message"))?;
    let wallet_message = wallet.message.clone().ok_or_else(|| anyhow!("wallet message"))?;
    let wallet_hex = dst_hex(&wallet_message).ok_or_else(|| anyhow!("wallet address"))?;
    let wallet_addr = address(&wallet_hex)?;
    let elector_addr = address(ELECTOR)?;
    let config_addr = address(CONFIG)?;
    let stake_src = stake.src().ok_or_else(|| anyhow!("stake without source"))?;
    let wallet_account =
        ShardAccount::construct_from_cell(blobs.get(&wallet.context["shard_account"])?)?
            .read_account()?;
    let wallet_code = wallet_account.get_code().ok_or_else(|| anyhow!("wallet without code"))?;

    let lt_of = |base: &Base| base.context["lt"].as_u64().ok_or_else(|| anyhow!("lt"));
    let now_of = |base: &Base| {
        base.context["now"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| anyhow!("now"))
    };
    let (elt, enow) = (lt_of(&elector)?, now_of(&elector)?);
    let (wlt, wnow) = (lt_of(&wallet)?, now_of(&wallet)?);
    let (clt, cnow) = (lt_of(&config_base)?, now_of(&config_base)?);

    let mut cases: Vec<(String, String, Value)> = Vec::new();
    let mut push =
        |id: &str, note: &str, base: &Base, message: Cell, extra: &[(&str, Value)]| -> Result<()> {
            let mut context = base.context.as_object().ok_or_else(|| anyhow!("context"))?.clone();
            context.remove("tick_tock");
            context.insert("message".into(), Value::from(base64_encode(write_boc(&message)?)));
            for (key, value) in extra {
                context.insert((*key).into(), value.clone());
            }
            cases.push((id.to_string(), note.to_string(), Value::Object(context)));
            Ok(())
        };
    let send = |src: &MsgAddressInt,
                dst: &MsgAddressInt,
                value: u64,
                bounce: bool,
                body: Option<SliceData>,
                lt: u64,
                now: u32| {
        internal(Internal { src, dst, value, bounce, bounced: false, body, init: None }, lt, now)
    };

    // Elector: every reply and refusal path of recv_internal.
    let mut low_stake = stake.clone();
    low_stake.int_header_mut().ok_or_else(|| anyhow!("stake is not internal"))?.value =
        CurrencyCollection::with_coins(ONE_TOS / 2);
    push(
        "elector-stake-below-minimum",
        "the real stake message carrying 0.5 TOS: the stake is returned",
        &elector,
        low_stake.serialize()?,
        &[],
    )?;
    let mut bounced_stake = stake.clone();
    if let Some(header) = bounced_stake.int_header_mut() {
        header.bounced = true;
        header.bounce = false;
    }
    push(
        "elector-bounced-stake-ignored",
        "the real stake message marked bounced: ignored",
        &elector,
        bounced_stake.serialize()?,
        &[],
    )?;
    push(
        "elector-empty-body-credit",
        "a plain transfer to the elector",
        &elector,
        send(&stake_src, &elector_addr, 5 * ONE_TOS, true, None, elt, enow)?,
        &[],
    )?;
    push(
        "elector-comment-credit",
        "op 0 with a comment tail",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            2 * ONE_TOS,
            true,
            Some(body(Some(0), None, &[(0x6869, 16)])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-recover-without-credit",
        "recover-stake request from an account without credit: refused with a reply",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            ONE_TOS,
            true,
            Some(body(Some(0x4765_7424), Some(7), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-upgrade-from-non-config",
        "code upgrade from an account other than the configuration contract: refused with a reply",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            ONE_TOS,
            true,
            Some(body(Some(0x4e43_6f64), Some(8), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-config-confirmation-forged",
        "a configuration confirmation from a wallet: ignored",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            ONE_TOS,
            true,
            Some(body(Some(0xee76_4f4b), Some(9), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-unknown-op-reply",
        "an unknown query op: answered with 0xffffffff",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            ONE_TOS,
            true,
            Some(body(Some(0x1234_5678), Some(10), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-unknown-response-op",
        "an unknown op with the response bit: no reply",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            ONE_TOS,
            true,
            Some(body(Some(0x8234_5678), Some(11), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-complaint-malformed-bounce",
        "a complaint without its body: exception and a bounce",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            3 * ONE_TOS,
            true,
            Some(body(Some(0x5267_4370), Some(12), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-truncated-op-bounce",
        "a 16-bit body: cell underflow and a bounce",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            2 * ONE_TOS,
            true,
            Some(body(None, None, &[(0x4765, 16)])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-truncated-op-no-bounce",
        "a 16-bit body without the bounce flag: the value stays",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            2 * ONE_TOS,
            false,
            Some(body(None, None, &[(0x4765, 16)])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-truncated-op-bounce-no-funds",
        "a failing message whose value cannot pay the bounce",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            40_000_000,
            true,
            Some(body(None, None, &[(0x4765, 16)])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-no-gas-bounce",
        "a value too small to buy any gas: compute skipped, bounce",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            1_000,
            true,
            Some(body(Some(0x1234_5678), Some(13), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-unknown-op-reply-tiny-value",
        "an unknown query op carrying 1000 nanotons: the reply cannot pay its forwarding",
        &elector,
        send(
            &stake_src,
            &elector_addr,
            1_000,
            false,
            Some(body(Some(0x1234_5678), Some(14), &[])?),
            elt,
            enow,
        )?,
        &[],
    )?;
    push(
        "elector-external-refused",
        "an external message to the elector: not accepted",
        &elector,
        external(&elector_addr, Some(body(Some(1), Some(1), &[])?), None)?,
        &[],
    )?;

    // Configuration contract.
    push(
        "config-empty-body-credit",
        "a plain transfer to the configuration contract",
        &config_base,
        send(&stake_src, &config_addr, 3 * ONE_TOS, true, None, clt, cnow)?,
        &[],
    )?;
    push(
        "config-unknown-op-reply",
        "an unknown query op to the configuration contract",
        &config_base,
        send(
            &stake_src,
            &config_addr,
            ONE_TOS,
            true,
            Some(body(Some(0x1234_5678), Some(21), &[])?),
            clt,
            cnow,
        )?,
        &[],
    )?;
    push(
        "config-proposal-malformed-bounce",
        "a voting proposal without its body: exception and a bounce",
        &config_base,
        send(
            &stake_src,
            &config_addr,
            5 * ONE_TOS,
            true,
            Some(body(Some(0x6e56_5052), Some(22), &[])?),
            clt,
            cnow,
        )?,
        &[],
    )?;
    push(
        "config-next-validator-set-forged",
        "a next validator set message from a wallet",
        &config_base,
        send(
            &stake_src,
            &config_addr,
            ONE_TOS,
            true,
            Some(body(Some(0x4e56_5354), Some(23), &[])?),
            clt,
            cnow,
        )?,
        &[],
    )?;
    push(
        "config-bounced-ignored",
        "a bounced message to the configuration contract",
        &config_base,
        internal(
            Internal {
                src: &stake_src,
                dst: &config_addr,
                value: ONE_TOS,
                bounce: false,
                bounced: true,
                body: Some(body(Some(0x1234_5678), Some(24), &[])?),
                init: None,
            },
            clt,
            cnow,
        )?,
        &[],
    )?;
    push(
        "config-external-garbage-refused",
        "an unsigned external message to the configuration contract",
        &config_base,
        external(&config_addr, Some(body(Some(0x4366_5021), Some(1), &[])?), None)?,
        &[],
    )?;
    push(
        "config-external-empty-refused",
        "an external message without a body",
        &config_base,
        external(&config_addr, None, None)?,
        &[],
    )?;

    // Validator wallet.
    let mut bad_signature = wallet_message.clone();
    if let Some(original) = wallet_message.body() {
        let mut bits = original.clone();
        let first = bits.get_next_byte()?;
        let mut builder = BuilderData::new();
        builder.append_u8(first ^ 0x01)?;
        builder.append_bytestring(&bits)?;
        bad_signature.set_body(SliceData::load_builder(builder)?);
    }
    push(
        "wallet-bad-signature-refused",
        "the real wallet external with one signature bit flipped",
        &wallet,
        bad_signature.serialize()?,
        &[],
    )?;
    if let Some(after) = wallet_after {
        push(
            "wallet-used-seqno-refused",
            "the real wallet external again, after it was applied",
            &wallet,
            wallet_message.serialize()?,
            &[("shard_account", after)],
        )?;
    }
    push(
        "wallet-internal-credit",
        "a plain transfer to the wallet",
        &wallet,
        send(&elector_addr, &wallet_addr, 7 * ONE_TOS, true, None, wlt, wnow)?,
        &[],
    )?;
    push(
        "wallet-internal-late-storage",
        "a transfer to the wallet three years later: storage fees",
        &wallet,
        send(&elector_addr, &wallet_addr, ONE_TOS, true, None, wlt, wnow)?,
        &[(
            "now",
            Value::from(
                wnow.checked_add(LATE_STORAGE_SECONDS).ok_or_else(|| anyhow!("time overflow"))?,
            ),
        )],
    )?;
    push(
        "wallet-internal-bounced",
        "a bounced message to the wallet",
        &wallet,
        internal(
            Internal {
                src: &elector_addr,
                dst: &wallet_addr,
                value: ONE_TOS,
                bounce: false,
                bounced: true,
                body: Some(body(Some(0xffff_ffff), Some(3), &[])?),
                init: None,
            },
            wlt,
            wnow,
        )?,
        &[],
    )?;
    push(
        "wallet-external-empty-refused",
        "an external message without a body to the wallet",
        &wallet,
        external(&wallet_addr, None, None)?,
        &[],
    )?;

    // Accounts that do not exist yet, on the same masterchain state.
    let empty = blobs.add(&ShardAccount::default().serialize()?)?;
    let fresh = "7a".repeat(32);
    let fresh_addr = address(&fresh)?;
    let mut data = BuilderData::new();
    data.append_u32(0)?;
    data.append_raw(&[0x11; 32], 256)?;
    let init = StateInit::with_code_and_data(wallet_code, data.into_cell()?);
    let init_for_unfreeze = init.clone();
    let init_hex = format!("{:x}", init.hash()?);
    let init_addr = address(&init_hex)?;
    let mut push_new = |id: &str, note: &str, message: Cell| -> Result<()> {
        push(id, note, &wallet, message, &[("shard_account", empty.clone())])
    };
    push_new(
        "new-account-bounce",
        "a bounceable transfer to an account that does not exist: bounced",
        send(&wallet_addr, &fresh_addr, 2 * ONE_TOS, true, None, wlt, wnow)?,
    )?;
    push_new(
        "new-account-uninit",
        "a non-bounceable transfer to an account that does not exist: an uninit account",
        send(&wallet_addr, &fresh_addr, 2 * ONE_TOS, false, None, wlt, wnow)?,
    )?;
    push_new(
        "new-account-deploy",
        "a transfer carrying the wallet state init at its address: the account is deployed",
        internal(
            Internal {
                src: &wallet_addr,
                dst: &init_addr,
                value: 3 * ONE_TOS,
                bounce: false,
                bounced: false,
                body: None,
                init: Some(init.clone()),
            },
            wlt,
            wnow,
        )?,
    )?;
    push_new(
        "new-account-deploy-wrong-address",
        "a state init that does not hash to the destination: not deployed, bounced",
        internal(
            Internal {
                src: &wallet_addr,
                dst: &fresh_addr,
                value: 3 * ONE_TOS,
                bounce: true,
                bounced: false,
                body: None,
                init: Some(init.clone()),
            },
            wlt,
            wnow,
        )?,
    )?;
    push_new(
        "new-account-external-deploy-no-funds",
        "an external deployment of an account without funds: not accepted",
        external(&init_addr, Some(body(Some(0), None, &[])?), Some(init))?,
    )?;
    push_new(
        "new-account-tiny-bounce",
        "a bounceable transfer too small to pay the bounce",
        send(&wallet_addr, &fresh_addr, 1_000, true, None, wlt, wnow)?,
    )?;

    // Decades of storage on the accounts these variants create, then the
    // frozen wallet: unfrozen by its state init, or bounced without it.
    let result_of = |id: &str, cases: &[(String, String, Value)], blobs: &Blobs| -> Result<Cell> {
        let (_, _, context) =
            cases.iter().find(|case| case.0 == id).ok_or_else(|| anyhow!("no case {id}"))?;
        match txn::execute_context(&blobs.expand(context)?)? {
            txn::Outcome::Accepted { shard_account, .. } => Ok(shard_account),
            txn::Outcome::Rejected(_) | txn::Outcome::Error => bail!("case {id} is not accepted"),
        }
    };
    let late_lt = wlt.checked_add(1_000_000).ok_or_else(|| anyhow!("lt overflow"))?;
    let deployed = blobs.add(&result_of("new-account-deploy", &cases, &blobs)?)?;
    let uninit = blobs.add(&result_of("new-account-uninit", &cases, &blobs)?)?;
    let late_context = |shard: &Value, now: u32, lt: u64| -> Vec<(&'static str, Value)> {
        vec![("shard_account", shard.clone()), ("now", Value::from(now)), ("lt", Value::from(lt))]
    };
    for (id, note, dst, shard) in [
        (
            "deployed-wallet-frozen-by-storage",
            "the deployed wallet decades later: storage debt freezes it",
            &init_addr,
            &deployed,
        ),
        (
            "uninit-account-deleted-by-storage",
            "the uninit account decades later: storage debt deletes it",
            &fresh_addr,
            &uninit,
        ),
    ] {
        let message = send(&wallet_addr, dst, 1_000, false, None, late_lt, LATE_NOW)?;
        let extra = late_context(shard, LATE_NOW, late_lt);
        let mut context = wallet.context.as_object().ok_or_else(|| anyhow!("context"))?.clone();
        context.insert("message".into(), Value::from(base64_encode(write_boc(&message)?)));
        for (key, value) in extra {
            context.insert(key.into(), value);
        }
        cases.push((id.to_string(), note.to_string(), Value::Object(context)));
    }
    let frozen = blobs.add(&result_of("deployed-wallet-frozen-by-storage", &cases, &blobs)?)?;
    let unfreeze_now = LATE_NOW.checked_add(60).ok_or_else(|| anyhow!("time overflow"))?;
    let unfreeze_lt = late_lt.checked_add(1_000_000).ok_or_else(|| anyhow!("lt overflow"))?;
    let frozen_cases = [
        (
            "frozen-wallet-unfrozen-by-init",
            "the frozen wallet receiving its state init with enough value: unfrozen",
            internal(
                Internal {
                    src: &wallet_addr,
                    dst: &init_addr,
                    value: 100_000 * ONE_TOS,
                    bounce: false,
                    bounced: false,
                    body: None,
                    init: Some(init_for_unfreeze),
                },
                unfreeze_lt,
                unfreeze_now,
            )?,
        ),
        (
            "frozen-wallet-bounce-without-init",
            "a bounceable transfer to the frozen wallet without its state init: bounced",
            send(&wallet_addr, &init_addr, 5 * ONE_TOS, true, None, unfreeze_lt, unfreeze_now)?,
        ),
    ];
    for (id, note, message) in frozen_cases {
        let mut context = wallet.context.as_object().ok_or_else(|| anyhow!("context"))?.clone();
        context.insert("message".into(), Value::from(base64_encode(write_boc(&message)?)));
        for (key, value) in late_context(&frozen, unfreeze_now, unfreeze_lt) {
            context.insert(key.into(), value);
        }
        cases.push((id.to_string(), note.to_string(), Value::Object(context)));
    }

    // A wallet of the same code under a key of this tool: signed externals
    // drive its action phase through every send mode the network uses.
    let seed = [0x5a_u8; 32];
    let public = ed25519_create_public_key(&ed25519_expand_private_key(
        &ed25519_create_private_key(&seed)?,
    )?)?
    .to_bytes();
    let mut own_data = BuilderData::new();
    own_data.append_u32(0)?;
    own_data.append_raw(&public, 256)?;
    let own_init = StateInit::with_code_and_data(
        wallet_account.get_code().ok_or_else(|| anyhow!("wallet without code"))?,
        own_data.into_cell()?,
    );
    let own_hex = format!("{:x}", own_init.hash()?);
    let own_addr = address(&own_hex)?;
    let deploy = internal(
        Internal {
            src: &wallet_addr,
            dst: &own_addr,
            value: 50 * ONE_TOS,
            bounce: false,
            bounced: false,
            body: None,
            init: Some(own_init),
        },
        wlt,
        wnow,
    )?;
    let mut deploy_context = wallet.context.as_object().ok_or_else(|| anyhow!("context"))?.clone();
    deploy_context.insert("shard_account".into(), empty.clone());
    deploy_context.insert("message".into(), Value::from(base64_encode(write_boc(&deploy)?)));
    cases.push((
        "own-wallet-deploy".into(),
        "a wallet of the network's code under a known key, deployed with 50 TOS".into(),
        Value::Object(deploy_context),
    ));
    let own = blobs.add(&result_of("own-wallet-deploy", &cases, &blobs)?)?;
    let own_lt = wlt.checked_add(10_000).ok_or_else(|| anyhow!("lt overflow"))?;
    let outbound = |value: u64, bounce: bool| -> Result<Cell> {
        let header = InternalMessageHeader {
            dst: wallet_addr.clone(),
            value: CurrencyCollection::with_coins(value),
            bounce,
            ..InternalMessageHeader::default()
        };
        Message::with_int_header(header).serialize()
    };
    let signed = |mode: u8, message: Cell| -> Result<Cell> {
        let mut payload = BuilderData::new();
        payload.append_u32(0)?;
        payload.append_u8(mode)?;
        payload.checked_append_reference(message)?;
        let payload = payload.into_cell()?;
        let signature = ed25519_sign_with_secret(&seed, payload.repr_hash().as_slice())?;
        let mut body = BuilderData::new();
        body.append_raw(&signature, 512)?;
        body.append_builder(&BuilderData::from_cell(&payload)?)?;
        external(&own_addr, Some(SliceData::load_builder(body)?), None)
    };
    let garbage = BuilderData::with_raw(vec![0xa5], 8)?.into_cell()?;
    let own_cases = [
        (
            "own-wallet-send-more-than-balance",
            "mode 0 sending 1000 TOS from 50: the action phase fails without funds",
            signed(0, outbound(1_000 * ONE_TOS, true)?)?,
        ),
        (
            "own-wallet-send-ignore-errors",
            "mode 2 sending 1000 TOS from 50: the send is skipped",
            signed(2, outbound(1_000 * ONE_TOS, true)?)?,
        ),
        (
            "own-wallet-send-pay-fees-separately",
            "mode 1 sending 1 TOS: the fees are paid from the balance",
            signed(1, outbound(ONE_TOS, false)?)?,
        ),
        (
            "own-wallet-send-ordinary",
            "mode 3 sending 1 TOS: the usual wallet transfer",
            signed(3, outbound(ONE_TOS, true)?)?,
        ),
        (
            "own-wallet-send-remaining-inbound",
            "mode 64 from an external: carries no inbound value",
            signed(64, outbound(0, false)?)?,
        ),
        (
            "own-wallet-send-all-balance",
            "mode 128 sending the whole balance",
            signed(128, outbound(0, false)?)?,
        ),
        (
            "own-wallet-send-all-and-destroy",
            "mode 160 sending the whole balance and destroying the account",
            signed(160, outbound(0, false)?)?,
        ),
        (
            "own-wallet-send-malformed-message",
            "mode 0 with an outbound message that does not parse: the action is invalid",
            signed(0, garbage)?,
        ),
        (
            "own-wallet-send-unknown-mode",
            "mode 4 is not a valid send mode",
            signed(4, outbound(ONE_TOS, false)?)?,
        ),
    ];
    for (id, note, message) in own_cases {
        let mut context = wallet.context.as_object().ok_or_else(|| anyhow!("context"))?.clone();
        context.insert("message".into(), Value::from(base64_encode(write_boc(&message)?)));
        context.insert("shard_account".into(), own.clone());
        context.insert("lt".into(), Value::from(own_lt));
        cases.push((id.to_string(), note.to_string(), Value::Object(context)));
    }

    // Run every variant.
    let mut out_rows = Vec::new();
    let mut variants: BTreeMap<String, u64> = BTreeMap::new();
    for (id, note, context) in cases {
        let mut stored = Map::new();
        for (key, value) in context.as_object().ok_or_else(|| anyhow!("context"))? {
            let value = match (key.as_str(), value) {
                ("message" | "shard_account" | "config", Value::String(text)) => {
                    blobs.add(&read_single_root_boc(base64_decode(text)?)?)?
                }
                _ => value.clone(),
            };
            stored.insert(key.clone(), value);
        }
        let stored = Value::Object(stored);
        let outcome = txn::execute_context(&blobs.expand(&stored)?)?;
        let described = match &outcome {
            txn::Outcome::Accepted { transaction, .. } => phases(transaction)?,
            txn::Outcome::Rejected(code) => {
                json!({"kind": "rejected", "compute": format!("exit{code}")})
            }
            txn::Outcome::Error => json!({"kind": "error"}),
        };
        let entry = variants.entry(combination(&described)).or_insert(0);
        *entry = entry.checked_add(1).ok_or_else(|| anyhow!("counter overflow"))?;
        out_rows.push(json!({
            "id": id, "note": note, "context": stored, "effects": effects(&outcome), "phases": described,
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
        "real_rows": rows.len(),
        "real_combinations": real,
        "variants": out_rows.len(),
        "variant_combinations": variants,
        "combinations_not_in_the_window": new,
    });
    std::fs::write(output.join("summary.json"), serde_json::to_string_pretty(&summary)?)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
