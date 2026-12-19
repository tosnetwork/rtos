// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Write transaction contexts that execute under the configuration of a pinned
//! network zero state.
//!
//! The zero state BOC must match the file hash and root hash pinned in the
//! network's global configuration; anything else is refused. The configuration
//! root and real accounts are taken from that state unchanged. Control rows
//! patch only ConfigParam8 and are marked as such: they show that the version
//! and capabilities in ConfigParam8 decide the transaction effects.
use anyhow::{anyhow, bail, ensure, Result};
use rtos_block::{
    base64_encode, read_single_root_boc, sha256_digest, write_boc, Account, AccountId, BuilderData,
    Cell, ConfigParam8, ConfigParamEnum, ConfigParams, CurrencyCollection, Deserializable,
    GlobalVersion, IBitstring, InternalMessageHeader, Message, MsgAddressInt, Serializable,
    ShardAccount, ShardStateUnsplit, SliceData, UInt256,
};
use serde_json::{json, Value};

const CAP_BOUNCE_MSG_BODY: u64 = 0x4;

fn parse_hash(text: &str) -> Result<UInt256> {
    ensure!(text.len() == 64, "hash must be 64 hex digits");
    text.parse::<UInt256>().map_err(|e| anyhow!("invalid hash {text}: {e}"))
}

fn boc(cell: &Cell) -> Result<String> {
    Ok(base64_encode(write_boc(cell)?))
}

fn address(workchain: i8, byte: u8) -> Result<MsgAddressInt> {
    MsgAddressInt::with_standart(None, workchain, AccountId::from([byte; 32]))
}

fn message(src: &MsgAddressInt, dst: &MsgAddressInt, bounce: bool, body: u64) -> Result<Cell> {
    let value = CurrencyCollection::with_coins(1_000_000_000);
    let header =
        InternalMessageHeader::with_addresses_and_bounce(src.clone(), dst.clone(), value, bounce);
    let mut body_cell = BuilderData::new();
    body_cell.append_u64(body)?;
    let mut msg = Message::with_int_header(header);
    msg.set_body(SliceData::load_builder(body_cell)?);
    msg.serialize()
}

fn with_param8(config: &ConfigParams, version: u32, capabilities: u64) -> Result<ConfigParams> {
    let mut patched = config.clone();
    let global_version = GlobalVersion { version, capabilities };
    patched.set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 { global_version }))?;
    Ok(patched)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (path, root_hash, file_hash, wallet, earlier) = match args.as_slice() {
        [path, root_hash, file_hash] => (path, root_hash, file_hash, "1".repeat(64), None),
        [path, root_hash, file_hash, wallet] => (path, root_hash, file_hash, wallet.clone(), None),
        [path, root_hash, file_hash, wallet, earlier] => {
            (path, root_hash, file_hash, wallet.clone(), Some(earlier.parse::<u32>()?))
        }
        _ => bail!(
            "usage: target_network_txn_contexts <zerostate.boc> <root-hash-hex> <file-hash-hex> \
             [<masterchain-wallet-account-hex> [<earlier-global-version>]]"
        ),
    };
    let bytes = std::fs::read(path)?;
    ensure!(
        UInt256::from(sha256_digest(&bytes)) == parse_hash(file_hash)?,
        "zero state file hash differs from the pinned file hash"
    );
    let root = read_single_root_boc(&bytes)?;
    ensure!(
        *root.repr_hash() == parse_hash(root_hash)?,
        "zero state root hash differs from the pinned root hash"
    );
    let state = ShardStateUnsplit::construct_from_cell(root)?;
    // One hour after genesis: the network is live and its configuration is in force.
    let now = state.gen_time().checked_add(3600).ok_or_else(|| anyhow!("gen_utime overflow"))?;
    let extra =
        state.read_custom()?.ok_or_else(|| anyhow!("zero state has no masterchain extra"))?;
    let config = extra.config;
    let accounts = state.read_accounts()?;
    let real = |id: &UInt256| -> Result<ShardAccount> {
        accounts
            .account(&AccountId::from(id.clone()))?
            .ok_or_else(|| anyhow!("missing account {id:x}"))
    };
    let config_addr = UInt256::from_slice(&config.config_address()?.get_bytestring(0));
    let elector_addr = UInt256::from_slice(&config.elector_address()?.get_bytestring(0));
    let wallet = parse_hash(&wallet)?;
    let none = ShardAccount::with_params(&Account::default(), UInt256::default(), 0)?;

    let mc = |id: &UInt256| -> Result<MsgAddressInt> {
        MsgAddressInt::with_standart(None, -1, AccountId::from(id.clone()))
    };
    // (id, shard account, message or tick-tock kind)
    let cases: Vec<(&str, ShardAccount, Result<Cell, &str>)> = vec![
        ("elector-tick", real(&elector_addr)?, Err("tick")),
        ("config-tick", real(&config_addr)?, Err("tick")),
        (
            "wallet-internal",
            real(&wallet)?,
            Ok(message(&mc(&elector_addr)?, &mc(&wallet)?, false, 0)?),
        ),
        (
            "elector-unknown-op",
            real(&elector_addr)?,
            Ok(message(&mc(&wallet)?, &mc(&elector_addr)?, true, 0x1234_5678_0000_0001)?),
        ),
        (
            "masterchain-uninit-bounce",
            none.clone(),
            Ok(message(&mc(&wallet)?, &address(-1, 0x7a)?, true, 0x0bad_cafe_0000_0002)?),
        ),
        (
            "workchain-uninit-bounce",
            none,
            Ok(message(&address(0, 0x21)?, &address(0, 0x7b)?, true, 0x0bad_cafe_0000_0003)?),
        ),
    ];

    let version = config.global_version();
    let capabilities = config.capabilities();
    let version = u32::try_from(version).map_err(|_| anyhow!("negative global version"))?;
    ensure!(capabilities & CAP_BOUNCE_MSG_BODY != 0, "pinned configuration lacks bounce bodies");
    // The version control runs the same contexts under an earlier global
    // version; by default the previous one.
    let previous = match earlier {
        Some(earlier) => earlier,
        None => version.checked_sub(1).ok_or_else(|| anyhow!("no previous global version"))?,
    };
    ensure!(previous < version, "the control version must be earlier than the pinned version");
    let variants = [
        ("authentic", None),
        ("control-without-bounce-body", Some((version, capabilities & !CAP_BOUNCE_MSG_BODY))),
        ("control-earlier-version", Some((previous, capabilities))),
    ];
    for (variant, param8) in variants {
        let config = match param8 {
            None => config.clone(),
            Some((version, capabilities)) => with_param8(&config, version, capabilities)?,
        };
        let config_root = config.root().ok_or_else(|| anyhow!("configuration root is missing"))?;
        let param8 = param8.map(
            |(version, capabilities)| json!({"version": version, "capabilities": capabilities}),
        );
        for (id, shard, input) in &cases {
            let mut context = json!({
                "config": boc(config_root)?,
                "shard_account": boc(&shard.serialize()?)?,
                "now": now,
                "lt": 2_000_000u64,
                "rand_seed": "5d".repeat(32),
            });
            match input {
                Ok(msg) => context["message"] = Value::from(boc(msg)?),
                Err(kind) => context["tick_tock"] = Value::from(*kind),
            }
            let row = json!({
                "id": format!("{variant}/{id}"),
                "variant": variant,
                "param8": param8,
                "config_root_hash": format!("{:x}", config_root.repr_hash()),
                "context": context,
            });
            println!("{}", serde_json::to_string(&row)?);
        }
    }
    Ok(())
}
