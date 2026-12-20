/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use anyhow::Context;
use base64::Engine;
use clap::{Args, Subcommand};
use common::app_config::AppConfig;
use control_client::{
    client_adnl::{ControlClientAdnl, GET_METHOD_CONFIG_MODE, LiteAnswer},
    client_api::Account,
};
use rtos_api::ton::tvm::{
    Number, StackEntry, numberdecimal::NumberDecimal, stackentry::StackEntryNumber,
};
use rtos_block::{BlockIdExt, GetRepresentationHash, ShardIdent, Transaction, UInt256};
use secrets_vault::{
    crypto::factory::CryptoFactory, vault_block::BlockCryptoFactory,
    vault_builder::SecretVaultBuilder,
};
use service::elections::providers::{reference_stack_text, run_get_method_locally};
use std::{
    path::{Path, PathBuf},
    str::FromStr,
};

#[derive(Args, Debug, Clone)]
#[command(about = "Proof-checked lite queries at a trusted masterchain block")]
pub struct LiteCmd {
    #[arg(
        short = 'c',
        long = "config",
        help = "Path to the configuration file",
        default_value = "rtosctl-config.json",
        env = "CONFIG_PATH"
    )]
    config: String,

    /// Node from the configuration file whose control port answers
    #[arg(long, conflicts_with = "adnl_config", required_unless_present = "adnl_config")]
    node: Option<String>,

    /// ADNL client configuration (server address and key) of a lite or
    /// control server, used instead of a configured node
    #[arg(long)]
    adnl_config: Option<PathBuf>,

    #[command(subcommand)]
    query: LiteQuery,
}

#[derive(Subcommand, Debug, Clone)]
enum LiteQuery {
    /// Account state at the block, checked against the block's proofs
    Account {
        /// Trusted masterchain block: (workchain,shard,seqno):root_hash:file_hash
        #[arg(long)]
        block: String,
        /// Account address, <workchain>:<hex>
        #[arg(allow_hyphen_values = true)]
        address: String,
        /// Write the exact answer bytes to this file
        #[arg(long)]
        raw: Option<PathBuf>,
    },
    /// One transaction of an account in the block, checked against the
    /// block's proof
    Transaction {
        /// Trusted block holding the transaction: (workchain,shard,seqno):root_hash:file_hash
        #[arg(long)]
        block: String,
        /// Account address, <workchain>:<hex>
        #[arg(allow_hyphen_values = true)]
        address: String,
        /// Logical time of the transaction
        lt: u64,
        /// Write the exact answer bytes to this file
        #[arg(long)]
        raw: Option<PathBuf>,
    },
    /// Transactions of an account, newest first, chained back from a trusted
    /// transaction
    Transactions {
        /// Account address, <workchain>:<hex>
        #[arg(allow_hyphen_values = true)]
        address: String,
        /// Logical time of the newest transaction
        lt: u64,
        /// Hash of the newest transaction, 64 hex digits
        hash: String,
        /// Number of transactions to fetch
        #[arg(long, default_value_t = 10)]
        count: u32,
        /// Write the exact answer bytes to this file
        #[arg(long)]
        raw: Option<PathBuf>,
    },
    /// A get-method of an account, run in this process over the account and
    /// masterchain state proven to the block
    GetMethod {
        /// Trusted masterchain block: (workchain,shard,seqno):root_hash:file_hash
        #[arg(long)]
        block: String,
        /// Account address, <workchain>:<hex>
        #[arg(allow_hyphen_values = true)]
        address: String,
        /// Method name
        method: String,
        /// Integer arguments, decimal or 0x-prefixed hexadecimal, pushed in order
        #[arg(allow_hyphen_values = true)]
        args: Vec<String>,
        /// Write the exact account and configuration answers to
        /// <prefix>.account.bin and <prefix>.config.bin
        #[arg(long)]
        raw: Option<PathBuf>,
        /// Configuration query mode; the default asks for every part of the
        /// state a get-method context reads
        #[arg(long, default_value_t = GET_METHOD_CONFIG_MODE)]
        config_mode: i32,
    },
    /// Configuration parameters at the block, checked against its proofs
    Config {
        /// Trusted masterchain block: (workchain,shard,seqno):root_hash:file_hash
        #[arg(long)]
        block: String,
        /// Parameter numbers
        #[arg(required = true)]
        params: Vec<u32>,
        /// Write the exact answer bytes to this file
        #[arg(long)]
        raw: Option<PathBuf>,
    },
}

/// A block identifier written as `(workchain,shard,seqno):root_hash:file_hash`,
/// the shard as 16 hexadecimal digits with its tag and both hashes as 64.
pub(crate) fn parse_block_id(text: &str) -> anyhow::Result<BlockIdExt> {
    let bad = || anyhow::anyhow!("bad block id {text}: expected (workchain,shard,seqno):root:file");
    let rest = text.trim().strip_prefix('(').ok_or_else(bad)?;
    let (coordinates, hashes) = rest.split_once(')').ok_or_else(bad)?;
    let mut parts = coordinates.split(',');
    let (Some(workchain), Some(shard), Some(seqno), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    let hashes = hashes.strip_prefix(':').ok_or_else(bad)?;
    let (root, file) = hashes.split_once(':').ok_or_else(bad)?;
    anyhow::ensure!(shard.len() == 16, "bad block id {text}: the shard needs 16 hex digits");
    anyhow::ensure!(
        root.len() == 64 && file.len() == 64,
        "bad block id {text}: each hash needs 64 hex digits"
    );
    let workchain = i32::from_str(workchain.trim()).with_context(bad)?;
    let shard = u64::from_str_radix(shard, 16).with_context(bad)?;
    let seqno = u32::from_str(seqno.trim()).with_context(bad)?;
    anyhow::ensure!(shard != 0, "bad block id {text}: the shard has no tag bit");
    let shard = ShardIdent::with_tagged_prefix(workchain, shard)
        .map_err(|e| anyhow::anyhow!("bad block id {text}: {e}"))?;
    let root = UInt256::from_str(root).map_err(|e| anyhow::anyhow!("bad root hash: {e}"))?;
    let file = UInt256::from_str(file).map_err(|e| anyhow::anyhow!("bad file hash: {e}"))?;
    Ok(BlockIdExt::with_params(shard, seqno, root, file))
}

fn block_text(id: &BlockIdExt) -> String {
    format!(
        "({},{:016X},{}):{:X}:{:X}",
        id.shard().workchain_id(),
        id.shard().shard_prefix_with_tag(),
        id.seq_no(),
        id.root_hash(),
        id.file_hash()
    )
}

fn account_json(account: &Account) -> serde_json::Value {
    match account {
        Account::Nonexist => serde_json::json!({ "exists": false }),
        Account::ShardAccountState(state) => serde_json::json!({
            "exists": true,
            "status": format!("{:?}", state.status),
            "balance": state.balance.to_string(),
            "last_paid": state.last_paid,
            "last_trans_lt": state.last_trans.to_string(),
            "state_boc_base64": base64::engine::general_purpose::STANDARD.encode(&state.data),
        }),
    }
}

fn transaction_json(
    block: &BlockIdExt,
    transaction: &Transaction,
) -> anyhow::Result<serde_json::Value> {
    Ok(serde_json::json!({
        "block": block_text(block),
        "lt": transaction.logical_time(),
        "hash": format!("{:X}", transaction.hash()?),
        "now": transaction.now(),
        "prev_lt": transaction.prev_trans_lt(),
        "prev_hash": format!("{:X}", transaction.prev_trans_hash()),
    }))
}

/// A get-method argument: an integer in decimal or 0x-prefixed hexadecimal,
/// in the decimal entry form the contract wrappers pass.
fn number_entry(text: &str) -> StackEntry {
    StackEntry::Tvm_StackEntryNumber(StackEntryNumber {
        number: Number::Tvm_NumberDecimal(NumberDecimal { number: text.to_string().into() }),
    })
}

fn keep_raw<T>(answer: &LiteAnswer<T>, path: Option<&Path>) -> anyhow::Result<()> {
    if let Some(path) = path {
        std::fs::write(path, &answer.raw)
            .with_context(|| format!("cannot write the answer bytes to {}", path.display()))?;
    }
    Ok(())
}

impl LiteCmd {
    async fn client(&self) -> anyhow::Result<ControlClientAdnl> {
        if let Some(path) = &self.adnl_config {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            let json = serde_json::from_str(&text)
                .with_context(|| format!("bad ADNL client configuration {}", path.display()))?;
            return ControlClientAdnl::new_from_json(&json);
        }
        let name = self.node.as_deref().context("either --node or --adnl-config is required")?;
        let app_cfg = AppConfig::load(Path::new(&self.config))
            .map_err(|e| anyhow::anyhow!("Failed to open config file: {e}"))?;
        let node = app_cfg
            .nodes
            .get(name)
            .ok_or_else(|| anyhow::anyhow!("Node '{name}' not found in the configuration"))?;
        let vault = match std::env::var_os("VAULT_URL") {
            Some(_) => {
                Some(SecretVaultBuilder::from_env(BlockCryptoFactory {}.new_crypto()?).await?)
            }
            None => None,
        };
        Ok(ControlClientAdnl::new(node.to_node_adnl_config(vault).await?, 4))
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        let mut client = self.client().await?;
        let output = match &self.query {
            LiteQuery::Account { block, address, raw } => {
                let reference = parse_block_id(block)?;
                let answer = client.account_state_at(&reference, address).await?;
                keep_raw(&answer, raw.as_deref())?;
                serde_json::json!({
                    "reference": block_text(&reference),
                    "address": address,
                    "account": account_json(answer.value.value()),
                    "level": answer.value.level().to_string(),
                    "answer_bytes": answer.raw.len(),
                })
            }
            LiteQuery::Transaction { block, address, lt, raw } => {
                let block = parse_block_id(block)?;
                let answer = client.transaction_at(&block, address, *lt).await?;
                keep_raw(&answer, raw.as_deref())?;
                serde_json::json!({
                    "address": address,
                    "transaction": transaction_json(&block, answer.value.value())?,
                    "level": answer.value.level().to_string(),
                    "answer_bytes": answer.raw.len(),
                })
            }
            LiteQuery::Transactions { address, lt, hash, count, raw } => {
                anyhow::ensure!(hash.len() == 64, "the transaction hash needs 64 hex digits");
                let hash = UInt256::from_str(hash).map_err(|e| anyhow::anyhow!("bad hash: {e}"))?;
                let answer = client.transactions_from(address, *lt, &hash, *count).await?;
                keep_raw(&answer, raw.as_deref())?;
                let list = answer
                    .value
                    .value()
                    .iter()
                    .map(|entry| {
                        Ok(serde_json::json!({
                            "transaction":
                                transaction_json(entry.claimed_block.value(), &entry.transaction)?,
                            "block_level": entry.claimed_block.level().to_string(),
                        }))
                    })
                    .collect::<anyhow::Result<Vec<_>>>()?;
                serde_json::json!({
                    "address": address,
                    "transactions": list,
                    "level": answer.value.level().to_string(),
                    "answer_bytes": answer.raw.len(),
                })
            }
            LiteQuery::GetMethod { block, address, method, args, raw, config_mode } => {
                let reference = parse_block_id(block)?;
                let stack = args.iter().map(|arg| number_entry(arg)).collect::<Vec<_>>();
                let (state, answers) =
                    client.get_method_state_at(&reference, address, *config_mode).await?;
                if let Some(prefix) = raw {
                    let with = |suffix: &str| {
                        let mut name = prefix.clone().into_os_string();
                        name.push(suffix);
                        PathBuf::from(name)
                    };
                    for (suffix, bytes) in
                        [(".account.bin", &answers.account), (".config.bin", &answers.config)]
                    {
                        let path = with(suffix);
                        std::fs::write(&path, bytes).with_context(|| {
                            format!("cannot write the answer bytes to {}", path.display())
                        })?;
                    }
                }
                let level = state.level().to_string();
                let state = state.value();
                let run = run_get_method_locally(state, method, stack)?;
                serde_json::json!({
                    "reference": block_text(&reference),
                    "address": address,
                    "method": method,
                    "args": args,
                    "level": level,
                    "executed": "executed-locally",
                    "config_mode": config_mode,
                    "gen_utime": state.gen_utime,
                    "gen_lt": state.gen_lt,
                    "exit_code": run.exit_code,
                    "gas_used": run.gas_used,
                    "result": reference_stack_text(&run.items),
                    "answer_bytes": answers.account.len() + answers.config.len(),
                })
            }
            LiteQuery::Config { block, params, raw } => {
                let reference = parse_block_id(block)?;
                let answer = client.config_params_at(&reference, params).await?;
                keep_raw(&answer, raw.as_deref())?;
                let values = answer
                    .value
                    .value()
                    .iter()
                    .map(|(param, value)| {
                        let value = match value {
                            Some(bytes) => serde_json::from_slice(bytes)
                                .context("configuration parameter is not JSON")?,
                            None => serde_json::Value::Null,
                        };
                        Ok((param.to_string(), value))
                    })
                    .collect::<anyhow::Result<serde_json::Map<_, _>>>()?;
                serde_json::json!({
                    "reference": block_text(&reference),
                    "params": values,
                    "level": answer.value.level().to_string(),
                    "answer_bytes": answer.raw.len(),
                })
            }
        };
        if let Err(e) = client.shutdown().await {
            tracing::debug!("lite client shutdown: {e}");
        }
        println!("{}", serde_json::to_string_pretty(&output)?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "9C0817A4D7D1933E7E95B0E2A4247FBB2FB0B5EEEA08FA9B75899C1B4E699CEF";
    const FILE: &str = "917E60E72D6A1B39E709BBBD3BBB520C7765D47D791331E5716A611523C35BD0";

    #[test]
    fn block_ids_round_trip_in_the_lite_client_form() {
        let text = format!("(-1,8000000000000000,2):{ROOT}:{FILE}");
        let id = parse_block_id(&text).unwrap();
        assert!(id.shard().is_masterchain());
        assert_eq!(id.seq_no(), 2);
        assert_eq!(block_text(&id), text);
        let shard = parse_block_id(&format!("(0,c800000000000000,59):{ROOT}:{FILE}")).unwrap();
        assert_eq!(shard.shard().shard_prefix_with_tag(), 0xc800_0000_0000_0000);
        assert_eq!(shard.shard().workchain_id(), 0);
    }

    #[test]
    fn malformed_block_ids_are_refused() {
        for text in [
            format!("-1,8000000000000000,2):{ROOT}:{FILE}"),
            format!("(-1,8000000000000000):{ROOT}:{FILE}"),
            format!("(-1,8000000000000000,2,7):{ROOT}:{FILE}"),
            format!("(-1,800000000000000,2):{ROOT}:{FILE}"),
            format!("(-1,8000000000000000,2):{ROOT}"),
            format!("(-1,8000000000000000,2):{}:{FILE}", &ROOT[1..]),
            format!("(-1,8000000000000000,x):{ROOT}:{FILE}"),
            format!("(-1,0000000000000000,2):{ROOT}:{FILE}"),
        ] {
            assert!(parse_block_id(&text).is_err(), "{text}");
        }
    }
}
