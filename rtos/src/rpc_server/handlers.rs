/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    block::{get_last_liteserver_state_block, get_shard_block_proof, BlockStuff},
    rpc_server::{
        serializers::{
            serialize_block_id, serialize_shard_account, serialize_uint256, RPCStackEntry,
            RPCStackEntryStd,
        },
        token::{
            parse_jetton_master_data, parse_jetton_wallet_data, parse_nft_collection,
            parse_nft_item_data,
        },
        ApiError, Ctx, JsonResult, RpcRegistryBuilder,
    },
    shard_states_keeper::PinnedShardStateGuard,
};
use rtos_api::ton::tvm::StackEntry;
use rtos_block::{
    address_crc, base64_decode, base64_decode_url_safe, base64_encode, base64_encode_url_safe,
    error, fail, read_single_root_boc, ton_method_id, write_boc, Account, AccountIdPrefixFull,
    AccountStatus, Block, BlockIdExt, BlockSignaturesVariant, Cell, Coins, CryptoSignaturePair,
    Deserializable, ExtBlkRef, ExternalInboundMessageHeader, HashmapAugType, HashmapType,
    KeyExtBlkRef, Message, MsgAddressInt, Result, Serializable, ShardAccount, ShardIdent,
    SliceData, StateInit, StorageUsageCalc, Transaction, TransactionDescr, UInt256, UnixTime,
    ADDR_FORMAT_BOUNCE, ADDR_FORMAT_TESTNET, ADDR_FORMAT_URL_SAFE,
};
use rtos_executor::{
    BlockchainConfig, ExecuteParams, OrdinaryTransactionExecutor, TransactionExecutor,
};
use rtos_vm::{executor::BehaviorModifiers, smart_contract_info::PrevBlocksInfo};
use std::{str::FromStr, sync::Arc};

// ---------- [ Add routes here ] -----------
// handlers should be implemented at the end of file or in external file
pub(crate) fn register(registry: &mut RpcRegistryBuilder) {
    // -- [ accounts ] --
    registry.add_jsonrpc("getAddressInformation", get_address_information, true);
    registry.add_jsonrpc("getExtendedAddressInformation", get_extended_address_information, true);
    registry.add_jsonrpc("getWalletInformation", get_wallet_information, true);
    registry.add_jsonrpc("getTransactions", get_transactions, true);
    registry.add_jsonrpc("getTransactionsStd", get_transactions_std, true);
    registry.add_jsonrpc("getAddressBalance", get_address_balance, true);
    registry.add_jsonrpc("getAddressState", get_address_state, true);
    registry.add_jsonrpc("packAddress", pack_address, true);
    registry.add_jsonrpc("unpackAddress", unpack_address, true);
    registry.add_jsonrpc("getTokenData", get_token_data, true);
    registry.add_jsonrpc("detectAddress", detect_address, true);
    registry.add_jsonrpc("detectHash", detect_hash, true);

    // -- [ blocks ] --
    registry.add_jsonrpc("getMasterchainInfo", get_masterchain_info, true);
    registry.add_jsonrpc("getMasterchainBlockSignatures", get_masterchain_block_signatures, true);
    registry.add_jsonrpc("getConsensusBlock", get_consensus_block, true);
    registry.add_jsonrpc("getShardBlockProof", get_shard_proof, true);
    registry.add_jsonrpc("lookupBlock", lookup_block, true);
    registry.add_jsonrpc("getShards", get_shards, true);
    registry.add_jsonrpc("shards", get_shards, true);
    registry.add_jsonrpc("getBlockTransactions", get_block_transactions, true);
    registry.add_jsonrpc("getBlockTransactionsExt", get_block_transactions_ext, true);
    registry.add_jsonrpc("getBlockHeader", get_block_header, true);
    registry.add_jsonrpc("getBlock", get_block, true);
    registry.add_jsonrpc("getOutMsgQueueSize", get_out_msg_queue_size, true);

    // -- [ transactions ] --
    registry.add_jsonrpc("tryLocateTx", try_locate_tx, true);
    registry.add_jsonrpc("tryLocateResultTx", try_locate_result_tx, true);
    registry.add_jsonrpc("tryLocateSourceTx", try_locate_source_tx, true);

    // -- [ get config ] --
    registry.add_jsonrpc("getConfigParam", get_config_param, true);
    registry.add_jsonrpc("getConfigAll", get_config_all, true);
    registry.add_jsonrpc("getLibraries", get_libraries, true);

    // -- [ run method ] --
    registry.add_jsonrpc("runGetMethod", run_get_method, false);
    registry.add_jsonrpc("runGetMethodStd", run_get_method_std, false);

    // -- [ send ] --
    registry.add_jsonrpc("sendBoc", send_boc, false);
    registry.add_jsonrpc("sendBocReturnHash", send_boc_return_hash, false);
    registry.add_jsonrpc("sendBocReturnHashNoError", send_boc_return_hash_no_error, false);
    registry.add_jsonrpc("sendQuery", send_query, false);
    registry.add_jsonrpc("estimateFee", estimate_fee, false);
}

fn read_single_root_boc_with_bytes_from_base64(boc: &str, param: &str) -> Result<(Cell, Vec<u8>)> {
    let bytes = base64_decode(boc)
        .map_err(|e| ApiError::bad_request(format!("Invalid base64 {param} BOC: {e}")))?;
    let cell = read_single_root_boc(&bytes).map_err(|e| {
        ApiError::bad_request(format!("Invalid {param} BOC (single-root required): {e}"))
    })?;
    Ok((cell, bytes))
}

fn read_single_root_boc_from_base64(boc: &str, param: &str) -> Result<Cell> {
    let (cell, _) = read_single_root_boc_with_bytes_from_base64(boc, param)?;
    Ok(cell)
}

async fn get_mc_state_id(ctx: &Ctx, mc_seq_no: Option<u32>) -> Result<BlockIdExt> {
    let mc_state = crate::block::get_last_liteserver_state(&ctx.engine).await?;
    let mc_block_id = if let Some(mc_seq_no) = mc_seq_no {
        mc_state.state().find_block_id(mc_seq_no)?
    } else {
        mc_state.state().block_id().clone()
    };
    Ok(mc_block_id)
}

struct AccountContext {
    address: MsgAddressInt,
    mc_block_id: BlockIdExt,
    mc_state: PinnedShardStateGuard,
    #[allow(dead_code)] // store for pin state
    acc_state: PinnedShardStateGuard,
    shard_account: ShardAccount,
}

impl AccountContext {
    async fn with_address(ctx: &Ctx, address: &str, mc_seq_no: Option<u32>) -> Result<Self> {
        let address = parse_address(address)?;
        let workchain_id = address.workchain_id();
        let mc_block_id = get_mc_state_id(ctx, mc_seq_no).await?;
        let mc_state = ctx.engine.load_and_pin_state(&mc_block_id).await?;
        let acc_state = if address.is_masterchain() {
            mc_state.clone()
        } else {
            let prefix = AccountIdPrefixFull::prefix(&address)?;
            let top_id = mc_state
                .state()
                .shards()
                .map_err(|e| error!("failed to get shards for workchain {workchain_id}: {e}"))?
                .find_shard_by_prefix(&prefix)?
                .ok_or_else(|| error!("no shard found for address {address}"))?
                .block_id;
            ctx.engine.load_and_pin_state(&top_id).await?
        };
        // it could be not found in last state - so we can prepare fake
        let shard_account = acc_state
            .state()
            .shard_account(address.address())
            .map_err(|e| error!("failed to get account {address} from shard state: {e}",))?
            .unwrap_or_default();

        Ok(AccountContext { address, mc_state, acc_state, mc_block_id, shard_account })
    }

    fn read_account(&self) -> Result<Account> {
        self.shard_account
            .read_account()
            .map_err(|e| error!("failed to read account {}: {e}", self.address))
    }

    fn mc_state_root_cell(&self) -> Cell {
        self.mc_state.state().root_cell().clone()
    }

    fn last_transaction(&self) -> (u64, UInt256) {
        (self.shard_account.last_trans_lt(), self.shard_account.last_trans_hash().clone())
    }
}

const MAX_TRANSACTION_COUNT: u32 = 16;

#[derive(Debug, serde::Deserialize)]
struct GetTransactionsParams {
    address: String,
    limit: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    lt: Option<u64>,
    hash: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_u64")]
    to_lt: Option<u64>,
    #[serde(default, rename = "archival")]
    _archival: Option<bool>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum U64OrString {
    UInt(u64),
    String(String),
}

fn deserialize_optional_u64<'de, D>(deserializer: D) -> std::result::Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = <Option<U64OrString> as serde::Deserialize>::deserialize(deserializer)?;
    match value {
        Some(U64OrString::UInt(value)) => Ok(Some(value)),
        Some(U64OrString::String(value)) => value.parse().map(Some).map_err(|err| {
            serde::de::Error::custom(format!("invalid u64 string `{value}`: {err}"))
        }),
        None => Ok(None),
    }
}

#[derive(Clone, Copy)]
enum TransactionsFormat {
    Ext,
    Std,
}

async fn get_transactions(p: GetTransactionsParams, ctx: Ctx) -> JsonResult {
    let (transactions, _) = get_transactions_impl(p, ctx, TransactionsFormat::Ext).await?;
    Ok(serde_json::json!(transactions))
}

async fn get_transactions_std(p: GetTransactionsParams, ctx: Ctx) -> JsonResult {
    let (transactions, (lt, hash)) = get_transactions_impl(p, ctx, TransactionsFormat::Std).await?;
    Ok(serde_json::json!({
        "@type": "raw.transactions",
        "transactions": transactions,
        "previous_transaction_id": serialize_transaction_id(lt, &hash),
    }))
}

async fn get_transactions_impl(
    p: GetTransactionsParams,
    ctx: Ctx,
    format: TransactionsFormat,
) -> Result<(Vec<serde_json::Value>, (u64, UInt256))> {
    if let Some(x) = p.limit {
        //Mimic toncenter behaviour
        if x > 100 {
            fail!(ApiError::InvalidArgument(
                "Ensure limit value is less than or equal to 100".to_string()
            ))
        }
    };
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, None).await?;
    let workchain_id = acc_ctx.address.workchain_id();
    let account_id = acc_ctx.address.address();
    let mut remaining = p.limit.unwrap_or(10).min(MAX_TRANSACTION_COUNT);
    let to_lt = p.to_lt.unwrap_or_default();
    let (mut lt, mut expected_hash) = match p.lt.zip(p.hash) {
        Some((lt, hash)) => (lt, hash.parse()?),
        None => acc_ctx.last_transaction(),
    };

    let mut export = Vec::new();

    // prefix for index by lt
    let prefix = AccountIdPrefixFull::prefix(&acc_ctx.address)?;

    'main: while remaining != 0 && lt != 0 {
        if to_lt != 0 && lt <= to_lt {
            break;
        }
        // abort_getTransactions: if you haven't found anything yet, it's an error;
        // otherwise, we finish with a partial result
        let Some((block_id, data)) = ctx.engine.lookup_block_by_lt(&prefix, lt).await? else {
            break;
        };
        // sanity: the block must cover our address
        if !block_id.shard().contains_full_prefix(&prefix) {
            fail!("fetched a block {block_id} of shard other than specified account {account_id:x}")
        }

        // deserialize strictly with the correct id - otherwise there will be a `wrong root hash`
        let block_stuff = BlockStuff::deserialize_block(block_id.clone(), Arc::new(data))?;
        let block_info = block_stuff.block()?.read_info()?;
        if lt < block_info.start_lt() {
            break;
        }

        if lt > block_info.end_lt() {
            log::warn!(
                "getTransactions: lookup_block_by_lt returned block outside LT range: \
                address={}, target_lt={lt}, block={block_id}, block_start_lt={}, block_end_lt={}",
                p.address,
                block_info.start_lt(),
                block_info.end_lt(),
            );
            break;
        }

        let Some(acc_block) = block_stuff.get_account(account_id)? else {
            log::warn!(
                "getTransactions: lookup_block_by_lt returned block without account: \
                address={}, account_id={account_id:x}, target_lt={lt}, block={block_id}",
                p.address,
            );
            break;
        };
        let mut found_any_in_this_block = false;
        // search for a transaction with exactly the right lt
        while let Some(slice) = acc_block.transactions().get_as_slice(&lt)? {
            let tr_cell = slice.reference(0)?;
            // check hash if exist
            if !expected_hash.is_zero() && *tr_cell.repr_hash() != expected_hash {
                fail!(
                    "transaction hash mismatch: \
                    prev_trans_lt/hash invalid for wc={workchain_id}, lt={lt}"
                )
            }

            // unpacking and monotony prev_trans_lt
            let tr = Transaction::construct_from_cell(tr_cell.clone())?;
            if tr.prev_trans_lt() >= lt {
                fail!("previous transaction time is not less than the current one")
            }
            found_any_in_this_block = true;
            let mut entry = serde_json::Map::new();
            entry.insert("@type".into(), "raw.transaction".into());
            if let TransactionsFormat::Ext = format {
                entry.insert("block_id".into(), serialize_block_id(&block_id));
            }
            entry.insert("data".into(), base64_encode(write_boc(&tr_cell)?).into());
            entry.insert("utime".into(), tr.now().into());
            entry.insert(
                "transaction_id".into(),
                serialize_transaction_id(tr.logical_time(), tr_cell.repr_hash()),
            );
            insert_transaction_details(&mut entry, &tr)?;
            export.push(serde_json::Value::Object(entry));
            let prev_lt = tr.prev_trans_lt();
            let prev_hash = tr.prev_trans_hash().clone();
            remaining -= 1;

            // Step back up the chain
            lt = prev_lt;
            expected_hash = prev_hash;
            if remaining == 0 || lt == 0 {
                break 'main;
            }
            if to_lt != 0 && lt <= to_lt {
                break 'main;
            }
        }
        // exact-behaivor: block by lt, by tx not
        if !found_any_in_this_block {
            break;
        }
        // continue cycle: new lt already set prev_trans_lt
    }
    if export.is_empty() {
        fail!(ApiError::NotFound(format!("cannot locate transaction for account {account_id:x}")));
    }
    Ok((export, (lt, expected_hash)))
}

fn serialize_transaction_id(lt: u64, hash: &UInt256) -> serde_json::Value {
    serde_json::json!({
        "@type": "internal.transactionId",
        "lt": lt.to_string(),
        "hash": serialize_uint256(hash),
    })
}

#[derive(Debug, serde::Deserialize)]
struct NoParams {}

/// The masterchain block the lite server serves, the second this server
/// first saw it and the block's generation time.
async fn get_consensus_block(_: NoParams, ctx: Ctx) -> JsonResult {
    let served = crate::block::get_last_liteserver_state(&ctx.engine)
        .await
        .map_err(|e| error!("getConsensusBlock: {e}"))?;
    let state = served.state();
    let seqno = state.block_id().seq_no();
    let last_block_utime = state.state()?.gen_time();
    let timestamp = ctx
        .consensus_clock
        .lock()
        .map_err(|_| error!("getConsensusBlock: clock lock poisoned"))?
        .stamp(seqno, UnixTime::now());
    Ok(serde_json::json!({
        "@type": "ext.blocks.consensusBlock",
        "consensus_block": seqno,
        "timestamp": timestamp,
        "last_block_utime": last_block_utime,
    }))
}

async fn get_masterchain_info(_: NoParams, ctx: Ctx) -> JsonResult {
    let served = crate::block::get_last_liteserver_state(&ctx.engine).await?;
    let mc_state = served.state();
    let mc_block_id = mc_state.block_id();
    let state_root_hash = mc_state.root_cell().repr_hash();
    let zerostate_block: BlockIdExt = ctx.engine.zerostate_id()?.clone();
    let init = serialize_block_id(&zerostate_block);
    Ok(serde_json::json!({
        "@type": "blocks.masterchainInfo",
        "last": serialize_block_id(&mc_block_id),
        "state_root_hash": serialize_uint256(&state_root_hash),
        "init": init,
    }))
}

fn account_status(s: &AccountStatus) -> &'static str {
    match s {
        AccountStatus::AccStateNonexist => "uninitialized",
        AccountStatus::AccStateUninit => "uninitialized",
        AccountStatus::AccStateActive => "active",
        AccountStatus::AccStateFrozen => "frozen",
    }
}

#[derive(Debug, serde::Deserialize)]
struct GetAddressInformationParams {
    address: String,
    #[serde(default)]
    seqno: Option<u32>,
}

async fn get_extended_address_information(p: GetAddressInformationParams, ctx: Ctx) -> JsonResult {
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, p.seqno).await?;
    let account = acc_ctx.read_account()?;
    let sync_utime = acc_ctx.acc_state.state().state()?.gen_time();
    let balance = account.balance().cloned().unwrap_or_default();
    let frozen_hash =
        account.frozen_hash().map_or(String::new(), |h| serialize_uint256(h).to_string());
    // The reference writes the balance as a JSON number from its exact
    // decimal, and the account state as raw code and data whatever the
    // contract is.
    let balance = serde_json::Number::from_str(&balance.coins.to_string())
        .map_err(|e| error!("balance does not render as a number: {e}"))?;
    let mut result = serde_json::json!({
        "@type": "fullAccountState",
        "address": {
            "@type": "accountAddress",
            "account_address": p.address,
        },
        "balance": balance,
        "extra_currencies": [],
        "last_transaction_id": serialize_shard_account(&acc_ctx.shard_account),
        "block_id": serialize_block_id(&acc_ctx.mc_block_id),
        "sync_utime": sync_utime,
        "account_state": {
            "@type": "raw.accountState",
            "code": cell_boc_opt(account.code())?,
            "data": cell_boc_opt(account.data())?,
            "frozen_hash": frozen_hash,
        },
        "revision": 0,
    });
    insert_storage_stat(&mut result, &account);
    Ok(result)
}

/// A cell as the reference writes code and data: a bag of cells without a
/// checksum, or an empty string for no cell.
fn cell_boc_opt(cell: Option<&Cell>) -> Result<String> {
    cell.map_or(Ok(String::new()), |cell| Ok(base64_encode(write_boc(cell)?)))
}

/// The storage-phase inputs the reference serves as `storage_stat` for an
/// account that exists.
fn insert_storage_stat(result: &mut serde_json::Value, account: &Account) {
    let Some(info) = account.storage_info() else { return };
    if let Some(object) = result.as_object_mut() {
        object.insert(
            "storage_stat".into(),
            serde_json::json!({
                "@type": "storage.stat",
                "used_cells": info.used().cells().to_string(),
                "used_bits": info.used().bits().to_string(),
                "last_paid": info.last_paid(),
                "due_payment": account.due_payment().map(|due| due.to_string()),
            }),
        );
    }
}

async fn get_address_state(p: GetAddressInformationParams, ctx: Ctx) -> JsonResult {
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, p.seqno).await?;
    let account = acc_ctx.read_account()?;
    let state = account_status(&account.status());
    Ok(serde_json::json!(state))
}

async fn get_wallet_information(p: GetAddressInformationParams, ctx: Ctx) -> JsonResult {
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, p.seqno).await?;
    let account = acc_ctx.read_account()?;
    let balance = account.balance().cloned().unwrap_or_default();
    let state = account_status(&account.status());

    // The reference names the wallet and reads its seqno; it reports no
    // wallet id on this path.
    let mut wallet_type = serde_json::Value::Null;
    let mut seqno = serde_json::Value::Null;
    if let Some(code) = account.code() {
        if let Some(info) = ctx
            .wallet_library
            .find_by_code(code)
            .map_err(|err| error!("failed to detect wallet contract: {err}"))?
        {
            wallet_type = serde_json::Value::String(info.wallet_type().to_string());
            if let Some(data) = account.data() {
                if let Ok(mut extracted) = info.extract(data) {
                    seqno = extracted.remove("seqno").unwrap_or_default();
                }
            }
        }
    }
    Ok(serde_json::json!({
        "@type": "ext.accounts.walletInformation",
        "wallet": !wallet_type.is_null(),
        "balance": balance.coins.to_string(),
        "account_state": state,
        "last_transaction_id": serialize_shard_account(&acc_ctx.shard_account),
        "observed_masterchain_block": serialize_block_id(&acc_ctx.mc_block_id),
        "observed_shard_block": serialize_block_id(acc_ctx.acc_state.state().block_id()),
        "wallet_type": wallet_type,
        "seqno": seqno,
        "wallet_id": null,
    }))
}

async fn get_address_information(p: GetAddressInformationParams, ctx: Ctx) -> JsonResult {
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, p.seqno).await?;
    let account = acc_ctx.read_account()?;
    let sync_utime = acc_ctx.acc_state.state().state()?.gen_time();
    let balance = account.balance().cloned().unwrap_or_default();
    let frozen_hash =
        account.frozen_hash().map_or(String::new(), |h| serialize_uint256(h).to_string());
    let state = account_status(&account.status());
    let mut result = serde_json::json!({
        "@type": "raw.fullAccountState",
        "balance": balance.coins.to_string(),
        "code": cell_boc_opt(account.code())?,
        "data": cell_boc_opt(account.data())?,
        "last_transaction_id": serialize_shard_account(&acc_ctx.shard_account),
        "block_id": serialize_block_id(&acc_ctx.mc_block_id),
        "sync_utime": sync_utime,
        "extra_currencies": [],
        "state": state,
        "frozen_hash": frozen_hash,
    });
    insert_storage_stat(&mut result, &account);
    Ok(result)
}

async fn get_address_balance(p: GetAddressInformationParams, ctx: Ctx) -> JsonResult {
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, p.seqno).await?;
    let account = acc_ctx.read_account()?;
    Ok(serde_json::json!(account.balance().cloned().unwrap_or_default().coins.to_string()))
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum UIntOrStr {
    Str(String),
    Int(u32),
}

#[derive(Debug, serde::Deserialize)]
struct RunGetMethodParams {
    address: String,
    method: UIntOrStr,
    stack: Vec<RPCStackEntry>,
    seqno: Option<u32>,
}

async fn run_get_method(p: RunGetMethodParams, ctx: Ctx) -> JsonResult {
    let stack = p.stack.into_iter().map(Into::into).collect();
    run_get_method_impl(p.address, p.method, stack, p.seqno, ctx, false).await
}

#[derive(Debug, serde::Deserialize)]
struct RunGetMethodStdParams {
    address: String,
    method: UIntOrStr,
    stack: Vec<RPCStackEntryStd>,
    seqno: Option<u32>,
}

async fn run_get_method_std(p: RunGetMethodStdParams, ctx: Ctx) -> JsonResult {
    let stack = p.stack.into_iter().map(Into::into).collect();
    run_get_method_impl(p.address, p.method, stack, p.seqno, ctx, true).await
}

async fn run_get_method_impl(
    address: String,
    method: UIntOrStr,
    stack: Vec<StackEntry>,
    seqno: Option<u32>,
    ctx: Ctx,
    std_stack: bool,
) -> JsonResult {
    let acc_ctx = AccountContext::with_address(&ctx, &address, seqno).await?;
    let method_id = match method {
        UIntOrStr::Str(s) => ton_method_id(&s),
        UIntOrStr::Int(i) => i,
    };
    let mc_state_cell = acc_ctx.mc_state_root_cell();
    let gen_utime = acc_ctx.acc_state.state().state()?.gen_time();
    let gen_lt = acc_ctx.acc_state.state().state()?.gen_lt();
    let account = acc_ctx.shard_account.read_account()?;
    if account.status() != AccountStatus::AccStateActive {
        // The lite server answers an account without code with this exit
        // code and no result stack (`LiteQuery::finish_runSmcMethod`).
        return run_result_json(&acc_ctx.mc_block_id, INACTIVE_ACCOUNT_EXIT_CODE, &[], std_stack);
    }
    let result = rtos_vm::run_smc_method_with_block_id(
        &account,
        mc_state_cell,
        &acc_ctx.mc_block_id,
        method_id.into(),
        stack,
        gen_utime,
        gen_lt,
    )?;
    run_result_json(&acc_ctx.mc_block_id, result.exit_code, &result.stack, std_stack)
}

/// The exit code the lite server answers a get-method of an account
/// without code with.
const INACTIVE_ACCOUNT_EXIT_CODE: i32 = -0x100;

/// The `smc.runResult` the reference answers from the lite server's
/// runSmcMethod result: the lite answer carries no gas figure and no last
/// transaction, so both are 0 and null, and `block_id` is the masterchain
/// block the method ran against.
fn run_result_json(
    block_id: &BlockIdExt,
    exit_code: i32,
    stack: &[rtos_vm::stack::StackItem],
    std_stack: bool,
) -> JsonResult {
    let stack = stack
        .iter()
        .map(|item| if std_stack { std_stack_entry(item) } else { legacy_stack_entry(item) })
        .collect::<Result<Vec<_>>>()?;
    Ok(serde_json::json!({
        "@type": "smc.runResult",
        "gas_used": 0,
        "stack": stack,
        "exit_code": exit_code,
        "last_transaction_id": null,
        "block_id": serialize_block_id(block_id),
    }))
}

/// A slice entry as the reference writes it: the slice's remaining bits and
/// references as one cell, in a bag of cells.
fn slice_boc(slice: &SliceData) -> Result<String> {
    Ok(base64_encode(write_boc(&slice.clone().into_cell()?)?))
}

/// One result stack entry in the reference's legacy form: `["num","<dec>"]`,
/// `["cell",{"bytes"}]`, `["slice",{"bytes"}]`, `["tuple",{"elements"}]`,
/// `["null"]`, anything else `["unsupported"]`.
fn legacy_stack_entry(item: &rtos_vm::stack::StackItem) -> JsonResult {
    use rtos_vm::stack::StackItem;
    Ok(match item {
        StackItem::Integer(value) => serde_json::json!(["num", value.to_str()]),
        StackItem::Cell(cell) => {
            serde_json::json!(["cell", {"bytes": base64_encode(write_boc(cell)?)}])
        }
        StackItem::Slice(slice) => serde_json::json!(["slice", {"bytes": slice_boc(slice)?}]),
        StackItem::Tuple(items) => serde_json::json!([
            "tuple",
            {"elements": items.iter().map(legacy_stack_entry).collect::<Result<Vec<_>>>()?}
        ]),
        StackItem::None => serde_json::json!(["null"]),
        StackItem::Builder(_) | StackItem::AbsentCell | StackItem::Continuation(_) => {
            serde_json::json!(["unsupported"])
        }
    })
}

/// One result stack entry in the reference's `tvm.stackEntry*` form; a null
/// entry is unsupported there.
fn std_stack_entry(item: &rtos_vm::stack::StackItem) -> JsonResult {
    use rtos_vm::stack::StackItem;
    Ok(match item {
        StackItem::Integer(value) => serde_json::json!({
            "@type": "tvm.stackEntryNumber",
            "number": {"@type": "tvm.numberDecimal", "number": value.to_str()},
        }),
        StackItem::Cell(cell) => serde_json::json!({
            "@type": "tvm.stackEntryCell",
            "cell": {"@type": "tvm.cell", "bytes": base64_encode(write_boc(cell)?)},
        }),
        StackItem::Slice(slice) => serde_json::json!({
            "@type": "tvm.stackEntrySlice",
            "slice": {"@type": "tvm.slice", "bytes": slice_boc(slice)?},
        }),
        StackItem::Tuple(items) => serde_json::json!({
            "@type": "tvm.stackEntryTuple",
            "tuple": {
                "@type": "tvm.tuple",
                "elements": items.iter().map(std_stack_entry).collect::<Result<Vec<_>>>()?,
            },
        }),
        StackItem::None
        | StackItem::Builder(_)
        | StackItem::AbsentCell
        | StackItem::Continuation(_) => serde_json::json!({"@type": "tvm.stackEntryUnsupported"}),
    })
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum IntOrStr {
    Str(String),
    Int(i64),
}

impl IntOrStr {
    fn as_i32(&self) -> Result<i32> {
        match self {
            IntOrStr::Str(s) => s.parse().map_err(|e| {
                ApiError::InvalidArgument(format!("Cannot parse integer {s}: {e}")).into()
            }),
            IntOrStr::Int(i) => Ok(*i as i32),
        }
    }
    fn as_i64(&self) -> Result<i64> {
        match self {
            IntOrStr::Str(s) => s.parse().map_err(|e| {
                ApiError::InvalidArgument(format!("Cannot parse integer {s}: {e}")).into()
            }),
            IntOrStr::Int(i) => Ok(*i),
        }
    }
}

/// A block-selector parameter refusal worded as the reference words it.
fn param_error(name: &str, expectation: &str) -> rtos_block::Error {
    ApiError::InvalidArgument(format!("Invalid '{name}': {expectation}")).into()
}

/// A JSON integer in the signed 32-bit range; strings and fractions are not.
fn json_i32(value: &serde_json::Value) -> Option<i32> {
    value.as_i64().and_then(|value| i32::try_from(value).ok())
}

/// The `workchain` of a block selector: a required JSON integer.
fn workchain_param(value: Option<&serde_json::Value>) -> Result<i32> {
    let Some(value) = value else { return Err(param_error("workchain", "required")) };
    json_i32(value).ok_or_else(|| {
        param_error("workchain", "must be a JSON integer in the signed 32-bit range")
    })
}

/// The `shard` of a block selector: a required string holding the signed
/// decimal shard id, written canonically and not zero.
fn shard_param(value: Option<&serde_json::Value>) -> Result<i64> {
    let Some(value) = value else { return Err(param_error("shard", "required")) };
    let Some(text) = value.as_str() else {
        return Err(param_error("shard", "must be a string holding the signed decimal shard id"));
    };
    match text.parse::<i64>() {
        Ok(shard) if shard != 0 && shard.to_string() == text => Ok(shard),
        _ => Err(param_error(
            "shard",
            "must be the signed decimal shard id, e.g. \"-9223372036854775808\"",
        )),
    }
}

/// An optional seqno-like parameter: a JSON integer in [0, 2^31 - 1].
fn optional_seqno_param(value: Option<&serde_json::Value>, name: &str) -> Result<Option<u32>> {
    let Some(value) = value else { return Ok(None) };
    match json_i32(value).and_then(|value| u32::try_from(value).ok()) {
        Some(seqno) => Ok(Some(seqno)),
        None => Err(param_error(name, "must be a JSON integer in [0, 2147483647]")),
    }
}

/// A required seqno parameter.
fn seqno_param(value: Option<&serde_json::Value>) -> Result<u32> {
    optional_seqno_param(value, "seqno")?.ok_or_else(|| param_error("seqno", "required"))
}

/// An optional logical time: a non-negative decimal integer, as a JSON
/// number or a string, written canonically.
fn optional_lt_param(value: Option<&serde_json::Value>, name: &str) -> Result<Option<u64>> {
    let Some(value) = value else { return Ok(None) };
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return Err(param_error(name, "must be a non-negative decimal integer")),
    };
    match text.parse::<i64>() {
        Ok(lt) if lt >= 0 && lt.to_string() == text => Ok(u64::try_from(lt).ok()),
        _ => Err(param_error(name, "must be a non-negative decimal integer")),
    }
}

/// A block selector (workchain, shard, seqno) read as the reference reads
/// it.
fn block_selector(
    workchain: Option<&serde_json::Value>,
    shard: Option<&serde_json::Value>,
    seqno: Option<&serde_json::Value>,
) -> Result<(i32, i64, u32)> {
    Ok((workchain_param(workchain)?, shard_param(shard)?, seqno_param(seqno)?))
}

#[derive(Debug, serde::Deserialize)]
struct LookupBlockParams {
    workchain: Option<serde_json::Value>,
    shard: Option<serde_json::Value>,
    lt: Option<serde_json::Value>,
    unixtime: Option<serde_json::Value>,
    seqno: Option<serde_json::Value>,
}

/// lookupBlock as the reference runs it: one lite-server lookupBlock with
/// exactly one selector (seqno, lt or unixtime), answering the found block's
/// id or the lite server's failure.
async fn lookup_block(p: LookupBlockParams, ctx: Ctx) -> JsonResult {
    let workchain = workchain_param(p.workchain.as_ref())?;
    let shard = shard_param(p.shard.as_ref())?;
    let seqno = optional_seqno_param(p.seqno.as_ref(), "seqno")?;
    let lt = optional_lt_param(p.lt.as_ref(), "lt")?;
    let unixtime = optional_seqno_param(p.unixtime.as_ref(), "unixtime")?;
    let selectors = [seqno.is_some(), lt.is_some(), unixtime.is_some()];
    if selectors.iter().filter(|set| **set).count() != 1 {
        fail!(ApiError::InvalidArgument(
            "Provide exactly one of 'seqno', 'lt' or 'unixtime'".into()
        ))
    }
    let mode = if seqno.is_some() {
        1
    } else if lt.is_some() {
        2
    } else {
        4
    };
    let id = rtos_api::ton::ton_node::blockid::BlockId {
        workchain,
        shard,
        seqno: i32::try_from(seqno.unwrap_or_default())
            .map_err(|_| ApiError::InvalidParam("seqno".into()))?,
    };
    let lt = lt
        .map(|lt| i64::try_from(lt).map_err(|_| ApiError::InvalidParam("lt".into())))
        .transpose()?;
    let utime = unixtime
        .map(|utime| i32::try_from(utime).map_err(|_| ApiError::InvalidParam("unixtime".into())))
        .transpose()?;
    let block = crate::network::liteserver::LiteServerQuerySubscriber::lookup_block_stuff(
        &ctx.engine,
        mode,
        id,
        lt,
        utime,
    )
    .await
    .map_err(|e| ApiError::upstream("lookupBlock", &e))?;
    Ok(serialize_block_id(block.id()))
}

#[derive(Debug, serde::Deserialize)]
struct MasterchainSeqnoParams {
    seqno: Option<serde_json::Value>,
}

/// getShards as the reference answers it: the shards of the named
/// masterchain block, or of the last one when no seqno is given.
async fn get_shards(p: MasterchainSeqnoParams, ctx: Ctx) -> JsonResult {
    let seqno = optional_seqno_param(p.seqno.as_ref(), "seqno")?;
    let mc_block_id = get_mc_state_id(&ctx, seqno).await?;
    let mc_state = ctx.engine.load_and_pin_state(&mc_block_id).await?;
    let shards = mc_state.state().top_blocks_all()?;
    Ok(serde_json::json!({
        "@type": "blocks.shards",
        "shards": shards.iter().map(|id| serialize_block_id(id)).collect::<Vec<_>>(),
    }))
}

async fn get_masterchain_block_signatures(p: MasterchainSeqnoParams, ctx: Ctx) -> JsonResult {
    // The reference's verified view refuses a missing or malformed seqno
    // with its bare reason.
    let Ok(Some(seqno)) = optional_seqno_param(p.seqno.as_ref(), "seqno") else {
        fail!(ApiError::InvalidArgument("INVALID_ARGUMENT".into()))
    };
    let mc_block_id = get_mc_state_id(&ctx, Some(seqno)).await?;
    let Some(handle) = ctx.engine.load_block_handle(&mc_block_id)? else {
        fail!("cannot load block handle {mc_block_id}")
    };
    let signatures = ctx.engine.load_block_proof(&handle, false).await?.drain_signatures()?;
    serialize_block_signatures(&mc_block_id, signatures)
}

fn serialize_block_signature_pairs(
    signatures: &BlockSignaturesVariant,
) -> Result<Vec<serde_json::Value>> {
    let mut result = Vec::with_capacity(signatures.pure_signatures()?.count() as usize);
    signatures.pure_signatures()?.signatures().iterate_slices(
        |_key, mut value| -> Result<bool> {
            let pair = CryptoSignaturePair::construct_from(&mut value)?;
            result.push(serde_json::json!({
                "@type": "blocks.signature",
                "node_id_short": serialize_uint256(&pair.node_id_short),
                "signature": base64_encode(pair.sign.as_bytes()),
            }));
            Ok(true)
        },
    )?;
    Ok(result)
}

/// Context string the post-quantum Simplex signatures are made under.
const SIMPLEX_SIGNATURE_CONTEXT: &str = "TOS-CONSENSUS-SIMPLEX-v1";

/// A post-quantum Simplex signature set with the fields the reference
/// writes for it: the set's validator-set hash and catchain seqno, the
/// signing context and the exact payload each signature covers.
///
/// The reference also adds a `verification` object, written only after its
/// finality verifier has checked a proof chain against the trusted
/// governing session. RTOS has no such verifier on this path, so it does not
/// claim a verification it has not done.
fn serialize_pq_block_signatures(
    block_id: &BlockIdExt,
    pq: &rtos_block::BlockSignaturesSimplexPq,
) -> JsonResult {
    pq.serialize()?;
    let candidate = pq.candidate_bytes()?;
    let payload = rtos_api::pq_finality::final_vote_preimage(block_id, pq)?;
    let pairs: Vec<_> = pq
        .signatures
        .iter()
        .map(|pair| {
            serde_json::json!({
                "@type": "blocks.signature.pq",
                "validator_id": serialize_uint256(&pair.validator_id),
                "algorithm_id": pair.algorithm_id,
                "signature": base64_encode(&pair.signature),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "@type": "blocks.blockSignatures.simplexPq",
        "schema_version": 1,
        "id": serialize_block_id(block_id),
        "cc_seqno": pq.validator_info.catchain_seqno,
        "validator_set_hash": pq.validator_info.validator_list_hash_short,
        "session_id": serialize_uint256(&pq.session_id),
        "slot": pq.slot,
        "candidate": base64_encode(&candidate),
        "signature_context": SIMPLEX_SIGNATURE_CONTEXT,
        "signing_payload": base64_encode(&payload),
        "signatures": pairs,
    }))
}

fn serialize_block_signatures(
    block_id: &BlockIdExt,
    signatures: BlockSignaturesVariant,
) -> JsonResult {
    if let BlockSignaturesVariant::SimplexPq(pq) = &signatures {
        return serialize_pq_block_signatures(block_id, pq);
    }
    let signature_pairs = serialize_block_signature_pairs(&signatures)?;
    match signatures {
        BlockSignaturesVariant::SimplexPq(_) => fail!("PQ signatures handled above"),
        BlockSignaturesVariant::Ordinary(_) => Ok(serde_json::json!({
            "@type": "blocks.blockSignatures",
            "id": serialize_block_id(block_id),
            "signatures": signature_pairs,
        })),
        BlockSignaturesVariant::Simplex(simplex) => Ok(serde_json::json!({
            "@type": "blocks.blockSignatures.simplex",
            "id": serialize_block_id(block_id),
            "signatures": signature_pairs,
            "session_id": serialize_uint256(&simplex.session_id),
            "slot": simplex.slot,
            "candidate": base64_encode(simplex.candidate_data_bytes()?),
        })),
    }
}

#[derive(Debug, serde::Deserialize)]
struct GetShardBlockProofParams {
    workchain: Option<serde_json::Value>,
    shard: Option<serde_json::Value>,
    seqno: Option<serde_json::Value>,
}

/// The block a JSON-RPC block selector names, found by the lite server's
/// lookupBlock, its failure worded as the reference words it.
async fn lookup_selected_block(
    ctx: &Ctx,
    workchain: i32,
    shard: i64,
    seqno: u32,
) -> Result<BlockIdExt> {
    let id = rtos_api::ton::ton_node::blockid::BlockId {
        workchain,
        shard,
        seqno: i32::try_from(seqno).map_err(|_| ApiError::InvalidParam("seqno".into()))?,
    };
    let block = crate::network::liteserver::LiteServerQuerySubscriber::lookup_block_stuff(
        &ctx.engine,
        1,
        id,
        None,
        None,
    )
    .await
    .map_err(|e| ApiError::upstream("lookupBlock", &e))?;
    Ok(block.id().clone())
}

/// getShardBlockProof as the reference answers it: the lite server's proof
/// of the shard block from the masterchain block that commits it.
async fn get_shard_proof(p: GetShardBlockProofParams, ctx: Ctx) -> JsonResult {
    let (workchain, shard, seqno) =
        block_selector(p.workchain.as_ref(), p.shard.as_ref(), p.seqno.as_ref())?;
    let block_id = lookup_selected_block(&ctx, workchain, shard, seqno).await?;
    let proof = get_shard_block_proof(&ctx.engine, block_id)
        .await
        .map_err(|e| ApiError::upstream("getShardBlockProof", &e))?;
    let links: Vec<_> = proof
        .links
        .into_iter()
        .map(|link| {
            serde_json::json!({
                "id": serialize_block_id(&link.id),
                "proof": base64_encode(&link.proof),
            })
        })
        .collect();
    Ok(serde_json::json!({
        "@type": "blocks.shardBlockProof",
        "masterchain_id": serialize_block_id(&proof.masterchain_id),
        "links": links,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct SendBocParams {
    #[serde(default)]
    boc: Option<String>,
}

impl SendBocParams {
    /// The message bag, refused as the reference refuses a missing one.
    fn boc(&self) -> Result<&str> {
        match self.boc.as_deref() {
            Some(boc) => Ok(boc),
            None => Err(ApiError::InvalidArgument("Missing 'boc' parameter".into()).into()),
        }
    }
}

/// Hands an external message to the node the way the reference's lite
/// server takes one, its refusal worded as the reference words it.
async fn forward_external_message(ctx: &Ctx, bytes: &[u8]) -> Result<()> {
    ctx.engine.redirect_external_message(bytes).await.map_err(|e| {
        error!("sendBoc failed: [Error : 0 : cannot apply external message to current state : {e}]")
    })
}

async fn send_boc(p: SendBocParams, ctx: Ctx) -> JsonResult {
    let body = base64_decode(p.boc()?)
        .map_err(|e| ApiError::bad_request(format!("Invalid base64 BOC: {e}")))?;
    forward_external_message(&ctx, &body).await?;
    Ok(serde_json::json!({
        "@type": "ok",
    }))
}

async fn send_boc_return_hash(p: SendBocParams, ctx: Ctx) -> JsonResult {
    // The reference forwards the message first, so a bag of cells that does
    // not decode is refused with the node's own words.
    let bytes = base64_decode(p.boc()?)
        .map_err(|e| ApiError::bad_request(format!("Invalid base64 BOC: {e}")))?;
    forward_external_message(&ctx, &bytes).await?;
    let root = read_single_root_boc(&bytes)
        .map_err(|e| ApiError::bad_request(format!("Invalid BOC (single-root required): {e}")))?;
    let raw_b64 = base64_encode(root.repr_hash().as_slice());

    let mut s = SliceData::load_cell(root)
        .map_err(|e| ApiError::bad_request(format!("Can't construct slice from cell: {e}")))?;
    let mut msg = Message::construct_from(&mut s)
        .map_err(|e| ApiError::bad_request(format!("Not a Message cell: {e}")))?;
    if msg.ext_in_header().is_none() {
        fail!(ApiError::bad_request("BOC is not an external-in message".to_string()))
    }

    msg.normalize_external_inbound().map_err(|e| error!("Failed to normalize message: {e}"))?;
    let norm_cell =
        msg.serialize().map_err(|e| error!("Failed to serialize normalized message: {e}"))?;
    let hash_norm = base64_encode(norm_cell.repr_hash().as_slice());

    Ok(serde_json::json!({
        "@type": "raw.extMessageInfo",
        "hash": raw_b64,
        "hash_norm": hash_norm,
    }))
}

/// sendBocReturnHashNoError as the reference answers it: the hash of the
/// message root as given, and a refused message reported as an invalid
/// request with the node's own words.
async fn send_boc_return_hash_no_error(p: SendBocParams, ctx: Ctx) -> JsonResult {
    let bytes = base64_decode(p.boc()?)
        .map_err(|_| ApiError::InvalidArgument("Invalid base64 in 'boc'".into()))?;
    let hash = read_single_root_boc(&bytes)
        .map(|root| base64_encode(root.repr_hash().as_slice()))
        .unwrap_or_default();
    forward_external_message(&ctx, &bytes)
        .await
        .map_err(|e| ApiError::RequestRefused(e.to_string()))?;
    Ok(serde_json::json!({
        "@type": "raw.extMessageInfo",
        "hash": hash,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct EstimateFeeParams {
    address: String,
    body: String,
    #[serde(default)]
    ignore_chksig: bool,
    #[serde(default)]
    init_code: String,
    #[serde(default)]
    init_data: String,
}

async fn estimate_fee(p: EstimateFeeParams, ctx: Ctx) -> JsonResult {
    if p.body.is_empty() {
        fail!(ApiError::InvalidArgument("Missing 'body'".into()))
    }
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, None).await?;
    let body = read_single_root_boc_from_base64(&p.body, "body")?;
    let dst = acc_ctx.address.clone();
    let body = SliceData::load_cell(body)?;
    let h = ExternalInboundMessageHeader::new(Default::default(), dst);
    let mut msg = Message::with_ext_in_header_and_body(h, body);
    if !p.init_code.is_empty() || !p.init_data.is_empty() {
        let mut init = StateInit::default();
        if !p.init_code.is_empty() {
            let code_cell = read_single_root_boc_from_base64(&p.init_code, "init_code")?;
            init.set_code(code_cell);
        };
        if !p.init_data.is_empty() {
            let data_cell = read_single_root_boc_from_base64(&p.init_data, "init_data")?;
            init.set_data(data_cell);
        };
        msg.set_state_init(init);
    }
    let in_msg_cell = msg.serialize()?;

    let raw_config = acc_ctx.mc_state.state().shard_state_extra()?.config().clone();
    let config = BlockchainConfig::with_config(raw_config)?;
    let limits = config.size_limits_config();
    let mut calc =
        StorageUsageCalc::with_limits(limits.max_msg_cells as u64, limits.max_msg_bits as u64);
    let _max_merkle_depth = calc.append_cell(&in_msg_cell, false, &mut 0)?;
    let fwd_prices = config.get_fwd_prices(acc_ctx.address.is_masterchain());
    let in_fwd_fee = fwd_prices.calc_fwd_fee(calc.bits(), calc.cells());
    let last_tr_lt = acc_ctx.shard_account.last_trans_lt() + 1;
    let behavior_modifiers = Some(BehaviorModifiers { chksig_always_succeed: p.ignore_chksig });
    let prev_blocks_info = PrevBlocksInfo::Raw(
        KeyExtBlkRef {
            key: acc_ctx.mc_state.state().shard_state_extra()?.after_key_block,
            blk_ref: ExtBlkRef {
                end_lt: acc_ctx.mc_state.state().state()?.gen_lt(),
                seq_no: acc_ctx.mc_block_id.seq_no,
                root_hash: acc_ctx.mc_block_id.root_hash.clone(),
                file_hash: acc_ctx.mc_block_id.file_hash.clone(),
            },
        },
        acc_ctx.mc_state.state().shard_state_extra()?.prev_blocks.clone(),
    );
    let block_unixtime = ctx.engine.now();
    let params = ExecuteParams {
        state_libs: acc_ctx.mc_state.state().state()?.libraries().clone().inner(),
        block_unixtime,
        block_lt: last_tr_lt,
        last_tr_lt,
        behavior_modifiers,
        prev_blocks_info,
        ..Default::default()
    };
    let mut account = acc_ctx.read_account()?;
    let has_storage_info = account.storage_info().is_some();
    let fallback_storage_fee =
        estimate_fee_storage_fee(&acc_ctx.address, &account, &config, block_unixtime)?;
    let executor = OrdinaryTransactionExecutor::new(config);
    let tr = match executor.execute_with_params(Some(in_msg_cell), &mut account, params) {
        Ok(tr) => tr,
        Err(err) => {
            log::debug!("estimateFee execution failed, returning source-only fees: {err}");
            return Ok(serde_json::json!({
                "@type": "query.fees",
                "source_fees": {
                    "@type": "fees",
                    "in_fwd_fee": in_fwd_fee,
                    "storage_fee": fallback_storage_fee.as_u128(),
                    "gas_fee": 0,
                    "fwd_fee": 0
                },
                "destination_fees": [],
            }));
        }
    };

    let TransactionDescr::Ordinary(descr) = tr.read_description()? else {
        fail!("Only ordinary transactions are supported")
    };
    let storage_fee = if let Some(storage) = descr.storage_ph {
        storage.storage_fees_collected
    } else {
        Coins::zero()
    };
    let gas_fee = descr.compute_ph.gas_fees();
    let mut fwd_fee = Coins::zero();
    if let Some(action) = descr.action {
        if let Some(fee) = action.total_fwd_fees {
            fwd_fee += fee;
        }
    }
    Ok(serde_json::json!({
        "@type": "query.fees",
        "source_fees": {
            "@type": "fees",
            "in_fwd_fee": in_fwd_fee,
            "storage_fee": estimate_fee_storage_floor(&acc_ctx.address, has_storage_info, storage_fee),
            "gas_fee": gas_fee.as_u128(),
            "fwd_fee": fwd_fee.as_u128()
        },
        "destination_fees": [],
    }))
}

fn estimate_fee_storage_fee(
    address: &MsgAddressInt,
    account: &Account,
    config: &BlockchainConfig,
    block_unixtime: u32,
) -> Result<Coins> {
    let is_masterchain = address.is_masterchain();
    let is_special = config.is_special_account(is_masterchain, address.address())?;
    let mut fee = match account.storage_info() {
        Some(storage_info) if !is_special => {
            config.calc_storage_fees(storage_info, is_masterchain, block_unixtime)?
        }
        _ => Coins::zero(),
    };
    if let Some(due_payment) = account.due_payment() {
        fee += due_payment.clone();
    }

    let balance = account.balance().map(|balance| balance.coins.clone()).unwrap_or_default();
    if balance >= fee {
        Ok(fee)
    } else {
        Ok(balance)
    }
}

fn estimate_fee_storage_floor(
    address: &MsgAddressInt,
    has_storage_info: bool,
    storage_fee: Coins,
) -> u128 {
    let storage_fee = storage_fee.as_u128();
    if storage_fee == 0 && !address.is_masterchain() && has_storage_info {
        1
    } else {
        storage_fee
    }
}

#[derive(Debug, serde::Deserialize)]
struct SendQueryParams {
    address: String,
    body: String,
    #[serde(default)]
    init_code: String,
    #[serde(default)]
    init_data: String,
}

async fn send_query(p: SendQueryParams, ctx: Ctx) -> JsonResult {
    if p.body.is_empty() {
        fail!(ApiError::InvalidArgument(
            "Failed to build external message: [Error : 0 : Failed to build external message: \
             body is empty]"
                .into()
        ))
    }
    let dst: MsgAddressInt =
        p.address.parse().map_err(|e| ApiError::bad_request(format!("Invalid address: {e}")))?;
    let body = read_single_root_boc_from_base64(&p.body, "BODY")?;
    let body = SliceData::load_cell(body)
        .map_err(|e| ApiError::bad_request(format!("Can't make slice from BODY cell: {e}")))?;
    let h = ExternalInboundMessageHeader::new(Default::default(), dst);
    let mut msg = Message::with_ext_in_header_and_body(h, body);

    if !p.init_code.is_empty() || !p.init_data.is_empty() {
        let mut init = StateInit::default();
        if !p.init_code.is_empty() {
            let code_cell = read_single_root_boc_from_base64(&p.init_code, "init_code")?;
            init.set_code(code_cell);
        };
        if !p.init_data.is_empty() {
            let data_cell = read_single_root_boc_from_base64(&p.init_data, "init_data")?;
            init.set_data(data_cell);
        };
        msg.set_state_init(init);
    }

    let boc_bytes =
        msg.write_to_bytes().map_err(|e| error!("Failed to serialize external message: {e}"))?;
    ctx.engine.redirect_external_message(&boc_bytes).await?;

    Ok(serde_json::json!({
        "@type": "ok",
    }))
}

#[derive(Debug, serde::Deserialize)]
struct TryLocateResultTxParams {
    source: Option<String>,
    destination: Option<String>,
    created_lt: Option<serde_json::Value>,
}

/// What a tryLocate* query looks for and how its failure is worded.
#[derive(Clone, Copy)]
enum Locate {
    /// The transaction of `destination` whose inbound message `source` sent
    /// at `created_lt` (tryLocateTx).
    Tx,
    /// The same transaction, under tryLocateResultTx's wording.
    ResultTx,
    /// The transaction of `source` that sent `destination` a message at
    /// `created_lt` (tryLocateSourceTx).
    SourceTx,
}

/// The most recent transactions of an account a tryLocate* query searches.
/// The reference asks the lite server for 20, which answers at most 16.
const LOCATE_SEARCHED: u32 = 20;

/// A tryLocate* address and the friendly form the reference writes it back
/// in: the flags of a friendly input, bounceable and not testnet for a raw one.
struct LocateAddress {
    address: MsgAddressInt,
    friendly: String,
}

impl LocateAddress {
    fn parse(text: &str, name: &str) -> std::result::Result<Self, ApiError> {
        let invalid = || ApiError::InvalidArgument(format!("Invalid '{name}' address"));
        let (address, bounceable, testnet) = parse_std_address(text).ok_or_else(invalid)?;
        let friendly = friendly_form(&address, bounceable, testnet).ok_or_else(invalid)?;
        Ok(Self { address, friendly })
    }

    /// Whether `other` is this address as a standard address (anycast
    /// ignored, as the reference compares workchain and account only).
    fn is(&self, other: Option<&MsgAddressInt>) -> bool {
        matches!(other, Some(MsgAddressInt::AddrStd(std))
            if i32::from(std.workchain_id) == self.address.workchain_id()
                && &std.address == self.address.address())
    }
}

/// A standard address as the reference parses one: a 48-character friendly
/// form keeps its bounceable and testnet flags; a raw form is bounceable and
/// not testnet.
fn parse_std_address(text: &str) -> Option<(MsgAddressInt, bool, bool)> {
    match parse_friendly_address(text) {
        Ok(Some(FriendlyAddressData { address, bounceable, testnet })) => {
            Some((address, bounceable, testnet))
        }
        Ok(None) => parse_address(text).ok().map(|address| (address, true, false)),
        Err(_) => None,
    }
}

/// The url-safe friendly form of `address` with the given flags.
fn friendly_form(address: &MsgAddressInt, bounceable: bool, testnet: bool) -> Option<String> {
    let mut flags = ADDR_FORMAT_URL_SAFE;
    if bounceable {
        flags |= ADDR_FORMAT_BOUNCE;
    }
    if testnet {
        flags |= ADDR_FORMAT_TESTNET;
    }
    address.to_string_custom(flags).ok()
}

/// The most recent `limit` transactions of `address`, newest first, each
/// with the id of its block, walked as the lite server's getTransactions
/// walks them from the account's last transaction.
async fn recent_transactions(
    ctx: &Ctx,
    address: &MsgAddressInt,
    mut lt: u64,
    mut hash: UInt256,
    limit: u32,
) -> Result<Vec<(Transaction, Cell, BlockIdExt)>> {
    let prefix = AccountIdPrefixFull::prefix(address)?;
    let account_id = address.address();
    let mut found = Vec::new();
    while lt != 0 && found.len() < limit.min(MAX_TRANSACTION_COUNT) as usize {
        let Some((block_id, data)) = ctx.engine.lookup_block_by_lt(&prefix, lt).await? else {
            break;
        };
        let block = BlockStuff::deserialize_block(block_id.clone(), Arc::new(data))?;
        let Some(account_block) = block.get_account(account_id)? else { break };
        let Some(slice) = account_block.transactions().get_as_slice(&lt)? else { break };
        let cell = slice.reference(0)?;
        if *cell.repr_hash() != hash {
            fail!("transaction hash mismatch for lt {lt}")
        }
        let transaction = Transaction::construct_from_cell(cell.clone())?;
        if transaction.prev_trans_lt() >= lt {
            fail!("previous transaction time is not less than the current one")
        }
        lt = transaction.prev_trans_lt();
        hash = transaction.prev_trans_hash().clone();
        found.push((transaction, cell, block_id));
    }
    Ok(found)
}

/// tryLocateTx, tryLocateResultTx and tryLocateSourceTx as the reference
/// runs them: search the last transactions of the receiving (or, for the
/// source transaction, the sending) account for the message `source` sent
/// `destination` at `created_lt`.
async fn try_locate(kind: Locate, p: TryLocateResultTxParams, ctx: Ctx) -> JsonResult {
    let missing = |name: &str| ApiError::InvalidArgument(format!("Missing '{name}'"));
    let source_text = p.source.ok_or_else(|| missing("source"))?;
    let destination_text = p.destination.ok_or_else(|| missing("destination"))?;
    let created_lt = match p.created_lt.ok_or_else(|| missing("created_lt"))? {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => Some(leading_decimal(&text)),
        _ => fail!(missing("created_lt")),
    };
    let source = LocateAddress::parse(&source_text, "source")?;
    let destination = LocateAddress::parse(&destination_text, "destination")?;
    let created_lt = created_lt.unwrap_or_default();
    if created_lt == 0 {
        fail!(ApiError::InvalidArgument("Invalid 'created_lt' (must be > 0)".into()))
    }
    let (searched, no_history) = match kind {
        Locate::Tx | Locate::ResultTx => (&destination, "Destination account has no transactions"),
        Locate::SourceTx => (&source, "Source account has no transactions"),
    };
    let searched_text = match kind {
        Locate::Tx | Locate::ResultTx => &destination_text,
        Locate::SourceTx => &source_text,
    };
    let account = AccountContext::with_address(&ctx, searched_text, None).await?;
    let (lt, hash) = account.last_transaction();
    if lt == 0 {
        fail!("{no_history}")
    }
    let transactions =
        recent_transactions(&ctx, &searched.address, lt, hash, LOCATE_SEARCHED).await?;
    if transactions.is_empty() {
        fail!("Transaction not found in recent history")
    }
    for (transaction, cell, block_id) in &transactions {
        let matches = match kind {
            Locate::Tx | Locate::ResultTx => transaction.read_in_msg()?.is_some_and(|message| {
                message.int_header().is_some()
                    && source.is(message.src_ref())
                    && message.created_lt() == Some(created_lt)
            }),
            Locate::SourceTx => {
                let mut sent = false;
                transaction.iterate_out_msgs(|message| {
                    sent = message.int_header().is_some()
                        && destination.is(message.dst_ref())
                        && message.created_lt() == Some(created_lt);
                    Ok(!sent)
                })?;
                sent
            }
        };
        if matches {
            return Ok(serde_json::json!({
                "@type": "blocks.transaction",
                "source": source.friendly,
                "destination": destination.friendly,
                "lt": transaction.logical_time().to_string(),
                "hash": serialize_uint256(cell.repr_hash()),
                "block_id": serialize_block_id(block_id),
            }));
        }
    }
    let what = match kind {
        Locate::Tx => "Transaction",
        Locate::ResultTx => "Result transaction",
        Locate::SourceTx => "Source transaction",
    };
    fail!("{what} not found in recent history (searched {LOCATE_SEARCHED} transactions)")
}

/// The number a decimal string starts with, read as the reference reads it
/// (`strtoull`): leading digits only, 0 for none, saturating on overflow.
fn leading_decimal(text: &str) -> u64 {
    text.trim_start().bytes().take_while(u8::is_ascii_digit).fold(0u64, |value, digit| {
        value.saturating_mul(10).saturating_add(u64::from(digit.saturating_sub(b'0')))
    })
}

async fn try_locate_tx(p: TryLocateResultTxParams, ctx: Ctx) -> JsonResult {
    try_locate(Locate::Tx, p, ctx).await
}

async fn try_locate_result_tx(p: TryLocateResultTxParams, ctx: Ctx) -> JsonResult {
    try_locate(Locate::ResultTx, p, ctx).await
}

async fn try_locate_source_tx(p: TryLocateResultTxParams, ctx: Ctx) -> JsonResult {
    try_locate(Locate::SourceTx, p, ctx).await
}

#[derive(Debug, serde::Deserialize)]
struct GetBlockTransactionsParams {
    workchain: Option<serde_json::Value>,
    shard: Option<serde_json::Value>,
    seqno: Option<serde_json::Value>,
    #[serde(default)]
    after_lt: Option<IntOrStr>,
    #[serde(default)]
    after_account: Option<String>,
    #[serde(default)]
    after_hash: Option<String>,
    #[serde(default)]
    count: Option<IntOrStr>,
}

/// Page size the reference asks its lite server for when none is given.
const BLOCK_TRANSACTIONS_DEFAULT_COUNT: i32 = 40;
/// Largest page the reference asks its lite server for.
const BLOCK_TRANSACTIONS_MAX_COUNT: i32 = 256;
/// Account, logical time and hash of each listed transaction.
const BLOCK_TRANSACTIONS_MODE: i32 = 0x07;
/// The request carries an `after` cursor.
const BLOCK_TRANSACTIONS_AFTER: i32 = 0x80;

/// The lite server request the reference builds from getBlockTransactions
/// parameters: the block named by the selector, a page size, and the
/// optional (account, logical time) cursor.
struct BlockTransactionsQuery {
    block_id: BlockIdExt,
    mode: i32,
    count: i32,
    after: Option<rtos_api::ton::lite_server::transactionid3::TransactionId3>,
}

impl GetBlockTransactionsParams {
    /// The page size as the reference reads it: a positive count capped at
    /// 256, anything else the default.
    fn page_size(&self) -> i32 {
        match self.count.as_ref().map(IntOrStr::as_i64) {
            Some(Ok(count)) if count > 0 => {
                i32::try_from(count.min(i64::from(BLOCK_TRANSACTIONS_MAX_COUNT)))
                    .unwrap_or(BLOCK_TRANSACTIONS_MAX_COUNT)
            }
            _ => BLOCK_TRANSACTIONS_DEFAULT_COUNT,
        }
    }

    /// The cursor as the reference reads it: present once `after_lt` is a
    /// non-empty value, read as strtoll reads it; the account from
    /// `after_account` (or its older name `after_hash`) as 32 bytes in base64
    /// or hex, zero otherwise.
    fn cursor(&self) -> Option<rtos_api::ton::lite_server::transactionid3::TransactionId3> {
        let lt = match self.after_lt.as_ref()? {
            IntOrStr::Int(lt) => *lt,
            IntOrStr::Str(text) if text.is_empty() => return None,
            IntOrStr::Str(text) => leading_signed_decimal(text),
        };
        let account = [self.after_account.as_deref(), self.after_hash.as_deref()]
            .into_iter()
            .flatten()
            .find(|text| !text.is_empty())
            .and_then(cursor_account)
            .unwrap_or_default();
        Some(rtos_api::ton::lite_server::transactionid3::TransactionId3 { account, lt })
    }

    async fn query(&self, ctx: &Ctx) -> Result<BlockTransactionsQuery> {
        let (workchain, shard, seqno) =
            block_selector(self.workchain.as_ref(), self.shard.as_ref(), self.seqno.as_ref())?;
        let block_id = lookup_selected_block(ctx, workchain, shard, seqno).await?;
        let after = self.cursor();
        let mode = if after.is_some() {
            BLOCK_TRANSACTIONS_MODE | BLOCK_TRANSACTIONS_AFTER
        } else {
            BLOCK_TRANSACTIONS_MODE
        };
        Ok(BlockTransactionsQuery { block_id, mode, count: self.page_size(), after })
    }
}

/// A 32-byte account in base64, else in hex, as the reference decodes the
/// cursor account.
fn cursor_account(text: &str) -> Option<UInt256> {
    let bytes = base64_decode(text)
        .ok()
        .filter(|bytes| bytes.len() == 32)
        .or_else(|| hex::decode(text).ok().filter(|bytes| bytes.len() == 32))?;
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    Some(UInt256::from(bytes))
}

/// A number read as strtoll reads it: optional leading blanks and sign,
/// then digits, saturating at the i64 range.
fn leading_signed_decimal(text: &str) -> i64 {
    let text = text.trim_start();
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    digits.bytes().take_while(u8::is_ascii_digit).fold(0i64, |value, digit| {
        let digit = i64::from(digit.saturating_sub(b'0'));
        if negative {
            value.saturating_mul(10).saturating_sub(digit)
        } else {
            value.saturating_mul(10).saturating_add(digit)
        }
    })
}

/// getBlockTransactions as the reference answers it: the lite server's
/// listBlockTransactions page, in its order and with its `incomplete`.
async fn get_block_transactions(p: GetBlockTransactionsParams, ctx: Ctx) -> JsonResult {
    let query = p.query(&ctx).await?;
    let answer = crate::network::liteserver::LiteServerQuerySubscriber::list_block_transactions(
        &ctx.engine,
        query.block_id.clone(),
        query.mode,
        query.count,
        query.after,
    )
    .await
    .map_err(|e| ApiError::upstream("listBlockTransactions", &e))?;
    let transactions = answer
        .ids
        .iter()
        .map(|id| {
            let mut entry = serde_json::Map::new();
            entry.insert("@type".into(), "blocks.shortTxId".into());
            if let Some(account) = &id.account {
                entry.insert("account".into(), hex::encode_upper(account.as_slice()).into());
            }
            if let Some(lt) = id.lt {
                entry.insert("lt".into(), lt.to_string().into());
            }
            if let Some(hash) = &id.hash {
                entry.insert("hash".into(), serialize_uint256(hash));
            }
            serde_json::Value::Object(entry)
        })
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "@type": "blocks.transactions",
        "id": serialize_block_id(&query.block_id),
        "req_count": answer.req_count,
        "incomplete": bool::from(answer.incomplete),
        "transactions": transactions
    }))
}

/// getBlockTransactionsExt as the reference answers it: the lite server's
/// listBlockTransactionsExt page, each transaction rendered with its details.
async fn get_block_transactions_ext(p: GetBlockTransactionsParams, ctx: Ctx) -> JsonResult {
    let query = p.query(&ctx).await?;
    let answer =
        crate::network::liteserver::LiteServerQuerySubscriber::list_block_transactions_ext(
            &ctx.engine,
            query.block_id.clone(),
            query.mode,
            query.count,
            query.after,
        )
        .await
        .map_err(|e| ApiError::upstream("listBlockTransactionsExt", &e))?;
    let roots = if answer.transactions.is_empty() {
        Vec::new()
    } else {
        rtos_block::read_boc(&answer.transactions)?.roots
    };
    let mut transactions = Vec::with_capacity(roots.len());
    for cell in roots {
        transactions.push(serde_json::Value::Object(block_transaction_entry(&cell)?));
    }
    Ok(serde_json::json!({
        "@type": "blocks.transactionsExt",
        "id": serialize_block_id(&query.block_id),
        "req_count": answer.req_count,
        "incomplete": bool::from(answer.incomplete),
        "transactions": transactions
    }))
}

/// One transaction of a getBlockTransactionsExt page as the reference
/// writes it.
fn block_transaction_entry(cell: &Cell) -> Result<serde_json::Map<String, serde_json::Value>> {
    let transaction = Transaction::construct_from_cell(cell.clone())?;
    let mut entry = serde_json::Map::new();
    entry.insert("@type".into(), "raw.transaction".into());
    entry.insert("data".into(), base64_encode(write_boc(cell)?).into());
    entry.insert("account".into(), account_id_hex(transaction.account_id()).into());
    entry.insert("lt".into(), transaction.logical_time().to_string().into());
    entry.insert("utime".into(), transaction.now().into());
    entry.insert("hash".into(), serialize_uint256(cell.repr_hash()));
    insert_transaction_details(&mut entry, &transaction)?;
    Ok(entry)
}

/// An account id as the reference writes it in transaction lists: upper
/// case hex without the workchain.
fn account_id_hex(account: &rtos_block::AccountId) -> String {
    hex::encode_upper(account.get_bytestring(0))
}

fn account_hex(address: &MsgAddressInt) -> String {
    account_id_hex(address.address())
}

/// The fields the reference writes for one transaction after its id: fee,
/// account, the inbound message's hash, message summaries and the execution
/// phases.
fn insert_transaction_details(
    entry: &mut serde_json::Map<String, serde_json::Value>,
    transaction: &Transaction,
) -> Result<()> {
    entry.insert("fee".into(), transaction.total_fees().coins.to_string().into());
    entry.insert("account".into(), account_id_hex(transaction.account_id()).into());
    let in_msg = transaction.in_msg_cell();
    if let Some(cell) = &in_msg {
        entry.insert("in_msg_hash".into(), serialize_uint256(cell.repr_hash()));
    }
    entry.insert("in_msg".into(), in_msg.as_ref().map_or(serde_json::Value::Null, message_summary));
    let mut out_msgs = Vec::new();
    for index in 0..transaction.msg_count().min(MAX_RENDERED_OUT_MESSAGES) {
        let Some(slice) = transaction.out_msgs.get_as_slice(&rtos_block::UInt15(index))? else {
            continue;
        };
        out_msgs.push(message_summary(&slice.reference(0)?));
    }
    entry.insert("out_msgs".into(), out_msgs.into());
    insert_transaction_execution(entry, transaction);
    Ok(())
}

/// The most out messages the action phase admits, which bounds what one
/// transaction can carry.
const MAX_RENDERED_OUT_MESSAGES: i16 = 255;

/// A message as the reference summarises it: its hash and kind, and for an
/// internal message between standard addresses its ends, value, bounce flag
/// and creation time.
fn message_summary(cell: &Cell) -> serde_json::Value {
    let hash = serialize_uint256(cell.repr_hash());
    let unknown = serde_json::json!({"hash": hash, "kind": "unknown"});
    let Ok(message) = Message::construct_from_cell(cell.clone()) else { return unknown };
    let Some(header) = message.int_header() else {
        return serde_json::json!({"hash": hash, "kind": "external"});
    };
    let internal = serde_json::json!({"hash": hash, "kind": "internal"});
    let source = match &header.src {
        rtos_block::MsgAddressIntOrNone::Some(source) => friendly_std(source),
        rtos_block::MsgAddressIntOrNone::None => None,
    };
    let (Some(source), Some(destination)) = (source, friendly_std(&header.dst)) else {
        return internal;
    };
    serde_json::json!({
        "hash": hash,
        "kind": "internal",
        "source": source,
        "destination": destination,
        "value": header.value.coins.to_string(),
        "bounced": header.bounced,
        "created_lt": header.created_lt.to_string(),
        "created_at": header.created_at,
    })
}

/// A standard address in the reference's default friendly form: bounceable,
/// not testnet, url-safe.
fn friendly_std(address: &MsgAddressInt) -> Option<String> {
    let MsgAddressInt::AddrStd(std) = address else { return None };
    MsgAddressInt::with_standart(None, std.workchain_id, std.address.clone())
        .and_then(|plain| plain.to_string_custom(ADDR_FORMAT_BOUNCE | ADDR_FORMAT_URL_SAFE))
        .ok()
}

fn insert_transaction_execution(
    entry: &mut serde_json::Map<String, serde_json::Value>,
    transaction: &Transaction,
) {
    use rtos_block::{TransactionDescr, TransactionTickTock};
    let Ok(description) = transaction.read_description() else {
        entry.insert("transaction_type".into(), "unknown".into());
        return;
    };
    let (kind, phases) = match &description {
        TransactionDescr::Ordinary(ordinary) => (
            "ordinary",
            Some((ordinary.aborted, ordinary.destroyed, &ordinary.compute_ph, &ordinary.action)),
        ),
        TransactionDescr::TickTock(tick_tock) => (
            match tick_tock.tt {
                TransactionTickTock::Tick => "tick",
                TransactionTickTock::Tock => "tock",
            },
            Some((
                tick_tock.aborted,
                tick_tock.destroyed,
                &tick_tock.compute_ph,
                &tick_tock.action,
            )),
        ),
        TransactionDescr::Storage(_) => ("storage", None),
        TransactionDescr::SplitPrepare(_) => ("split_prepare", None),
        TransactionDescr::SplitInstall(_) => ("split_install", None),
        TransactionDescr::MergePrepare(_) => ("merge_prepare", None),
        TransactionDescr::MergeInstall(_) => ("merge_install", None),
    };
    entry.insert("transaction_type".into(), kind.into());
    let Some((aborted, destroyed, compute, action)) = phases else { return };
    entry.insert("aborted".into(), aborted.into());
    entry.insert("destroyed".into(), destroyed.into());
    let compute = match compute {
        rtos_block::TrComputePhase::Vm(vm) => serde_json::json!({
            "skipped": false,
            "success": vm.success,
            "exit_code": vm.exit_code,
            "vm_steps": vm.vm_steps,
            "account_activated": vm.account_activated,
        }),
        rtos_block::TrComputePhase::Skipped(skipped) => serde_json::json!({
            "skipped": true,
            // The reference numbers the reasons from 0 in their schema order.
            "skip_reason": match skipped.reason {
                rtos_block::ComputeSkipReason::NoState => 0,
                rtos_block::ComputeSkipReason::BadState => 1,
                rtos_block::ComputeSkipReason::NoGas => 2,
                rtos_block::ComputeSkipReason::Suspended => 3,
            },
        }),
    };
    entry.insert("compute".into(), compute);
    let action = action.as_ref().map_or(serde_json::Value::Null, |action| {
        serde_json::json!({
            "success": action.success,
            "valid": action.valid,
            "no_funds": action.no_funds,
            "result_code": action.result_code,
            "total_actions": action.tot_actions,
            "skipped_actions": action.skipped_actions,
            "messages_created": action.msgs_created,
        })
    });
    entry.insert("action".into(), action);
}

macro_rules! parse_hash {
    ($value:expr, $msg:expr) => {{
        if !$value.is_empty() {
            match UInt256::from_str($value) {
                Ok(v) => Some(v),
                Err(_) => fail!(ApiError::InvalidParam($msg.into())),
            }
        } else {
            None
        }
    }};
}

#[derive(Debug, serde::Deserialize)]
struct GetBlockParams {
    workchain: Option<IntOrStr>,
    shard: Option<IntOrStr>,
    seqno: Option<u32>,
    #[serde(default)]
    root_hash: String,
    #[serde(default)]
    file_hash: String,
}

async fn get_block_data(p: GetBlockParams, ctx: Ctx) -> Result<(BlockIdExt, Vec<u8>)> {
    let Some(shard) = p.shard else { fail!(ApiError::MissingParam("shard".into())) };
    let prefix = shard.as_i64()? as u64;
    let Some(workchain) = p.workchain else { fail!(ApiError::MissingParam("workchain".into())) };
    let workchain = workchain.as_i32()?;
    let Some(seqno) = p.seqno else { fail!(ApiError::MissingParam("seqno".into())) };
    let root_hash = parse_hash!(&p.root_hash, "root_hash: invalid hash");
    let file_hash = parse_hash!(&p.file_hash, "file_hash: invalid hash");

    let prefix = AccountIdPrefixFull::workchain(workchain, prefix);
    let Some((block_id, data)) = ctx.engine.lookup_block_by_seqno(&prefix, seqno).await? else {
        let msg = if seqno == 0 {
            format!(
                "block not found for {prefix}, seqno {seqno}. If this is a zerostate (seqno=0), \
                its full block BOC may be unavailable in local archive"
            )
        } else {
            format!("block not found for {prefix}, seqno {seqno}")
        };
        fail!(ApiError::NotFound(msg))
    };

    if let Some(root_hash) = &root_hash {
        if block_id.root_hash() != root_hash {
            fail!(ApiError::InvalidParam("root_hash".into()))
        }
    }
    if let Some(file_hash) = &file_hash {
        if block_id.file_hash() != file_hash {
            fail!(ApiError::InvalidParam("file_hash".into()))
        }
    }

    Ok((block_id, data))
}

#[derive(Debug, serde::Deserialize)]
struct GetBlockHeaderParams {
    workchain: Option<serde_json::Value>,
    shard: Option<serde_json::Value>,
    seqno: Option<serde_json::Value>,
}

async fn get_block_header(p: GetBlockHeaderParams, ctx: Ctx) -> JsonResult {
    let (workchain, shard, seqno) =
        block_selector(p.workchain.as_ref(), p.shard.as_ref(), p.seqno.as_ref())?;
    let p = GetBlockParams {
        workchain: Some(IntOrStr::Int(i64::from(workchain))),
        shard: Some(IntOrStr::Int(shard)),
        seqno: Some(seqno),
        root_hash: String::new(),
        file_hash: String::new(),
    };
    let (block_id, data) = get_block_data(p, ctx).await?;
    let block = Block::construct_from_bytes(&data)?;
    let info = block.read_info()?;
    Ok(serde_json::json!({
        "@type": "blocks.header",
        "id": serialize_block_id(&block_id),
        "global_id": block.global_id(),
        "version": info.version(),
        "after_merge": info.after_merge(),
        "after_split": info.after_split(),
        "before_split": info.before_split(),
        "want_merge": info.want_merge(),
        "want_split": info.want_split(),
        // An unsigned 32-bit value, written as the reference writes it.
        "validator_list_hash_short": info.gen_validator_list_hash_short(),
        "catchain_seqno": info.gen_catchain_seqno(),
        "min_ref_mc_seqno": info.min_ref_mc_seqno(),
        "is_key_block": info.key_block(),
        "prev_key_block_seqno": info.prev_key_block_seqno(),
        "start_lt": info.start_lt().to_string(),
        "end_lt": info.end_lt().to_string(),
        "gen_utime": info.gen_utime(),
        "prev_blocks": info.read_prev_ids()?.iter().map(|id| serialize_block_id(id)).collect::<Vec<_>>(),
    }))
}

async fn get_block(p: GetBlockParams, ctx: Ctx) -> JsonResult {
    let (block_id, data) = get_block_data(p, ctx).await?;
    Ok(serde_json::json!({
        "id": serialize_block_id(&block_id),
        "boc": base64_encode(&data),
    }))
}

const FILTER_BY_SHARD: i32 = 1;
const SKIP_EXTERNALS_QUEUE_SIZE: i32 = 8000;

#[derive(Debug, Default, serde::Deserialize)]
struct GetOutMsgQueueSizesParams {
    #[serde(default)]
    mode: Option<i32>,
    #[serde(default)]
    wc: Option<i32>,
    #[serde(default)]
    shard: Option<IntOrStr>,
}

async fn get_out_msg_queue_size(_: NoParams, ctx: Ctx) -> JsonResult {
    get_out_msg_queue_sizes_with_type(
        GetOutMsgQueueSizesParams::default(),
        ctx,
        "blocks.outMsgQueueSizes",
        Some("blocks.outMsgQueueSize"),
    )
    .await
}

async fn get_out_msg_queue_sizes_with_type(
    p: GetOutMsgQueueSizesParams,
    ctx: Ctx,
    type_name: &str,
    item_type_name: Option<&str>,
) -> JsonResult {
    let mode = p.mode.unwrap_or(0);
    let mc_id = get_last_liteserver_state_block(&ctx.engine).await?;
    let mc_state = ctx.engine.load_state(&mc_id).await?;
    let shard_hashes = mc_state.shard_state_extra()?.shards();

    let filter = if (mode & FILTER_BY_SHARD) != 0 {
        let wc =
            p.wc.ok_or_else(|| error!("wc is required for getOutMsgQueueSizes with mode bit0"))?;
        let shard = p
            .shard
            .as_ref()
            .ok_or_else(|| error!("shard is required for getOutMsgQueueSizes with mode bit0"))?
            .as_i64()?;
        Some(ShardIdent::with_tagged_prefix(wc, shard as u64)?)
    } else {
        None
    };

    let mut shard_ids = Vec::new();
    if filter.as_ref().map_or(true, |f| f.intersect_with(mc_id.shard())) {
        shard_ids.push(mc_id);
    }
    shard_hashes.iterate_shards(|ident, descr| {
        if filter.as_ref().map_or(true, |f| f.intersect_with(&ident)) {
            shard_ids.push(Arc::new(BlockIdExt::with_params(
                ident,
                descr.seq_no,
                descr.root_hash,
                descr.file_hash,
            )));
        }
        Ok(true)
    })?;

    let mut shards = Vec::with_capacity(shard_ids.len());
    for id in shard_ids {
        let state = ctx.engine.load_state(&id).await?;
        let info = state
            .state()?
            .read_out_msg_queue_info()
            .map_err(|e| error!("cannot read out_msg_queue_info: {e}"))?;

        let queue_size = info.extra().out_queue_size();
        let size_usize = if queue_size > 0 { queue_size } else { info.out_queue().len()? };
        let size = i32::try_from(size_usize)
            .map_err(|_| error!("out_msg_queue_size overflow: {size_usize}"))?;
        let mut shard = serde_json::json!({
            "id": serialize_block_id(&id),
            "size": size,
        });
        if let Some(item_type_name) = item_type_name {
            shard.as_object_mut().unwrap().insert("@type".to_string(), item_type_name.into());
        }
        shards.push(shard);
    }

    Ok(serde_json::json!({
        "@type": type_name,
        "shards": shards,
        "ext_msg_queue_size_limit": SKIP_EXTERNALS_QUEUE_SIZE,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct GetConfigParamParams {
    param: Option<i32>,
    config_id: Option<i32>,
    #[serde(default)]
    seqno: Option<u32>,
}

async fn config_state(ctx: &Ctx, seqno: Option<u32>) -> Result<PinnedShardStateGuard> {
    let mc_block_id = get_last_liteserver_state_block(&ctx.engine).await?;
    let mc_state = ctx.engine.load_and_pin_state(&mc_block_id).await?;
    match seqno {
        Some(seqno) => {
            let mc_block_id = mc_state.state().find_block_id(seqno)?;
            ctx.engine.load_and_pin_state(&mc_block_id).await
        }
        None => Ok(mc_state),
    }
}

/// getConfigParam as the reference answers it: the parameter's cell, the
/// decoded validator set for parameters 32, 34 and 36, and a typed refusal
/// for a parameter the configuration does not hold.
async fn get_config_param(p: GetConfigParamParams, ctx: Ctx) -> JsonResult {
    let config_id = p
        .param
        .or(p.config_id)
        .ok_or_else(|| ApiError::InvalidArgument("Missing 'param' parameter".into()))?;
    let mc_state = config_state(&ctx, p.seqno).await?;
    let config = &mc_state.state().shard_state_extra()?.config().config_params;
    let Ok(key) = u32::try_from(config_id) else { fail!(ApiError::ConfigParamAbsent(config_id)) };
    let Some(slice) = config.get(key.write_to_bitstring()?)? else {
        fail!(ApiError::ConfigParamAbsent(config_id))
    };
    let cell =
        slice.reference(0).map_err(|e| error!("Failed to get config param reference cell: {e}"))?;
    let mut result = serde_json::json!({
        "@type": "configInfo",
        "config": {
            "@type": "tvm.cell",
            "bytes": base64_encode(write_boc(&cell)?),
        }
    });
    if matches!(config_id, 32 | 34 | 36) {
        if let Some(validator_set) = validator_set_json(&cell) {
            if let Some(object) = result.as_object_mut() {
                object.insert("validator_set".into(), validator_set);
            }
        }
    }
    Ok(result)
}

/// A validator set parameter decoded as the reference decodes it; nothing
/// for a cell that does not read as one. A post-quantum descriptor has no
/// Ed25519 key to show: its public key is null and its key material is
/// reported apart.
fn validator_set_json(cell: &Cell) -> Option<serde_json::Value> {
    let set = rtos_block::ValidatorSet::construct_from_cell(cell.clone()).ok()?;
    let mut validators = Vec::new();
    for (index, validator) in set.list().iter().enumerate() {
        let adnl = validator.adnl_addr.clone().unwrap_or_default();
        let (public_key, algorithm_id, pq_public_key) = match &validator.key {
            rtos_block::ValidatorKey::Pq(key) => (
                serde_json::Value::Null,
                key.algorithm_id,
                serde_json::Value::String(base64_encode(&key.public_key)),
            ),
            rtos_block::ValidatorKey::Ed25519(key) => {
                (base64_encode(key.as_slice()).into(), 0, serde_json::Value::Null)
            }
        };
        validators.push(serde_json::json!({
            "index": index,
            "public_key": public_key,
            "validator_id": serialize_uint256(&validator.validator_id().ok()?),
            "key_id": serialize_uint256(&validator.consensus_key_id().ok()?),
            "algorithm_id": algorithm_id,
            "pq_public_key": pq_public_key,
            "adnl_address": serialize_uint256(&adnl),
            "weight": validator.weight.to_string(),
            "cumulative_weight": validator.prev_weight_sum.to_string(),
        }));
    }
    Some(serde_json::json!({
        "utime_since": set.utime_since(),
        "utime_until": set.utime_until(),
        "total": set.total(),
        "main": set.main(),
        "total_weight": set.total_weight().to_string(),
        "validators": validators,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct GetConfigAllParams {
    #[serde(default)]
    seqno: Option<u32>,
}

/// getConfigAll as the reference answers it: the configuration cell and
/// each parameter's cell by number.
async fn get_config_all(p: GetConfigAllParams, ctx: Ctx) -> JsonResult {
    let mc_state = config_state(&ctx, p.seqno).await?;
    let config = mc_state.state().shard_state_extra()?.config();
    let bytes = match config.root() {
        Some(root) => base64_encode(write_boc(root)?),
        None => String::new(),
    };
    let mut params = serde_json::Map::new();
    config.config_params.iterate_slices(|mut key, mut value| {
        let number = u32::construct_from(&mut key)?;
        let cell = value.checked_drain_reference()?;
        params.insert(
            number.to_string(),
            serde_json::json!({"bytes": base64_encode(write_boc(&cell)?)}),
        );
        Ok(true)
    })?;
    Ok(serde_json::json!({
        "@type": "configInfo",
        "config": {
            "@type": "tvm.cell",
            "bytes": bytes
        },
        "config_params": params,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct GetLibrariesParams {
    #[serde(default)]
    library_list: serde_json::Value,
}

/// The most hashes one getLibraries request may name: the lite server looks
/// up no more, so the reference refuses a longer list rather than cut it.
const MAX_LIBRARY_LIST: usize = 16;

/// The library hashes of a getLibraries request, checked as the reference
/// checks them: a JSON array of at most 16 base64 strings of 32 bytes each.
fn library_list(value: &serde_json::Value) -> std::result::Result<Vec<UInt256>, ApiError> {
    let serde_json::Value::Array(entries) = value else {
        return Err(ApiError::InvalidArgument(
            "Missing or invalid 'library_list' (expected JSON array)".into(),
        ));
    };
    if entries.len() > MAX_LIBRARY_LIST {
        return Err(ApiError::InvalidArgument(format!(
            "Too many entries in 'library_list': {}, max {MAX_LIBRARY_LIST}",
            entries.len()
        )));
    }
    entries
        .iter()
        .map(|entry| {
            let serde_json::Value::String(text) = entry else {
                return Err(ApiError::InvalidArgument(
                    "library_list entries must be base64 strings".into(),
                ));
            };
            base64_decode(text)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
                .map(UInt256::from)
                .ok_or_else(|| {
                    ApiError::InvalidArgument(
                        "Invalid base64 hash in library_list (expected 32 bytes)".into(),
                    )
                })
        })
        .collect()
}

async fn get_libraries(p: GetLibrariesParams, ctx: Ctx) -> JsonResult {
    let hashes = library_list(&p.library_list)?;
    let entries = if hashes.is_empty() {
        Vec::new()
    } else {
        crate::network::liteserver::library_entries(&ctx.engine, hashes)
            .await
            .map_err(|e| error!("getLibraries failed: {e}"))?
    };
    let result = entries
        .iter()
        .map(|entry| {
            serde_json::json!({
                "hash": base64_encode(entry.hash.as_slice()),
                "data": base64_encode(&entry.data),
            })
        })
        .collect::<Vec<_>>();
    Ok(serde_json::json!({
        "@type": "smc.libraryResult",
        "result": result,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct DetectAddressParams {
    address: String,
}

/// detectAddress as the reference answers it: the raw form in upper case
/// hex, both friendly forms url-safe and not testnet, and the input's own
/// flags.
async fn detect_address(p: DetectAddressParams, _ctx: Ctx) -> JsonResult {
    let invalid = || ApiError::InvalidArgument("Invalid address".into());
    let (address, bounceable, testnet) = parse_std_address(&p.address).ok_or_else(invalid)?;
    let raw = format!("{}:{}", address.workchain_id(), account_hex(&address));
    let bounceable_form = friendly_form(&address, true, false).ok_or_else(invalid)?;
    let non_bounceable_form = friendly_form(&address, false, false).ok_or_else(invalid)?;
    Ok(serde_json::json!({
        "raw_form": raw,
        "bounceable": {"b64": bounceable_form, "b64url": bounceable_form},
        "non_bounceable": {"b64": non_bounceable_form, "b64url": non_bounceable_form},
        "given_type": if bounceable { "friendly_bounceable" } else { "friendly_non_bounceable" },
        "test_only": testnet,
    }))
}

#[derive(Debug, serde::Deserialize)]
struct DetectHashParams {
    hash: String,
}

async fn detect_hash(p: DetectHashParams, _ctx: Ctx) -> JsonResult {
    let hash = parse_hash(&p.hash)?;

    Ok(serde_json::json!({
        "@type": "ext.utils.detectedHash",
        "b64": base64_encode(hash.as_slice()),
        "b64url": base64_encode_url_safe(hash.as_slice()).trim_end_matches('=').to_string(),
        "hex": hash.as_hex_string(),
    }))
}

fn parse_hash(input: &str) -> Result<UInt256> {
    let input = input.trim();
    if input.is_empty() {
        fail!(ApiError::bad_request("hash parameter is required"))
    }

    if let Ok(hash) = input.parse::<UInt256>() {
        return Ok(hash);
    }

    let decoded = base64_decode_url_safe(input).map_err(|_| {
        ApiError::bad_request("Invalid hash: expected 32-byte hex/base64/base64url")
    })?;
    if decoded.len() != 32 {
        fail!(ApiError::bad_request(format!(
            "Invalid hash length: expected 32 bytes, got {}",
            decoded.len()
        )))
    }

    Ok(UInt256::from(decoded))
}

async fn pack_address(p: DetectAddressParams, _ctx: Ctx) -> JsonResult {
    let input = p.address.trim();
    if input.is_empty() {
        fail!(ApiError::bad_request("address parameter is required"))
    }

    let (address, testnet) = if let Some(fa) = parse_friendly_address(input)? {
        (fa.address, fa.testnet)
    } else {
        let address = parse_address(input)?;
        (address, false)
    };

    let addr_mode = if testnet { ADDR_FORMAT_TESTNET } else { 0 };
    Ok(serde_json::json!(
        address.to_string_custom(addr_mode | ADDR_FORMAT_BOUNCE | ADDR_FORMAT_URL_SAFE)?
    ))
}

async fn unpack_address(p: DetectAddressParams, _ctx: Ctx) -> JsonResult {
    let input = p.address.trim();
    if input.is_empty() {
        fail!(ApiError::bad_request("address parameter is required"))
    }

    let address = if let Some(fa) = parse_friendly_address(input)? {
        fa.address
    } else {
        parse_address(input)?
    };

    Ok(serde_json::json!(address.to_string().to_uppercase()))
}

struct FriendlyAddressData {
    address: MsgAddressInt,
    bounceable: bool,
    testnet: bool,
}

fn parse_friendly_address(input: &str) -> Result<Option<FriendlyAddressData>> {
    if input.len() != 48 {
        return Ok(None);
    }

    let decoded = match base64_decode_url_safe(input) {
        Ok(bytes) => bytes,
        Err(_) => match base64_decode(input) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(None),
        },
    };
    if decoded.len() != 36 {
        fail!(ApiError::bad_request("Friendly address must decode into 36 bytes"))
    }

    let expected_crc = (u16::from(decoded[34]) << 8) | u16::from(decoded[35]);
    let actual_crc = address_crc(&decoded[..34]);
    if expected_crc != actual_crc {
        fail!(ApiError::bad_request("Friendly address checksum mismatch"))
    }

    let flags = decoded[0];
    let testnet = flags & 0x80 != 0;
    let bounceable = flags & 0x40 == 0;
    let workchain_id = decoded[1] as i8;
    let address = SliceData::from_raw(&decoded[2..34], 256);
    let address = MsgAddressInt::standard(workchain_id, address);

    Ok(Some(FriendlyAddressData { address, bounceable, testnet }))
}

fn parse_address(input: &str) -> Result<MsgAddressInt> {
    input.parse().map_err(|_e| ApiError::InvalidArgument("Invalid address".to_string()).into())
}

#[derive(Debug, serde::Deserialize)]
struct GetTokenDataParams {
    address: String,
}

async fn get_token_data(p: GetTokenDataParams, ctx: Ctx) -> JsonResult {
    let acc_ctx = AccountContext::with_address(&ctx, &p.address, None).await?;
    let mc_state_cell = acc_ctx.mc_state_root_cell();
    let gen_utime = acc_ctx.acc_state.state().state()?.gen_time();
    let gen_lt = acc_ctx.acc_state.state().state()?.gen_lt();
    let is_testnet = ctx.is_testnet().await;

    const TYPES_METHODS: [(&str, &str); 4] = [
        ("jetton_master", "get_jetton_data"),
        ("jetton_wallet", "get_wallet_data"),
        ("nft_collection", "get_collection_data"),
        ("nft_item", "get_nft_data"),
    ];

    let account = acc_ctx.shard_account.read_account()?;
    let mut contract_type: Option<&str> = None;
    let mut stack: Option<Vec<StackEntry>> = None;

    for (ty, method_name) in &TYPES_METHODS {
        let method_id = ton_method_id(&method_name);

        let res = rtos_vm::run_smc_method_with_block_id(
            &account,
            mc_state_cell.clone(),
            &acc_ctx.mc_block_id,
            method_id.into(),
            Vec::<StackEntry>::new(),
            gen_utime,
            gen_lt,
        );

        let Ok(res) = res.and_then(|r| r.into_run_result()) else {
            continue;
        };

        if res.exit_code == 0 {
            contract_type = Some(*ty);
            stack = Some(res.stack);
            break;
        }
    }
    let contract_type = contract_type.ok_or_else(|| {
        error!(ApiError::ContractKindUnsupported(
            "Smart contract is not a Token or NFT".to_string()
        ))
    })?;
    let stack = stack.expect("stack must be Some when contract_type is Some");

    let result = match contract_type {
        "jetton_master" => parse_jetton_master_data(&stack, is_testnet)?,
        "jetton_wallet" => parse_jetton_wallet_data(&stack, is_testnet)?,
        "nft_collection" => parse_nft_collection(&stack, is_testnet)?,
        "nft_item" => parse_nft_item_data(&stack, is_testnet)?,
        other => fail!("unexpected contract type: {other}"),
    };

    Ok(result)
}

pub(crate) fn extra(ls_index: u64) -> String {
    let now_secs = UnixTime::now_f64() as u64;
    let rand_val: f64 = rand::random();
    // toncenter v2 uses "_" when no specific lite-server is bound to the response.
    let ls = if ls_index == 0 { "_".to_string() } else { ls_index.to_string() };
    // toncenter v2 format: "<int_secs>:<ls_index|_>:<short_float>:c"
    format!("{}:{}:{:.3}:c", now_secs, ls, rand_val)
}

#[cfg(test)]
#[path = "tests/test_handlers.rs"]
mod tests;
/*
│ 0 │ getSeqno            │ 16    │ 1.024  │ 0.222  │ 6.796  │ 1.662  │ 0.469  │ 2.698  │ 2.698  │ 6.796  │
│ 1 │ send                │ 6     │ 0.573  │ 0.203  │ 1.223  │ 0.373  │ 0.613  │ 1.223  │ 1.223  │ 1.223  │
│ 2 │ runMethod           │ 3     │ 1.192  │ 0.219  │ 2.864  │ 1.454  │ 0.493  │ 2.864  │ 2.864  │ 2.864  │
│ 3 │ getTransactions     │ 12    │ 3.448  │ 0.118  │ 8.092  │ 3.372  │ 3.342  │ 7.964  │ 7.964  │ 8.092  │
│ 4 │ getTransaction      │ 4     │ 0.350  │ 0.099  │ 0.491  │ 0.181  │ 0.474  │ 0.491  │ 0.491  │ 0.491  │
│ 5 │ getTransactions_ERR │ 8     │ 10.296 │ 10.254 │ 10.335 │ 0.026  │ 10.295 │ 10.327 │ 10.335 │ 10.335 │
│ 6 │ lookupBlock         │ 10    │ 0.231  │ 0.102  │ 0.482  │ 0.156  │ 0.132  │ 0.434  │ 0.482  │ 0.482  │
│ 7 │ getShardBlockProof  │ 10    │ 0.870  │ 0.413  │ 1.992  │ 0.530  │ 0.939  │ 1.320  │ 1.992  │ 1.992  │
│ 8 │ getBlockHeader      │ 10    │ 1.200  │ 0.427  │ 6.977  │ 2.040  │ 0.484  │ 1.109  │ 6.977  │ 6.977  │
*/
/*
{
  "ok": true,
  "result": {
    "@type": "blocks.shardBlockProof",
    "from": {
      "@type": "ton.blockIdExt",
      "workchain": -1,
      "shard": "-9223372036854775808",
      "seqno": 2519640,
      "root_hash": "FDrQoUzZUbOHc6UNY0mBN03hQN2AUzu+mETAi0WoaaQ=",
      "file_hash": "eRy8Y2e0Yis5VmUtkrEyxwFrLNAVVkOYc28KIKc+uXQ="
    },
    "mc_id": {
      "@type": "ton.blockIdExt",
      "workchain": -1,
      "shard": "-9223372036854775808",
      "seqno": 271885,
      "root_hash": "glKt0B3JgCWAY1ThZnRzncl22/8vkiBGrspMQe0bk0I=",
      "file_hash": "23ZStMEKu4jf6v309fdmKUNB42BErrz5KkbUwjA1vZU="
    },
    "links": [
      {
        "@type": "blocks.shardBlockLink",
        "id": {
          "@type": "ton.blockIdExt",
          "workchain": 0,
          "shard": "2305843009213693952",
          "seqno": 107498,
          "root_hash": "zhQbOhXXLU6MVqQyY7ZsYsE1KeB1jbXaVpLomBSMUgQ=",
          "file_hash": "O3jxSivaj7hQGbC0o6L1+ES5QqQQ55HeTqTVJS56R6s="
        },
        "proof": "te6ccgECIQEABG4ACUYDglKt0B3JgCWAY1ThZnRzncl22/8vkiBGrspMQe0bk0IADQEkEBHvVaoAAABlAgMEBQGgm8ephwAAAAAEAQAEJg0AAAAAAP////8AAAAAAAAAAGkZvxUAAABRJN/VwAAAAFEk39XFnx4pfAAAAYUABCYLAAAP8sQAAAALAAAAAAAAAe4GIhG45I37Sv1W2AQHCCqKBL8i2A1AMfFWF07sDWOFak4I93iF5Y5x8N7NeiICyVDITMgn1MmW9PmGG+VO80fq1ebVhFu8bw9NZBHOLX4HSmcAFgAWCQokiUoz9vu5+i2Mn9NaRjBBb1+pXfgtl7McFQJO+qu+ArYYlGp07BhcdIUBMLoClLwkhIWvzWBQQiIHCfVaHopqVLBhS/gioAsMDQ4AmAAAAFEkoszFAAQmDCSpAFlppUP2MGtnfyXQpPQcEzhdFVheEr33fVYqeG7H7jQt4U6GA4QYNPV9/JfQAng/Bca4QLGcVo+PejQa4sUoSAEBtSWiZTKRbsG1k7r3EUE7rT9yS775BfLDaYpTinjKQZEAAihIAQEoBxjZ+Y2KyzNe/cgDYfVWEun3obZ+Ob8InYAWdvIT0QAAaIwBA78i2A1AMfFWF07sDWOFak4I93iF5Y5x8N7NeiICyVDI4enM1vwlRm6ATqrdML++4YmEKLuOCLfHBIKNXtaEK8EAFgALaIwBA0zIJ9TJlvT5hhvlTvNH6tXm1YRbvG8PTWQRzi1+B0pnpk11Ab6O7L2UPXwKzqt/tcbGNZPUYS7JJZg+/xSYEU0AFgALIQOAIA8AAQIhAYIQIxfMpWiVAvkARKgXyAQREhMoSAEBLGptBz3yCfXqdiaU476gzp6UrGg+hj+JZWOAXj75OasAAyhIAQH4O3gnycuY2pKf+t/OWbEYsL1+u4MHsYWK6xNYIRsjRQAGIQPQQBQiFcgRKgXyAIlQL5AIHB0hAVAeIgHAFRYiAcAXGCIBwBobAdtQAA0fUAAhMGgAAAKJJoScAAAAAokmhJwOcKDZ0K65anRitSGTHbNjFgmpTwOsba7StJdEwKRikCHbx4pRXtR9woDNhaUdF6/CJcoVIIc8jvJ1Jqkpc9I9WIAAAAwpAAAAAAAAAAAAITBbSM34qhkoSAEB6/OLxDWKft11pS2/AqputLaNI6gH4pSiKZUZzCOm8LMAAQATQdzWUAIO5rKAIChIAQEK2CfRVFEz2wQKOB+/TxHZHLrknZahePpSOgbk2IrokwABKEgBARkt5KAjIxOazP2VqJftKkWh/2cdg6LFPjDB8pDT+/9KAAEoSAEBi+bQ8EhFOHj5GqvCpFk7mN5PFW36QLeMHhqyJh9FRQsAAShIAQEILXJtxKSgF76R/SkIExMPeL/iXK2gcZRAuKWlDEbYJAABIgFhHyAoSAEBNE34ScgHcv1wt4qpCs9q6FN5IMoambngv9Jen/UxP0YAAShIAQHc3a1hq0qmG/qHF7xFcsTTkx1hBoKZG9jjYZqnkcX78QAC"
      },
      {
        "@type": "blocks.shardBlockLink",
        "id": {
          "@type": "ton.blockIdExt",
          "workchain": 0,
          "shard": "2305843009213693952",
          "seqno": 107497,
          "root_hash": "JUBQPjvdO9w8qltaSdv4xYRnco0jQMZOyknjkcJ1plU=",
          "file_hash": "1HY15JW2oIqJeWexi4E6nPsYuDMaRWDzbDbixDPihtU="
        },
        "proof": "te6ccgECCAEAAZYACUYDzhQbOhXXLU6MVqQyY7ZsYsE1KeB1jbXaVpLomBSMUgQABgEkEBHvVaoAAABlAgMEBQKgm8ephwAAAACEAQABo+oAAAAAAgAAAAAAAAAAAAAAAGkZvxUAAABRJNCTgAAAAFEk0JOB1muMAAAAAYUABCYLAAAP8sQAAAALAAAAAAAAAe4GByhIAQEYmYcEkaBtzwRI98Oc3LHbwCE15Dj1Ce1eKfi1MPN+WwABKEgBAeYoNjUrLD4IDr7CCWVL8gMDBRlAq1hyJvyJmnmjJusMAAUoSAEB7guH4rQRtqGozPaTd4K/fY0LviCtYxHGpMKjmLDgvEsABACYAAAAUSRlw8UABCYL0aXdNBlOH4hh88tv0O637T05kgQ6DsoWBUUIfqUhhcltHm6EE7da+9QvOPZrl/HI+3mflpiWGYLYHbisG+wx7gCYAAAAUSSizMEAAaPpJUBQPjvdO9w8qltaSdv4xYRnco0jQMZOyknjkcJ1plXUdjXklbagiol5Z7GLgTqc+xi4MxpFYPNsNuLEM+KG1Q=="
      }
    ],
    "mc_proof": [
      {
        "@type": "blocks.blockLinkBack",
        "to_key_block": false,
        "from": {
          "@type": "ton.blockIdExt",
          "workchain": -1,
          "shard": "-9223372036854775808",
          "seqno": 2519640,
          "root_hash": "FDrQoUzZUbOHc6UNY0mBN03hQN2AUzu+mETAi0WoaaQ=",
          "file_hash": "eRy8Y2e0Yis5VmUtkrEyxwFrLNAVVkOYc28KIKc+uXQ="
        },
        "to": {
          "@type": "ton.blockIdExt",
          "workchain": -1,
          "shard": "-9223372036854775808",
          "seqno": 271885,
          "root_hash": "glKt0B3JgCWAY1ThZnRzncl22/8vkiBGrspMQe0bk0I=",
          "file_hash": "23ZStMEKu4jf6v309fdmKUNB42BErrz5KkbUwjA1vZU="
        },
        "dest_proof": "te6ccgECFgEAA0YACUYDglKt0B3JgCWAY1ThZnRzncl22/8vkiBGrspMQe0bk0IADQEkEBHvVaoAAABlAgMEBQGgm8ephwAAAAAEAQAEJg0AAAAAAP////8AAAAAAAAAAGkZvxUAAABRJN/VwAAAAFEk39XFnx4pfAAAAYUABCYLAAAP8sQAAAALAAAAAAAAAe4GAhG45I37Sv1W2AQHCCqKBL8i2A1AMfFWF07sDWOFak4I93iF5Y5x8N7NeiICyVDITMgn1MmW9PmGG+VO80fq1ebVhFu8bw9NZBHOLX4HSmcAFgAWDA0kiUoz9vu5+i2Mn9NaRjBBb1+pXfgtl7McFQJO+qu+ArYYlGp07BhcdIUBMLoClLwkhIWvzWBQQiIHCfVaHopqVLBhS/gioA4PEBEAmAAAAFEkoszFAAQmDCSpAFlppUP2MGtnfyXQpPQcEzhdFVheEr33fVYqeG7H7jQt4U6GA4QYNPV9/JfQAng/Bca4QLGcVo+PejQa4sUCJYAuwXxBVnooHAF2C+JinogAwAgJCQAdRKgXyAJX6rbAEZVPxAAIAgEgCgsAFb4AAAO8s2cNwVVQABW/////vL0alKIAEGiMAQO/ItgNQDHxVhdO7A1jhWpOCPd4heWOcfDezXoiAslQyOHpzNb8JUZugE6q3TC/vuGJhCi7jgi3xwSCjV7WhCvBABYAC2iMAQNMyCfUyZb0+YYb5U7zR+rV5tWEW7xvD01kEc4tfgdKZ6ZNdQG+juy9lD18Cs6rf7XGxjWT1GEuySWYPv8UmBFNABYACyhIAQHlhX6S8Op02o427gaNIqS1xvxoPgackj2ouHC16ZrdTQAEKEgBAa5LMoDlbi+vg/QUpuPavp1fvhiXZUTAX+0SGsy4W1P8AAAoSAEBh6T9UhI07SdUAHBBKvrHhGugwOCSmm3PFhKPNOZt4+4AByMXzKVolQL5AESoF8gEEhMUKEgBAewwpjDCG84JZT/4kslo3M3Kak3944JUcEucX0oVuy+uAAQoSAEB+886x9zeP8vWTChOeZffp+t9iFOtfZbweZ50T3IHGVEAAiEBUBUoSAEBDSqSvTLtW+dEacxvrWJ5gQqITCoJrIv2oPFNCiNaDtsAAw==",
        "proof": "te6ccgECDwEAAuoACUYDFDrQoUzZUbOHc6UNY0mBN03hQN2AUzu+mETAi0WoaaQAEQEkEBHvVaoAAABlAgMEBQGgm8ephwAAAAAEAQAmclgAAAAAAP////8AAAAAAAAAAGknJzQAAAM/2VQ/AAAAAz/ZVD8FmIHi3wAADqgAJnJTAAbGbsQAAAALAAAAAAAAAe4GIhG45I37R0OqOAQHCCqKBPJXls3n2nMBoSAVpm161PvUldOZGxfUnUNW+a3ZsJCcxNmyfGMJgDj94n9sOGymXqpusTNIYRovSvmER9xixlMAIQAhCQokiUoz9vsktbAj6EZp7YYwMNisQgOwznozBqTietChb3Mlo4qwVMOF3ncpeUBT+xgaArv7OKBYHvK2gXOiqdAl5zTUZbqIoAsMDQ4AmAAAAz/ZRPzFACZyVxTnzFbeDkQLxDZ2r/h6vsHRYb83SLKZaKqjeotGWva9goHb0GSk8z6vpq1wankIkszZiOJh+pbqGW7yKQ2OtucoSAEBhVHXtJGEnTwQl/symAlc9s4Z+yAkuPw3+lKM5+I6BugAAihIAQG+AH4shQPwYnHEpGBkQ/pX69Wbv1jcq4xyYLSOSQfQFAAAaIwBA/JXls3n2nMBoSAVpm161PvUldOZGxfUnUNW+a3ZsJCcKGFheM2s4v9Ue2LRW+ECYb9tqESIgHlgxlfNi4BZJMEAIQAOaIwBA8TZsnxjCYA4/eJ/bDhspl6qbrEzSGEaL0r5hEfcYsZTfQ+PzFy6TKEJ8mR36QXmG6setGyufYrHrLfeF2c5x5IAIQAPKEgBAQu5XRVKsCYGnFpRKLse17BdJFiznkLSyXNYg3wsR3PTAAQoSAEBrksygOVuL6+D9BSm49q+nV++GJdlRMBf7RIazLhbU/wAAChIAQH6qVHjZ2YmL88zDlM9WMRJ74yjePe9FZ+xgUZmhUj9xwAHKEgBAeXt1Jeb5NgwH1irWsl5C1wBkXxHySnRUDh7Rd65xKjzAAU=",
        "state_proof": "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"
      }
    ],
    "@extra": "1764173631.164459:1:0.7102170528257488"
  }
}
*/
