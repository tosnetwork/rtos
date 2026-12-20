/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::*;
#[cfg(feature = "telemetry")]
use crate::collator_test_bundle::create_engine_telemetry;
use crate::{
    collator_test_bundle::create_engine_allocated,
    config::{JsonRpcServerConfig, JsonRpcServerConfigJson},
    confirmed_blocks::{ConfirmedBlockEvent, ConfirmedBlockEvents, ConfirmedBlockSource},
    engine_traits::{EngineOperations, Stoppable},
    internal_db::state_gc_resolver::AllowStateGcSmartResolver,
    rpc_server::{
        confirmed_block_events_handler, envelope, wallets::WalletLibrary,
        ConfirmedBlockEventsQuery, Ctx, RpcRegistry, RpcServer,
    },
    shard_state::ShardStateStuff,
    shard_states_keeper::PinnedShardStateGuard,
    test_helper::{gen_master_state, gen_test_account, GenMasterStateParams},
};
use http_body_util::BodyExt;
use rtos_block::{
    base64_decode, base64_encode, error, read_single_root_boc, write_boc, Account,
    AccountIdPrefixFull, BlockIdExt, BuilderData, Cell, ConfigParam8, ConfigParamEnum,
    ConfigParams, Deserializable, GlobalVersion, LibDescr, Libraries, MsgAddressInt, Result,
    ShardIdent, SuspendedAddressList, UInt256,
};
use std::{collections::HashMap, sync::Arc};
use warp::Reply;

struct MockEngine {
    served_masterchain: crate::served_masterchain::ServedMasterchain,
    last_mc_block_id: Arc<BlockIdExt>,
    zerostate_id: BlockIdExt,
    states: HashMap<BlockIdExt, Arc<ShardStateStuff>>,
    lookup_by_seqno: HashMap<(AccountIdPrefixFull, u32), (BlockIdExt, Vec<u8>)>,
    confirmed_block_events: ConfirmedBlockEvents,
    gc_resolver: Arc<AllowStateGcSmartResolver>,
    /// Refuse every external message with this reason.
    refuse_external: Option<String>,
}

impl MockEngine {
    fn new(states: Vec<Arc<ShardStateStuff>>) -> Self {
        assert!(!states.is_empty(), "mock engine requires at least one state");
        let last_state_id = states[0].block_id().clone();
        let mut state_map = HashMap::new();
        for state in states {
            state_map.insert(state.block_id().clone(), state);
        }
        Self {
            last_mc_block_id: Arc::new(last_state_id.clone()),
            zerostate_id: last_state_id,
            states: state_map,
            lookup_by_seqno: HashMap::new(),
            confirmed_block_events: ConfirmedBlockEvents::new(),
            gc_resolver: Arc::new(AllowStateGcSmartResolver::new(u64::MAX)),
            served_masterchain: Default::default(),
            refuse_external: None,
        }
    }

    fn insert_lookup_by_seqno(
        &mut self,
        prefix: AccountIdPrefixFull,
        seqno: u32,
        block_id: BlockIdExt,
        block_data: Vec<u8>,
    ) {
        self.lookup_by_seqno.insert((prefix, seqno), (block_id, block_data));
    }

    fn get_state(&self, block_id: &BlockIdExt) -> Result<Arc<ShardStateStuff>> {
        println!("get_state {:?}", block_id);
        self.states
            .get(block_id)
            .cloned()
            .ok_or_else(|| error!("state {block_id} not found in mock engine"))
    }

    fn confirmed_block_events(&self) -> ConfirmedBlockEvents {
        self.confirmed_block_events.clone()
    }
}

struct NoStateEngine;

impl EngineOperations for NoStateEngine {}

#[async_trait::async_trait]
impl EngineOperations for MockEngine {
    fn served_masterchain_cache(&self) -> Option<&crate::served_masterchain::ServedMasterchain> {
        Some(&self.served_masterchain)
    }

    fn load_last_applied_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        println!("load_last_applied_mc_block_id");
        Ok(Some(self.last_mc_block_id.clone()))
    }

    async fn load_last_applied_mc_state(&self) -> Result<Arc<ShardStateStuff>> {
        println!("load_last_applied_mc_state");
        self.states.get(&self.last_mc_block_id).cloned().ok_or_else(|| {
            error!("last mc state {} not found in mock engine", self.last_mc_block_id)
        })
    }

    fn load_shard_client_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        Ok(None)
    }

    fn zerostate_id(&self) -> Result<&BlockIdExt> {
        println!("zerostate_id");
        Ok(&self.zerostate_id)
    }

    async fn load_state(&self, block_id: &BlockIdExt) -> Result<Arc<ShardStateStuff>> {
        println!("load_state");
        self.get_state(block_id)
    }

    async fn load_and_pin_state(&self, block_id: &BlockIdExt) -> Result<PinnedShardStateGuard> {
        println!("load_and_pin_state");
        let state = self.get_state(block_id)?;
        PinnedShardStateGuard::new(state, self.gc_resolver.clone())
    }

    async fn redirect_external_message(&self, _message_data: &[u8]) -> Result<()> {
        match &self.refuse_external {
            Some(reason) => Err(error!("{reason}")),
            None => Ok(()),
        }
    }

    async fn lookup_block_by_seqno(
        &self,
        prefix: &AccountIdPrefixFull,
        seqno: u32,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        Ok(self.lookup_by_seqno.get(&(prefix.clone(), seqno)).cloned())
    }

    fn confirmed_block_events(&self) -> Option<ConfirmedBlockEvents> {
        Some(self.confirmed_block_events())
    }
}

fn ctx_with_engine(engine: Arc<dyn EngineOperations>) -> Ctx {
    Ctx::new(engine, Arc::new(WalletLibrary::new().unwrap()))
}

fn make_master_state(account: &Account) -> Arc<ShardStateStuff> {
    let mut config = ConfigParams::default();
    let global_version = GlobalVersion { version: 17, capabilities: 0x1ee };
    config.set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 { global_version })).unwrap();
    make_master_state_with_config(account, config)
}

fn make_master_state_with_config(account: &Account, config: ConfigParams) -> Arc<ShardStateStuff> {
    let publisher = account.get_id().unwrap().clone();
    let mut libraries = Libraries::new();
    let code = BuilderData::with_raw(vec![0x77], 1).unwrap().into_cell().unwrap(); // PUSHINT 1
    let key = code.repr_hash().clone();
    println!("key1: {}", serialize_uint256(&key));
    libraries.set(&key, &LibDescr::from_lib_data_by_publisher(code, publisher.clone())).unwrap();
    let code = BuilderData::with_raw(vec![0x78], 2).unwrap().into_cell().unwrap(); // PUSHINT 2
    let key = code.repr_hash().clone();
    println!("key2: {}", serialize_uint256(&key));
    libraries.set(&key, &LibDescr::from_lib_data_by_publisher(code, publisher.clone())).unwrap();

    let state = gen_master_state(
        GenMasterStateParams { config, libraries, accounts: &[account], ..Default::default() },
        #[cfg(feature = "telemetry")]
        Some(create_engine_telemetry()),
        Some(create_engine_allocated()),
    );
    state
}

fn account_address(account: &Account) -> String {
    MsgAddressInt::with_standart(None, -1, account.get_id().unwrap().clone()).unwrap().to_string()
}

fn empty_cell_boc_base64() -> String {
    base64_encode(&write_boc(&Cell::default()).unwrap())
}

fn uninit_test_account() -> Account {
    let account = gen_test_account();
    let address =
        MsgAddressInt::with_standart(None, -1, account.get_id().unwrap().clone()).unwrap();
    Account::with_address(address)
}

fn build_registry(account: &Account) -> (RpcRegistry, Arc<ShardStateStuff>) {
    let master_state = make_master_state(account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state.clone()]));
    let registry = RpcRegistry::with_context(ctx_with_engine(engine));
    (registry, master_state)
}

fn dummy_ctx() -> Ctx {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
    ctx_with_engine(engine)
}

fn no_state_ctx() -> Ctx {
    Ctx::new(Arc::new(NoStateEngine), Arc::new(WalletLibrary::new().unwrap()))
}

async fn call_jsonrpc(
    registry: &RpcRegistry,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let request =
        serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let reply = registry.answer_request(&request).await.expect("a request with an id is answered");
    serde_json::from_str(&reply).expect("response json")
}

async fn response_to_json(response: warp::reply::Response) -> serde_json::Value {
    let body = response.into_body();
    let collected = body.collect().await.expect("response body");
    serde_json::from_slice(&collected.to_bytes()).expect("response json")
}

#[tokio::test(flavor = "current_thread")]
async fn get_masterchain_info_returns_state_metadata() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state.clone()]));
    let ctx = ctx_with_engine(engine);

    let response = get_masterchain_info(NoParams {}, ctx).await.unwrap();

    pretty_assertions::assert_eq!(response["@type"], "blocks.masterchainInfo");
    pretty_assertions::assert_eq!(response["last"], serialize_block_id(master_state.block_id()));
    pretty_assertions::assert_eq!(response["init"], serialize_block_id(master_state.block_id()));
    pretty_assertions::assert_eq!(response["init"]["@type"], "tos.blockIdExt");
    pretty_assertions::assert_eq!(response["init"]["shard"], i64::MIN.to_string());
    pretty_assertions::assert_eq!(
        response["state_root_hash"],
        serialize_uint256(&master_state.root_cell().repr_hash())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn get_consensus_block_matches_toncenter_shape() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state.clone()]));
    let ctx = ctx_with_engine(engine);

    let response = get_consensus_block(NoParams {}, ctx.clone()).await.unwrap();

    pretty_assertions::assert_eq!(response["@type"], "ext.blocks.consensusBlock");
    pretty_assertions::assert_eq!(
        response["consensus_block"],
        serde_json::json!(master_state.block_id().seq_no())
    );
    pretty_assertions::assert_eq!(
        response["last_block_utime"],
        serde_json::json!(master_state.state().unwrap().gen_time())
    );
    let timestamp = response["timestamp"].as_u64().unwrap();
    assert!(timestamp > 0);
    // The same served block keeps the second it was first seen.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let again = get_consensus_block(NoParams {}, ctx).await.unwrap();
    pretty_assertions::assert_eq!(again["timestamp"].as_u64(), Some(timestamp));
}

#[test]
fn consensus_clock_restamps_only_a_new_seqno() {
    let mut clock = super::super::ConsensusClock::default();
    assert_eq!(clock.stamp(0, 100), 100, "an unstamped clock takes the current second");
    assert_eq!(clock.stamp(0, 105), 100);
    assert_eq!(clock.stamp(7, 110), 110);
    assert_eq!(clock.stamp(7, 120), 110);
    assert_eq!(clock.stamp(6, 130), 130, "any change of the served seqno restamps");
}

#[tokio::test(flavor = "current_thread")]
async fn get_address_information_reads_account_state() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state.clone()]));
    let ctx = ctx_with_engine(engine);
    let params = GetAddressInformationParams { address: account_address(&account), seqno: None };

    let response = get_address_information(params, ctx).await.unwrap();

    pretty_assertions::assert_eq!(response["@type"], "raw.fullAccountState");
    pretty_assertions::assert_eq!(
        response["balance"],
        serde_json::json!(account.balance().unwrap().coins.to_string())
    );
    pretty_assertions::assert_eq!(response["state"], "active");
    // The reference reports no suspension flag, and the account's storage
    // inputs as `storage_stat`.
    assert!(response.get("suspended").is_none());
    pretty_assertions::assert_eq!(response["storage_stat"]["@type"], "storage.stat");
    pretty_assertions::assert_eq!(
        response["block_id"],
        serialize_block_id(master_state.block_id())
    );
    pretty_assertions::assert_eq!(
        response["code"],
        serde_json::json!(base64_encode(write_boc(account.code().unwrap()).unwrap()))
    );
    pretty_assertions::assert_eq!(
        response["data"],
        serde_json::json!(base64_encode(write_boc(account.data().unwrap()).unwrap()))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn get_address_information_reports_no_suspension_flag() {
    let account = gen_test_account();
    let address =
        MsgAddressInt::with_standart(None, -1, account.get_id().unwrap().clone()).unwrap();
    let mut suspended = SuspendedAddressList::default();
    suspended.add_suspended_address(address.workchain_id(), address.address().clone()).unwrap();
    suspended.set_suspended_until(u32::MAX);

    let mut config = ConfigParams::default();
    config.set_config(ConfigParamEnum::ConfigParam44(suspended)).unwrap();
    let master_state = make_master_state_with_config(&account, config);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
    let ctx = ctx_with_engine(engine);
    let params = GetAddressInformationParams { address: account_address(&account), seqno: None };

    let response = get_address_information(params, ctx).await.unwrap();

    // The reference reports no suspension flag in the account state.
    assert!(response.get("suspended").is_none(), "{response}");
}

#[tokio::test(flavor = "current_thread")]
async fn get_wallet_information_matches_toncenter_shape() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
    let ctx = ctx_with_engine(engine);
    let params = GetAddressInformationParams { address: account_address(&account), seqno: None };

    let response = get_wallet_information(params, ctx).await.unwrap();

    pretty_assertions::assert_eq!(response["@type"], "ext.accounts.walletInformation");
    pretty_assertions::assert_eq!(response["wallet"], serde_json::json!(false));
    pretty_assertions::assert_eq!(response["account_state"], serde_json::json!("active"));
    assert!(response.get("extra_currencies").is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn get_extended_address_information_answers_the_raw_state_for_uninit_account() {
    let account = uninit_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
    let ctx = ctx_with_engine(engine);
    let params = GetAddressInformationParams { address: account_address(&account), seqno: None };

    let response = get_extended_address_information(params, ctx).await.unwrap();

    // The reference writes the raw account state whatever the account is,
    // and the balance as a JSON number.
    pretty_assertions::assert_eq!(response["account_state"]["@type"], "raw.accountState");
    pretty_assertions::assert_eq!(response["account_state"]["code"], "");
    pretty_assertions::assert_eq!(response["account_state"]["data"], "");
    pretty_assertions::assert_eq!(response["account_state"]["frozen_hash"], "");
    pretty_assertions::assert_eq!(response["revision"], 0);
    assert!(response["balance"].is_number(), "{response}");
}

#[tokio::test(flavor = "current_thread")]
async fn run_get_method_of_an_account_without_code_answers_the_lite_result() {
    let account = uninit_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
    let ctx = ctx_with_engine(engine);
    let params = RunGetMethodParams {
        address: account_address(&account),
        method: UIntOrStr::Str("seqno".to_string()),
        stack: Vec::new(),
        seqno: None,
    };

    let response = run_get_method(params, ctx).await.unwrap();

    // The reference answers from the lite server, which runs no method on an
    // account without code: exit code -256, no stack.
    pretty_assertions::assert_eq!(response["@type"], "smc.runResult");
    pretty_assertions::assert_eq!(response["gas_used"], 0);
    pretty_assertions::assert_eq!(response["exit_code"], -256);
    pretty_assertions::assert_eq!(response["stack"], serde_json::json!([]));
    assert!(response["block_id"].is_object());
    assert!(response["last_transaction_id"].is_null());
}

#[tokio::test(flavor = "current_thread")]
async fn run_get_method_std_of_an_account_without_code_answers_the_lite_result() {
    let account = uninit_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
    let ctx = ctx_with_engine(engine);
    let params = RunGetMethodStdParams {
        address: account_address(&account),
        method: UIntOrStr::Str("seqno".to_string()),
        stack: Vec::new(),
        seqno: None,
    };

    let response = run_get_method_std(params, ctx).await.unwrap();

    pretty_assertions::assert_eq!(response["@type"], "smc.runResult");
    pretty_assertions::assert_eq!(response["gas_used"], 0);
    pretty_assertions::assert_eq!(response["exit_code"], -256);
    pretty_assertions::assert_eq!(response["stack"], serde_json::json!([]));
    assert!(response["block_id"].is_object());
    assert!(response["last_transaction_id"].is_null());
}

#[tokio::test(flavor = "current_thread")]
async fn rest_get_address_information() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state.clone()]));
    let ctx = ctx_with_engine(engine);
    let params = GetAddressInformationParams { address: account_address(&account), seqno: None };

    let handler_result = get_address_information(params, ctx).await.unwrap();
    let body: serde_json::Value =
        serde_json::from_str(&envelope::result_body(&serde_json::Value::Null, &handler_result))
            .unwrap();
    pretty_assertions::assert_eq!(body["jsonrpc"], serde_json::json!("2.0"));
    let result = &body["result"];
    pretty_assertions::assert_eq!(result["@type"], serde_json::json!("raw.fullAccountState"));
    pretty_assertions::assert_eq!(result["state"], serde_json::json!("active"));
    pretty_assertions::assert_eq!(result["block_id"], serialize_block_id(&master_state.block_id()));
    assert!(result["balance"].as_str().is_some());
    assert!(result["last_transaction_id"].is_object());
}

#[tokio::test(flavor = "current_thread")]
async fn jsonrpc_get_address_information() {
    let account = gen_test_account();
    let (registry, master_state) = build_registry(&account);

    let response = call_jsonrpc(
        &registry,
        "getAddressInformation",
        serde_json::json!({ "address": account_address(&account) }),
    )
    .await;

    assert!(response.get("result").is_some(), "{response}");
    let result = &response["result"];
    pretty_assertions::assert_eq!(result["@type"], serde_json::json!("raw.fullAccountState"));
    pretty_assertions::assert_eq!(result["block_id"], serialize_block_id(master_state.block_id()));
    assert!(result["balance"].as_str().is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn methods_the_reference_does_not_serve_are_unknown() {
    let account = gen_test_account();
    let (registry, _) = build_registry(&account);
    let address = account_address(&account);
    for method in
        ["getAccount", "getShardAccountCell", "getLibrariesExt", "getOutMsgQueueSizes", "_stack"]
    {
        let response =
            call_jsonrpc(&registry, method, serde_json::json!({ "address": address })).await;
        assert_eq!(response["error"]["code"], serde_json::json!(-32601), "{method}: {response}");
        assert_eq!(response["error"]["data"]["reason"], "METHOD_NOT_FOUND", "{method}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn get_block_accepts_string_shard_in_jsonrpc() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let mut engine = MockEngine::new(vec![master_state]);

    let shard_i64 = i64::MIN;
    let shard_u64 = shard_i64 as u64;
    let prefix = AccountIdPrefixFull::workchain(-1, shard_u64);
    let seqno = 45262950u32;
    let block_id = BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(-1, shard_u64).unwrap(),
        seqno,
        UInt256::default(),
        UInt256::default(),
    );
    let block_data = vec![1, 2, 3, 4, 5];
    engine.insert_lookup_by_seqno(prefix.clone(), seqno, block_id.clone(), block_data.clone());

    let ctx = ctx_with_engine(Arc::new(engine));
    let registry = RpcRegistry::with_context(ctx);
    let rpc_response = call_jsonrpc(
        &registry,
        "getBlock",
        serde_json::json!({
            "workchain": -1,
            "shard": shard_i64.to_string(),
            "seqno": seqno,
            "root_hash": "",
            "file_hash": "",
        }),
    )
    .await;
    assert!(rpc_response.get("result").is_some(), "{rpc_response}");
    let response = rpc_response["result"].clone();

    pretty_assertions::assert_eq!(response["id"], serialize_block_id(&block_id));
    pretty_assertions::assert_eq!(response["boc"], serde_json::json!(base64_encode(&block_data)));
}

#[test]
fn get_transactions_params_accepts_lt_strings() {
    let params: GetTransactionsParams = serde_json::from_value(serde_json::json!({
        "address": "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8",
        "lt": "74115866000002",
        "to_lt": "74115866000000"
    }))
    .unwrap();

    pretty_assertions::assert_eq!(params.lt, Some(74115866000002));
    pretty_assertions::assert_eq!(params.to_lt, Some(74115866000000));
}

#[test]
fn get_transactions_params_still_accepts_numeric_lt() {
    let params: GetTransactionsParams = serde_json::from_value(serde_json::json!({
        "address": "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8",
        "lt": 74115866000002u64,
        "to_lt": 74115866000000u64
    }))
    .unwrap();

    pretty_assertions::assert_eq!(params.lt, Some(74115866000002));
    pretty_assertions::assert_eq!(params.to_lt, Some(74115866000000));
}

#[tokio::test(flavor = "current_thread")]
async fn jsonrpc_get_block_not_found_returns_404() {
    let account = gen_test_account();
    let (registry, _) = build_registry(&account);

    let response = call_jsonrpc(
        &registry,
        "getBlock",
        serde_json::json!({
            "workchain": 0,
            "shard": "4611686018427387904",
            "seqno": 0
        }),
    )
    .await;

    assert!(response.get("error").is_some(), "{response}");
    pretty_assertions::assert_eq!(response["error"]["code"], serde_json::json!(-32004));
    pretty_assertions::assert_eq!(
        response["error"]["data"]["reason"],
        serde_json::json!("NOT_FOUND")
    );
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("block not found"));
    assert!(message.contains("zerostate"));
}

#[tokio::test(flavor = "current_thread")]
async fn jsonrpc_get_out_msg_queue_size_returns_blocks_shape() {
    let account = gen_test_account();
    let (registry, master_state) = build_registry(&account);

    let response = call_jsonrpc(&registry, "getOutMsgQueueSize", serde_json::json!({})).await;

    assert!(response.get("result").is_some(), "{response}");
    let result = &response["result"];
    pretty_assertions::assert_eq!(result["@type"], serde_json::json!("blocks.outMsgQueueSizes"));
    pretty_assertions::assert_eq!(result["ext_msg_queue_size_limit"], serde_json::json!(8000));
    let shards = result["shards"].as_array().unwrap();
    let mc_queue = shards
        .iter()
        .find(|shard| shard["id"] == serialize_block_id(master_state.block_id()))
        .expect("masterchain queue size");
    pretty_assertions::assert_eq!(mc_queue["@type"], serde_json::json!("blocks.outMsgQueueSize"));
    assert!(mc_queue["size"].as_i64().is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn jsonrpc_send_boc() {
    let account = gen_test_account();
    let (registry, _) = build_registry(&account);

    let response =
        call_jsonrpc(&registry, "sendBoc", serde_json::json!({ "boc": "aGVsbG8=" })).await;

    assert!(response.get("result").is_some(), "{response}");
    let result = &response["result"];
    pretty_assertions::assert_eq!(result["@type"], serde_json::json!("ok"));
}

#[tokio::test(flavor = "current_thread")]
async fn send_boc_family_answers_as_the_reference_answers() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let boc = empty_cell_boc_base64();
    let root = read_single_root_boc(base64_decode(&boc).unwrap()).unwrap();
    let hash = base64_encode(root.repr_hash().as_slice());

    let accepting: Arc<dyn EngineOperations> =
        Arc::new(MockEngine::new(vec![master_state.clone()]));
    let ctx = ctx_with_engine(accepting);
    let answer =
        send_boc_return_hash_no_error(SendBocParams { boc: Some(boc.clone()) }, ctx).await.unwrap();
    pretty_assertions::assert_eq!(
        answer,
        serde_json::json!({ "@type": "raw.extMessageInfo", "hash": hash })
    );

    let mut refusing = MockEngine::new(vec![master_state]);
    refusing.refuse_external = Some("account frozen".into());
    let ctx = ctx_with_engine(Arc::new(refusing));
    let words =
        "sendBoc failed: [Error : 0 : cannot apply external message to current state : account \
         frozen]";

    let error = send_boc(SendBocParams { boc: Some(boc.clone()) }, ctx.clone()).await.unwrap_err();
    assert_eq!(error.to_string(), words);
    assert!(error.downcast_ref::<ApiError>().is_none(), "an internal error");

    let error = send_boc_return_hash(SendBocParams { boc: Some(boc.clone()) }, ctx.clone()).await;
    assert_eq!(error.unwrap_err().to_string(), words);
    // The message is forwarded before it is decoded: a bag the node refuses
    // reads the node's words, not a decoding complaint.
    let error =
        send_boc_return_hash(SendBocParams { boc: Some("aGVsbG8=".into()) }, ctx.clone()).await;
    assert_eq!(error.unwrap_err().to_string(), words);

    let error = send_boc_return_hash_no_error(SendBocParams { boc: Some(boc) }, ctx.clone()).await;
    let api = error.unwrap_err().downcast::<ApiError>().unwrap();
    assert_eq!(api.to_string(), words);
    assert_eq!(api.kind(), envelope::INVALID_REQUEST);

    let error = send_boc_return_hash_no_error(SendBocParams { boc: Some("%%%".into()) }, ctx)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "Invalid base64 in 'boc'");
}

#[tokio::test(flavor = "current_thread")]
async fn empty_bodies_are_refused_with_the_reference_words() {
    let account = gen_test_account();
    let (registry, _) = build_registry(&account);
    let address = account_address(&account);
    let response = call_jsonrpc(
        &registry,
        "estimateFee",
        serde_json::json!({ "address": address, "body": "" }),
    )
    .await;
    assert_eq!(response["error"]["message"], "Missing 'body'", "{response}");
    assert_eq!(response["error"]["code"], -32602);
    let response =
        call_jsonrpc(&registry, "sendQuery", serde_json::json!({ "address": address, "body": "" }))
            .await;
    assert_eq!(
        response["error"]["message"],
        "Failed to build external message: [Error : 0 : Failed to build external message: body \
         is empty]",
        "{response}"
    );
    assert_eq!(response["error"]["code"], -32602);
}

#[tokio::test(flavor = "current_thread")]
async fn jsonrpc_send_query_rejects_invalid_init_code() {
    let account = gen_test_account();
    let (registry, _) = build_registry(&account);

    let response = call_jsonrpc(
        &registry,
        "sendQuery",
        serde_json::json!({
            "address": account_address(&account),
            "body": empty_cell_boc_base64(),
            "init_code": "%%%not-base64%%%",
        }),
    )
    .await;

    assert!(response.get("error").is_some(), "{response}");
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("init_code"));
}

#[tokio::test(flavor = "current_thread")]
async fn jsonrpc_estimate_fee_rejects_invalid_init_data() {
    let account = gen_test_account();
    let (registry, _) = build_registry(&account);

    let response = call_jsonrpc(
        &registry,
        "estimateFee",
        serde_json::json!({
            "address": account_address(&account),
            "body": empty_cell_boc_base64(),
            "init_data": "%%%not-base64%%%",
        }),
    )
    .await;

    assert!(response.get("error").is_some(), "{response}");
    let message = response["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("init_data"));
}

#[test]
fn estimate_fee_storage_fee_includes_due_payment_for_fallback() {
    let mut account = gen_test_account();
    account.set_due_payment(Some(2.into()));
    let address =
        MsgAddressInt::with_standart(None, -1, account.get_id().unwrap().clone()).unwrap();
    let config = BlockchainConfig::default();

    let fee = estimate_fee_storage_fee(&address, &account, &config, account.last_paid()).unwrap();

    pretty_assertions::assert_eq!(fee.as_u128(), 2);
}

/// detectAddress as the reference answers it: no type tags, upper-case
/// raw hex, url-safe friendly forms in both fields and the input's own flags
/// (a raw input reads as bounceable).
fn reference_detected_address() -> serde_json::Value {
    serde_json::json!({
        "raw_form": "0:83DFD552E63729B472FCBCC8C45EBCC6691702558B68EC7527E1BA403A0F31A8",
        "bounceable": {
            "b64": "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
            "b64url": "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
        },
        "non_bounceable": {
            "b64": "UQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqEBI",
            "b64url": "UQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqEBI",
        },
        "given_type": "friendly_bounceable",
        "test_only": false,
    })
}

#[tokio::test(flavor = "current_thread")]
async fn detect_address_from_friendly() {
    for address in [
        "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N",
        "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8",
    ] {
        let params = DetectAddressParams { address: address.to_string() };
        let response = detect_address(params, dummy_ctx()).await.unwrap();
        pretty_assertions::assert_eq!(response, reference_detected_address(), "{address}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn detect_address_keeps_the_flags_of_a_friendly_input() {
    let params = DetectAddressParams {
        address: "UQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqEBI".to_string(),
    };
    let response = detect_address(params, dummy_ctx()).await.unwrap();
    pretty_assertions::assert_eq!(response["given_type"], "friendly_non_bounceable");
    pretty_assertions::assert_eq!(
        response["bounceable"],
        reference_detected_address()["bounceable"]
    );

    let params = DetectAddressParams { address: "not an address".to_string() };
    let error = detect_address(params, dummy_ctx()).await.unwrap_err();
    assert_eq!(error.to_string(), "Invalid address");
}

const SAMPLE_TRANSACTION_BOC: &str = "te6cckECCgEAAjwAA698rzi1TiTv7uzX0F5ib+p1I8OSOBKJlSl/pz3EwVmgHMAAAADoSlysOqnsRVo8P/O+kGDrsbjrJa+rp2Mxq/Pu5PjkTWpbp2bwAAAA6EaMHDaRInLAADQIAQIDAgHgBAUAgnIRSaK4B/MGTv/y2QsBn6QkVAb4YKDW5V4FvbigQHTHkFgv1aAdtvLJI1N5KcSAvY7iOfoC1nqrtt6tw/dCykBMAgcMBgRACAkB34n/lecWqcSd/d2a+gvMTf1OpHhyRwJRMqUv9Oe4mCs0A5gFJ1lTlcS1/fpRrKAsTPXicV/PS9yiPoySCXe39jJuKzRSp00XytovwnvQaMbQCYisXQSAHOI/kEl6FR0sJ2IAEAAAAVNIkTtAAAAAKAwGAQHfBwBqQgBsnT5LwW+251RM0XADLzmTXSH/c5OgnJDB0EoDVagwFag34R1gAAAAAAAAAAAAAAAAAAAArUn/lecWqcSd/d2a+gvMTf1OpHhyRwJRMqUv9Oe4mCs0A5kANk6fJeC323OqJmi4AZecya6Q/7nJ0E5IYOglAarUGArUG/COsAAAAAAAHQlLlYjSJE5YQAClQXZQELB2AxOIAAAAAAAAAAAQgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAYcAAAAAAAAIAAAAAAANCgxyf9BPqeGgQHcSUpljidRCNY9Z5iPYOqJQbD/jA8EBQFYwzYJQq";

#[test]
fn transactions_render_as_the_reference_renders_them() {
    let cell = read_single_root_boc(base64_decode(SAMPLE_TRANSACTION_BOC).unwrap()).unwrap();
    let transaction = Transaction::construct_from_cell(cell).unwrap();
    let mut entry = serde_json::Map::new();
    insert_transaction_details(&mut entry, &transaction).unwrap();

    let account = hex::encode_upper(transaction.account_id().get_bytestring(0));
    assert_eq!(entry["account"], serde_json::json!(account));
    assert_eq!(entry["fee"], serde_json::json!(transaction.total_fees().coins.to_string()));
    let in_msg = transaction.in_msg_cell().unwrap();
    assert_eq!(entry["in_msg_hash"], serialize_uint256(in_msg.repr_hash()));
    assert_eq!(entry["in_msg"]["kind"], "external");
    assert_eq!(entry["in_msg"]["hash"], serialize_uint256(in_msg.repr_hash()));
    let out_msgs = entry["out_msgs"].as_array().unwrap();
    assert_eq!(out_msgs.len(), usize::try_from(transaction.msg_count()).unwrap());
    let out = transaction.get_out_msg(0).unwrap().unwrap();
    let header = out.int_header().unwrap();
    assert_eq!(out_msgs[0]["kind"], "internal");
    assert_eq!(out_msgs[0]["value"], serde_json::json!(header.value.coins.to_string()));
    assert_eq!(out_msgs[0]["created_lt"], serde_json::json!(header.created_lt.to_string()));
    assert_eq!(out_msgs[0]["created_at"], serde_json::json!(header.created_at));
    assert_eq!(out_msgs[0]["bounced"], serde_json::json!(header.bounced));
    let source = out_msgs[0]["source"].as_str().unwrap();
    assert_eq!(source.len(), 48);
    assert!(source.starts_with("E"), "bounceable, not testnet: {source}");
    assert_eq!(entry["transaction_type"], "ordinary");
    assert_eq!(entry["compute"]["skipped"], false);
    assert!(entry["action"].is_object());
}

#[test]
fn message_summaries_follow_the_reference_kinds() {
    let body = SliceData::default();
    let mut header = rtos_block::InternalMessageHeader::default();
    header.created_lt = 7;
    header.created_at = 9;
    header.dst = MsgAddressInt::with_standart(None, 0, [0x11; 32].into()).unwrap();
    // A message without a source address is internal but has no ends to show.
    let no_source = Message::with_int_header_and_body(header.clone(), body.clone());
    let summary = message_summary(&no_source.serialize().unwrap());
    assert_eq!(summary["kind"], "internal");
    assert!(summary.get("source").is_none());

    header.src = rtos_block::MsgAddressIntOrNone::Some(
        MsgAddressInt::with_standart(None, -1, [0x22; 32].into()).unwrap(),
    );
    let internal = Message::with_int_header_and_body(header, body.clone());
    let summary = message_summary(&internal.serialize().unwrap());
    assert_eq!(summary["created_lt"], "7");
    assert_eq!(summary["created_at"], 9);
    assert_eq!(summary["value"], "0");
    assert_eq!(summary["bounced"], false);

    let external = Message::with_ext_in_header_and_body(
        ExternalInboundMessageHeader::new(
            Default::default(),
            MsgAddressInt::with_standart(None, 0, [0x11; 32].into()).unwrap(),
        ),
        body,
    );
    assert_eq!(message_summary(&external.serialize().unwrap())["kind"], "external");

    let not_a_message = BuilderData::with_raw(vec![0xff], 8).unwrap().into_cell().unwrap();
    assert_eq!(message_summary(&not_a_message)["kind"], "unknown");
}

#[test]
fn run_results_carry_the_reference_stack_forms() {
    use rtos_vm::stack::{integer::IntegerData, StackItem};
    let cell = BuilderData::with_raw(vec![0xab], 8).unwrap().into_cell().unwrap();
    let block_id = BlockIdExt::default();
    let stack = vec![
        StackItem::int(-5),
        StackItem::Cell(cell.clone()),
        StackItem::Slice(SliceData::load_cell(cell.clone()).unwrap()),
        StackItem::tuple(vec![StackItem::Integer(Arc::new(IntegerData::from_u64(3)))]),
        StackItem::None,
    ];
    let cell_boc = base64_encode(write_boc(&cell).unwrap());

    let legacy = run_result_json(&block_id, 0, &stack, false).unwrap();
    assert_eq!(legacy["gas_used"], 0);
    assert!(legacy["last_transaction_id"].is_null());
    assert_eq!(legacy["block_id"], serialize_block_id(&block_id));
    assert_eq!(
        legacy["stack"],
        serde_json::json!([
            ["num", "-5"],
            ["cell", {"bytes": cell_boc}],
            ["slice", {"bytes": cell_boc}],
            ["tuple", {"elements": [["num", "3"]]}],
            ["null"],
        ])
    );

    let std = run_result_json(&block_id, 0, &stack, true).unwrap();
    assert_eq!(
        std["stack"][0],
        serde_json::json!({
            "@type": "tvm.stackEntryNumber",
            "number": {"@type": "tvm.numberDecimal", "number": "-5"},
        })
    );
    assert_eq!(std["stack"][1]["cell"]["bytes"], serde_json::json!(cell_boc));
    assert_eq!(std["stack"][2]["slice"]["bytes"], serde_json::json!(cell_boc));
    assert_eq!(std["stack"][3]["tuple"]["elements"][0]["number"]["number"], "3");
    assert_eq!(std["stack"][4], serde_json::json!({"@type": "tvm.stackEntryUnsupported"}));
}

#[test]
fn leading_decimal_reads_as_the_reference_reads_a_number() {
    assert_eq!(leading_decimal("123"), 123);
    assert_eq!(leading_decimal("  42abc"), 42);
    assert_eq!(leading_decimal("abc"), 0);
    assert_eq!(leading_decimal(""), 0);
    assert_eq!(leading_decimal("99999999999999999999999"), u64::MAX);
}

#[test]
fn pq_signature_sets_carry_the_reference_signing_fields() {
    use rtos_block::{
        BlockSignaturesSimplex, BlockSignaturesSimplexPq, PqBlockSignaturePair, ValidatorBaseInfo,
    };
    let id = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        17,
        UInt256::from([1; 32]),
        UInt256::from([2; 32]),
    );
    let candidate_for = |id: &BlockIdExt| {
        let mut candidate = 0x3f6431f8u32.to_le_bytes().to_vec();
        candidate.extend(id.shard().workchain_id().to_le_bytes());
        candidate.extend(id.shard().shard_prefix_with_tag().to_le_bytes());
        candidate.extend(id.seq_no.to_le_bytes());
        candidate.extend(id.root_hash.as_slice());
        candidate.extend(id.file_hash.as_slice());
        candidate.extend(UInt256::calc_file_hash(&[]).as_slice());
        let parent = rtos_api::ton::consensus::CandidateParent::Consensus_CandidateWithoutParents;
        candidate.extend(rtos_api::WireProfile::T0.serialize(&parent).unwrap());
        candidate
    };
    let candidate = candidate_for(&id);
    let carrier = BlockSignaturesSimplexPq {
        validator_info: ValidatorBaseInfo::with_params(775907127, 2),
        session_id: UInt256::from([3; 32]),
        slot: 7,
        candidate_data: BlockSignaturesSimplex::bytes_to_cell_tree(&candidate).unwrap(),
        sig_count: 1,
        sig_weight: 1,
        signatures: vec![PqBlockSignaturePair {
            validator_id: UInt256::from([4; 32]),
            algorithm_id: 1,
            signature: vec![5; rtos_block::signature::PQ_SIGNATURE_BYTES],
        }],
    };
    let expected_payload = rtos_api::pq_finality::final_vote_preimage(&id, &carrier).unwrap();
    let json = serialize_block_signatures(&id, BlockSignaturesVariant::SimplexPq(carrier.clone()))
        .unwrap();
    assert_eq!(json["@type"], "blocks.blockSignatures.simplexPq");
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["cc_seqno"], 2);
    assert_eq!(json["validator_set_hash"], 775907127u32);
    assert_eq!(json["slot"], 7);
    assert_eq!(json["candidate"], serde_json::json!(base64_encode(&candidate)));
    assert_eq!(json["signature_context"], "TOS-CONSENSUS-SIMPLEX-v1");
    assert_eq!(json["signing_payload"], serde_json::json!(base64_encode(&expected_payload)));
    assert_eq!(json["signatures"][0]["@type"], "blocks.signature.pq");
    assert_eq!(json["signatures"][0]["algorithm_id"], 1);
    // No verification is claimed without a finality check.
    assert!(json.get("verification").is_none());

    // A carrier whose candidate names another block is refused.
    let other = BlockIdExt::with_params(
        ShardIdent::masterchain(),
        18,
        UInt256::from([1; 32]),
        UInt256::from([2; 32]),
    );
    assert!(serialize_block_signatures(&other, BlockSignaturesVariant::SimplexPq(carrier)).is_err());
}

#[test]
fn block_transaction_pages_read_parameters_as_the_reference_reads_them() {
    let params = |value: serde_json::Value| -> GetBlockTransactionsParams {
        serde_json::from_value(value).unwrap()
    };
    // Page size: a positive count capped at 256, anything else 40.
    for (count, expected) in [
        (serde_json::json!(null), 40),
        (serde_json::json!(0), 40),
        (serde_json::json!(-3), 40),
        (serde_json::json!("x"), 40),
        (serde_json::json!(4), 4),
        (serde_json::json!("7"), 7),
        (serde_json::json!(256), 256),
        (serde_json::json!(100000), 256),
    ] {
        assert_eq!(params(serde_json::json!({ "count": count })).page_size(), expected, "{count}");
    }

    // No cursor without a non-empty after_lt.
    assert!(params(serde_json::json!({})).cursor().is_none());
    assert!(params(serde_json::json!({ "after_lt": "" })).cursor().is_none());
    assert!(params(serde_json::json!({ "after_account": "AA==" })).cursor().is_none());

    let account = [0xabu8; 32];
    let b64 = base64_encode(account);
    let hex = hex::encode(account);
    for (value, lt, expected) in [
        (serde_json::json!({ "after_lt": "20000003", "after_account": b64 }), 20000003, account),
        (serde_json::json!({ "after_lt": 5, "after_hash": hex }), 5, account),
        // The accurate name wins over the older one.
        (
            serde_json::json!({ "after_lt": "1", "after_account": b64, "after_hash": "00" }),
            1,
            account,
        ),
        // An account that is neither form is zero, as strtoll-read lt is.
        (serde_json::json!({ "after_lt": " 12abc", "after_account": "short" }), 12, [0; 32]),
        (serde_json::json!({ "after_lt": "-4" }), -4, [0; 32]),
        (serde_json::json!({ "after_lt": "99999999999999999999" }), i64::MAX, [0; 32]),
    ] {
        let cursor = params(value.clone()).cursor().unwrap();
        assert_eq!(cursor.lt, lt, "{value}");
        assert_eq!(cursor.account, UInt256::from(expected), "{value}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn locate_queries_refuse_bad_parameters_with_the_reference_messages() {
    let params =
        |source: Option<&str>, destination: Option<&str>, lt: Option<serde_json::Value>| {
            TryLocateResultTxParams {
                source: source.map(str::to_string),
                destination: destination.map(str::to_string),
                created_lt: lt,
            }
        };
    let raw = "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8";
    let cases = [
        (params(None, Some(raw), Some(1.into())), "Missing 'source'"),
        (params(Some(raw), None, Some(1.into())), "Missing 'destination'"),
        (params(Some(raw), Some(raw), None), "Missing 'created_lt'"),
        (params(Some("bad"), Some(raw), Some(1.into())), "Invalid 'source' address"),
        (params(Some(raw), Some("bad"), Some(1.into())), "Invalid 'destination' address"),
        (params(Some(raw), Some(raw), Some(0.into())), "Invalid 'created_lt' (must be > 0)"),
        (params(Some(raw), Some(raw), Some("x".into())), "Invalid 'created_lt' (must be > 0)"),
    ];
    for (p, expected) in cases {
        let error = try_locate_tx(p, dummy_ctx()).await.unwrap_err();
        assert_eq!(error.to_string(), expected);
        let api = error.downcast::<ApiError>().unwrap();
        assert_eq!(api.kind(), envelope::INVALID_ARGUMENT);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn lookup_block_needs_exactly_one_selector() {
    let params = |seqno: Option<u32>, lt: Option<u64>| LookupBlockParams {
        workchain: Some(serde_json::json!(-1)),
        shard: Some(serde_json::json!("-9223372036854775808")),
        seqno: seqno.map(|seqno| serde_json::json!(seqno)),
        lt: lt.map(|lt| serde_json::json!(lt.to_string())),
        unixtime: None,
    };
    for p in [params(None, None), params(Some(1), Some(1))] {
        let error = lookup_block(p, dummy_ctx()).await.unwrap_err();
        assert_eq!(error.to_string(), "Provide exactly one of 'seqno', 'lt' or 'unixtime'");
    }
}

#[test]
fn block_selectors_are_read_as_the_reference_reads_them() {
    let wc = serde_json::json!(-1);
    let shard = serde_json::json!("-9223372036854775808");
    let seqno = serde_json::json!(5);
    assert_eq!(block_selector(Some(&wc), Some(&shard), Some(&seqno)).unwrap(), (-1, i64::MIN, 5));
    let refused = |result: Result<(i32, i64, u32)>| {
        let error = result.unwrap_err();
        let text = error.to_string();
        assert_eq!(error.downcast::<ApiError>().unwrap().kind(), envelope::INVALID_ARGUMENT);
        text
    };
    let cases: [(
        Option<serde_json::Value>,
        Option<serde_json::Value>,
        Option<serde_json::Value>,
        &str,
    ); 10] = [
        (None, Some(shard.clone()), Some(seqno.clone()), "Invalid 'workchain': required"),
        (
            Some(serde_json::json!("-1")),
            Some(shard.clone()),
            Some(seqno.clone()),
            "Invalid 'workchain': must be a JSON integer in the signed 32-bit range",
        ),
        (
            Some(serde_json::json!(4294967296i64)),
            Some(shard.clone()),
            Some(seqno.clone()),
            "Invalid 'workchain': must be a JSON integer in the signed 32-bit range",
        ),
        (Some(wc.clone()), None, Some(seqno.clone()), "Invalid 'shard': required"),
        (
            Some(wc.clone()),
            Some(serde_json::json!(-9223372036854775808i64)),
            Some(seqno.clone()),
            "Invalid 'shard': must be a string holding the signed decimal shard id",
        ),
        (
            Some(wc.clone()),
            Some(serde_json::json!("0")),
            Some(seqno.clone()),
            "Invalid 'shard': must be the signed decimal shard id, e.g. \"-9223372036854775808\"",
        ),
        (
            Some(wc.clone()),
            Some(serde_json::json!("+5")),
            Some(seqno.clone()),
            "Invalid 'shard': must be the signed decimal shard id, e.g. \"-9223372036854775808\"",
        ),
        (Some(wc.clone()), Some(shard.clone()), None, "Invalid 'seqno': required"),
        (
            Some(wc.clone()),
            Some(shard.clone()),
            Some(serde_json::json!(-1)),
            "Invalid 'seqno': must be a JSON integer in [0, 2147483647]",
        ),
        (
            Some(wc.clone()),
            Some(shard.clone()),
            Some(serde_json::json!(1.5)),
            "Invalid 'seqno': must be a JSON integer in [0, 2147483647]",
        ),
    ];
    for (workchain, shard, seqno, expected) in cases {
        let text = refused(block_selector(workchain.as_ref(), shard.as_ref(), seqno.as_ref()));
        assert_eq!(text, expected);
    }

    assert_eq!(optional_lt_param(Some(&serde_json::json!("12")), "lt").unwrap(), Some(12));
    assert_eq!(optional_lt_param(Some(&serde_json::json!(12)), "lt").unwrap(), Some(12));
    for bad in [serde_json::json!("-1"), serde_json::json!("012"), serde_json::json!(true)] {
        let error = optional_lt_param(Some(&bad), "lt").unwrap_err();
        assert_eq!(error.to_string(), "Invalid 'lt': must be a non-negative decimal integer");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn seqno_parameters_follow_the_reference() {
    let account = gen_test_account();
    let (registry, master_state) = build_registry(&account);
    // getShards without a seqno answers the last masterchain block's shards.
    for method in ["getShards", "shards"] {
        let response = call_jsonrpc(&registry, method, serde_json::json!({})).await;
        assert!(response.get("result").is_some(), "{method}: {response}");
    }
    let response = call_jsonrpc(&registry, "getShards", serde_json::json!({ "seqno": "1" })).await;
    assert_eq!(
        response["error"]["message"],
        "Invalid 'seqno': must be a JSON integer in [0, 2147483647]"
    );
    // The verified signature view refuses with its bare reason.
    for params in [serde_json::json!({}), serde_json::json!({ "seqno": -1 })] {
        let response =
            call_jsonrpc(&registry, "getMasterchainBlockSignatures", params.clone()).await;
        assert_eq!(response["error"]["message"], "INVALID_ARGUMENT", "{params}");
        assert_eq!(response["error"]["code"], -32602);
    }
    for method in ["sendBoc", "sendBocReturnHash", "sendBocReturnHashNoError"] {
        let response = call_jsonrpc(&registry, method, serde_json::json!({})).await;
        assert_eq!(response["error"]["message"], "Missing 'boc' parameter", "{method}");
        assert_eq!(response["error"]["code"], -32602);
    }
    let _ = master_state;
}

#[test]
fn lite_failures_keep_the_reference_wording_and_retry_hint() {
    let not_ready = ApiError::Upstream { method: "lookupBlock", code: 651, message: "x".into() };
    assert_eq!(not_ready.to_string(), "lookupBlock: [Error : 651 : x]");
    assert_eq!(not_ready.kind(), envelope::UPSTREAM_UNAVAILABLE);
    for code in [652, 653] {
        let error = ApiError::Upstream { method: "m", code, message: String::new() };
        assert_eq!(error.kind(), envelope::UPSTREAM_UNAVAILABLE);
    }
    let fatal = ApiError::Upstream { method: "m", code: -400, message: String::new() };
    assert_eq!(fatal.kind(), envelope::INTERNAL_ERROR);
    assert!(!fatal.kind().retryable);
    assert_eq!(ApiError::ConfigParamAbsent(99).to_string(), "config param 99 not found");
    assert_eq!(ApiError::ConfigParamAbsent(99).kind(), envelope::CONFIG_PARAM_ABSENT);
}

#[tokio::test(flavor = "current_thread")]
async fn detect_address_from_raw_is_not_network_test_only() {
    let params = DetectAddressParams {
        address: "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8".to_string(),
    };

    let response = detect_address(params, no_state_ctx()).await.unwrap();

    pretty_assertions::assert_eq!(
        response["bounceable"]["b64url"],
        serde_json::json!("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N")
    );
    pretty_assertions::assert_eq!(response["test_only"], serde_json::json!(false));
}

#[tokio::test(flavor = "current_thread")]
async fn detect_hash_normalizes_hash_forms() {
    let expected = serde_json::json!({
        "@type": "ext.utils.detectedHash",
        "b64": "87U/zzgYvessUhpUS2FPD+sDSf8FO0cZArvjjYGlT1w=",
        "b64url": "87U_zzgYvessUhpUS2FPD-sDSf8FO0cZArvjjYGlT1w",
        "hex": "f3b53fcf3818bdeb2c521a544b614f0feb0349ff053b471902bbe38d81a54f5c",
    });

    for hash in [
        "87U/zzgYvessUhpUS2FPD+sDSf8FO0cZArvjjYGlT1w=",
        "87U_zzgYvessUhpUS2FPD-sDSf8FO0cZArvjjYGlT1w=",
        "f3b53fcf3818bdeb2c521a544b614f0feb0349ff053b471902bbe38d81a54f5c",
        "0xf3b53fcf3818bdeb2c521a544b614f0feb0349ff053b471902bbe38d81a54f5c",
    ] {
        let response =
            detect_hash(DetectHashParams { hash: hash.to_string() }, dummy_ctx()).await.unwrap();
        pretty_assertions::assert_eq!(response, expected);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn pack_address_handles_friendly_and_raw() {
    let ctx = dummy_ctx();
    let friendly = "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N".to_string();
    let raw = "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8".to_string();

    let packed_from_friendly =
        pack_address(DetectAddressParams { address: friendly.clone() }, ctx.clone()).await.unwrap();
    pretty_assertions::assert_eq!(packed_from_friendly, serde_json::json!(friendly));

    let packed_from_raw =
        pack_address(DetectAddressParams { address: raw }, ctx.clone()).await.unwrap();
    pretty_assertions::assert_eq!(packed_from_raw, serde_json::json!(friendly));
}

#[tokio::test(flavor = "current_thread")]
async fn pack_address_from_raw_is_not_network_test_only() {
    let raw = "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8".to_string();

    let packed = pack_address(DetectAddressParams { address: raw }, no_state_ctx()).await.unwrap();

    pretty_assertions::assert_eq!(
        packed,
        serde_json::json!("EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn unpack_address_handles_friendly_and_raw() {
    let ctx = dummy_ctx();
    let friendly = "EQCD39VS5jcptHL8vMjEXrzGaRcCVYto7HUn4bpAOg8xqB2N".to_string();
    let raw = "0:83dfd552e63729b472fcbcc8c45ebcc6691702558b68ec7527e1ba403a0f31a8".to_string();

    let unpacked_from_friendly =
        unpack_address(DetectAddressParams { address: friendly }, ctx.clone()).await.unwrap();
    pretty_assertions::assert_eq!(unpacked_from_friendly, serde_json::json!(raw.to_uppercase()));

    let unpacked_from_raw =
        unpack_address(DetectAddressParams { address: raw.clone() }, ctx).await.unwrap();
    pretty_assertions::assert_eq!(unpacked_from_raw, serde_json::json!(raw.to_uppercase()));
}

fn prepare_http_server_with_config(
) -> (JsonRpcServerConfig, Arc<dyn EngineOperations>, Account, std::net::SocketAddr) {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state.clone()]));
    let json_config = JsonRpcServerConfigJson { address: "127.0.0.1:18082".to_string() };
    let config = JsonRpcServerConfig::from_json_config(&json_config).unwrap();
    let httpaddr = config.address.clone();
    (config, engine, account, httpaddr)
}

async fn prepare_http_server_auto(
) -> (tokio::net::TcpListener, Arc<dyn EngineOperations>, Account, std::net::SocketAddr) {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state.clone()]));
    let listener = tokio::net::TcpListener::bind("localhost:0").await.expect("failed to bind");
    let httpaddr = listener.local_addr().expect("failed to get local addr");
    (listener, engine, account, httpaddr)
}

#[tokio::test(flavor = "current_thread")]
async fn http_test_get() {
    let (listener, engine, account, httpaddr) = prepare_http_server_auto().await;
    let accaddr = account.get_addr().unwrap().clone();
    let server = Box::new(RpcServer::start_with_listener(listener, engine).await.unwrap());
    http_server_test_client_get(httpaddr, accaddr).await;
    server.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn http_test_jsonrpc() {
    let (listener, engine, account, httpaddr) = prepare_http_server_auto().await;
    let accaddr = account.get_addr().unwrap().clone();
    let server = Box::new(RpcServer::start_with_listener(listener, engine).await.unwrap());
    http_server_test_client_jsonrpc(httpaddr.clone(), accaddr.clone()).await;
    server.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn confirmed_block_events_handler_streams_block_data() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine = MockEngine::new(vec![master_state]);
    let events = engine.confirmed_block_events();
    let block_id = BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(0, 0x8000_0000_0000_0000).unwrap(),
        77,
        UInt256::from([2; 32]),
        UInt256::from([3; 32]),
    );
    let block_data = vec![9, 8, 7];
    let block_id_2 = BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(0, 0xc000_0000_0000_0000).unwrap(),
        78,
        UInt256::from([4; 32]),
        UInt256::from([5; 32]),
    );
    let block_data_2 = vec![6, 5, 4];
    let engine: Arc<dyn EngineOperations> = Arc::new(engine);
    let ctx = ctx_with_engine(engine);
    let response = confirmed_block_events_handler(
        ConfirmedBlockEventsQuery { include_data: None, limit: Some(2) },
        ctx,
    )
    .await
    .expect("SSE handler failed");

    events.notify(ConfirmedBlockEvent {
        id: block_id.clone(),
        data: Arc::new(block_data.clone()),
        source: ConfirmedBlockSource::PRE_APPLIED,
    });
    events.notify(ConfirmedBlockEvent {
        id: block_id_2.clone(),
        data: Arc::new(block_data_2.clone()),
        source: ConfirmedBlockSource::PRE_APPLIED,
    });

    let body = read_sse_response_body(response).await;
    assert!(body.contains("confirmed_block"));
    let payloads = sse_payloads(&body);
    pretty_assertions::assert_eq!(payloads.len(), 2);

    pretty_assertions::assert_eq!(payloads[0]["status"], serde_json::json!("confirmed"));
    pretty_assertions::assert_eq!(
        payloads[0]["block"]["@type"],
        serde_json::json!("liteServer.blockData")
    );
    pretty_assertions::assert_eq!(payloads[0]["block"]["id"], serialize_block_id(&block_id));
    pretty_assertions::assert_eq!(
        payloads[0]["block"]["data"],
        serde_json::json!(base64_encode(&block_data))
    );
    pretty_assertions::assert_eq!(payloads[1]["block"]["id"], serialize_block_id(&block_id_2));
    pretty_assertions::assert_eq!(
        payloads[1]["block"]["data"],
        serde_json::json!(base64_encode(&block_data_2))
    );
}

#[tokio::test(flavor = "current_thread")]
async fn confirmed_block_events_handler_can_omit_block_data() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine = MockEngine::new(vec![master_state]);
    let events = engine.confirmed_block_events();
    let block_id = BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(0, 0x8000_0000_0000_0000).unwrap(),
        79,
        UInt256::from([6; 32]),
        UInt256::from([7; 32]),
    );
    let engine: Arc<dyn EngineOperations> = Arc::new(engine);
    let ctx = ctx_with_engine(engine);
    let response = confirmed_block_events_handler(
        ConfirmedBlockEventsQuery { include_data: Some(false), limit: Some(1) },
        ctx,
    )
    .await
    .expect("SSE handler failed");

    events.notify(ConfirmedBlockEvent {
        id: block_id.clone(),
        data: Arc::new(Vec::new()),
        source: ConfirmedBlockSource::PRE_APPLIED,
    });

    let body = read_sse_response_body(response).await;
    let payloads = sse_payloads(&body);
    pretty_assertions::assert_eq!(payloads.len(), 1);
    pretty_assertions::assert_eq!(payloads[0]["status"], serde_json::json!("confirmed"));
    pretty_assertions::assert_eq!(payloads[0]["block"]["id"], serialize_block_id(&block_id));
    assert!(payloads[0]["block"].get("data").is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn confirmed_block_events_handler_rejects_zero_limit() {
    let account = gen_test_account();
    let master_state = make_master_state(&account);
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
    let ctx = ctx_with_engine(engine);

    let response = confirmed_block_events_handler(
        ConfirmedBlockEventsQuery { include_data: None, limit: Some(0) },
        ctx,
    )
    .await
    .expect("SSE handler failed");

    pretty_assertions::assert_eq!(response.status(), warp::http::StatusCode::BAD_REQUEST);
}

async fn read_sse_response_body(response: warp::reply::Response) -> String {
    let collected =
        tokio::time::timeout(std::time::Duration::from_secs(3), response.into_body().collect())
            .await
            .expect("SSE response timed out")
            .expect("SSE response failed");
    String::from_utf8(collected.to_bytes().to_vec()).expect("SSE body must be UTF-8")
}

fn sse_payloads(body: &str) -> Vec<serde_json::Value> {
    body.lines()
        .filter(|line| line.starts_with("data:"))
        .map(|line| line.trim_start_matches("data:").trim_start())
        .map(|data| serde_json::from_str(data).expect("SSE data must be JSON"))
        .collect()
}

async fn http_server_test_client_jsonrpc(address: std::net::SocketAddr, _account: MsgAddressInt) {
    //wait a little while rpc_server gets ready
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let url = format!("http://{}/jsonRPC", address);
    let client = reqwest::Client::new();
    let res = client
        .post(url)
        .header("content-type", "application/json")
        .body(
            serde_json::to_string(&serde_json::json!(
                {
                    "id":1,
                    "jsonrpc":"2.0",
                    "method":"getMasterchainInfo",
                    "params":{}
                }
            ))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    let response: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert!(response.get("result").is_some(), "{response}");
    let response = &response["result"];
    pretty_assertions::assert_eq!(response["@type"], serde_json::json!("blocks.masterchainInfo"));
    println!("JSONRPC response {:?}", response);
    // tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn http_test_jsonrpc_bad_req() {
    let (listener, engine, account, httpaddr) = prepare_http_server_auto().await;
    let accaddr = account.get_addr().unwrap().clone();
    let server = Box::new(RpcServer::start_with_listener(listener, engine).await.unwrap());
    http_server_test_client_jsonrpc_bad_request(httpaddr, accaddr).await;
    server.shutdown().await;
}

async fn http_server_test_client_jsonrpc_bad_request(
    address: std::net::SocketAddr,
    _account: MsgAddressInt,
) {
    //wait a little while rpc_server gets ready
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let url = format!("http://{}/jsonRPC", address);
    let client = reqwest::Client::new();
    let res = client
        .post(url)
        .header("content-type", "application/json")
        .body(
            serde_json::to_string(&serde_json::json!(
                {
                    "id":1,
                    "jsonrpc":"2.0",
                    "method":"getAddressInformation",
                    "params":{}
                }
            ))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    pretty_assertions::assert_eq!(res.status(), 200);
    let response: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    pretty_assertions::assert_eq!(response["id"], serde_json::json!(1));
    pretty_assertions::assert_eq!(response["error"]["code"], serde_json::json!(-32602));
    pretty_assertions::assert_eq!(
        response["error"]["message"],
        serde_json::json!("Missing 'address'")
    );
}

#[tokio::test]
async fn test_get_config_param() {
    let account = gen_test_account();
    let (registry, _master_state) = build_registry(&account);
    let ctx = registry.ctx;

    let p = r#"{"config_id":8}"#;
    let response = get_config_param(serde_json::from_str(p).unwrap(), ctx.clone()).await.unwrap();
    println!("response {response:#}");
    pretty_assertions::assert_eq!(response["@type"].as_str().unwrap(), "configInfo");
    let config = response["config"].as_object().unwrap();
    pretty_assertions::assert_eq!(config["@type"], "tvm.cell");
    pretty_assertions::assert_eq!(config["bytes"], "te6ccgEBAQEADwAAGsQAAAARAAAAAAAAAe4=");

    assert!(response.get("validator_set").is_none());

    // The reference also takes the number as `param`.
    let response = get_config_param(serde_json::from_str(r#"{"param":8}"#).unwrap(), ctx.clone())
        .await
        .unwrap();
    pretty_assertions::assert_eq!(response["config"]["bytes"], config["bytes"]);

    // An absent parameter is a typed refusal, not an empty cell.
    for p in [r#"{"config_id":999}"#, r#"{"config_id":-1}"#] {
        let error =
            get_config_param(serde_json::from_str(p).unwrap(), ctx.clone()).await.unwrap_err();
        let api = error.downcast::<ApiError>().unwrap();
        assert_eq!(api.kind(), envelope::CONFIG_PARAM_ABSENT, "{p}");
    }
    let error = get_config_param(serde_json::from_str("{}").unwrap(), ctx).await.unwrap_err();
    assert_eq!(error.to_string(), "Missing 'param' parameter");
}

#[test]
fn validator_sets_decode_as_the_reference_decodes_them() {
    use rtos_block::{SigPubKey, ValidatorDescr, ValidatorSet};
    let descr = |byte: u8| {
        let key = SigPubKey::from_bytes(&[byte; 32]).unwrap();
        ValidatorDescr::with_params(key, 5, Some([byte + 2; 32].into()))
    };
    let set = ValidatorSet::new(10, 20, 1, vec![descr(7), descr(8)]).unwrap();
    let cell = set.serialize().unwrap();
    let json = validator_set_json(&cell).unwrap();
    assert_eq!(json["utime_since"], 10);
    assert_eq!(json["utime_until"], 20);
    assert_eq!(json["total"], 2);
    assert_eq!(json["total_weight"], "10");
    let first = &json["validators"][0];
    assert_eq!(first["index"], 0);
    assert_eq!(first["public_key"], serde_json::json!(base64_encode([7; 32])));
    assert_eq!(first["algorithm_id"], 0);
    assert!(first["pq_public_key"].is_null());
    assert_eq!(first["adnl_address"], serde_json::json!(base64_encode([9; 32])));
    assert_eq!(first["weight"], "5");
    assert_eq!(first["cumulative_weight"], "0");
    assert_eq!(json["validators"][1]["cumulative_weight"], "5");

    let not_a_set = BuilderData::with_raw(vec![0], 8).unwrap().into_cell().unwrap();
    assert!(validator_set_json(&not_a_set).is_none());
}

#[tokio::test]
async fn test_get_config_all() {
    let account = gen_test_account();
    let (registry, master_state) = build_registry(&account);
    let ctx = registry.ctx;

    let response =
        get_config_all(serde_json::from_value(serde_json::json!({})).unwrap(), ctx).await.unwrap();
    pretty_assertions::assert_eq!(response["@type"].as_str().unwrap(), "configInfo");
    let config = response["config"].as_object().unwrap();
    pretty_assertions::assert_eq!(config["@type"], "tvm.cell");

    let bytes = config["bytes"].as_str().unwrap();
    let cell = read_single_root_boc(base64_decode(bytes).unwrap()).unwrap();
    let expected = master_state.shard_state_extra().unwrap().config().root().unwrap();
    pretty_assertions::assert_eq!(cell.repr_hash(), expected.repr_hash());

    // Each parameter's own cell, by number, as the reference lists them.
    let params = response["config_params"].as_object().unwrap();
    let config = &master_state.shard_state_extra().unwrap().config().config_params;
    let eight = config.get(8u32.write_to_bitstring().unwrap()).unwrap().unwrap();
    pretty_assertions::assert_eq!(
        params["8"]["bytes"],
        serde_json::json!(base64_encode(write_boc(&eight.reference(0).unwrap()).unwrap()))
    );
    assert!(!params.contains_key("999"));
}

#[tokio::test]
async fn test_get_libraries() {
    let account = gen_test_account();
    let (registry, _master_state) = build_registry(&account);
    let ctx = registry.ctx;
    let call = |list: serde_json::Value| {
        let ctx = ctx.clone();
        async move {
            get_libraries(
                serde_json::from_value(serde_json::json!({"library_list": list})).unwrap(),
                ctx,
            )
            .await
        }
    };

    let absent = "uikYyJR+myWvmsG4gzV3VBc+WBL4B6PW5kKhRwlZU5U=";
    let key1 = "kK7Illr6uxbrw8ubQI665xthjXh4i8gNCYQ1k8rJjaQ=";
    let key2 = "CZCDtqBfRTwghRphsmS2QF4w1cmDATOEntZt4Yk+RVQ=";

    let response = call(serde_json::json!([absent])).await.unwrap();
    pretty_assertions::assert_eq!(
        response,
        serde_json::json!({"@type": "smc.libraryResult", "result": []})
    );

    let response = call(serde_json::json!([key1])).await.unwrap();
    pretty_assertions::assert_eq!(
        response["result"],
        serde_json::json!([{"hash": key1, "data": "te6ccgEBAQEAAwAAAUA="}])
    );

    // Sorted by hash and without duplicates, as the lite server answers.
    let response = call(serde_json::json!([key1, key2, key1])).await.unwrap();
    pretty_assertions::assert_eq!(
        response["result"],
        serde_json::json!([
            {"hash": key2, "data": "te6ccgEBAQEAAwAAAWA="},
            {"hash": key1, "data": "te6ccgEBAQEAAwAAAUA="},
        ])
    );

    let response = call(serde_json::json!([])).await.unwrap();
    pretty_assertions::assert_eq!(response["result"], serde_json::json!([]));

    for (list, message) in [
        (serde_json::Value::Null, "Missing or invalid 'library_list' (expected JSON array)"),
        (serde_json::json!(key1), "Missing or invalid 'library_list' (expected JSON array)"),
        (serde_json::json!([1]), "library_list entries must be base64 strings"),
        (serde_json::json!(["AAAA"]), "Invalid base64 hash in library_list (expected 32 bytes)"),
        (serde_json::json!(["%%%%"]), "Invalid base64 hash in library_list (expected 32 bytes)"),
        (serde_json::json!(vec![key1; 17]), "Too many entries in 'library_list': 17, max 16"),
    ] {
        let error = call(list.clone()).await.unwrap_err();
        let api = error.downcast::<ApiError>().unwrap();
        pretty_assertions::assert_eq!(api.to_string(), message, "{list}");
        pretty_assertions::assert_eq!(api.kind(), super::super::envelope::INVALID_ARGUMENT);
    }
    let response = call(serde_json::json!(vec![key1; 16])).await.unwrap();
    pretty_assertions::assert_eq!(response["result"].as_array().map(Vec::len), Some(1));
    // The old parameter name is not read: the list is then missing.
    let error = get_libraries(
        serde_json::from_value(serde_json::json!({"libraries": [key1]})).unwrap(),
        ctx.clone(),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("library_list"), "{error}");
}

#[tokio::test]
async fn test_parse_int() {
    let p: IntOrStr = serde_json::from_str("-9223372036854775808").unwrap();
    pretty_assertions::assert_eq!(p.as_i64().unwrap(), -9223372036854775808);
}

#[tokio::test(flavor = "current_thread")]
async fn http_test_jsonrpc_bad_url() {
    let (listener, engine, _account, httpaddr) = prepare_http_server_auto().await;
    let server = Box::new(RpcServer::start_with_listener(listener, engine).await.unwrap());
    http_server_test_client_jsonrpc_bad_url(httpaddr).await;
    server.shutdown().await;
}

async fn http_server_test_client_jsonrpc_bad_url(address: std::net::SocketAddr) {
    //wait a little while rpc_server gets ready
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // GET of a path that is not a method is the one 404; a POST to any path
    // that is not a method name is the envelope route, as on the reference.
    let client = reqwest::Client::new();
    let res = client.get(format!("http://{}/jsonRPC11", address)).send().await.unwrap();
    pretty_assertions::assert_eq!(res.status(), 404);
    let response: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    pretty_assertions::assert_eq!(response["error"]["code"], serde_json::json!(-32601));
    pretty_assertions::assert_eq!(
        response["error"]["message"],
        serde_json::json!("Unknown endpoint: GET /jsonRPC11")
    );
    let res = client
        .post(format!("http://{}/jsonRPC11", address))
        .header("content-type", "application/json")
        .body(r#"{"id":1,"jsonrpc":"2.0","method":"getMasterchainInfo","params":{}}"#)
        .send()
        .await
        .unwrap();
    pretty_assertions::assert_eq!(res.status(), 200);
    let response: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert!(response.get("result").is_some(), "{response}");
}

#[tokio::test(flavor = "current_thread")]
async fn http_test_jsonrpc_bad_content_type() {
    let (listener, engine, _account, httpaddr) = prepare_http_server_auto().await;

    let server = Box::new(RpcServer::start_with_listener(listener, engine).await.unwrap());
    tokio::task::yield_now().await;

    let url = format!("http://{}/jsonRPC", httpaddr);
    let client = reqwest::Client::new();
    let s: String = "{}".to_string();
    let res = client.post(url).body(s).send().await.unwrap();
    pretty_assertions::assert_eq!(res.status(), 415);
    let response: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    pretty_assertions::assert_eq!(response["error"]["code"], serde_json::json!(-32600));
    server.shutdown().await;
}

#[tokio::test(flavor = "current_thread")]
async fn http_server_test_with_config() {
    let (config, engine, account, httpaddr) = prepare_http_server_with_config();
    let accaddr = account.get_addr().unwrap().clone();
    let server = Box::new(RpcServer::start(config, engine).await.unwrap());
    http_server_test_client_get(httpaddr.clone(), accaddr.clone()).await;
    server.shutdown().await;
}

async fn http_server_test_client_get(address: std::net::SocketAddr, _account: MsgAddressInt) {
    //wait a little while rpc_server gets ready
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let url = format!("http://{}/getMasterchainInfo", address);
    let client = reqwest::Client::new();
    let res = client.get(url).send().await.unwrap();
    let response: serde_json::Value = serde_json::from_str(&res.text().await.unwrap()).unwrap();
    assert!(response.get("result").is_some(), "{response}");
    let response = &response["result"];
    pretty_assertions::assert_eq!(response["@type"], serde_json::json!("blocks.masterchainInfo"));
    println!("HTTP GET response {:?}", response);
}

#[tokio::test]
async fn test_boc_hash() {
    let boc1_b64 = "te6cckEBAQEAcQAA3v8AIN0gggFMl7ohggEznLqxn3Gw7UTQ0x/THzHXC//jBOCk8mCDCNcYINMf0x/TH/gjE7vyY+1E0NMf0x/T/9FRMrryoVFEuvKiBPkBVBBV+RDyo/gAkyDXSpbTB9QC+wDo0QGkyMsfyx/L/8ntVBC9ba0=";
    let boc2_b64 = "te6ccgEBAQEAcQAA3v8AIN0gggFMl7ohggEznLqxn3Gw7UTQ0x/THzHXC//jBOCk8mCDCNcYINMf0x/TH/gjE7vyY+1E0NMf0x/T/9FRMrryoVFEuvKiBPkBVBBV+RDyo/gAkyDXSpbTB9QC+wDo0QGkyMsfyx/L/8ntVA==";
    let boc1 = read_single_root_boc(base64_decode(boc1_b64).unwrap()).unwrap();
    let boc2 = read_single_root_boc(base64_decode(boc2_b64).unwrap()).unwrap();
    let hash1 = boc1.repr_hash().clone();
    let hash2 = boc2.repr_hash().clone();
    println!("Hash1 {:?}", hash1);
    println!("Hash2 {:?}", hash2);
    pretty_assertions::assert_eq!(hash1, hash2);
}

/* RPC API examples:
GET getAddressInformation address:string, [seqno: integer]
curl 'http://127.0.0.1:8083/getAddressInformation?address=Ef9wG0C7iZ3F_TTf9WxYZf8hCffFbDhMhvxJbOZYjyuBEeDN'
{"ok":true,"result":{"@type":"raw.fullAccountState","balance":0,"extra_currencies":[],"code":"","data":"","last_transaction_id":{"@type":"internal.transactionId","lt":"0","hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"block_id":{"@type":"ton.blockIdExt","workchain":-1,"shard":"-9223372036854775808","seqno":199473,"root_hash":"xu1BQjCKdrVgE/ZKPTUHp8z8RYdk0tGzcOxffki9hMI=","file_hash":"KpCa0jV0TMWCDffOWSrFrqM+v/gLXjQVgQeE4T2o+/E="},"frozen_hash":"","sync_utime":1762349089,"@extra":"1762349102.9697325:0:0.4365522111831328","state":"uninitialized"}}
curl -X 'POST' 'http://127.0.0.1:8083/jsonRPC' -d '{"id":"1","jsonrpc":"2.0","method":"getAddressInformation","params":{"address":"Ef9wG0C7iZ3F_TTf9WxYZf8hCffFbDhMhvxJbOZYjyuBEeDN"}}' -HContent-type:\ application/json
{"ok":true,"result":{"@type":"raw.fullAccountState","balance":0,"extra_currencies":[],"code":"","data":"","last_transaction_id":{"@type":"internal.transactionId","lt":"0","hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"block_id":{"@type":"ton.blockIdExt","workchain":-1,"shard":"-9223372036854775808","seqno":199447,"root_hash":"eOBuFzt1J942scIPGKqvJB+VRCcG5PkMVZHSaI2FRDg=","file_hash":"bzYLFT3+bw2iH3VsehNf55ebbfNFO3XIwO7n7sMClWs="},"frozen_hash":"","sync_utime":1762349033,"@extra":"1762349047.5678587:0:0.24929099535909038","state":"uninitialized"},"jsonrpc":"2.0","id":"1"}


GET getTransactions address:string, [limit: integer], [lt:integer], [hash:string], [to_lt:integer], [archival:bool]
POST runGetMethod

curl -X 'POST' 'http://127.0.0.1:8083/jsonRPC' -d '{"id":"1","jsonrpc":"2.0","method":"runGetMethod","params":{"address":"EQAOtrk3eOGwebP9KMNVSmIGo3mA0bN1e12SiBf0fgkWDEj8","method":"get_jetton_data","stack":[]}}' -HContent-type:\ application/json
{"ok":true,"result":{"@type":"smc.runResult","gas_used":5679,"stack":[["num","0x5af3107a4000"],["num","-0x1"],["cell",{"bytes":"te6cckEBAQEAJAAAQ4AN94XMMzx2uAY3ActSwgwtPjcAQ7kjl4y8CK6aqVuXv/DS1hZm","object":{"data":{"b64":"gA33hcwzPHa4BjcBy1LCDC0+NwBDuSOXjLwIrpqpW5e/4A==","len":267},"refs":[],"special":false}}],["cell",{"bytes":"te6cckEBBwEAbAABAwDAAQIBIAIDAUO/+HLr21FNnJfCg7fwrlF5Ap4rYRnDlGJxnk9G7Y90E+ZABAFDv/dAfpePAaQHEUEbGst3Opa92T+oO7XKhDUBPIxLOskfQAYBAgAFABxodHRwczovL2RvbWFpbgAEADnMkxnB","object":{"data":{"b64":"AIA=","len":9},"refs":[{"data":{"b64":"AA==","len":2},"refs":[{"data":{"b64":"v/hy69tRTZyXwoO38K5ReQKeK2EZw5RicZ5PRu2PdBPmAA==","len":265},"refs":[{"data":{"b64":"AA==","len":8},"refs":[{"data":{"b64":"aHR0cHM6Ly9kb21haW4=","len":112},"refs":[],"special":false}],"special":false}],"special":false},{"data":{"b64":"v/dAfpePAaQHEUEbGst3Opa92T+oO7XKhDUBPIxLOskfAA==","len":265},"refs":[{"data":{"b64":"ADk=","len":16},"refs":[],"special":false}],"special":false}],"special":false}],"special":false}}],["cell",{"bytes":"te6cckEBAQEAIwAIQgK6KRjIlH6bJa+awbiDNXdUFz5YEvgHo9bmQqFHCVlTlSN648M=","object":{"data":{"b64":"AropGMiUfpslr5rBuIM1d1QXPlgS+Aej1uZCoUcJWVOV","len":264},"refs":[],"special":true}}]],"exit_code":0,"@extra":"1762348895.9547586:0:0.1817755467858576","block_id":{"@type":"ton.blockIdExt","workchain":-1,"shard":"-9223372036854775808","seqno":199378,"root_hash":"p3hgBImhz4mwrzmRN48dJ9IJyqLIGSFz3y8HNctDYYQ=","file_hash":"8U4MFB3fSB91tDEJNDpmvuf/F1YadHGEx8h3A/Ghz9g="},"last_transaction_id":{"@type":"internal.transactionId","lt":"673594000001","hash":"H7Ra7Zb4N1xv+lycGluWqAHh9qnh1D1dcxjQP9PHLYU="}},"jsonrpc":"2.0","id":"1"}


curl -X 'POST' \
  'http://127.0.0.1:8083/runGetMethod' \
  -H 'accept: application/json' \
  -H 'Content-Type: application/json' \
  -d '{ "address": "EQAOtrk3eOGwebP9KMNVSmIGo3mA0bN1e12SiBf0fgkWDEj8", "method": "get_jetton_data", "stack": [ ] }'
{"ok":true,"result":{"@type":"smc.runResult","gas_used":5679,"stack":[["num","0x5af3107a4000"],["num","-0x1"],["cell",{"bytes":"te6cckEBAQEAJAAAQ4AN94XMMzx2uAY3ActSwgwtPjcAQ7kjl4y8CK6aqVuXv/DS1hZm","object":{"data":{"b64":"gA33hcwzPHa4BjcBy1LCDC0+NwBDuSOXjLwIrpqpW5e/4A==","len":267},"refs":[],"special":false}}],["cell",{"bytes":"te6cckEBBwEAbAABAwDAAQIBIAIDAUO/+HLr21FNnJfCg7fwrlF5Ap4rYRnDlGJxnk9G7Y90E+ZABAFDv/dAfpePAaQHEUEbGst3Opa92T+oO7XKhDUBPIxLOskfQAYBAgAFABxodHRwczovL2RvbWFpbgAEADnMkxnB","object":{"data":{"b64":"AIA=","len":9},"refs":[{"data":{"b64":"AA==","len":2},"refs":[{"data":{"b64":"v/hy69tRTZyXwoO38K5ReQKeK2EZw5RicZ5PRu2PdBPmAA==","len":265},"refs":[{"data":{"b64":"AA==","len":8},"refs":[{"data":{"b64":"aHR0cHM6Ly9kb21haW4=","len":112},"refs":[],"special":false}],"special":false}],"special":false},{"data":{"b64":"v/dAfpePAaQHEUEbGst3Opa92T+oO7XKhDUBPIxLOskfAA==","len":265},"refs":[{"data":{"b64":"ADk=","len":16},"refs":[],"special":false}],"special":false}],"special":false}],"special":false}}],["cell",{"bytes":"te6cckEBAQEAIwAIQgK6KRjIlH6bJa+awbiDNXdUFz5YEvgHo9bmQqFHCVlTlSN648M=","object":{"data":{"b64":"AropGMiUfpslr5rBuIM1d1QXPlgS+Aej1uZCoUcJWVOV","len":264},"refs":[],"special":true}}]],"exit_code":0,"@extra":"1762348809.6002166:0:0.7746039522506065","block_id":{"@type":"ton.blockIdExt","workchain":-1,"shard":"-9223372036854775808","seqno":199339,"root_hash":"e2UfE1UD6aOS9/VoMfoZO3sBd7eiFF874qr8Bht4wGE=","file_hash":"0JjmvduRSafREjyhHn46lM5K389EFXEohf1+/WLQs3A="},"last_transaction_id":{"@type":"internal.transactionId","lt":"673594000001","hash":"H7Ra7Zb4N1xv+lycGluWqAHh9qnh1D1dcxjQP9PHLYU="}}}




sendBoc
lookupBlock

{"id":"1","jsonrpc":"2.0","method":"sendBoc","params":{"boc":"te6cckEBAgEArgAB34n/zDml+LUxbX2Mjawrx1Mu70zRfjxkQTJOjtmb3oBKm/4GBR6R666UpGdkI5QKyJhl9LpOWk6CEfYuaZ6s5TOcrCBTKNF8De1NTmu97xvKOVK4MzO0iPMY1rT/NJeVCBawIAAAAVNIMSpAAAABOBwBAHJCf6GWGIKQRmy5J2vwgC/47QYZ6tB3TL/ThNaSVlJ5t0RfqBKgXyAAAAAAAAAAAAAAAAAAAAAAAABJtbKU"}}
{"id":"1","jsonrpc":"2.0","method":"getAddressInformation","params":{"address":"Ef9DLDEFIIzZck7X4QBf8doMM9Wg7pl_pwmtJKyk826Iv8yJ"}}

{"id":"1","jsonrpc":"2.0","method":"sendBoc","params":{"boc":"te6cckEBAgEArgAB34n+hlhiCkEZsuSdr8IAv+O0GGerQd0y/04TWklZSebdEX4Hl1xsq05UCIiY9VwAeLfOs5zg2tkhqR4GjEHtpYO7Ob4hnh/RBYTsHR43zJKNLINB09kh1WS6G1W6WylQDlIoIAAAAVNIMS4AAAAACBwBAHJCf/MOaX4tTFtfYyNrCvHUy7vTNF+PGRBMk6O2ZvegEqb/qBKgXyAAAAAAAAAAAAAAAAAAAAAAAAA8aLAk"}}
{"ok":true,"result":{"@type":"ok","@extra":"1762010510.805682:0:0.1897749877717545"},"jsonrpc":"2.0","id":"1"}


curl -sS -X POST http://127.0.0.1:8083/jsonRPC   -H 'Content-Type: application/json'   -d '{
    "jsonrpc":"2.0",
    "id":1,
    "method":"getAddressInformation",
    "params":{"address":"Ef9wG0C7iZ3F_TTf9WxYZf8hCffFbDhMhvxJbOZYjyuBEeDN"}
  }'
{"ok":true,"result":{"@type":"raw.fullAccountState","balance":0,"extra_currencies":[],"code":"","data":"","last_transaction_id":{"@type":"internal.transactionId","lt":"0","hash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"block_id":{"@type":"ton.blockIdExt","workchain":-1,"shard":"-9223372036854775808","seqno":1222,"root_hash":"zQwPCY+igXv5ffPbyKw0uZAJrYRov7hZiNZDdoA9qCA=","file_hash":"cqTg6ycNgUQAD6++ItOkOKo0pj73aD+695D0UarjXjw="},"frozen_hash":"","sync_utime":1760953103,"@extra":"1760953115.6070707:0:0.669076554920487","state":"uninitialized"},"jsonrpc":"2.0","id":"1"}

*/

#[tokio::test(flavor = "current_thread")]
async fn run_get_method_uses_pinned_masterchain_identifier() {
    // DROP PUSHCTR c7 FIRST PUSHINT 13 INDEXVAR FIRST FIRST PUSHINT 3 INDEXVAR
    // Return the current masterchain block root hash from the actual VM context.
    let bytes = hex::decode("30ed476f10800d6f816f106f10736f81").unwrap();
    let code = BuilderData::with_raw(bytes.clone(), bytes.len() * 8).unwrap().into_cell().unwrap();
    let mut init = StateInit::default();
    init.set_code(code);
    let address = MsgAddressInt::with_standart(None, -1, [0x5a; 32].into()).unwrap();
    let account = Account::active(
        address,
        rtos_block::CurrencyCollection::with_coins(10_000_000_000u64),
        0,
        0,
        init,
        1000,
    )
    .unwrap();
    for version in [8, 9, 17] {
        let mut config = ConfigParams::default();
        config
            .set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 {
                global_version: GlobalVersion { version, capabilities: 0 },
            }))
            .unwrap();
        let master_state = gen_master_state(
            GenMasterStateParams {
                config,
                accounts: &[&account],
                after_key_block: true,
                ..Default::default()
            },
            #[cfg(feature = "telemetry")]
            Some(create_engine_telemetry()),
            Some(create_engine_allocated()),
        );
        let expected = rtos_vm::stack::integer::IntegerData::from_unsigned_bytes_be(
            master_state.block_id().root_hash().as_slice(),
        );
        let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![master_state]));
        let ctx = ctx_with_engine(engine);
        let params = RunGetMethodParams {
            address: account_address(&account),
            method: UIntOrStr::Int(0),
            stack: Vec::new(),
            seqno: None,
        };
        let response = run_get_method(params, ctx.clone()).await.unwrap();
        assert_eq!(response["exit_code"], 0, "{version}: {response}");
        assert_eq!(
            response["stack"],
            serde_json::json!([["num", expected.to_str_radix(10)]]),
            "{version}"
        );
        assert_eq!(response["gas_used"], 0);
        assert!(response["last_transaction_id"].is_null());
        let params = RunGetMethodStdParams {
            address: account_address(&account),
            method: UIntOrStr::Int(0),
            stack: Vec::new(),
            seqno: None,
        };
        let response = run_get_method_std(params, ctx).await.unwrap();
        assert_eq!(response["exit_code"], 0, "{version}: {response}");
        assert_eq!(
            response["stack"][0]["number"]["number"],
            expected.to_str_radix(10),
            "{version}"
        );
        assert!(response["block_id"].is_object(), "{response}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn token_getter_uses_pinned_masterchain_identifier() {
    // Return whether the current block root is zero as total_supply, followed
    // by valid mintable/admin/content/wallet-code fields.
    let bytes =
        hex::decode("30ed476f10800d6f816f106f10736f81c000a37f70c8cb01c9d070c8cb08c9c8c9").unwrap();
    let mut init = StateInit::default();
    init.set_code(
        BuilderData::with_raw(bytes.clone(), bytes.len() * 8).unwrap().into_cell().unwrap(),
    );
    let account = Account::active(
        MsgAddressInt::with_standart(None, -1, [0x5a; 32].into()).unwrap(),
        rtos_block::CurrencyCollection::with_coins(10_000_000_000u64),
        0,
        0,
        init,
        1000,
    )
    .unwrap();
    let mut config = ConfigParams::default();
    config
        .set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 {
            global_version: GlobalVersion { version: 17, capabilities: 0 },
        }))
        .unwrap();
    let state = gen_master_state(
        GenMasterStateParams {
            config,
            accounts: &[&account],
            after_key_block: true,
            ..Default::default()
        },
        #[cfg(feature = "telemetry")]
        Some(create_engine_telemetry()),
        Some(create_engine_allocated()),
    );
    assert_ne!(state.block_id().root_hash(), &UInt256::default());
    let engine: Arc<dyn EngineOperations> = Arc::new(MockEngine::new(vec![state]));
    let response = get_token_data(
        GetTokenDataParams { address: account_address(&account) },
        ctx_with_engine(engine),
    )
    .await
    .unwrap();
    assert_eq!(response["contract_type"], "jetton_master");
    assert_eq!(response["total_supply"], 0);
}

/// Send a GET on `stream` and return whether an HTTP response came back.
async fn http_answers(stream: &mut tokio::net::TcpStream) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let request = b"GET /no-such-path HTTP/1.1\r\nHost: test\r\n\r\n";
    if stream.write_all(request).await.is_err() {
        return false;
    }
    let mut reply = [0u8; 12];
    matches!(
        tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_exact(&mut reply))
            .await,
        Ok(Ok(_))
    ) && reply.starts_with(b"HTTP/1.1")
}

async fn connect_from(ip: &str, server: std::net::SocketAddr) -> tokio::net::TcpStream {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(format!("{ip}:0").parse().unwrap()).unwrap();
    socket.connect(server).await.unwrap()
}

/// One source holds at most its share of the server's connections; the next
/// is closed before a request is read. Another source is served, and a
/// closed connection returns its slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connections_are_bounded_per_source() {
    assert_eq!(RpcServer::MAX_CONNECTIONS_PER_SOURCE, RpcServer::MAX_CONNECTIONS / 8);
    let account = gen_test_account();
    let engine: Arc<dyn EngineOperations> =
        Arc::new(MockEngine::new(vec![make_master_state(&account)]));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = adnl::budget::SourceBudget::with_share(8, 2);
    let server = Box::new(
        RpcServer::start_with_budget(listener, engine, connections.clone()).await.unwrap(),
    );
    let mut first = connect_from("127.0.0.1", address).await;
    let mut second = connect_from("127.0.0.1", address).await;
    assert!(http_answers(&mut first).await);
    assert!(http_answers(&mut second).await);
    let mut third = connect_from("127.0.0.1", address).await;
    let third_served = http_answers(&mut third).await;
    let mut other = connect_from("127.0.0.2", address).await;
    let other_served = http_answers(&mut other).await;
    let usage = connections.usage();
    println!(
        "EVIDENCE rpc third_from_source_served={third_served} other_source_served={other_served} \
        usage={usage:?}"
    );
    drop(first);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut again = connect_from("127.0.0.1", address).await;
    let again_served = http_answers(&mut again).await;
    println!("EVIDENCE rpc after_release_served={again_served}");
    drop((second, third, other, again));
    server.shutdown().await;
    assert!(!third_served, "the connection past the share is closed");
    assert!(other_served, "another source is served");
    assert_eq!(usage, (3, 2));
    assert!(again_served, "a released slot is used again");
}

/// One request to a served RPC listener, as status, content type and body
/// text.
async fn route(
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &str,
) -> (u16, String, String) {
    let (status, headers, text) = send(method, path, content_type, body).await;
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    (status, content_type, text)
}

async fn send(
    method: &str,
    path: &str,
    content_type: Option<&str>,
    body: &str,
) -> (u16, reqwest::header::HeaderMap, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local addr");
    let server =
        Box::new(RpcServer::start_with_listener(listener, dummy_ctx().engine).await.unwrap());
    let method = reqwest::Method::from_bytes(method.as_bytes()).expect("method");
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{address}{path}"))
        .body(body.to_string());
    if let Some(content_type) = content_type {
        request = request.header("content-type", content_type);
    }
    let response = request.send().await.expect("send");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.expect("body");
    server.shutdown().await;
    (status, headers, text)
}

async fn post_json(path: &str, body: &str) -> (u16, serde_json::Value) {
    let (status, _, text) = route("POST", path, Some("application/json"), body).await;
    (status, serde_json::from_str(&text).unwrap_or(serde_json::Value::Null))
}

#[tokio::test(flavor = "current_thread")]
async fn envelope_route_answers_json_rpc_2_at_http_200() {
    let (status, body) = post_json(
        "/jsonRPC",
        r#"{"jsonrpc":"2.0","id":"q-1","method":"getMasterchainInfo","params":{}}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["jsonrpc"], serde_json::json!("2.0"));
    assert_eq!(body["id"], serde_json::json!("q-1"));
    assert_eq!(body["result"]["@type"], serde_json::json!("blocks.masterchainInfo"));
    assert!(body.get("ok").is_none() && body.get("@extra").is_none(), "{body}");

    let (_, _, text) = route(
        "POST",
        "/jsonRPC",
        Some("application/json"),
        r#"{"jsonrpc":"2.0","id":1,"method":"noSuchMethod","params":{}}"#,
    )
    .await;
    // Byte-identical to the reference's refusal of an unknown method.
    assert_eq!(
        text,
        concat!(
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"#,
            r#""message":"Method not found: noSuchMethod","#,
            r#""data":{"schema_version":1,"reason":"METHOD_NOT_FOUND","retryable":false}}}"#
        )
    );

    let (status, body) = post_json("/jsonRPC", "not json").await;
    assert_eq!(status, 200);
    assert_eq!(body["id"], serde_json::Value::Null);
    assert_eq!(body["error"]["code"], serde_json::json!(-32700));
    assert_eq!(body["error"]["message"], serde_json::json!("Parse error: invalid JSON"));

    let (_, body) = post_json("/jsonRPC", "").await;
    assert_eq!(body["error"]["message"], serde_json::json!("Empty request body"));
    let (_, body) = post_json("/jsonRPC", "5").await;
    assert_eq!(body["error"]["code"], serde_json::json!(-32600));

    let (_, body) = post_json(
        "/jsonRPC",
        r#"{"jsonrpc":"2.0","id":2,"method":"getAddressBalance","params":{}}"#,
    )
    .await;
    assert_eq!(body["error"]["code"], serde_json::json!(-32602));
    assert_eq!(body["error"]["message"], serde_json::json!("Missing 'address'"));
    assert_eq!(body["error"]["data"]["reason"], serde_json::json!("INVALID_ARGUMENT"));

    let (_, body) = post_json(
        "/jsonRPC",
        r#"{"jsonrpc":"2.0","id":3,"method":"getAddressBalance","params":{"address":"zz"}}"#,
    )
    .await;
    assert_eq!(body["error"]["code"], serde_json::json!(-32602));
    assert_eq!(body["error"]["message"], serde_json::json!("Invalid address"));
}

#[tokio::test(flavor = "current_thread")]
async fn notifications_and_batches_follow_the_reference() {
    let (status, _, text) = route(
        "POST",
        "/jsonRPC",
        Some("application/json"),
        r#"{"jsonrpc":"2.0","method":"noSuchMethod"}"#,
    )
    .await;
    assert_eq!((status, text.as_str()), (204, ""));

    let (status, body) = post_json(
        "/jsonRPC",
        r#"[{"jsonrpc":"2.0","id":1,"method":"detectHash","params":{"hash":"3333333333333333333333333333333333333333333333333333333333333333"}},
            {"jsonrpc":"2.0","method":"getMasterchainInfo"},
            7,
            {"jsonrpc":"1.0","id":4,"method":"m"}]"#,
    )
    .await;
    assert_eq!(status, 200);
    let answers = body.as_array().cloned().unwrap_or_default();
    assert_eq!(answers.len(), 3, "the notification is dropped: {body}");
    assert_eq!(answers[0]["id"], serde_json::json!(1));
    assert!(answers[0].get("result").is_some());
    assert_eq!(answers[1]["error"]["code"], serde_json::json!(-32600));
    assert_eq!(answers[1]["id"], serde_json::Value::Null);
    assert_eq!(answers[2]["error"]["code"], serde_json::json!(-32600));
    assert_eq!(answers[2]["id"], serde_json::json!(4));

    let (_, body) = post_json("/jsonRPC", "[]").await;
    assert_eq!(body["error"]["message"], serde_json::json!("Invalid Request: empty batch"));
    let oversized = format!("[{}]", vec!["1"; 101].join(","));
    let (_, body) = post_json("/jsonRPC", &oversized).await;
    assert_eq!(
        body["error"]["message"],
        serde_json::json!("Batch too large: max 100 requests, got 101")
    );
    let (status, _, text) = route(
        "POST",
        "/jsonRPC",
        Some("application/json"),
        r#"[{"jsonrpc":"2.0","method":"getMasterchainInfo"}]"#,
    )
    .await;
    assert_eq!((status, text.as_str()), (204, ""));
}

#[tokio::test(flavor = "current_thread")]
async fn rest_routes_use_the_same_envelope() {
    let (status, _, text) = route("GET", "/getMasterchainInfo", None, "").await;
    assert_eq!(status, 200);
    let body: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    assert_eq!(body["id"], serde_json::Value::Null);
    assert_eq!(body["result"]["@type"], serde_json::json!("blocks.masterchainInfo"));

    let (status, _, text) = route(
        "GET",
        "/detectHash?hash=3333333333333333333333333333333333333333333333333333333333333333",
        None,
        "",
    )
    .await;
    assert_eq!(status, 200, "{text}");
    // A method the table does not mark for GET is not served on GET.
    let (status, _, _) = route("GET", "/runGetMethod", None, "").await;
    assert_eq!(status, 404);

    let (status, body) = post_json(
        "/detectHash",
        r#"{"hash":"3333333333333333333333333333333333333333333333333333333333333333"}"#,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["result"]["@type"], serde_json::json!("ext.utils.detectedHash"));
    let (_, body) = post_json("/detectHash", "[]").await;
    assert_eq!(body["error"]["message"], serde_json::json!("Body must be a JSON object"));
    let (_, body) = post_json("/detectHash", "{").await;
    assert_eq!(body["error"]["message"], serde_json::json!("Parse error: invalid JSON body"));
    let (_, body) = post_json("/detectHash", "").await;
    assert_eq!(body["error"]["message"], serde_json::json!("Missing 'hash'"));
}

#[tokio::test(flavor = "current_thread")]
async fn diagnostics_endpoints_match_the_reference() {
    assert_eq!(
        route("GET", "/healthcheck", None, "").await,
        (200, "text/plain".to_string(), "OK".to_string())
    );
    assert_eq!(route("GET", "/healthcheck/", None, "").await.0, 200);

    let (status, content_type, text) = route("GET", "/api-info", None, "").await;
    assert_eq!((status, content_type.as_str()), (200, "application/json"));
    let info: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let methods = info["methods"].as_array().cloned().unwrap_or_default();
    assert_eq!(info["methods_count"], serde_json::json!(methods.len()));
    assert!(methods.contains(&serde_json::json!("getMasterchainInfo")));
    assert_eq!(info["endpoints"]["readyz"], serde_json::json!("/readyz"));
    let get_routes = info["endpoints"]["rest_get"].as_array().cloned().unwrap_or_default();
    assert!(get_routes.contains(&serde_json::json!("/getMasterchainInfo")));
    assert!(!get_routes.contains(&serde_json::json!("/runGetMethod")));

    // The generated test state is far older than the readiness threshold.
    let (status, content_type, text) = route("GET", "/readyz", None, "").await;
    assert_eq!((status, content_type.as_str()), (503, "application/json"));
    let readiness: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    assert_eq!(readiness["ready"], serde_json::json!(false));
    assert!(readiness["sync_lag_seconds"].as_u64().unwrap_or_default() >= 60);
    assert_eq!(readiness["last_block"]["@type"], serde_json::json!("tos.blockIdExt"));

    // Routes the reference does not serve are not served here either.
    for path in ["/", "/health", "/openapi.json"] {
        let (status, _, text) = route("GET", path, None, "").await;
        assert_eq!(status, 404, "{path}");
        let body: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        assert_eq!(body["error"]["data"]["reason"], serde_json::json!("METHOD_NOT_FOUND"));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn http_level_refusals_match_the_reference() {
    let (status, _, text) = route("POST", "/jsonRPC", Some("text/plain"), "{}").await;
    assert_eq!(status, 415);
    assert!(text.contains("write requests must use Content-Type: application/json"));
    let (status, _, _) = route("POST", "/jsonRPC", None, "{}").await;
    assert_eq!(status, 415);
    let (status, _, text) = route("PUT", "/jsonRPC", Some("application/json"), "{}").await;
    assert_eq!(status, 405);
    assert!(text.contains("Only POST, GET, and OPTIONS are supported"));

    let (status, headers, _) = send("OPTIONS", "/anything", None, "").await;
    assert_eq!(status, 204);
    assert_eq!(
        headers.get("access-control-allow-methods").and_then(|v| v.to_str().ok()),
        Some("POST, GET, OPTIONS")
    );
}
