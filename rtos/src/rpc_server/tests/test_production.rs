// SPDX-License-Identifier: GPL-3.0-only

use super::*;
#[cfg(feature = "telemetry")]
use crate::collator_test_bundle::create_engine_telemetry;
use crate::{
    collator_test_bundle::create_engine_allocated,
    engine_traits::Stoppable,
    rpc_server::{wallets::WalletLibrary, RpcServer},
    shard_state::ShardStateStuff,
    shard_states_keeper::PinnedShardStateGuard,
};
use rtos_block::{
    base64_decode, AccountId, BuilderData, ConfigParam34, ConfigParamEnum, HashmapType, IBitstring,
    KeyExtBlkRef, KeyMaxLt, McStateExtra, MerkleProof, ShardIdent, SigPubKey, ValidatorDescr,
};
use serde::Deserialize;
use std::{collections::HashMap, sync::Arc};

const CASES: [(&str, &str); 4] = [
    (
        include_str!("block-production/new-member-without-row.json"),
        include_str!("block-production/new-member-without-row.result.json"),
    ),
    (
        include_str!("block-production/former-member-still-counted.json"),
        include_str!("block-production/former-member-still-counted.result.json"),
    ),
    (
        include_str!("block-production/shard-count-jump-before.json"),
        include_str!("block-production/shard-count-jump-before.result.json"),
    ),
    (
        include_str!("block-production/shard-count-jump-after.json"),
        include_str!("block-production/shard-count-jump-after.result.json"),
    ),
];

#[derive(Deserialize)]
struct Vector {
    block: VectorId,
    request: Value,
    queries: Vec<Query>,
}

#[derive(Deserialize)]
struct VectorId {
    workchain: i32,
    shard: String,
    seqno: u32,
    root_hash: String,
    file_hash: String,
}

#[derive(Deserialize)]
struct Query {
    start_after: Option<String>,
    answer: ProofAnswer,
}

#[derive(Deserialize)]
struct ProofAnswer {
    config_proof: Option<String>,
    data_proof: Option<String>,
}

fn hash(value: &str) -> Result<UInt256> {
    let bytes: [u8; 32] =
        base64_decode(value)?.try_into().map_err(|_| rtos_block::error!("hash length"))?;
    Ok(UInt256::from(bytes))
}

fn proof_root(value: &str) -> Result<Cell> {
    let proof = MerkleProof::construct_from_bytes(&base64_decode(value)?)?;
    Ok(proof.proof.virtualize(1))
}

#[test]
fn reference_vectors_are_byte_identical() -> Result<()> {
    for (fixture, expected) in CASES {
        let fixture: Vector = serde_json::from_str(fixture)?;
        assert_eq!(fixture.block.workchain, -1);
        assert_eq!(fixture.block.shard, "-9223372036854775808");
        assert_eq!(parse_seqno(&fixture.request["params"])?, Some(fixture.block.seqno));
        let block = BlockIdExt::with_params(
            ShardIdent::masterchain(),
            fixture.block.seqno,
            hash(&fixture.block.root_hash)?,
            hash(&fixture.block.file_hash)?,
        );
        let cfg = proof_root(
            fixture.queries[0].answer.config_proof.as_deref().expect("configuration proof"),
        )?;
        let view = StateView::read(&cfg, &block)?;
        let members = read_members(&view.config)?;
        assert_eq!(members.len().checked_add(1), Some(fixture.queries.len()));
        let actual = render(&block, view.time, members, Instant::now() + DEADLINE, |id| {
            let key = hex::encode(id.as_slice());
            let answer = fixture
                .queries
                .iter()
                .find(|query| query.start_after.as_deref() == Some(&key))
                .expect("member point lookup");
            let root = proof_root(answer.answer.data_proof.as_deref().expect("statistics proof"))?;
            assert_eq!(root.repr_hash(), cfg.repr_hash());
            let state = StateView::read(&root, &block)?;
            let Stats::Ordinary(stats) = state.stats else { panic!("expected ordinary counters") };
            lookup(&stats, id)
        })?;
        assert_eq!(actual.as_bytes(), expected.as_bytes());
    }
    Ok(())
}

fn id(seq: u32, tag: u8) -> BlockIdExt {
    BlockIdExt::with_params(ShardIdent::masterchain(), seq, [tag; 32].into(), [tag; 32].into())
}

fn validators(count: u8) -> Result<ConfigParams> {
    let list = (1..=count)
        .rev()
        .map(|n| {
            Ok(ValidatorDescr::with_params(SigPubKey::from_bytes(&[n; 32])?, u64::from(n), None))
        })
        .collect::<Result<Vec<_>>>()?;
    let set = ValidatorSet::new(1, 2, 1, list)?;
    let mut config = ConfigParams::default();
    config.set_config(ConfigParamEnum::ConfigParam34(ConfigParam34::with_validator_set(set)))?;
    Ok(config)
}

fn extra(config: ConfigParams) -> McStateExtra {
    McStateExtra {
        config,
        block_create_stats: Some(BlockCreateStats::default()),
        ..Default::default()
    }
}

fn state(id: &BlockIdExt, custom: &McStateExtra) -> Result<Cell> {
    let mut state = ShardStateUnsplit::with_ident(id.shard().clone());
    state.set_seq_no(id.seq_no());
    state.set_gen_time(id.seq_no());
    state.write_custom(Some(custom))?;
    state.serialize()
}

fn kind<T>(result: Result<T>) -> (&'static str, i64, bool) {
    let err = result.err().expect("request must fail");
    let kind = err.downcast_ref::<ApiError>().expect("RPC failure").kind();
    (kind.reason, kind.code, kind.retryable)
}

fn cfg_with_raw_set(set: Cell) -> Result<ConfigParams> {
    let mut dict = HashmapE::with_bit_len(32);
    dict.setref(34u32.write_to_bitstring()?, set)?;
    Ok(ConfigParams::with_address_and_params(AccountId::ZERO_ID, dict.data().cloned()))
}

fn raw_set(declared: u16, descriptor: Option<Cell>) -> Result<Cell> {
    let mut root = BuilderData::new();
    root.append_u8(0x12)?
        .append_u32(1)?
        .append_u32(2)?
        .append_u16(declared)?
        .append_u16(1)?
        .append_u64(1)?;
    let mut dict = HashmapE::with_bit_len(16);
    if let Some(descriptor) = descriptor {
        dict.set_builder(0u16.write_to_bitstring()?, &BuilderData::from_cell(&descriptor)?)?;
    }
    dict.write_to(&mut root)?;
    root.into_cell()
}

#[test]
fn operator_schema_uses_the_protocol_ceiling() -> Result<()> {
    let schema: Value =
        serde_json::from_str(include_str!("../../../../docs/rpc-operator.schema.json"))?;
    assert_eq!(
        schema["$defs"]["BlockProduction"]["properties"]["validators"]["maxItems"],
        PQ_LAUNCH_MAX_TOTAL_VALIDATORS,
    );
    assert_eq!(
        schema["$defs"]["NodeInfoSet"]["properties"]["validators"]["maxItems"],
        PQ_LAUNCH_MAX_TOTAL_VALIDATORS,
    );
    Ok(())
}

#[test]
fn member_limit_empty_set_and_absent_config() -> Result<()> {
    let fixed = id(5, 5);
    let deadline = Instant::now() + DEADLINE;
    let view = StateView::read(&state(&fixed, &extra(validators(21)?))?, &fixed)?;
    let rendered: Value = serde_json::from_str(&view.render(&fixed, deadline)?)?;
    let rows = rendered["validators"].as_array().expect("rows");
    assert_eq!(rows.len(), 21);
    assert!(rows.windows(2).all(|p| p[0]["validator_id"].as_str() < p[1]["validator_id"].as_str()));
    assert!(rows.iter().all(|row| row["stats"].is_null()));

    assert_eq!(kind(read_members(&validators(22)?)), ("RESOURCE_LIMIT", -32603, false));
    assert_eq!(
        kind(read_members(&cfg_with_raw_set(raw_set(22, None)?)?)),
        ("RESOURCE_LIMIT", -32603, false),
    );
    assert_eq!(
        kind(read_members(&cfg_with_raw_set(raw_set(0, None)?)?).map_err(state_error)),
        ("STATE_INVALID", -32603, false),
    );
    assert_eq!(
        kind(read_members(&ConfigParams::default()).map_err(state_error)),
        ("CONFIG_PARAM_ABSENT", -32004, false),
    );
    Ok(())
}

#[test]
fn zero_statistics_key_is_never_emitted() -> Result<()> {
    let fixed = id(5, 5);
    let mut custom = extra(validators(1)?);
    custom
        .block_create_stats
        .as_mut()
        .expect("statistics")
        .counters
        .set(&UInt256::default(), &CreatorStats::default())?;
    let root = state(&fixed, &custom)?;
    let output: Value = serde_json::from_str(
        &StateView::read(&root, &fixed)?.render(&fixed, Instant::now() + DEADLINE)?,
    )?;
    assert_eq!(output["validators"].as_array().expect("rows").len(), 1);
    assert_ne!(output["validators"][0]["validator_id"], "0".repeat(64));
    assert!(output["validators"][0]["stats"].is_null());
    Ok(())
}

fn augmented_root(id: &BlockIdExt, valid: bool) -> Result<Cell> {
    let config = validators(1)?;
    let base = state(id, &extra(config.clone()))?;
    let mut aux = BuilderData::new();
    aux.append_u16(1)?;
    ValidatorInfo::default().write_to(&mut aux)?;
    OldMcBlocksInfo::default().write_to(&mut aux)?;
    aux.append_bit_bool(false)?.append_bit_bool(false)?.append_u8(0x34)?;
    if valid {
        aux.append_bit_bool(false)?.append_u32(0)?;
    }
    let mut custom = BuilderData::new();
    custom.append_u16(0xcc26)?;
    ShardHashes::default().write_to(&mut custom)?;
    config.write_to(&mut custom)?;
    custom.checked_append_reference(aux.into_cell()?)?;
    CurrencyCollection::default().write_to(&mut custom)?;
    let mut root = BuilderData::from_cell(&base)?;
    let custom_index = base.references_count().checked_sub(1).expect("masterchain extra");
    root.replace_reference_cell(custom_index, custom.into_cell()?);
    root.into_cell()
}

#[test]
fn augmented_encoding_is_checked_before_refusal() -> Result<()> {
    let fixed = id(5, 5);
    let root = augmented_root(&fixed, true)?;
    let view = StateView::read(&root, &fixed)?;
    assert_eq!(
        kind(view.render(&fixed, Instant::now() + DEADLINE)),
        ("CREATOR_STATS_FORMAT_UNSUPPORTED", -32006, false),
    );
    assert_eq!(
        kind(StateView::read(&augmented_root(&fixed, false)?, &fixed).map_err(state_error)),
        ("STATE_INVALID", -32603, false),
    );
    Ok(())
}

#[test]
fn zero_validator_id_is_invalid() -> Result<()> {
    let public_key = vec![4; rtos_block::MLDSA44_PUBLIC_KEY_BYTES];
    let algorithm_id = rtos_block::MLDSA44_ALGORITHM_ID;
    let key = rtos_block::PqConsensusKey {
        algorithm_id,
        key_id: rtos_block::derive_consensus_key_id(algorithm_id, &public_key),
        public_key,
    };
    let config = |validator_id| -> Result<ConfigParams> {
        let member = ValidatorDescr::with_pq_params(validator_id, key.clone(), 1, [5; 32].into());
        cfg_with_raw_set(raw_set(1, Some(member.serialize()?))?)
    };
    assert_eq!(read_members(&config([6; 32].into())?)?.len(), 1);
    assert_eq!(
        kind(read_members(&config(UInt256::default())?).map_err(state_error)),
        ("STATE_INVALID", -32603, false),
    );
    Ok(())
}

#[test]
fn missing_unsupported_and_malformed_stats_have_distinct_results() -> Result<()> {
    let fixed = id(5, 5);
    let deadline = Instant::now() + DEADLINE;
    let mut custom = extra(validators(1)?);
    custom.block_create_stats = None;
    let mut view = StateView::read(&state(&fixed, &custom)?, &fixed)?;
    assert_eq!(kind(view.render(&fixed, deadline)), ("CREATOR_STATS_NOT_RECORDED", -32004, false));
    view.stats = Stats::Augmented;
    assert_eq!(
        kind(view.render(&fixed, deadline)),
        ("CREATOR_STATS_FORMAT_UNSUPPORTED", -32006, false)
    );
    let mut dictionary = HashmapE::with_bit_len(256);
    let member = read_members(&view.config)?[0].0.clone();
    dictionary.set_builder(member.write_to_bitstring()?, &BuilderData::new())?;
    view.stats = Stats::Ordinary(BlockCreateStats {
        counters: rtos_block::BlockCounters::with_hashmap(dictionary.data().cloned()),
    });
    assert_eq!(kind(view.render(&fixed, deadline)), ("STATE_INVALID", -32603, false));
    Ok(())
}

#[derive(Default)]
struct Engine {
    head: Option<Arc<BlockIdExt>>,
    retained: HashMap<BlockIdExt, (BlockIdExt, Cell)>,
    shard_client: Option<Arc<BlockIdExt>>,
    served: crate::served_masterchain::ServedMasterchain,
}

#[async_trait::async_trait]
impl EngineOperations for Engine {
    fn served_masterchain_cache(&self) -> Option<&crate::served_masterchain::ServedMasterchain> {
        Some(&self.served)
    }

    fn load_shard_client_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        Ok(self.shard_client.clone())
    }

    async fn load_and_pin_state(&self, id: &BlockIdExt) -> Result<PinnedShardStateGuard> {
        // Only the header is read, and a new block keeps the shard client within its limit.
        let mut state = ShardStateUnsplit::with_ident(id.shard().clone());
        state.set_seq_no(id.seq_no());
        state.set_gen_time(rtos_block::UnixTime::now().try_into()?);
        let state = ShardStateStuff::from_state(
            id.clone(),
            state,
            #[cfg(feature = "telemetry")]
            &create_engine_telemetry(),
            &create_engine_allocated(),
        )?;
        Ok(PinnedShardStateGuard::from_owned_test_state(state))
    }

    fn load_last_applied_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        Ok(self.head.clone())
    }

    fn pin_operator_state(&self, id: &BlockIdExt) -> Result<PinnedStateRoot> {
        let (id, root) = self
            .retained
            .get(id)
            .ok_or_else(|| StorageError::KeyNotFound("state", id.to_string()))?;
        Ok(PinnedStateRoot::test_state(id.clone(), root.clone()))
    }
}

fn node() -> Result<(Engine, BlockIdExt)> {
    let head = id(12, 12);
    let target = id(9, 9);
    let old = id(8, 8);
    let mut latest = extra(validators(2)?);
    for historical in [&old, &target] {
        latest.prev_blocks.set(
            &historical.seq_no(),
            &KeyExtBlkRef {
                key: false,
                blk_ref: ExtBlkRef {
                    end_lt: u64::from(historical.seq_no()),
                    seq_no: historical.seq_no(),
                    root_hash: historical.root_hash().clone(),
                    file_hash: historical.file_hash().clone(),
                },
            },
            &KeyMaxLt { key: false, max_end_lt: u64::from(historical.seq_no()) },
        )?;
    }
    let retained = HashMap::from([
        (head.clone(), (head.clone(), state(&head, &latest)?)),
        (target.clone(), (target.clone(), state(&target, &extra(validators(1)?))?)),
    ]);
    Ok((Engine { head: Some(Arc::new(head)), retained, ..Default::default() }, target))
}

#[test]
fn fixed_history_and_typed_failures() -> Result<()> {
    let (mut engine, target) = node()?;
    let deadline = Instant::now() + DEADLINE;
    let head: Value = serde_json::from_str(&read_height(&engine, 12, deadline)?)?;
    let old: Value = serde_json::from_str(&read_height(&engine, 9, deadline)?)?;
    assert_eq!((head["block_utime"].as_u64(), old["block_utime"].as_u64()), (Some(12), Some(9)));
    assert_eq!(old["validators"].as_array().expect("rows").len(), 1);
    assert_eq!(kind(read_height(&engine, 8, deadline)), ("BLOCK_UNAVAILABLE", -32004, false));
    assert_eq!(kind(read_height(&engine, 13, deadline)), ("UPSTREAM_UNAVAILABLE", -32603, true));
    let other = id(9, 99);
    engine.retained.insert(target.clone(), (other.clone(), state(&other, &extra(validators(1)?))?));
    assert_eq!(kind(read_height(&engine, 9, deadline)), ("BLOCK_ID_MISMATCH", -32009, false));
    let mut partial = target;
    partial.file_hash = UInt256::default();
    assert_eq!(kind(check_block_id(&partial, 9)), ("EVIDENCE_INVALID", -32603, false));
    assert_eq!(
        kind(read_height(&Engine::default(), 9, deadline)),
        ("UPSTREAM_UNAVAILABLE", -32603, true)
    );
    Ok(())
}

#[tokio::test]
async fn default_height_is_the_served_block() -> Result<()> {
    let height = |engine: Engine| async move {
        let ctx = Ctx::new(Arc::new(engine), Arc::new(WalletLibrary::new()?));
        let result: Value = serde_json::from_str(&get(serde_json::json!({}), ctx).await?)?;
        Ok::<_, rtos_block::Error>(result["block"]["seqno"].as_u64())
    };
    let (engine, _) = node()?;
    assert_eq!(height(engine).await?, Some(12));
    // The shard client is three blocks behind the applied head.
    let (mut engine, target) = node()?;
    engine.shard_client = Some(Arc::new(target));
    assert_eq!(height(engine).await?, Some(9));

    let ctx = Ctx::new(Arc::new(Engine::default()), Arc::new(WalletLibrary::new()?));
    assert_eq!(kind(get(serde_json::json!({}), ctx).await), ("UPSTREAM_UNAVAILABLE", -32603, true));
    Ok(())
}

#[test]
fn storage_failures_keep_their_operator_reasons() {
    struct Fault(fn(&BlockIdExt) -> rtos_block::Error);

    #[async_trait::async_trait]
    impl EngineOperations for Fault {
        fn pin_operator_state(&self, id: &BlockIdExt) -> Result<PinnedStateRoot> {
            Err(self.0(id))
        }
    }

    let block = id(9, 9);
    let gc = Fault(|id| StorageError::StateIsAllowedToGc(id.clone()).into());
    let bad_index = Fault(|_| InvalidBoundedState("index identity").into());
    let io = Fault(|_| rtos_block::error!("storage failure"));
    let missing = Fault(|id| StorageError::KeyNotFound("state", id.to_string()).into());
    assert_eq!(kind(read_state(&gc, &block, false)), ("BLOCK_UNAVAILABLE", -32004, false));
    assert_eq!(kind(read_state(&bad_index, &block, false)), ("BLOCK_ID_MISMATCH", -32009, false));
    assert_eq!(kind(read_state(&io, &block, false)), ("INTERNAL_ERROR", -32603, false));
    assert_eq!(kind(read_state(&missing, &block, true)), ("UPSTREAM_UNAVAILABLE", -32603, true));
}

#[test]
fn temporary_set_is_ignored_and_late_results_are_refused() -> Result<()> {
    let fixed = id(5, 5);
    let mut config = validators(1)?;
    let temporary = ValidatorSet::new(
        1,
        2,
        1,
        vec![ValidatorDescr::with_params(SigPubKey::from_bytes(&[99; 32])?, 99, None)],
    )?;
    config.set_config(ConfigParamEnum::ConfigParam35(
        rtos_block::ConfigParam35::with_validator_set(temporary),
    ))?;
    let view = StateView::read(&state(&fixed, &extra(config))?, &fixed)?;
    let output: Value = serde_json::from_str(&view.render(&fixed, Instant::now() + DEADLINE)?)?;
    assert_eq!(output["validators"][0]["weight"], "1");
    assert_eq!(kind(view.render(&fixed, Instant::now())), ("UPSTREAM_UNAVAILABLE", -32603, true),);
    Ok(())
}

#[tokio::test]
async fn seqno_zero_is_refused_before_the_node_is_read() -> Result<()> {
    let ctx = Ctx::new(Arc::new(Engine::default()), Arc::new(WalletLibrary::new()?));
    assert_eq!(
        kind(get(serde_json::json!({"seqno": 0}), ctx).await),
        ("BLOCK_UNAVAILABLE", -32004, false),
    );
    let genesis = Engine { head: Some(Arc::new(id(0, 1))), ..Default::default() };
    assert_eq!(
        kind(read_height(&genesis, 1, Instant::now() + DEADLINE)),
        ("UPSTREAM_UNAVAILABLE", -32603, true),
    );
    Ok(())
}

#[tokio::test]
async fn route_envelopes_version_and_parameters() -> Result<()> {
    let (engine, _) = node()?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}", listener.local_addr()?);
    let server = Box::new(RpcServer::start_with_listener(listener, Arc::new(engine)).await?);
    let client = reqwest::Client::builder().no_proxy().build()?;
    let get = client.get(format!("{url}/getBlockProduction?seqno=9")).send().await?;
    let post = client
        .post(format!("{url}/getBlockProduction"))
        .header("content-type", "application/json")
        .body(r#"{"seqno":9}"#)
        .send()
        .await?;
    assert_eq!(get.status(), 200);
    let bytes = get.bytes().await?;
    assert_eq!(bytes, post.bytes().await?);
    let body: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(body["result"]["block"]["seqno"], 9);
    for (params, code, reason) in [
        ("0", -32004, "BLOCK_UNAVAILABLE"),
        (r#""9""#, -32602, "INVALID_ARGUMENT"),
        ("2147483648", -32602, "INVALID_ARGUMENT"),
        ("18446744073709551616", -32602, "INVALID_ARGUMENT"),
        ("1e0", -32602, "INVALID_ARGUMENT"),
        ("9.0", -32602, "INVALID_ARGUMENT"),
        ("-1", -32602, "INVALID_ARGUMENT"),
        ("true", -32602, "INVALID_ARGUMENT"),
        ("null", -32602, "INVALID_ARGUMENT"),
        ("[]", -32602, "INVALID_ARGUMENT"),
        ("{}", -32602, "INVALID_ARGUMENT"),
    ] {
        let answer = client.post(format!("{url}/jsonRPC"))
            .header("content-type", "application/json")
            .body(format!(r#"{{"jsonrpc":"2.0","id":3,"method":"getBlockProduction","params":{{"seqno":{params}}}}}"#))
            .send().await?;
        assert_eq!(answer.status(), 200);
        let body: Value = serde_json::from_slice(&answer.bytes().await?)?;
        assert_eq!(body["id"], 3);
        assert_eq!(body["error"]["code"], code);
        assert_eq!(body["error"]["data"]["reason"], reason, "parameter {params}");
    }
    let version = client.get(format!("{url}/getVersion?unused=yes")).send().await?;
    let version = version.text().await?;
    assert!(version.contains(r#""result":{"client":"rtos","commit":"#));
    assert!(version.ends_with(r#","rpc_api":2,"role":"node"}}"#));
    let live = client.get(format!("{url}/livez")).send().await?;
    assert_eq!(live.status(), 200);
    assert_eq!(live.text().await?, "OK");
    server.shutdown().await;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn readiness_reuses_its_cached_failure_until_expiry() -> Result<()> {
    let ctx = Ctx::new(Arc::new(Engine::default()), Arc::new(WalletLibrary::new()?));
    let answer = super::super::readyz(&ctx).await;
    assert_eq!(answer.status, warp::http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(serde_json::from_str::<Value>(&answer.body)?["ready"], false);

    let expires = ctx.readiness.lock().await.as_ref().expect("cached probe").0;
    tokio::time::advance(Duration::from_millis(999)).await;
    assert_eq!(super::super::readyz(&ctx).await.body, answer.body);
    assert_eq!(ctx.readiness.lock().await.as_ref().expect("cached probe").0, expires);
    tokio::time::advance(Duration::from_millis(1)).await;
    super::super::readyz(&ctx).await;
    assert!(ctx.readiness.lock().await.as_ref().expect("refreshed probe").0 > expires);
    Ok(())
}

#[tokio::test]
async fn timed_out_worker_retains_the_capacity_slot() -> Result<()> {
    static SLOT: Semaphore = Semaphore::const_new(1);
    let (entered, begins) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel();
    let running = tokio::spawn(run_read(
        reader_slot(&SLOT)?,
        Instant::now() + Duration::from_millis(500),
        move |_| {
            entered.send(()).expect("caller");
            held.recv().expect("release worker");
            Ok(())
        },
    ));
    begins.await?;
    assert_eq!(kind(running.await?), ("UPSTREAM_UNAVAILABLE", -32603, true));
    assert_eq!(kind(reader_slot(&SLOT)), ("RATE_LIMITED", -32005, true),);
    release.send(())?;
    drop(tokio::time::timeout(Duration::from_secs(1), SLOT.acquire()).await??);
    Ok(())
}
