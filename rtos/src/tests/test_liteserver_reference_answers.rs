// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Byte-for-byte replay of native lite-server answers.
//!
//! `static/lite-reference-298be03e` holds a pinned masterchain block and the
//! workchain block it names, both with their states, taken from a mixed local
//! network of three native validators at 298be03e and one RTOS validator.
//! For each query the directory also holds the exact query bytes and the
//! native node's answer bytes. The RTOS lite server, serving the same blocks
//! and states, must answer with the same bytes.
use super::*;
use rtos_api::WireProfile;
use std::{path::PathBuf, str::FromStr};

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/static/lite-reference-298be03e")
}

fn read_fixture(name: &str) -> Vec<u8> {
    let path = fixture_dir().join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn fixture_block_id(blocks: &serde_json::Value, label: &str) -> BlockIdExt {
    let id = &blocks[label];
    let hash = |field: &str| {
        let text = id[field].as_str().unwrap_or_else(|| panic!("{label}.{field}"));
        UInt256::from_str(text).unwrap_or_else(|e| panic!("{label}.{field}: {e}"))
    };
    BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(
            id["workchain"].as_i64().unwrap_or_else(|| panic!("{label}.workchain")) as i32,
            id["shard"].as_u64().unwrap_or_else(|| panic!("{label}.shard")),
        )
        .unwrap_or_else(|e| panic!("{label}.shard: {e}")),
        id["seqno"].as_u64().unwrap_or_else(|| panic!("{label}.seqno")) as u32,
        hash("root_hash"),
        hash("file_hash"),
    )
}

/// An engine serving the fixture's two blocks and their states, with the
/// pinned masterchain block as the last applied one.
async fn reference_engine() -> Arc<LiteServerTestEngine> {
    let blocks: serde_json::Value = serde_json::from_slice(&read_fixture("blocks.json"))
        .unwrap_or_else(|e| panic!("blocks.json: {e}"));
    let mut engine = LiteServerTestEngine::new().await;
    for label in ["mc", "wc"] {
        let id = fixture_block_id(&blocks, label);
        engine
            .add_mock_block_with_handle(id.clone(), read_fixture(&format!("{label}-block.boc")))
            .await
            .unwrap_or_else(|e| panic!("{label} block: {e}"));
        let state = ShardStateStuff::deserialize_state(
            id.clone(),
            &read_fixture(&format!("{label}-state.boc")),
            #[cfg(feature = "telemetry")]
            &create_engine_telemetry(),
            &create_engine_allocated(),
        )
        .unwrap_or_else(|e| panic!("{label} state: {e}"));
        engine.add_ready_state(id.clone(), state);
        if label == "mc" {
            engine.set_last_mc_block_id(id);
        }
    }
    Arc::new(engine)
}

async fn answer_bytes(subscriber: &LiteServerQuerySubscriber, query: Vec<u8>) -> Result<Vec<u8>> {
    let peers = AdnlPeers::with_keys(KeyId::from_data([0; 32]), KeyId::from_data([1; 32]));
    let answer =
        match subscriber.try_consume_query(Query { data: query }.into_tl_object(), &peers).await? {
            QueryResult::Consumed(QueryAnswer::Ready(answer)) => answer,
            QueryResult::Consumed(QueryAnswer::Pending(handle)) => handle.await??.answer,
            _ => fail!("query was not consumed"),
        };
    match answer {
        Some(Answer::Raw(raw)) => Ok(raw.object),
        _ => fail!("a reference-profile answer must be raw bytes"),
    }
}

/// A runSmcMethod answer with the random seed of its initial c7 set to zero.
/// The reference draws that seed from a secure random source for every run
/// (`LiteQuery::finish_runSmcMethod`), so no two answers carry the same one;
/// every other byte of the answer is deterministic.
fn without_random_seed(answer: &[u8]) -> Result<Vec<u8>> {
    let mut result = match WireProfile::T0
        .deserialize(answer)?
        .downcast::<rtos_api::ton::lite_server::RunMethodResult>()
    {
        Ok(result) => result.only(),
        Err(_) => fail!("not a runSmcMethod result"),
    };
    if let Some(c7) = result.init_c7.as_mut() {
        let mut cs = SliceData::load_cell(read_single_root_boc(&c7[..])?)?;
        let mut outer = read_vm_stack_value(&mut cs)?.as_tuple_mut()?;
        let mut fields = outer
            .first_mut()
            .ok_or_else(|| error!("initial c7 has no SmartContractInfo"))?
            .as_tuple_mut()?;
        let seed = fields.get_mut(6).ok_or_else(|| error!("initial c7 has no random seed"))?;
        *seed = StackItem::int(0);
        outer[0] = StackItem::tuple(fields);
        *c7 = serialize_vm_stack_value_boc(&StackItem::tuple(outer))?.into();
    }
    WireProfile::T0.serialize(&result.into_boxed())
}

/// The replayed queries whose answers carry the reference's per-run random
/// seed: they are compared with that seed set to zero on both sides.
const RANDOM_SEED_CASES: &[&str] = &["runSmcMethod_mode31"];

/// Every replayed query: the RTOS answer must equal the native answer.
const REFERENCE_CASES: &[&str] = &[
    "getAccountState_mc_config",
    "getAccountState_mc_elector",
    "getAccountStatePrunned_mc_config",
    "getAccountStatePrunned_mc_elector",
    "getAccountState_wc_absent",
    "getAccountState_wc_active",
    "getAllShardsInfo_mc",
    "getAllShardsInfo_wc",
    "getBlockHeader_mc_mode0",
    "getBlockHeader_mc_mode1",
    "getBlockHeader_mc_mode127",
    "getBlockHeader_wc_mode0",
    "getBlockHeader_wc_mode1",
    "getBlockHeader_wc_mode127",
    "getBlock_mc",
    "getBlock_wc",
    "getBlockOutMsgQueueSize_mc_mode0",
    "getBlockOutMsgQueueSize_mc_proof",
    "getBlockOutMsgQueueSize_wc_mode0",
    "getBlockOutMsgQueueSize_wc_proof",
    "getConfigAll_mode0",
    "getConfigParams_0-1-34",
    "getDispatchQueueInfo_mc_mode0",
    "getDispatchQueueInfo_mc_mode1",
    "getDispatchQueueInfo_wc_mode0",
    "getDispatchQueueInfo_wc_mode1",
    "getDispatchQueueMessages_mc",
    "getDispatchQueueMessages_wc",
    "getLibraries_absent",
    "getLibrariesWithProof_absent",
    "getOneTransaction_mc",
    "getOneTransaction_mc_absent-lt",
    "getShardInfo_exact0",
    "getShardInfo_exact1",
    "getState_mc",
    "getState_wc",
    "getValidatorStats",
    "listBlockTransactionsExt_mc_mode103",
    "listBlockTransactionsExt_mc_mode39",
    "listBlockTransactionsExt_mc_mode7",
    "listBlockTransactionsExt_mc_mode71",
    "listBlockTransactionsExt_wc_mode103",
    "listBlockTransactionsExt_wc_mode39",
    "listBlockTransactionsExt_wc_mode7",
    "listBlockTransactionsExt_wc_mode71",
    "listBlockTransactions_mc_mode103",
    "listBlockTransactions_mc_mode39",
    "listBlockTransactions_mc_mode7",
    "listBlockTransactions_mc_mode71",
    "listBlockTransactions_wc_mode103",
    "listBlockTransactions_wc_mode39",
    "listBlockTransactions_wc_mode7",
    "listBlockTransactions_wc_mode71",
    "runSmcMethod_mode0",
    "runSmcMethod_mode31",
    "runSmcMethod_mode4",
    "runSmcMethod_unknown-method",
    "error_invalid-shard",
    "error_unknown-block",
];

#[tokio::test]
async fn lite_answers_equal_the_native_answers_byte_for_byte() -> Result<()> {
    let engine = reference_engine().await;
    let subscriber = LiteServerQuerySubscriber::new_with_profile(
        WireProfile::T0,
        tokio::runtime::Handle::current(),
        engine,
        16,
        16,
        1,
    )?;
    let filter = std::env::var("RTOS_LITE_REFERENCE_DUMP").ok();
    let mut differing = Vec::new();
    for name in REFERENCE_CASES {
        let mut expected = read_fixture(&format!("{name}.answer"));
        let mut got = answer_bytes(&subscriber, read_fixture(&format!("{name}.query"))).await?;
        if RANDOM_SEED_CASES.contains(name) {
            expected = without_random_seed(&expected)?;
            got = without_random_seed(&got)?;
        }
        if got != expected {
            if let Some(dir) = filter.as_deref() {
                fs::write(format!("{dir}/{name}.rust.bin"), &got)?;
                fs::write(format!("{dir}/{name}.cpp.bin"), &expected)?;
            }
            differing.push(format!(
                "{name}: native {} bytes, RTOS {} bytes",
                expected.len(),
                got.len()
            ));
        }
    }
    assert!(differing.is_empty(), "answers differ from the native ones:\n{}", differing.join("\n"));
    Ok(())
}
