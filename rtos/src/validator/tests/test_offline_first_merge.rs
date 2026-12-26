// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The node's own collator producing a first after-merge workchain block.
use super::{Provider, Request};
use crate::{
    collator_test_bundle::create_engine_allocated,
    config::CollatorConfig,
    engine_traits::{EngineAlloc, EngineOperations},
    shard_state::ShardStateStuff,
    types::top_block_descr::TopBlockDescrStuff,
    validator::{
        collator::{CollateResult, Collator},
        state_resolver_cache::StateResolverCache,
        validator_utils::PrevBlockHistory,
        CollatorSettings,
    },
};
#[cfg(feature = "telemetry")]
use crate::{collator_test_bundle::create_engine_telemetry, engine_traits::EngineTelemetry};
use rtos_block::{
    base64_decode, base64_encode, Block, BlockIdExt, Coins, Deserializable, HashmapAugType,
    Message, OutMsgQueue, Serializable, ShardIdent, UInt256, ValidatorSet,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

struct Collating {
    inner: Arc<Provider>,
    now_ms: u64,
    externals: Vec<(Arc<Message>, UInt256)>,
    config: CollatorConfig,
    shard_blocks: Vec<Arc<TopBlockDescrStuff>>,
}

#[async_trait::async_trait]
impl EngineOperations for Collating {
    async fn wait_state(
        self: Arc<Self>,
        id: &BlockIdExt,
        _: Option<u64>,
        _: bool,
    ) -> rtos_block::Result<Arc<ShardStateStuff>> {
        if self.config.cutoff_timeout_ms == 0 {
            // Lets the message intake cutoff pass before the queues are read.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        self.inner.state(id)
    }
    async fn load_state(&self, id: &BlockIdExt) -> rtos_block::Result<Arc<ShardStateStuff>> {
        self.inner.state(id)
    }
    async fn load_last_applied_mc_state(&self) -> rtos_block::Result<Arc<ShardStateStuff>> {
        self.inner.state(&self.inner.top)
    }
    fn load_last_applied_mc_block_id(&self) -> rtos_block::Result<Option<Arc<BlockIdExt>>> {
        Ok(Some(Arc::new(self.inner.top.clone())))
    }
    fn engine_allocated(&self) -> &Arc<EngineAlloc> {
        &self.inner.allocated
    }
    #[cfg(feature = "telemetry")]
    fn engine_telemetry(&self) -> &Arc<EngineTelemetry> {
        &self.inner.telemetry
    }
    fn now_ms(&self) -> u64 {
        self.now_ms
    }
    fn now(&self) -> u32 {
        (self.now_ms / 1000) as u32
    }
    fn collator_config(&self) -> &CollatorConfig {
        &self.config
    }
    fn collator_config_mc(&self) -> &CollatorConfig {
        &self.config
    }
    async fn get_shard_blocks(
        &self,
        _: &Arc<ShardStateStuff>,
        _: Option<&mut u32>,
    ) -> rtos_block::Result<Vec<Arc<TopBlockDescrStuff>>> {
        Ok(self.shard_blocks.clone())
    }
    fn get_external_messages_iterator(
        &self,
        _: ShardIdent,
        _: u64,
    ) -> Box<dyn Iterator<Item = (Arc<Message>, UInt256)> + Send + Sync> {
        Box::new(self.externals.clone().into_iter())
    }
    fn complete_external_messages(&self, _: &[UInt256], _: &[UInt256]) -> rtos_block::Result<()> {
        Ok(())
    }
    fn get_split_queues(&self, id: &BlockIdExt) -> crate::engine::SplitQueues {
        self.inner.get_split_queues(id)
    }
    fn set_split_queues(
        &self,
        id: &BlockIdExt,
        left: OutMsgQueue,
        right: OutMsgQueue,
        visited: ahash::AHashSet<UInt256>,
    ) {
        self.inner.set_split_queues(id, left, right, visited)
    }
}

pub(super) const SEED: UInt256 = UInt256::with_array([7; 32]);

fn external_message(base64: &str) -> (Arc<Message>, UInt256) {
    let bytes = base64_decode(base64).unwrap();
    let message = Message::construct_from_bytes(&bytes).unwrap();
    let hash = message.serialize().unwrap().repr_hash().clone();
    (Arc::new(message), hash)
}

/// Collates the block after `request.prev` exactly as the node's shard producer does:
/// full state update, native logical-time layout and the consensus taken from ConfigParam 30.
async fn collate(
    request: &Request,
    now_ms: u64,
    rand_seed: UInt256,
    externals: Vec<(Arc<Message>, UInt256)>,
) -> rtos_block::Result<CollateResult> {
    collate_with(request, now_ms, rand_seed, externals, CollatorConfig::default()).await
}

/// `collate` under another collator configuration.
pub(super) async fn collate_with(
    request: &Request,
    now_ms: u64,
    rand_seed: UInt256,
    externals: Vec<(Arc<Message>, UInt256)>,
    config: CollatorConfig,
) -> rtos_block::Result<CollateResult> {
    collate_on(request, now_ms, rand_seed, externals, config, vec![]).await
}

/// `collate_with` for a masterchain block that is offered these shard blocks.
pub(super) async fn collate_on(
    request: &Request,
    now_ms: u64,
    rand_seed: UInt256,
    externals: Vec<(Arc<Message>, UInt256)>,
    config: CollatorConfig,
    shard_blocks: Vec<Arc<TopBlockDescrStuff>>,
) -> rtos_block::Result<CollateResult> {
    let mut roots = HashMap::new();
    for (id, root) in &request.states {
        roots.insert(id.clone(), root.clone());
    }
    let provider = Arc::new(Provider {
        roots,
        top: request.top_masterchain.clone(),
        allocated: create_engine_allocated(),
        #[cfg(feature = "telemetry")]
        telemetry: create_engine_telemetry(),
        requests: Mutex::default(),
        split_queues: Mutex::default(),
    });
    let engine: Arc<dyn EngineOperations> =
        Arc::new(Collating { inner: provider, now_ms, externals, config, shard_blocks });
    let shard = request.candidate.block_id.shard().clone();
    let mc_state = engine.load_state(&request.top_masterchain).await?;
    let config = mc_state.config_params()?;
    let extra = mc_state.shard_state_extra()?;
    let cc = if shard.is_masterchain() {
        extra.validator_info.catchain_seqno
    } else {
        extra.shards.calc_shard_cc_seqno(&shard)?
    };
    let validators = config.compute_validator_set_cc(&shard, cc, &mut 0)?;
    let history = PrevBlockHistory::with_prevs(&shard, request.prev.clone());
    let min_mc_seqno = engine.load_state(&request.prev[0]).await?.state()?.min_ref_mc_seqno();
    let collator = Collator::new(
        shard,
        min_mc_seqno,
        &history,
        Arc::new(tokio::sync::Mutex::new(StateResolverCache::new())),
        ValidatorSet::with_cc_seqno(0, 0, 0, cc, validators)?,
        request.candidate.created_by.clone(),
        engine,
        Some(rand_seed),
        CollatorSettings {
            requires_real_state_update: true,
            lt_compatible: true,
            is_simplex: config.get_shard_simplex_config()?.is_some(),
            ..Default::default()
        },
    )?;
    collator.collate(&request.top_masterchain).await
}

/// The candidate with one input changed: the fee of the last transaction of the first account, the block's collected fees, or its
/// creation reward together with the collected fees so that the value flow still balances.
fn mutate(data: &[u8], mutation: &str) -> rtos_block::Result<(BlockIdExt, Vec<u8>)> {
    let mut block = Block::construct_from_bytes(data)?;
    let one = Coins::from(1u64);
    match mutation {
        "transaction_fees_plus_one" => {
            let mut extra = block.read_extra()?;
            let mut accounts = extra.read_account_blocks()?;
            let (key, mut account) = accounts
                .get_min(false)?
                .ok_or_else(|| anyhow::anyhow!("candidate without transactions"))?;
            // The account's last transaction: no later transaction links to its hash.
            let lt = account
                .transactions()
                .get_minmax(false, false)?
                .map(|(lt, _, _)| lt)
                .ok_or_else(|| anyhow::anyhow!("account block without transactions"))?;
            let mut tx = account
                .transaction(lt)?
                .ok_or_else(|| anyhow::anyhow!("transaction {lt} missing"))?;
            let mut fees = tx.total_fees().clone();
            anyhow::ensure!(fees.coins.add_checked(&one), "fee overflow");
            tx.set_total_fees(fees);
            account.add_transaction(&tx)?;
            anyhow::ensure!(account.account_id() == &key, "account key changed");
            accounts.insert(&account)?;
            extra.write_account_blocks(&accounts)?;
            block.write_extra(&extra)?;
        }
        "fees_collected_plus_one" => {
            let mut flow = block.read_value_flow()?;
            anyhow::ensure!(flow.fees_collected.coins.add_checked(&one), "overflow");
            block.write_value_flow(&flow)?;
        }
        "created_over_limit" => {
            let mut flow = block.read_value_flow()?;
            anyhow::ensure!(flow.created.coins.add_checked(&one), "overflow");
            anyhow::ensure!(flow.fees_collected.coins.add_checked(&one), "overflow");
            block.write_value_flow(&flow)?;
        }
        other => anyhow::bail!("unknown mutation {other}"),
    }
    let bytes = block.write_to_bytes()?;
    let root = block.serialize()?;
    let info = block.read_info()?;
    let id = BlockIdExt::with_params(
        info.shard().clone(),
        info.seq_no(),
        root.repr_hash().clone(),
        UInt256::calc_file_hash(&bytes),
    );
    Ok((id, bytes))
}

const MUTATIONS: [&str; 3] =
    ["transaction_fees_plus_one", "fees_collected_plus_one", "created_over_limit"];

pub(super) fn id_json(id: &BlockIdExt) -> serde_json::Value {
    serde_json::json!({
        "workchain": id.shard().workchain_id(),
        "shard": format!("{:016x}", id.shard().shard_prefix_with_tag()),
        "seqno": id.seq_no(),
        "root_hash": hex::encode_upper(id.root_hash().as_slice()),
        "file_hash": hex::encode_upper(id.file_hash().as_slice()),
    })
}

fn id_text(id: &BlockIdExt) -> String {
    format!(
        "({},{:016x},{}):{}:{}",
        id.shard().workchain_id(),
        id.shard().shard_prefix_with_tag(),
        id.seq_no(),
        hex::encode_upper(id.root_hash().as_slice()),
        hex::encode_upper(id.file_hash().as_slice()),
    )
}

/// Writes the validate contexts of the collated candidate and its mutants. Inputs are a context
/// whose states are complete, the collation clock and one external message BOC (base64).
#[tokio::test]
#[ignore]
async fn generate_first_merge_contexts() {
    let var = |k: &str| std::env::var(k).unwrap();
    let text = std::fs::read_to_string(var("FIRST_MERGE_CONTEXT")).unwrap();
    let row: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let request = super::tests::request(&row["context"], &serde_json::Map::new());
    let now_ms: u64 = var("FIRST_MERGE_NOW_MS").parse().unwrap();
    let external = std::fs::read_to_string(var("FIRST_MERGE_EXTERNAL")).unwrap();
    let mut candidates = Vec::new();
    for _ in 0..2 {
        let result =
            collate(&request, now_ms, SEED, vec![external_message(external.trim())]).await.unwrap();
        match result {
            CollateResult::Ok { candidate, .. } => candidates.push(candidate),
            CollateResult::Err { err, .. } => panic!("collation refused: {err:?}"),
        }
    }
    assert_eq!(candidates[0].data, candidates[1].data, "collation must be reproducible");
    assert_eq!(candidates[0].collated_data, candidates[1].collated_data);
    let candidate = &candidates[0];
    let mut out = String::new();
    let mut emit = |id: &BlockIdExt, data: &[u8], suffix: &str, note: &str| {
        let mut context = row["context"].clone();
        context["block_id"] = id_json(id);
        context["block"] = base64_encode(data).into();
        context["collated_data"] = base64_encode(&candidate.collated_data).into();
        let line = serde_json::json!({
            "fixture_id": format!("rtos-collated-wc{}{suffix}", id.seq_no()),
            "note": format!("{note}: {}", id_text(id)),
            "context": context,
        });
        out.push_str(&line.to_string());
        out.push('\n');
    };
    emit(
        &candidate.block_id,
        &candidate.data,
        "",
        "first after-merge workchain block collated by the RTOS collator",
    );
    for mutation in MUTATIONS {
        let (id, data) = mutate(&candidate.data, mutation).unwrap();
        emit(&id, &data, &format!(":{mutation}"), &format!("collated candidate, {mutation}"));
    }
    std::fs::write(var("FIRST_MERGE_OUT"), out).unwrap();
}

const FAMILY: &str = "native-first-merge-rtos-collated";
const COLLATED: &str = "rtos-collated-wc218";
const FIRST_SLOT: &str = "native-first-slot-wc218";

pub(super) fn provenance() -> serde_json::Value {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data/conformance/validate/fixtures")
        .join(format!("{FAMILY}.provenance.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

struct Shape {
    external: usize,
    from_masterchain: usize,
    transactions: usize,
}

fn shape(block: &Block) -> Shape {
    let extra = block.read_extra().unwrap();
    let mut shape = Shape { external: 0, from_masterchain: 0, transactions: 0 };
    extra
        .read_in_msg_descr()
        .unwrap()
        .iterate_objects(|msg| {
            let message = msg.read_message()?;
            if matches!(msg, rtos_block::InMsg::External(_)) && message.is_inbound_external() {
                shape.external += 1;
            }
            if matches!(msg, rtos_block::InMsg::Final(_)) && message.src_workchain_id() == Some(-1)
            {
                shape.from_masterchain += 1;
            }
            Ok(true)
        })
        .unwrap();
    extra
        .read_account_blocks()
        .unwrap()
        .iterate_objects(|account| {
            account.transaction_iterate(|_| {
                shape.transactions += 1;
                Ok(true)
            })?;
            Ok(true)
        })
        .unwrap();
    shape
}

/// The node's collator, given the inputs of the archived native first after-merge block and a
/// positive collation budget, delivers the masterchain message the native slot-0 block left queued
/// together with an external message. The reference validator accepts that candidate and rejects
/// its fee, value-flow and creation-reward mutants; this validator must agree on every row.
#[tokio::test]
async fn first_merge_candidate_from_the_node_collator_is_judged_like_the_reference() {
    let rows = super::tests::family_contexts(FAMILY);
    assert_eq!(rows.len(), 2 + MUTATIONS.len());
    let collation = &provenance()["collation"];
    let (_, _, collated) = rows.iter().find(|(id, _, _)| id == COLLATED).unwrap();
    let (_, first_effects, first_slot) = rows.iter().find(|(id, _, _)| id == FIRST_SLOT).unwrap();
    assert_eq!(first_effects["outcome"], "accepted");

    // The fixture candidate is exactly what the collator produces from the recorded inputs.
    let external = external_message(collation["external_message"].as_str().unwrap());
    let now_ms = collation["now_ms"].as_u64().unwrap();
    let candidate = match collate(collated, now_ms, SEED, vec![external]).await.unwrap() {
        CollateResult::Ok { candidate, .. } => candidate,
        CollateResult::Err { err, .. } => panic!("collation refused: {err:?}"),
    };
    assert_eq!(candidate.block_id, collated.candidate.block_id);
    assert_eq!(candidate.data, collated.candidate.data);
    assert_eq!(candidate.collated_data, collated.candidate.collated_data);

    // Both are first after-merge blocks over the same two parents and masterchain block.
    let block = Block::construct_from_bytes(&collated.candidate.data).unwrap();
    let native = Block::construct_from_bytes(&first_slot.candidate.data).unwrap();
    for b in [&block, &native] {
        let info = b.read_info().unwrap();
        assert!(info.after_merge());
        assert_eq!(info.read_prev_ids().unwrap(), first_slot.prev);
        assert_eq!(info.read_master_id().unwrap().seq_no, first_slot.top_masterchain.seq_no());
    }
    assert_eq!(collated.prev, first_slot.prev);
    assert_eq!(collated.top_masterchain, first_slot.top_masterchain);

    // The native slot-0 block collected the creation reward only; the collated block also carries
    // the queued masterchain message, an external message and their ordinary fees.
    let native_shape = shape(&native);
    assert_eq!(
        (native_shape.external, native_shape.from_masterchain, native_shape.transactions),
        (0, 0, 0)
    );
    let native_flow = native.read_value_flow().unwrap();
    assert_eq!(native_flow.fees_collected, native_flow.created);
    let ours = shape(&block);
    assert_eq!((ours.external, ours.from_masterchain), (1, 1));
    assert!(ours.transactions >= 2, "{} transactions", ours.transactions);
    let flow = block.read_value_flow().unwrap();
    assert_eq!(flow.created, native_flow.created);
    assert!(flow.fees_collected.coins > flow.created.coins);
    assert!(!flow.imported.coins.is_zero());

    // This validator reaches the reference outcome on every row, with the pinned reasons.
    let mut rejected = Vec::new();
    for (id, effects, request) in rows {
        let outcome = super::run(request).await.unwrap();
        match (effects["outcome"].as_str().unwrap(), outcome) {
            ("accepted", super::Outcome::Accepted(v)) => {
                assert_eq!(Some(v.ok_from_utime_ms), effects["ok_from_utime_ms"].as_u64(), "{id}")
            }
            ("rejected", super::Outcome::Failed(e)) => {
                let (mutation, text) = match id.rsplit_once(':') {
                    Some((_, "transaction_fees_plus_one")) => {
                        ("transaction_fees_plus_one", "last transaction mismatch")
                    }
                    Some((_, "fees_collected_plus_one")) => {
                        ("fees_collected_plus_one", "in-balance is not equal to out-balance")
                    }
                    Some((_, "created_over_limit")) => {
                        ("created_over_limit", "declares block creation fee")
                    }
                    _ => panic!("{id}: unexpected rejected row"),
                };
                assert!(format!("{e:#}").contains(text), "{id}: {e:#}");
                rejected.push(mutation);
            }
            (want, got) => panic!(
                "{id}: reference {want}, validator {}",
                match got {
                    super::Outcome::Accepted(_) => "accepted".to_string(),
                    super::Outcome::Failed(e) => format!("rejected: {e:#}"),
                }
            ),
        }
    }
    rejected.sort();
    let mut expected = MUTATIONS.to_vec();
    expected.sort();
    assert_eq!(rejected, expected);
}
