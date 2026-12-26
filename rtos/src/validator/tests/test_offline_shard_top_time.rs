// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! The time of a shard block against that of the masterchain block that registers it. From
//! protocol version 13 both may be of the same second; before it the shard block has to be of an
//! earlier one. A shard block of a later second is never registered.
//!
//! Each case collates again the block of an accepted native candidate, on the same shard block,
//! at another time, after a masterchain state of another protocol version and time. The ignored
//! `write_shard_top_time_contexts` writes the collated blocks as validate contexts for the
//! shared runner.
use super::{
    created_fees_tests::described,
    first_merge_tests::{collate_on, SEED},
    new_state_value_tests::accepted_context,
    run,
    tests::request,
    Outcome,
};
use crate::{
    config::CollatorConfig,
    types::top_block_descr::TopBlockDescrStuff,
    validator::{collator::CollateResult, BlockCandidate},
};
use rtos_block::{
    base64_decode, base64_encode, read_single_root_boc, write_boc, Block, Cell, CellType,
    ConfigParam8, ConfigParamEnum, Deserializable, GlobalVersion, MerkleProof, Serializable,
    ShardStateUnsplit,
};
use serde_json::{json, Map, Value};
use std::sync::Arc;

/// A family of contexts, the source in it, and another context of it with the states
/// of the shard block that is registered before the source.
type Source = (&'static str, &'static str, &'static str);

/// The source of version 17, whose configuration names the consensus signatures, which no
/// earlier version allows.
const OF_VERSION_17: Source = ("native-v17-nonempty-candidates", "mc-62", "base-100");
/// The source of the earlier versions.
const OF_EARLIER_VERSIONS: Source = ("native-governed-cp5-fee-burn", "mc-11", "mc-8");

struct Collated {
    candidate: BlockCandidate,
    gen_utime: u32,
    registered: bool,
}

/// The masterchain state with another protocol version in its configuration and the time
/// `gen_time`.
fn changed(root: Cell, version: u32, gen_time: u32) -> Cell {
    let mut state = ShardStateUnsplit::construct_from_cell(root).unwrap();
    let mut extra = state.read_custom().unwrap().unwrap();
    let capabilities = extra.config.capabilities();
    let global_version = GlobalVersion { version, capabilities };
    extra
        .config
        .set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 { global_version }))
        .unwrap();
    state.write_custom(Some(&extra)).unwrap();
    state.set_gen_time(gen_time);
    state.serialize().unwrap()
}

/// The same for a state as a context has it, whole or as a proof.
fn changed_boc(state: &Value, version: u32, gen_time: u32) -> Value {
    let root = read_single_root_boc(base64_decode(state.as_str().unwrap()).unwrap()).unwrap();
    let root = if root.cell_type() == CellType::MerkleProof {
        let mut proof = MerkleProof::construct_from_cell(root).unwrap();
        proof.proof = changed(proof.proof, version, gen_time);
        proof.hash = proof.proof.hash(0).clone();
        proof.depth = proof.proof.depth(0);
        proof.serialize().unwrap()
    } else {
        changed(root, version, gen_time)
    };
    json!(base64_encode(write_boc(&root).unwrap()))
}

/// The source under this protocol version. It serves the states of the registered shard block
/// too, which the collator needs where it leaves out the new one.
fn source(version: u32) -> Value {
    let (family, id, other) = if version == 17 { OF_VERSION_17 } else { OF_EARLIER_VERSIONS };
    let mut context = accepted_context(family, id);
    let served = accepted_context(family, other);
    let states = context["states"].as_array_mut().unwrap();
    for state in served["states"].as_array().unwrap() {
        if !states.iter().any(|known| known["block"] == state["block"]) {
            states.push(state.clone());
        }
    }
    // Two seconds before the shard block, so that the next block may be of any later second.
    let gen_time = shard_time(&context) - 2;
    let top = context["top_masterchain"].clone();
    let states = context["states"].as_array_mut().unwrap();
    let state = states.iter_mut().find(|state| state["block"] == top).unwrap();
    state["state"] = changed_boc(&state["state"], version, gen_time);
    context
}

/// The second of the shard block that is offered to the collator.
fn shard_time(context: &Value) -> u32 {
    let (_, _, descr) = described(context);
    let id = descr.proof_for().clone();
    TopBlockDescrStuff::new(descr, &id, true, false).unwrap().gen_utime()
}

/// Collates the block of the source at this second.
async fn collated(context: &Value, second: u32) -> Collated {
    let request = request(context, &Map::new());
    let (_, _, descr) = described(context);
    let id = descr.proof_for().clone();
    let offered = Arc::new(TopBlockDescrStuff::new(descr, &id, true, false).unwrap());
    let now_ms = u64::from(second) * 1000 + 999;
    let config = CollatorConfig::default();
    let result = collate_on(&request, now_ms, SEED, vec![], config, vec![offered]).await;
    let candidate = match result {
        Ok(CollateResult::Ok { candidate, .. }) => candidate,
        Ok(CollateResult::Err { err, .. }) | Err(err) => panic!("at {second}: {err}"),
    };
    let block = Block::construct_from_bytes(&candidate.data).unwrap();
    let gen_utime = block.read_info().unwrap().gen_utime();
    let extra = block.read_extra().unwrap().read_custom().unwrap().unwrap();
    let shard = extra.shards().get_shard(id.shard()).unwrap().unwrap();
    Collated { candidate, gen_utime, registered: shard.block_id() == &id }
}

/// The context that has this candidate in place of the one of the source.
fn context_with(source: &Value, candidate: &BlockCandidate) -> Value {
    let mut context = source.clone();
    let id = &candidate.block_id;
    context["block"] = json!(base64_encode(&candidate.data));
    context["block_id"]["root_hash"] = json!(id.root_hash.to_hex_string().to_uppercase());
    context["block_id"]["file_hash"] = json!(id.file_hash.to_hex_string().to_uppercase());
    context["collated_data"] = json!(base64_encode(&candidate.collated_data));
    context
}

/// Protocol version, the second of the masterchain block less that of the shard block, and
/// whether the shard block is registered.
const CASES: [(u32, i32, bool); 9] = [
    (12, -1, false),
    (12, 0, false),
    (12, 1, true),
    (13, -1, false),
    (13, 0, true),
    (13, 1, true),
    (17, -1, false),
    (17, 0, true),
    (17, 1, true),
];

#[tokio::test(flavor = "multi_thread")]
async fn a_shard_block_of_the_same_second_is_registered_from_version_13() {
    let mut found = vec![];
    for (version, later, _) in CASES {
        let source = source(version);
        let second = shard_time(&source).checked_add_signed(later).unwrap();
        let made = collated(&source, second).await;
        assert_eq!(made.gen_utime, second, "the block is of another second than the case needs");
        // This node's validator takes the block, whether it registers the shard block or not.
        let context = context_with(&source, &made.candidate);
        match run(request(&context, &Map::new())).await.unwrap() {
            Outcome::Accepted(_) => (),
            Outcome::Failed(e) => panic!("version {version}, {later} s later: {e}"),
        }
        found.push((version, later, made.registered));
    }
    assert_eq!(found, CASES);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn write_shard_top_time_contexts() {
    let out = std::env::var("SHARD_TOP_TIME_CONTEXTS").unwrap();
    let mut contexts = String::new();
    for (version, later, registered) in CASES {
        let source = source(version);
        let second = shard_time(&source).checked_add_signed(later).unwrap();
        let made = collated(&source, second).await;
        assert_eq!(made.registered, registered);
        let time =
            ["one_second_before", "the_same_second", "one_second_after"][(later + 1) as usize];
        let kept = if registered { "registered" } else { "left_out" };
        let context = context_with(&source, &made.candidate);
        let row = json!({"fixture_id": format!("v{version}:{time}:{kept}"), "context": context});
        contexts.push_str(&format!("{row}\n"));
    }
    std::fs::write(&out, contexts).unwrap();
}
