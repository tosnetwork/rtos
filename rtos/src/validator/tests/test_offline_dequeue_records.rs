// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Message descriptors of real native candidates, changed one field at a time.
//!
//! The fixtures are the `native-queue-descriptor-mutants` validate family: the
//! clean reference validator rejects every case below. Before the dequeue
//! binding and descriptor augmentation checks were enforced, this validator
//! accepted the dequeue cases and gave the augmentation cases another reason.
use super::{run, Outcome, Request};
use crate::{error::NodeError, validator::BlockCandidate};
use rtos_block::{
    base64_decode, read_single_root_boc, BlockIdExt, CellType, Deserializable, MerkleProof,
    ShardIdent, UInt256,
};
use serde_json::{Map, Value};
use std::{collections::HashMap, fs, path::PathBuf};

const FIXTURES: &str = "tests/data/conformance/validate/fixtures";
const MUTANTS: &str = "native-queue-descriptor-mutants";

pub(super) fn family(name: &str) -> (Vec<Value>, Map<String, Value>) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FIXTURES);
    let rows = fs::read_to_string(dir.join(format!("{name}.jsonl")))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let blobs = match fs::read_to_string(dir.join(format!("{name}.blobs.json"))) {
        Ok(text) => match serde_json::from_str(&text).unwrap() {
            Value::Object(map) => map,
            other => panic!("blobs must be an object, got {other}"),
        },
        Err(_) => Map::new(),
    };
    (rows, blobs)
}

fn boc(value: &Value, blobs: &Map<String, Value>) -> Vec<u8> {
    let text = match value {
        Value::String(s) => s.as_str(),
        Value::Object(o) => blobs[o["blob"].as_str().unwrap()].as_str().unwrap(),
        other => panic!("BOC expected, got {other}"),
    };
    base64_decode(text).unwrap()
}

fn id(v: &Value) -> BlockIdExt {
    let hash = |k: &str| UInt256::from_slice(&hex::decode(v[k].as_str().unwrap()).unwrap());
    BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(
            v["workchain"].as_i64().unwrap() as i32,
            u64::from_str_radix(v["shard"].as_str().unwrap(), 16).unwrap(),
        )
        .unwrap(),
        v["seqno"].as_u64().unwrap() as u32,
        hash("root_hash"),
        hash("file_hash"),
    )
}

pub(super) fn request(context: &Value, blobs: &Map<String, Value>) -> Request {
    let collated = context.get("collated_data").map(|v| boc(v, blobs)).unwrap_or_default();
    let states = context["states"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let mut root = read_single_root_boc(&boc(&s["state"], blobs)).unwrap();
            if root.cell_type() == CellType::MerkleProof {
                root = MerkleProof::construct_from_cell(root).unwrap().proof.virtualize(1);
            }
            (id(&s["block"]), root)
        })
        .collect();
    Request {
        candidate: BlockCandidate {
            block_id: id(&context["block_id"]),
            data: boc(&context["block"], blobs),
            collated_file_hash: UInt256::calc_file_hash(&collated),
            collated_data: collated,
            created_by: UInt256::from_slice(
                &hex::decode(context["created_by"].as_str().unwrap()).unwrap(),
            ),
        },
        prev: context["prev"].as_array().unwrap().iter().map(id).collect(),
        min_masterchain: id(&context["min_masterchain"]),
        top_masterchain: id(&context["top_masterchain"]),
        validator_set_from: id(&context["validator_set_from"]),
        skip_shard_signatures: context["skip_shard_signatures"].as_bool().unwrap_or(false),
        states,
    }
}

fn contexts(name: &str) -> HashMap<String, Request> {
    let (rows, blobs) = family(name);
    rows.iter()
        .map(|r| {
            (
                r["metadata"]["fixture_id"].as_str().unwrap().to_string(),
                request(&r["context"], &blobs),
            )
        })
        .collect()
}

/// Every row of a family: its fixture id, the reference's effects and the request.
pub(super) fn family_contexts(name: &str) -> Vec<(String, Value, Request)> {
    let (rows, blobs) = family(name);
    rows.iter()
        .map(|r| {
            (
                r["metadata"]["fixture_id"].as_str().unwrap().to_string(),
                r["effects"].clone(),
                request(&r["context"], &blobs),
            )
        })
        .collect()
}

async fn rejection(request: Request) -> String {
    match run(request).await.unwrap() {
        Outcome::Accepted(_) => panic!("candidate accepted"),
        Outcome::Failed(e) => {
            assert!(
                matches!(e.downcast_ref::<NodeError>(), Some(NodeError::ValidatorReject(_))),
                "not a validator rejection: {e:?}"
            );
            e.to_string()
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn native_dequeue_controls_are_accepted() {
    for (name, fixture) in [
        ("native-long-dequeue", "wc0-49-long-dequeue"),
        ("native-finalized-short-dequeue", "wc0-48-dequeue"),
    ] {
        let request = contexts(name).remove(fixture).unwrap();
        assert!(
            matches!(run(request).await.unwrap(), Outcome::Accepted(_)),
            "{name}/{fixture} must stay accepted"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dequeue_record_must_name_the_delivering_block_end_lt() {
    let mut all = contexts(MUTANTS);
    for fixture in [
        "finalized-short-dequeue/wc0-48-dequeue:dequeue_short_import_lt_plus_one",
        "long-dequeue/wc0-49-long-dequeue:dequeue_long_import_lt_plus_one",
    ] {
        let message = rejection(all.remove(fixture).unwrap()).await;
        assert!(
            message.contains("has been delivered in block with end_lt="),
            "{fixture}: {message}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dequeue_record_form_follows_short_dequeue_capability() {
    let mut all = contexts(MUTANTS);
    for (fixture, expected) in [
        (
            "long-dequeue/wc0-49-long-dequeue:dequeue_long_as_short",
            "uses the short form while short dequeue records are disabled",
        ),
        (
            "long-dequeue/wc1-60-long-dequeue:dequeue_long_as_short",
            "uses the short form while short dequeue records are disabled",
        ),
        (
            "finalized-short-dequeue/wc0-48-dequeue:dequeue_short_as_long",
            "uses the long form while short dequeue records are enabled",
        ),
        (
            "roundtrip-queue/mixed-dequeue-mc-5:dequeue_short_as_long",
            "uses the long form while short dequeue records are enabled",
        ),
    ] {
        let message = rejection(all.remove(fixture).unwrap()).await;
        assert!(message.contains(expected), "{fixture}: {message}");
        // The first rejection is the verdict; it is not rewrapped as an
        // invalid entry, so its reason class matches the reference.
        assert!(!message.contains("invalid OutMsg with key"), "{fixture}: {message}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn descriptor_augmentations_are_recomputed_before_value_flow() {
    let mut all = contexts(MUTANTS);
    for (fixture, expected) in [
        (
            "finalized-short-dequeue/wc1-43-delivery:in_final_fwd_fee_plus_one",
            "InMsgDescr of the new block failed to pass handwritten validity tests",
        ),
        (
            "finalized-short-dequeue/wc1-43-delivery:in_descr_root_extra_plus_one",
            "InMsgDescr of the new block failed to pass handwritten validity tests",
        ),
        (
            "long-dequeue/wc0-49-long-dequeue:out_descr_root_extra_plus_one",
            "OutMsgDescr of the new block failed to pass handwritten validity tests",
        ),
    ] {
        let message = rejection(all.remove(fixture).unwrap()).await;
        assert!(message.contains(expected), "{fixture}: {message}");
        assert!(!message.contains("ValueFlow"), "{fixture}: {message}");
    }
    // A removed record leaves consistent augmentations: ValueFlow decides.
    let fixture = "finalized-short-dequeue/wc1-43-delivery:in_final_removed";
    let message = rejection(all.remove(fixture).unwrap()).await;
    assert!(message.contains("ValueFlow"), "{fixture}: {message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn outbound_transaction_reference_rejections_keep_their_text() {
    let mut all = contexts(MUTANTS);
    for (fixture, expected) in [
        (
            "roundtrip-queue/mixed-enqueue-mc-2:new_transaction_not_in_block",
            "contains an invalid Transaction reference (transaction not in the block's \
             transaction list",
        ),
        (
            "roundtrip-queue/mixed-enqueue-mc-2:new_transaction_other",
            "refers to transaction that does not create this outbound message",
        ),
    ] {
        let message = rejection(all.remove(fixture).unwrap()).await;
        assert!(message.contains(expected), "{fixture}: {message}");
        // The reference reports these as transaction failures; rewrapping
        // them as an invalid entry would change their reason class.
        assert!(!message.contains("invalid OutMsg with key"), "{fixture}: {message}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn descriptor_cells_must_be_read_to_their_end() {
    let mut all = contexts(MUTANTS);
    for fixture in [
        "shard-transitions/after-merge-8000000000000000-1480:in_descr_stray_bit",
        "shard-transitions/after-merge-8000000000000000-1480:out_descr_stray_bit",
        "minted-currency-split-child/minted-currency-right-child-delivery:\
         in_descr_total_currency_stray_bit",
    ] {
        let message = rejection(all.remove(fixture).unwrap()).await;
        assert!(
            message.contains("failed to pass automated validity checks"),
            "{fixture}: {message}"
        );
    }
}
