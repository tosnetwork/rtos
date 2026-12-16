// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Real peer and overlay responses. Injection replaces only a scoped peer reply,
//! never the downloader, budget checker, decoder, or transport.
use super::*;
use crate::{
    history_read_budget::{HistoryBudgetExceeded, HistoryReadBudget, HistoryReadLimits},
    network::full_node_overlay_client::{BoundedBocDecodeRejected, NetworkDownloadLimits},
};
use rtos_api::{
    ton::ton_node::datafull::{DataFull, DataFullCompressed},
    WireProfile,
};
use rtos_block::{BocReader, BocWriter};

fn limits(proof: usize, block: usize) -> NetworkDownloadLimits {
    NetworkDownloadLimits {
        wire_bytes: 1 << 20,
        response_bytes: 1 << 20,
        expanded_bytes: 1 << 20,
        block_bytes: block,
        proof_bytes: proof,
        boc_cells: 100_000,
        boc_depth: 4096,
    }
}
async fn artifacts(pair: &Pair) -> (Vec<u8>, Vec<u8>) {
    let handle = pair.provider.load_block_handle(pair.master.id()).unwrap().unwrap();
    (
        pair.provider.load_block_raw(&handle).await.unwrap(),
        pair.provider.load_block_proof_raw(&handle, false).await.unwrap(),
    )
}
fn inject(pair: &Pair, bytes: Vec<u8>) {
    let peer = pair
        .receiver
        .network()
        .context()
        .stack
        .adnl
        .key_by_tag(NodeNetwork::TAG_OVERLAY_KEY)
        .unwrap()
        .id()
        .clone();
    pair.provider.overlays_router().unwrap().test_bounded_reply(
        peer,
        pair.master.id().clone(),
        true,
        bytes,
    );
}
fn count(pair: &Pair) -> usize {
    pair.provider.overlays_router().unwrap().test_bounded_queries()
}
async fn finish(pair: &Pair, outcome: std::result::Result<(), Box<dyn std::any::Any + Send>>) {
    pair.receiver.clone().wait_stop().await.unwrap();
    pair.provider.clone().wait_stop().await.unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}
fn full_bytes(pair: &Pair, block: Vec<u8>, proof: Vec<u8>) -> Vec<u8> {
    WireProfile::T0
        .serialize(
            &DataFull { id: pair.master.id().clone(), block, proof, is_link: false.into() }
                .into_boxed(),
        )
        .unwrap()
}
fn compressed_bytes(pair: &Pair, block: &[u8], proof: &[u8]) -> (Vec<u8>, usize) {
    let mut boc = Vec::new();
    BocWriter::with_roots([
        read_single_root_boc(proof).unwrap(),
        read_single_root_boc(block).unwrap(),
    ])
    .unwrap()
    .write(&mut boc)
    .unwrap();
    let bytes = WireProfile::T0
        .serialize(
            &DataFullCompressed {
                id: pair.master.id().clone(),
                compressed: rtos_block::lz4_compress(&boc, false).unwrap(),
                is_link: false.into(),
            }
            .into_boxed(),
        )
        .unwrap();
    (bytes, boc.len())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_download_e2e_full_proof_and_compressed_exact_limits() {
    let pair = Pair::with_propagation_profile("included", false, true).await;
    let outcome = std::panic::AssertUnwindSafe(async {
        let (block, proof) = artifacts(&pair).await;
        let client = pair.receiver.overlay_client(pair.master.id().shard()).await.unwrap();
        let before = count(&pair);
        let (actual_block, actual_proof) = client
            .download_block_full_bounded(pair.master.id(), false, limits(proof.len(), block.len()))
            .await
            .unwrap();
        assert_eq!(actual_block.data(), block.as_slice());
        assert_eq!(actual_proof.data(), proof.as_slice());
        assert_eq!(count(&pair), before + 1);
        let actual = client
            .download_block_proof_bounded(
                pair.master.id(),
                false,
                false,
                NetworkDownloadLimits::proof(proof.len(), 100_000, 4096),
            )
            .await
            .unwrap();
        assert_eq!(actual.data(), proof.as_slice());
        assert_eq!(count(&pair), before + 2);

        let cap = limits(proof.len(), block.len());
        let history = HistoryReadBudget::new(HistoryReadLimits::default());
        let graph = history.reserve_network_graph().unwrap();
        let (historical_block, historical_proof) = client
            .download_block_full_history(pair.master.id(), false, cap, history, graph)
            .await
            .unwrap();
        assert_eq!(historical_block.id(), pair.master.id());
        assert_eq!(historical_block.data(), block.as_slice());
        assert_eq!(historical_proof.id(), pair.master.id());
        assert_eq!(historical_proof.data(), proof.as_slice());
        assert_eq!(count(&pair), before + 3);

        let no_work =
            HistoryReadBudget::new(HistoryReadLimits { steps: 0, ..HistoryReadLimits::default() });
        let graph = no_work.reserve_network_graph().unwrap();
        let error = client
            .download_block_full_history(pair.master.id(), false, cap, no_work, graph)
            .await
            .err()
            .expect("the shared historical work budget must reject decoding");
        assert!(crate::history_read_budget::stops_fallback(&error), "{error:#}");
        assert_eq!(count(&pair), before + 4);

        let (compressed, expanded) = compressed_bytes(&pair, &block, &proof);
        inject(&pair, compressed.clone());
        let mut cap = limits(proof.len(), block.len());
        cap.expanded_bytes = expanded;
        let (actual, _) =
            client.download_block_full_bounded(pair.master.id(), false, cap).await.unwrap();
        assert_eq!(actual.id(), pair.master.id());
        inject(&pair, compressed);
        cap.expanded_bytes -= 1;
        let start = count(&pair);
        let error =
            client.download_block_full_bounded(pair.master.id(), false, cap).await.err().unwrap();
        assert!(error.downcast_ref::<adnl::ResponseLimitExceeded>().is_some(), "{error:#}");
        assert_eq!(count(&pair), start + 1, "limit rejection must not retry another response");
    })
    .catch_unwind()
    .await;
    finish(&pair, outcome).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_download_e2e_declared_wire_and_graph_rejection() {
    let pair = Pair::with_propagation_profile("included", false, true).await;
    let outcome = std::panic::AssertUnwindSafe(async {
        let (block, proof) = artifacts(&pair).await;
        let client = pair.receiver.overlay_client(pair.master.id().shard()).await.unwrap();
        let provider_key = pair
            .provider
            .network()
            .context()
            .stack
            .adnl
            .key_by_tag(NodeNetwork::TAG_OVERLAY_KEY)
            .unwrap()
            .id()
            .clone();
        let neighbour = client.overlay_client().neighbours().peer(&provider_key).unwrap();
        client.test_mark_active(&provider_key);
        let initial_score = neighbour.unreliability();
        let valid = full_bytes(&pair, block.clone(), proof.clone());
        inject(&pair, valid.clone());
        let before_wire = count(&pair);
        let mut wire_cap = limits(proof.len(), block.len());
        wire_cap.wire_bytes = 32;
        let error = client
            .download_block_full_bounded(pair.master.id(), false, wire_cap)
            .await
            .err()
            .expect("the QUIC envelope exceeds the wire cap");
        assert!(
            error.to_string().contains("QUIC stream read response: stream too long"),
            "{error:#}"
        );
        let rejection = error.downcast_ref::<adnl::ResponseLimitExceeded>().expect("typed limit");
        assert_eq!(rejection.limit, wire_cap.wire_bytes);
        assert_eq!(rejection.actual, wire_cap.wire_bytes + 1);
        assert_eq!(count(&pair), before_wire + 1, "the caller owns retries");
        assert_eq!(neighbour.unreliability(), initial_score, "local wire cap");
        assert_eq!(client.test_active_peers(), vec![provider_key.clone()]);
        // serialize_bare() is historically named but writes a constructor.
        // The nested lowercase blockIdExt field is actually bare: use the
        // serializer operation that the generated DataFull encoder uses.
        let mut bare_id = Vec::new();
        rtos_api::Serializer::with_profile(&mut bare_id, WireProfile::T0)
            .write_bare(pair.master.id())
            .unwrap();
        let field = 4 + bare_id.len();
        assert_eq!(&valid[4..field], bare_id.as_slice());
        assert_eq!(valid[field], 254, "fixture proof has a u24 byte length");
        assert_eq!(
            u32::from_le_bytes([valid[field + 1], valid[field + 2], valid[field + 3], 0]) as usize,
            proof.len()
        );
        let mut malicious = valid[..field].to_vec();
        malicious.extend_from_slice(&[254, 0xff, 0xff, 0x7f]);
        inject(&pair, malicious);
        let before = count(&pair);
        let error = client
            .download_block_full_bounded(pair.master.id(), false, limits(proof.len(), block.len()))
            .await
            .err()
            .unwrap();
        // A slice-backed TL parser checks the declared payload is present
        // before applying allocation budgets, matching the native parser.
        let error = error.downcast_ref::<std::io::Error>().expect("truncated TL payload");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_eq!(error.to_string(), "truncated TL field");
        assert_eq!(count(&pair), before + 1);
        assert_eq!(neighbour.unreliability(), initial_score + 1, "truncated TL");
        assert!(client.test_active_peers().is_empty());

        client.test_mark_active(&provider_key);
        let empty = rtos_api::ton::ton_node::DataFull::TonNode_DataFullEmpty;
        inject(&pair, WireProfile::T0.serialize(&empty).unwrap());
        let error = client
            .download_block_full_bounded(pair.master.id(), false, limits(proof.len(), block.len()))
            .await
            .err()
            .expect("the peer does not have the block yet");
        assert!(error.to_string().contains("does not have block"), "{error:#}");
        assert_eq!(neighbour.unreliability(), initial_score, "typed empty reply");
        assert_eq!(client.test_active_peers(), vec![provider_key]);

        // A complete field must still hit the preallocation byte budget.
        // Exercise the same decoder directly so the transport envelope cap
        // cannot reject the complete response before it reaches this check.
        let byte_budget = proof.len() - 1;
        let error = WireProfile::T0
            .deserialize_value_bounded::<rtos_api::ton::ton_node::DataFull>(&valid, byte_budget)
            .err()
            .expect("complete proof must exceed the TL allocation budget");
        let error = error.downcast_ref::<adnl::ResponseLimitExceeded>().unwrap();
        assert_eq!(error.actual, proof.len());
        assert_eq!(error.limit, byte_budget);

        // Also retain an end-to-end complete proof-size refusal and ensure
        // one reply is sufficient: malformed/oversized replies are not retried.
        inject(&pair, valid.clone());
        let before_proof = count(&pair);
        let mut proof_cap = limits(proof.len(), block.len());
        proof_cap.proof_bytes = byte_budget;
        let error = client
            .download_block_full_bounded(pair.master.id(), false, proof_cap)
            .await
            .err()
            .expect("complete proof must exceed its BOC byte limit");
        let error = error.downcast_ref::<adnl::ResponseLimitExceeded>().unwrap();
        assert_eq!(error.actual, proof.len());
        assert_eq!(error.limit, byte_budget);
        assert_eq!(count(&pair), before_proof + 1);

        inject(&pair, valid.clone());
        let (header, _) = BocReader::new().read_header(&mut std::io::Cursor::new(&block)).unwrap();
        assert!(header.cells_count > 1);
        let mut cap = limits(proof.len(), block.len());
        cap.boc_cells = header.cells_count - 1;
        let error =
            client.download_block_full_bounded(pair.master.id(), false, cap).await.err().unwrap();
        assert!(error.downcast_ref::<adnl::ResponseLimitExceeded>().is_some());
        inject(&pair, valid.clone());
        let before_depth = count(&pair);
        let mut depth_cap = limits(proof.len(), block.len());
        depth_cap.boc_depth = 1;
        let error = client
            .download_block_full_bounded(pair.master.id(), false, depth_cap)
            .await
            .err()
            .expect("real nested BOC must exceed depth one");
        assert!(error.downcast_ref::<BoundedBocDecodeRejected>().is_some(), "{error:#}");
        assert_eq!(count(&pair), before_depth + 1);
        inject(&pair, valid);
        client
            .download_block_full_bounded(pair.master.id(), false, limits(proof.len(), block.len()))
            .await
            .unwrap();
    })
    .catch_unwind()
    .await;
    finish(&pair, outcome).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_download_e2e_missing_local_proof_exact_history_budget() {
    let pair = Pair::with_propagation_profile("included", false, true).await;
    let outcome = std::panic::AssertUnwindSafe(async {
        let (_, proof) = artifacts(&pair).await;
        let local = pair.receiver.store_block(&pair.master).await.unwrap().to_any();
        assert!(local.has_data() && !local.has_proof() && !local.is_applied());
        let missing = pair
            .receiver
            .db()
            .load_block_proof_raw_bounded(
                &local,
                false,
                storage::archives::bounded_read::ArchiveReadLimits {
                    data_bytes: proof.len(),
                    filename_bytes: 1024,
                },
            )
            .await
            .err()
            .expect("physical local proof must be absent");
        assert!(missing
            .downcast_ref::<storage::archives::bounded_read::ArchiveReadNotStarted>()
            .is_some_and(|e| e.is_not_found()));
        assert!(crate::retired_history::load_proof(
            pair.receiver.as_ref(),
            pair.master.id(),
            false
        )
        .await
        .unwrap()
        .is_none());
        // The peer emits a real compressed RLDP answer, so one-less *decoded*
        // proof allowance reaches our checker instead of being dropped remotely.
        for engine in [&pair.receiver, &pair.provider] {
            engine
                .network()
                .context()
                .stack
                .adnl
                .set_options(adnl::node::AdnlNode::OPTION_FORCE_COMPRESSION);
        }
        assert!(adnl::node::DataCompression::compress_raw(&proof).unwrap().len() < proof.len() - 1);
        let budget = |bytes| {
            HistoryReadBudget::new(HistoryReadLimits {
                proof_bytes: bytes,
                single_proof_bytes: bytes,
                proof_count: 1,
                ..HistoryReadLimits::default()
            })
        };
        let before = count(&pair);
        let error = crate::boot::load_history_proof_with_budget(
            pair.receiver.as_ref(),
            pair.master.id(),
            false,
            false,
            Some(&budget(proof.len() - 1)),
        )
        .await
        .err()
        .unwrap();
        assert!(error.downcast_ref::<HistoryBudgetExceeded>().is_some(), "{error:#}");
        assert_eq!(count(&pair), before + 1);
        let actual = crate::boot::load_history_proof_with_budget(
            pair.receiver.as_ref(),
            pair.master.id(),
            false,
            false,
            Some(&budget(proof.len())),
        )
        .await
        .unwrap();
        assert_eq!(actual.data(), proof.as_slice());
        assert_eq!(count(&pair), before + 2);
        assert!(
            !local.is_applied() && !local.has_proof(),
            "read-only history download must not silently apply/store target proof"
        );
    })
    .catch_unwind()
    .await;
    finish(&pair, outcome).await;
}
