// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Real nodes on loopback: full-node queries, answers and messages travel
//! through the actual overlay, ADNL, RLDP and QUIC paths. Expected values come
//! from the C++ driver outputs of the parent module.
use super::*;
use crate::network::{
    full_node_overlay_client::FullNodeOverlayClient, node_network::NodeNetwork,
    overlay_client::OverlayClient,
};
use adnl::DhtSearchPolicy;
use futures::FutureExt;

pub(super) const CPP_DST: &str = include_str!("data/fullnode-proto/out-dst.txt");

pub(super) struct WireNode {
    pub network: Arc<NodeNetwork>,
    pub client: Arc<OverlayClient>,
    pub full: Arc<FullNodeOverlayClient>,
    pub service: Arc<FullNodeOverlayService>,
    pub engine: Arc<MemoryBlocks>,
    pub key: Arc<rtos_block::KeyId>,
    pub overlay_id: Arc<adnl::OverlayShortId>,
}

/// One node with a public overlay for `shard`, its full-node client and the
/// full-node service as the overlay's consumer.
pub(super) async fn wire_node(
    tag: &str,
    port: u16,
    shard: &ShardIdent,
    engine: Arc<MemoryBlocks>,
) -> WireNode {
    wire_node_with(tag, port, shard, engine, FullNodeRateLimits::default()).await
}

/// A node whose service admits queries under `limits`.
pub(super) async fn wire_node_with(
    tag: &str,
    port: u16,
    shard: &ShardIdent,
    engine: Arc<MemoryBlocks>,
    limits: FullNodeRateLimits,
) -> WireNode {
    wire_node_with_consumer(tag, port, shard, engine, limits, None).await
}

async fn wire_node_with_consumer(
    tag: &str,
    port: u16,
    shard: &ShardIdent,
    engine: Arc<MemoryBlocks>,
    limits: FullNodeRateLimits,
    consumer: Option<Arc<dyn Subscriber>>,
) -> WireNode {
    let network = crate::test_helper::create_network(None, Some(tag), &format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    network.start().await.unwrap();
    let context = network.context().clone();
    let prefix = shard.shard_prefix_with_tag() as i64;
    let overlay = &context.stack.overlay;
    let overlay_id = overlay.calc_overlay_short_id(shard.workchain_id(), prefix).unwrap();
    let id_full = overlay.calc_overlay_id(shard.workchain_id(), prefix).unwrap();
    let tasks = Arc::new(crate::types::owned_tasks::OwnedTasks::new(
        network.cancellation_token().child_token(),
    ));
    let client = OverlayClient::new_public(
        overlay_id.clone(),
        id_full,
        context.clone(),
        network.cancellation_token().clone(),
        DhtSearchPolicy::default(),
        None,
        tasks.clone(),
        None,
        None,
    )
    .await
    .unwrap();
    let service = Arc::new(FullNodeOverlayService::with_admission(
        engine.clone(),
        Arc::new(FullNodeAdmission::with_start(limits, 0.0).unwrap()),
    ));
    let full =
        FullNodeOverlayClient::new(engine.clone(), client.clone(), shard.clone(), tasks).unwrap();
    let consumer =
        consumer.unwrap_or_else(|| ShardQueryConsumer::new(service.clone(), &full).unwrap());
    client.add_consumer(consumer).unwrap();
    let key = context.stack.adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY).unwrap().id().clone();
    WireNode { network, client, full, service, engine, key, overlay_id }
}

/// Makes the two nodes overlay members and neighbours of each other.
pub(super) fn connect(a: &WireNode, b: &WireNode) {
    connect_with_adnl_address(a, b, None);
}

fn connect_with_adnl_address(
    a: &WireNode,
    b: &WireNode,
    a_to_b_adnl: Option<&adnl::node::IpAddress>,
) {
    for (local, remote, alternate_adnl) in [(a, b, a_to_b_adnl), (b, a, None)] {
        let local_stack = &local.network.context().stack;
        let remote_stack = &remote.network.context().stack;
        let advertised = remote_stack.overlay.get_signed_node(&remote.overlay_id, false).unwrap();
        let key = local_stack
            .overlay
            .add_public_peer(
                alternate_adnl.unwrap_or_else(|| remote_stack.adnl.ip_address_adnl()),
                &advertised,
                &local.overlay_id,
            )
            .unwrap()
            .unwrap();
        assert_eq!(&key, &remote.key);
        // RLDP transfers go over QUIC when the peer's QUIC key is known.
        let adnl_address = remote_stack.adnl.ip_address_adnl();
        let quic_port = adnl_address.port() + adnl::QuicNode::OFFSET_PORT;
        let quic_address = std::net::SocketAddr::new(
            std::net::Ipv4Addr::from(adnl_address.ip()).into(),
            quic_port,
        );
        local_stack.quic.as_ref().unwrap().add_peer_key(key.clone(), quic_address).unwrap();
        local.client.neighbours().add_overlay_peer(key.clone());
        assert!(local.client.neighbours().add(key).unwrap());
    }
}

pub(super) async fn stop(nodes: Vec<WireNode>) {
    for node in nodes {
        node.full.stop_and_wait().await.unwrap();
        node.network.stop_adnl().await.unwrap();
    }
}

/// Stops the nodes, then re-raises a failure of the test body.
pub(super) async fn finish(nodes: Vec<WireNode>, outcome: std::thread::Result<()>) {
    stop(nodes).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// The driver's DownloadState case: its outcome and the slices it asked for.
fn cpp_download(case: &str) -> (bool, Vec<(i64, i64)>, Vec<String>) {
    let line = cpp_value(CPP_DST, case);
    let ok = line.starts_with("ok");
    let queries = line
        .split(" queries ")
        .nth(1)
        .unwrap()
        .split(" slices ")
        .next()
        .unwrap()
        .split_whitespace()
        .map(|q| q.split('/').skip(1).take(2).collect::<Vec<_>>().join("/"))
        .collect();
    let slices = line
        .split(" slices ")
        .nth(1)
        .unwrap_or("")
        .split_whitespace()
        .map(|s| {
            let (offset, size) = s.split_once('+').unwrap();
            (offset.parse().unwrap(), size.parse().unwrap())
        })
        .collect();
    (ok, slices, queries)
}

/// A persistent state of exactly `size` bytes that starts with a BOC header.
fn state_bytes(size: usize) -> Vec<u8> {
    let mut bytes =
        rtos_block::write_boc(&rtos_block::BuilderData::default().into_cell().unwrap()).unwrap();
    assert!(bytes.len() < size);
    bytes.resize(size, 0x5c);
    bytes
}

// The advertised sizes of the driver's DownloadState cases (its inputs).
const CPP_PERSISTENT_STATE_SIZES: [(&str, usize); 8] = [
    ("whole_5mib", 5 * (1 << 20) + 7),
    ("whole_exact_2mib", 2 << 20),
    ("whole_small", 100),
    ("whole_oversized", 5 << 20),
    ("whole_truncated", 5 << 20),
    ("whole_last_oversized", (4 << 20) + 10),
    ("part_3mib", 3 << 20),
    ("part_truncated", 3 << 20),
];

fn cpp_state_size(case: &str) -> usize {
    CPP_PERSISTENT_STATE_SIZES.iter().find(|(c, _)| *c == case).unwrap().1
}

/// The driver's misbehaving peer: past the first slice an oversized answer
/// carries one byte too many and a truncated one a byte too few; the last
/// oversized case adds a byte to the last slice only.
fn misbehaving_slice(case: &str, state: &[u8], offset: usize, max_size: usize) -> Vec<u8> {
    let end = (offset + max_size).min(state.len());
    let mut bytes = state[offset..end].to_vec();
    let last = offset + max_size >= state.len();
    if (case.ends_with("_oversized") && !case.contains("last") && offset > 0)
        || (case == "whole_last_oversized" && last)
    {
        bytes.push(0x5c);
    }
    if case.ends_with("_truncated") && offset > 0 {
        bytes.pop();
    }
    bytes
}

#[tokio::test]
async fn persistent_state_slices_follow_the_reference_requester() {
    let block = cpp_chain("small", 1, -1, &[(3, 5)])[1].0.clone();
    for (case, size) in CPP_PERSISTENT_STATE_SIZES {
        let (cpp_ok, cpp_slices, _) = cpp_download(case);
        let state = state_bytes(size);
        let id = if case.starts_with("part") {
            PersistentStatePartId::Part(block.clone(), 0x4000_0000_0000_0000)
        } else {
            PersistentStatePartId::WholeState(block.clone())
        };
        let requested = std::sync::Mutex::new(Vec::new());
        let mut dest = std::io::Cursor::new(Vec::new());
        let result = crate::full_node::state_helper::download_slices(
            &id,
            size,
            &mut dest,
            &|| Ok(()),
            rtos_api::WireProfile::Legacy,
            |offset, max_size, _attempt| {
                requested.lock().unwrap().push((offset as i64, max_size as i64));
                let bytes = misbehaving_slice(case, &state, offset, max_size);
                async move { Ok(bytes) }
            },
        )
        .await;
        assert_eq!(result.is_ok(), cpp_ok, "{case}: {result:?}");
        assert_eq!(*requested.lock().unwrap(), cpp_slices, "{case}: slices");
        if cpp_ok {
            assert_eq!(dest.into_inner(), state, "{case}: the state as served");
        }
    }
}

#[tokio::test]
async fn persistent_state_slice_transport_failures_are_retried_then_end_the_attempt() {
    let block = cpp_chain("small", 1, -1, &[(3, 5)])[1].0.clone();
    let id = PersistentStatePartId::WholeState(block);
    let state = state_bytes(100);
    let calls = std::sync::Mutex::new(Vec::new());
    let mut dest = std::io::Cursor::new(Vec::new());
    // Two failed transfers, then the answer.
    let result = crate::full_node::state_helper::download_slices(
        &id,
        state.len(),
        &mut dest,
        &|| Ok(()),
        rtos_api::WireProfile::Legacy,
        |offset, max_size, attempt| {
            calls.lock().unwrap().push(attempt);
            let bytes = state[offset..offset + max_size].to_vec();
            async move {
                if attempt < 2 {
                    fail!("No bounded RLDP answer");
                }
                Ok(bytes)
            }
        },
    )
    .await;
    assert!(result.is_ok());
    assert_eq!(*calls.lock().unwrap(), vec![0, 1, 2]);
    // A slice above the requested size is not retried.
    let calls = std::sync::Mutex::new(0);
    let mut dest = std::io::Cursor::new(Vec::new());
    let result = crate::full_node::state_helper::download_slices(
        &PersistentStatePartId::WholeState(cpp_chain("small", 1, -1, &[(3, 5)])[1].0.clone()),
        state.len(),
        &mut dest,
        &|| Ok(()),
        rtos_api::WireProfile::Legacy,
        |_offset, limit, _attempt| {
            *calls.lock().unwrap() += 1;
            async move { Err(adnl::ResponseLimitExceeded { limit, actual: limit + 1 }.into()) }
        },
    )
    .await;
    assert!(result.is_err());
    assert_eq!(*calls.lock().unwrap(), 1);
}

#[tokio::test(start_paused = true)]
async fn native_persistent_state_retries_only_two_timeouts() {
    use std::time::Duration;
    use tokio::time::Instant;

    let block = cpp_chain("small", 1, -1, &[(3, 5)])[1].0.clone();
    let id = PersistentStatePartId::WholeState(block);
    let state = state_bytes(100);
    // A timeout while waiting for the connection and a stream that outlived
    // its deadline are both timeouts the native downloader retries twice, as
    // a serving node refusing for capacity leaves the requester to its own
    // timeout. `other_failure` is a failure it never retries: a closed stream.
    for (timeouts, kind, other_failure) in [
        (2, adnl::QuicQueryTimeout::ConnectionWait, None),
        (3, adnl::QuicQueryTimeout::ConnectionWait, None),
        (2, adnl::QuicQueryTimeout::Stream, None),
        (3, adnl::QuicQueryTimeout::Stream, None),
        (0, adnl::QuicQueryTimeout::Stream, Some("closed")),
    ] {
        let requests = std::sync::Mutex::new(Vec::new());
        let mut dest = std::io::Cursor::new(Vec::new());
        let result = crate::full_node::state_helper::download_slices(
            &id,
            state.len(),
            &mut dest,
            &|| Ok(()),
            rtos_api::WireProfile::T0,
            |offset, size, attempt| {
                assert_eq!((offset, size), (0, state.len()));
                requests.lock().unwrap().push((attempt, Instant::now()));
                let answer = &state;
                async move {
                    if other_failure.is_some() {
                        fail!("provider closed the stream");
                    }
                    if attempt < timeouts {
                        return Err(kind.into());
                    }
                    Ok(answer.clone())
                }
            },
        )
        .await;
        let requests = requests.into_inner().unwrap();
        if other_failure.is_some() {
            assert_eq!(requests.len(), 1);
            assert!(result.is_err());
        } else {
            assert_eq!(requests.iter().map(|(attempt, _)| *attempt).collect::<Vec<_>>(), [0, 1, 2]);
            for (attempt, times) in requests.windows(2).enumerate() {
                let gap = times[1].1 - times[0].1;
                assert!((Duration::from_secs(attempt as u64 + 1)
                    ..Duration::from_secs(attempt as u64 + 2))
                    .contains(&gap));
            }
            assert_eq!(result.is_ok(), timeouts == 2);
        }
        if result.is_ok() {
            assert_eq!(dest.into_inner(), state);
        } else {
            assert!(dest.into_inner().is_empty());
        }
    }
}

/// A provider that refuses one slice for capacity mid-download, so its
/// stream times out, is asked for that same slice again; the bytes already
/// accepted are kept and none is written twice.
#[tokio::test(start_paused = true)]
async fn native_persistent_state_resumes_a_timed_out_slice_at_its_offset() {
    let block = cpp_chain("small", 1, -1, &[(3, 5)])[1].0.clone();
    let id = PersistentStatePartId::WholeState(block);
    let part = 1usize << 21;
    let state = state_bytes(3 * part + 17);
    for refusals in [1u32, 2, 3] {
        let requests = std::sync::Mutex::new(Vec::new());
        let refused = std::sync::Mutex::new(0u32);
        let mut dest = std::io::Cursor::new(Vec::new());
        let result = crate::full_node::state_helper::download_slices(
            &id,
            state.len(),
            &mut dest,
            &|| Ok(()),
            rtos_api::WireProfile::T0,
            |offset, size, attempt| {
                requests.lock().unwrap().push((offset, size, attempt));
                let bytes = state[offset..offset + size].to_vec();
                let refuse = offset == 2 * part && {
                    let mut count = refused.lock().unwrap();
                    *count += 1;
                    *count <= refusals
                };
                async move {
                    if refuse {
                        return Err(adnl::QuicQueryTimeout::Stream.into());
                    }
                    Ok(bytes)
                }
            },
        )
        .await;
        let requests = requests.into_inner().unwrap();
        let tail = state.len() - 3 * part;
        if refusals <= 2 {
            assert!(result.is_ok(), "{refusals}: {result:?}");
            let mut expected = vec![(0, part, 0), (part, part, 0)];
            expected.extend((0..=refusals).map(|attempt| (2 * part, part, attempt)));
            expected.push((3 * part, tail, 0));
            assert_eq!(requests, expected, "{refusals}: the timed-out slice is asked again");
            assert_eq!(dest.into_inner(), state, "{refusals}: no byte duplicated or lost");
        } else {
            assert!(result.is_err(), "a third timeout of one slice ends the attempt");
            assert_eq!(requests.len(), 2 + 3);
            assert_eq!(dest.into_inner(), state[..2 * part].to_vec(), "only accepted bytes");
        }
    }
}

/// A whole state over native QUIC using the reference fixture's small case.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_persistent_state_whole() {
    let case = "whole_small";
    let size = cpp_state_size(case);
    let (cpp_ok, cpp_slices, cpp_queries) = cpp_download(case);
    assert!(cpp_ok);
    let shard = ShardIdent::masterchain();
    let chain = cpp_chain("small", 1, -1, &[(3, 5)]);
    let block = chain[1].0.clone();
    let mut nodes = vec![];
    for (i, serving) in [false, true, true].into_iter().enumerate() {
        let engine = Arc::new(MemoryBlocks::new(chain.clone()));
        if serving {
            engine.serve_state(&block, state_bytes(size), "");
        }
        nodes.push(wire_node(&format!("wire_pss_{i}"), 4620 + i as u16, &shard, engine).await);
    }
    // Keep the provider's QUIC address usable and its advertised ADNL path idle.
    let idle_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let idle_adnl = adnl::node::IpAddress::from_versioned_string(
        &idle_socket.local_addr().unwrap().to_string(),
        None,
    )
    .unwrap();
    connect_with_adnl_address(&nodes[0], &nodes[1], Some(&idle_adnl));
    connect_with_adnl_address(&nodes[0], &nodes[2], Some(&idle_adnl));
    let outcome = std::panic::AssertUnwindSafe(async {
        let nodes = &nodes;
        let id = PersistentStatePartId::WholeState(block.clone());
        let mut dest = std::io::Cursor::new(Vec::new());
        crate::full_node::state_helper::download_pss_part(
            &id,
            &block,
            &mut dest,
            &nodes[0].full,
            Some(1),
            &|| Ok(()),
        )
        .await
        .unwrap();
        assert_eq!(dest.into_inner(), state_bytes(size), "the state as served");
        // One peer serves the whole sequence in the reference's order: the
        // prepare query, the size query, then exactly its slices.
        let served: Vec<_> =
            nodes[1..].iter().filter(|n| !n.service.test_pss_requests().is_empty()).collect();
        assert_eq!(served.len(), 1, "all requests go to the peer that was asked first");
        let mut expected = vec!["prepare".to_string(), "size".to_string()];
        expected.extend(cpp_slices.iter().map(|(o, s)| format!("{o}+{s}")));
        assert_eq!(served[0].service.test_pss_requests(), expected);
        let constructors: Vec<_> =
            cpp_queries.iter().map(|query| query.rsplit_once('/').unwrap().1).collect();
        assert_eq!(constructors[..2], ["dc44a7f3", "00c1a022"]);
        assert!(constructors[2..].iter().all(|constructor| *constructor == "94271ee8"));

        // Native size replies count their QUIC envelope against the 1024-byte
        // post-prepare cap or the 8 KiB cap for the initial part size query.
        let part = PersistentStatePartId::Part(block.clone(), 0x4000_0000_0000_0000);
        for (id, cap) in [(id, 1024), (part, 8 << 10)] {
            for node in &nodes[1..] {
                node.service.test_pss_reply(
                    nodes[0].key.clone(),
                    rtos_api::ton::ton_node::persistentstateidv2::PersistentStateIdV2 {
                        block: block.clone(),
                        masterchain_block: block.clone(),
                        effective_shard: id.part_prefix() as i64,
                    },
                    None,
                    vec![0; cap],
                );
            }
            let error = nodes[0]
                .full
                .check_persistent_state(&id, &block)
                .await
                .err()
                .expect("oversized native size reply cannot be read");
            let limit =
                error.downcast_ref::<adnl::ResponseLimitExceeded>().expect("wire size limit");
            assert_eq!((limit.limit, limit.actual), (cap, cap + 1));
            for node in &nodes[1..] {
                node.service.test_clear_history_replies();
            }
        }
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

/// A part uses the size and slice requests without a separate prepare query.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_persistent_state_part() {
    let (cpp_ok, _, cpp_queries) = cpp_download("part_3mib");
    assert!(cpp_ok);
    let constructors: Vec<_> =
        cpp_queries.iter().map(|query| query.rsplit_once('/').unwrap().1).collect();
    assert_eq!(constructors[0], "00c1a022");
    assert!(constructors[1..].iter().all(|constructor| *constructor == "94271ee8"));
    let shard = ShardIdent::masterchain();
    let chain = cpp_chain("small", 1, -1, &[(3, 5)]);
    let block = chain[1].0.clone();
    let size = 100;
    let a = wire_node("wire_pss_part_a", 4635, &shard, Arc::new(MemoryBlocks::new(chain.clone())))
        .await;
    let engine = Arc::new(MemoryBlocks::new(chain));
    engine.serve_state(&block, state_bytes(size), "");
    let b = wire_node("wire_pss_part_b", 4636, &shard, engine).await;
    let idle_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let idle_adnl = adnl::node::IpAddress::from_versioned_string(
        &idle_socket.local_addr().unwrap().to_string(),
        None,
    )
    .unwrap();
    connect_with_adnl_address(&a, &b, Some(&idle_adnl));
    let nodes = vec![a, b];
    let outcome = std::panic::AssertUnwindSafe(async {
        let nodes = &nodes;
        let id = PersistentStatePartId::Part(block.clone(), 0x4000_0000_0000_0000);
        let mut dest = std::io::Cursor::new(Vec::new());
        crate::full_node::state_helper::download_pss_part(
            &id,
            &block,
            &mut dest,
            &nodes[0].full,
            Some(1),
            &|| Ok(()),
        )
        .await
        .unwrap();
        assert_eq!(dest.into_inner(), state_bytes(size));
        assert_eq!(
            nodes[1].service.test_pss_requests(),
            vec!["size".to_string(), format!("0+{size}")]
        );
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_persistent_state_not_found() {
    assert!(cpp_value(CPP_DST, "whole_notfound").starts_with("error 651"));
    assert!(cpp_value(CPP_DST, "part_notfound").starts_with("error 651"));
    let shard = ShardIdent::masterchain();
    let chain = cpp_chain("small", 1, -1, &[(3, 5)]);
    let block = chain[1].0.clone();
    let a =
        wire_node("wire_pss_nf_a", 4632, &shard, Arc::new(MemoryBlocks::new(chain.clone()))).await;
    let b = wire_node("wire_pss_nf_b", 4633, &shard, Arc::new(MemoryBlocks::new(chain))).await;
    connect(&a, &b);
    let nodes = vec![a, b];
    let outcome = std::panic::AssertUnwindSafe(async {
        let nodes = &nodes;
        for id in [
            PersistentStatePartId::WholeState(block.clone()),
            PersistentStatePartId::Part(block.clone(), 0x4000_0000_0000_0000),
        ] {
            let found = nodes[0].full.check_persistent_state(&id, &block).await.unwrap();
            assert!(found.is_none(), "{id}: not found is not ready, not an error");
        }
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

#[test]
fn advertised_state_sizes_are_validated() {
    use crate::network::full_node_overlay_client::checked_state_size;
    // The reference requester refuses a zero size after a prepared state.
    assert!(cpp_value(CPP_DST, "whole_zero").starts_with("error"));
    use rtos_api::WireProfile::{Legacy, T0};
    for profile in [Legacy, T0] {
        assert!(checked_state_size(0, profile).is_err());
        assert!(checked_state_size(-1, profile).is_err());
        assert_eq!(checked_state_size(5, profile).unwrap(), 5);
    }
    if let Ok(limit) = usize::try_from(16_u64 << 30) {
        assert_eq!(checked_state_size(limit as i64, T0).unwrap(), limit);
        let error = checked_state_size(limit as i64 + 1, T0).unwrap_err();
        let rejection = error.downcast_ref::<adnl::ResponseLimitExceeded>().unwrap();
        assert_eq!((rejection.limit, rejection.actual), (limit, limit + 1));
        assert_eq!(checked_state_size(limit as i64 + 1, Legacy).unwrap(), limit + 1);
    }
}

// ------------------------------------------------------------ A3-12, A3-14

async fn next_blocks_over_rldp(
    from: &WireNode,
    to: &WireNode,
    prev: &BlockIdExt,
) -> Result<Vec<u8>> {
    let peer = from.client.neighbours().peer(&to.key).unwrap();
    from.client
        .send_rldp_query_raw(
            &adnl::common::TaggedObject {
                object: DownloadNextBlocksFull { prev_block: prev.clone(), max_blocks: 10 },
                #[cfg(feature = "telemetry")]
                tag: 0,
            },
            &peer,
            0,
            true,
        )
        .await
}

async fn query_adnl<D: rtos_api::AnyBoxedSerialize>(
    from: &WireNode,
    to: &WireNode,
    query: TLObject,
) -> Result<Option<D>> {
    let peer = from.client.neighbours().peer(&to.key).unwrap();
    from.client
        .send_adnl_query_to_peer(
            &peer,
            &adnl::common::TaggedTlObject {
                object: query,
                #[cfg(feature = "telemetry")]
                tag: 0,
            },
            Some(3_000),
        )
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_batch_replies_and_admission_refusals() {
    let shard = ShardIdent::masterchain();
    let chain = cpp_chain("small", 1, -1, &[(3, 5), (2, 7), (4, 4)]);
    let prev = chain[0].0.clone();
    // A long window keeps the allowance from refilling during the test.
    let limits = FullNodeRateLimits::new(600.0, 96, 64, 72);
    let a = wire_node_with(
        "wire_adm_a",
        4640,
        &shard,
        Arc::new(MemoryBlocks::new(chain.clone())),
        limits,
    )
    .await;
    let b = wire_node_with("wire_adm_b", 4641, &shard, Arc::new(MemoryBlocks::new(chain)), limits)
        .await;
    connect(&a, &b);
    let nodes = vec![a, b];
    let outcome = std::panic::AssertUnwindSafe(async {
        let (a, b) = (&nodes[0], &nodes[1]);
        // A source holds a quarter of the medium window: 18 batches, each the
        // reference sender's bytes.
        for i in 0..18 {
            let bytes = next_blocks_over_rldp(b, a, &prev).await.unwrap();
            assert_eq!(sha_hex(&bytes), cpp_value(CPP_NBF, "small.max10.sha"), "batch {i}");
        }
        // Then the refusal is answered with the type's empty answer.
        let refused = next_blocks_over_rldp(b, a, &prev).await.unwrap();
        assert_eq!(
            hex::encode(&refused),
            cpp_value(CPP_ADM, "refusalAnswer.downloadNextBlocksFull")
        );
        // Unlisted queries are not limited.
        // This transport may lose a datagram; a limit would refuse every attempt.
        let mut caps: Option<rtos_api::ton::ton_node::Capabilities> = None;
        for _ in 0..3 {
            caps = query_adnl(b, a, GetCapabilities.into_tl_object()).await.unwrap();
            if caps.is_some() {
                break;
            }
        }
        let caps = caps.unwrap();
        assert_eq!((*caps.version_major(), *caps.version_minor()), (3, 2));
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

/// An empty answer is "not ready": the peer stays a good neighbour and keeps
/// its place among the recently good peers, as the reference counts such an
/// outcome as a success.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wire_empty_answers_are_not_peer_faults() {
    let shard = ShardIdent::masterchain();
    let chain = cpp_chain("small", 1, -1, &[(3, 5)]);
    let last = chain[1].0.clone();
    let a =
        wire_node("wire_empty_a", 4646, &shard, Arc::new(MemoryBlocks::new(chain.clone()))).await;
    let b = wire_node("wire_empty_b", 4647, &shard, Arc::new(MemoryBlocks::new(chain))).await;
    connect(&a, &b);
    let nodes = vec![a, b];
    let outcome = std::panic::AssertUnwindSafe(async {
        let (a, b) = (&nodes[0], &nodes[1]);
        // The peer is among the recently good ones.
        b.full.test_mark_active(&a.key);
        let neighbour = b.client.neighbours().peer(&a.key).unwrap();
        let before = neighbour.unreliability();
        // Blocks the peer does not have yet: empty answers.
        let unknown =
            BlockIdExt::with_params(ShardIdent::masterchain(), 9, [9; 32].into(), [9; 32].into());
        for _ in 0..3 {
            assert!(b.full.download_block_full(&unknown, false).await.is_err());
            assert!(b.full.download_next_block_full(&last, false).await.is_err());
        }
        assert_eq!(b.full.test_active_peers(), vec![a.key.clone()], "the peer keeps its place");
        assert!(neighbour.unreliability() <= before, "an empty answer is not a failure");

        let before_invalid = neighbour.unreliability();
        let before_rldp_roundtrip = neighbour.roundtrip_rldp();
        a.service.test_bounded_reply(b.key.clone(), unknown.clone(), true, vec![0; 4]);
        assert!(b.full.download_block_full(&unknown, false).await.is_err());
        assert!(b.full.test_active_peers().is_empty());
        assert_eq!(neighbour.unreliability(), before_invalid + 1);
        assert_eq!(neighbour.roundtrip_rldp(), before_rldp_roundtrip);

        assert!(b.full.download_next_block_full(&last, false).await.is_err());
        assert_eq!(neighbour.unreliability(), before_invalid, "a typed empty reply is successful");
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

/// A block proof download is capped at the reference node's maximum proof
/// size (4 MiB) before any byte is decoded. The node network always runs the
/// T0 profile, so this is the native QUIC path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proof_download_is_capped_at_the_reference_proof_size() {
    use crate::network::full_node_overlay_client::PROOF_DOWNLOAD_BYTES;

    let shard = ShardIdent::masterchain();
    let block = include_bytes!("../../startup_sync/testdata/mc1-block.boc");
    let proof = include_bytes!("../../startup_sync/testdata/mc1-proof.boc");
    let id = BlockIdExt::with_params(
        shard.clone(),
        1,
        rtos_block::read_single_root_boc(block).unwrap().repr_hash().clone(),
        rtos_block::UInt256::calc_file_hash(block),
    );
    let stored = StoredBlock {
        data: block.to_vec(),
        proof: proof.to_vec(),
        has_data: true,
        has_proof: true,
        ..Default::default()
    };
    let chain = vec![(id.clone(), stored)];
    let a = wire_node("wire_proof_cap_a", 4670, &shard, Arc::new(MemoryBlocks::new(chain.clone())))
        .await;
    let b = wire_node("wire_proof_cap_b", 4672, &shard, Arc::new(MemoryBlocks::new(chain))).await;
    connect(&a, &b);
    let nodes = vec![a, b];
    let outcome = std::panic::AssertUnwindSafe(async {
        let (a, b) = (&nodes[0], &nodes[1]);
        assert_eq!(b.network.context().stack.overlay.wire_profile(), rtos_api::WireProfile::T0);
        let served = b.full.download_block_proof(&id, false, false).await.unwrap();
        assert_eq!(served.data(), proof.as_slice());

        let before = a.service.test_bounded_queries();
        a.service.test_bounded_reply(
            b.key.clone(),
            id.clone(),
            false,
            vec![0; PROOF_DOWNLOAD_BYTES],
        );
        let at_cap = b.full.download_block_proof(&id, false, false).await.unwrap_err();
        assert!(
            !at_cap
                .chain()
                .any(|cause| cause.downcast_ref::<adnl::ResponseLimitExceeded>().is_some()),
            "a reply of exactly the cap reaches the decoder: {at_cap:#}"
        );
        assert_eq!(a.service.test_bounded_queries(), before + 1);

        a.service.test_bounded_reply(
            b.key.clone(),
            id.clone(),
            false,
            vec![0; PROOF_DOWNLOAD_BYTES + 1],
        );
        let over = b.full.download_block_proof(&id, false, false).await.unwrap_err();
        assert!(
            over.chain().any(|cause| cause.downcast_ref::<adnl::ResponseLimitExceeded>().is_some()),
            "a reply above the cap must be refused by the transport: {over:#}"
        );
        assert_eq!(a.service.test_bounded_queries(), before + 2);
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_successor_quic_keeps_explicit_empty_separate() {
    use rtos_api::ton::ton_node::DataFull;

    let shard = ShardIdent::masterchain();
    let zero = include_bytes!("../../startup_sync/testdata/zerostate.boc");
    let block = include_bytes!("../../startup_sync/testdata/mc1-block.boc");
    let proof = include_bytes!("../../startup_sync/testdata/mc1-proof.boc");
    let block_id = |seqno, boc: &[u8]| {
        BlockIdExt::with_params(
            shard.clone(),
            seqno,
            rtos_block::read_single_root_boc(boc).unwrap().repr_hash().clone(),
            rtos_block::UInt256::calc_file_hash(boc),
        )
    };
    let predecessor = block_id(0, zero);
    let successor = block_id(1, block);
    let key_block = include_bytes!("../../tests/static/test_master_block_proof/key_block__3082181");
    let key_proof = include_bytes!("../../tests/static/test_master_block_proof/key_proof__3082181");
    let key_id = block_id(3_082_181, key_block);
    let chain = vec![
        (predecessor.clone(), StoredBlock { next: Some(successor.clone()), ..Default::default() }),
        (
            successor.clone(),
            StoredBlock {
                data: block.to_vec(),
                proof: proof.to_vec(),
                has_data: true,
                has_proof: true,
                ..Default::default()
            },
        ),
        (
            key_id.clone(),
            StoredBlock {
                data: key_block.to_vec(),
                proof: key_proof.to_vec(),
                has_data: true,
                has_proof: true,
                key_block: true,
                ..Default::default()
            },
        ),
    ];
    let mut link_only = chain.clone();
    for (_, entry) in &mut link_only[1..] {
        entry.link = std::mem::take(&mut entry.proof);
        entry.has_proof = false;
        entry.has_link = true;
    }
    let from =
        wire_node("wire_startup_probe_from", 4650, &shard, Arc::new(MemoryBlocks::new(link_only)))
            .await;
    let to =
        wire_node("wire_startup_probe_to", 4651, &shard, Arc::new(MemoryBlocks::new(chain))).await;
    let mut key_state = rtos_block::ShardStateUnsplit::default();
    key_state.set_shard(ShardIdent::masterchain());
    key_state.set_seq_no(key_id.seq_no());
    let mut extra = rtos_block::McStateExtra::default();
    extra.after_key_block = true;
    key_state.write_custom(Some(&extra)).unwrap();
    *to.engine.key_provider_state.lock().unwrap() = Some((
        key_id.clone(),
        crate::shard_state::ShardStateStuff::from_state(
            key_id.clone(),
            key_state,
            #[cfg(feature = "telemetry")]
            &crate::collator_test_bundle::create_engine_telemetry(),
            &crate::collator_test_bundle::create_engine_allocated(),
        )
        .unwrap(),
    ));
    connect(&from, &to);
    let nodes = vec![from, to];
    let outcome = std::panic::AssertUnwindSafe(async {
        let (from, to) = (&nodes[0], &nodes[1]);
        let reply =
            from.full.query_next_block_full_over_quic(&predecessor, &to.key, 5_000).await.unwrap();
        let reply_id = match reply {
            DataFull::TonNode_DataFull(value) => value.id,
            DataFull::TonNode_DataFullCompressed(value) => value.id,
            DataFull::TonNode_DataFullCompressedV2(value) => value.id,
            DataFull::TonNode_DataFullEmpty => panic!("Existing successor returned empty"),
        };
        assert_eq!(reply_id, successor);
        let (downloaded, proof) =
            from.full.download_next_block_full(&predecessor, true).await.unwrap();
        assert_eq!(downloaded.id(), &successor);
        assert_eq!(proof.id(), &successor);
        assert!(!proof.is_link());
        let (downloaded, proof) = from.full.download_block_full(&successor, true).await.unwrap();
        assert_eq!(downloaded.id(), &successor);
        assert_eq!(proof.id(), &successor);
        assert!(!proof.is_link());
        let full = from.full.download_block_proof(&successor, false, false).await.unwrap();
        assert_eq!(full.id(), &successor);
        assert!(!full.is_link());
        let link = to.full.download_block_proof(&successor, true, false).await.unwrap();
        assert_eq!(link.id(), &successor);
        assert!(link.is_link());
        assert_eq!(full.data(), link.data());
        let (ids, peer) = from.full.native_key_peek_ids(&predecessor).await.unwrap();
        assert_eq!(ids, vec![key_id.clone()]);
        assert_eq!(peer.id(), &to.key);
        let received = from.full.native_key_peek_proof(&ids[0], &peer).await.unwrap();
        assert_eq!(received.data(), key_proof);
        assert!(!received.is_link());
        let link_only_peer = to.client.neighbours().peer(&from.key).unwrap();
        assert!(to.full.native_key_peek_proof(&ids[0], &link_only_peer).await.is_err());
        let (empty, _) = from.full.native_key_peek_ids(&key_id).await.unwrap();
        assert!(empty.is_empty());
        let key_full = from.full.download_block_proof(&key_id, false, true).await.unwrap();
        assert_eq!(key_full.id(), &key_id);
        assert!(!key_full.is_link());
        let key_link = to.full.download_block_proof(&key_id, true, true).await.unwrap();
        assert_eq!(key_link.id(), &key_id);
        assert!(key_link.is_link());
        assert_eq!(key_full.data(), key_link.data());
        let cap = crate::network::full_node_overlay_client::NetworkDownloadLimits::proof(
            full.data().len() / 2,
            100_000,
            4096,
        );
        let too_long = from
            .full
            .download_block_proof_bounded(&successor, false, false, cap)
            .await
            .err()
            .expect("the raw QUIC proof must exceed the wire cap");
        let rejected = too_long.downcast_ref::<adnl::ResponseLimitExceeded>().unwrap();
        assert_eq!(rejected.limit, cap.wire_bytes);
        assert_eq!(rejected.actual, cap.wire_bytes + 1);
        let unavailable =
            to.full.download_block_proof(&successor, false, false).await.err().unwrap();
        assert!(unavailable.to_string().contains("TonNode_PreparedProofEmpty"));
        let missing_proof = to.full.download_block_full(&successor, true).await.err().unwrap();
        assert!(missing_proof.to_string().contains("does not have a full proof"));
        assert!(to.full.test_active_peers().is_empty());
        let missing_successor_proof =
            to.full.download_next_block_full(&predecessor, true).await.err().unwrap();
        assert!(missing_successor_proof.to_string().contains("does not have a full proof"));
        assert!(to.full.test_active_peers().is_empty());
        assert!(matches!(
            from.full.query_next_block_full_over_quic(&successor, &to.key, 5_000).await.unwrap(),
            DataFull::TonNode_DataFullEmpty
        ));
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t0_zerostate_uses_direct_quic_and_binds_the_full_id() {
    use rtos_block::{read_single_root_boc, write_boc, Serializable, ShardStateUnsplit, UInt256};
    use std::net::UdpSocket;

    let shard = ShardIdent::masterchain();
    let bytes =
        write_boc(&ShardStateUnsplit::with_ident(shard.clone()).serialize().unwrap()).unwrap();
    let root = read_single_root_boc(&bytes).unwrap();
    let id = BlockIdExt::with_params(
        shard.clone(),
        0,
        root.repr_hash().clone(),
        UInt256::calc_file_hash(&bytes),
    );
    let provider_engine = Arc::new(MemoryBlocks::new(vec![(id.clone(), StoredBlock::default())]));
    let requester =
        wire_node("wire_zerostate_requester", 4652, &shard, Arc::new(MemoryBlocks::new(vec![])))
            .await;
    let provider =
        wire_node("wire_zerostate_provider", 4653, &shard, provider_engine.clone()).await;
    // Keep a bound address with no ADNL responder. The public overlay peer
    // remains authenticated and its directly registered QUIC address works.
    let idle_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let idle_address = adnl::node::IpAddress::from_versioned_string(
        &idle_socket.local_addr().unwrap().to_string(),
        None,
    )
    .unwrap();
    connect_with_adnl_address(&requester, &provider, Some(&idle_address));
    let nodes = vec![requester, provider];
    let outcome = std::panic::AssertUnwindSafe(async {
        let requester = &nodes[0];
        assert_eq!(
            requester.network.context().stack.overlay.wire_profile(),
            rtos_api::WireProfile::T0
        );
        let missing = tokio::time::timeout(
            std::time::Duration::from_secs(4),
            requester.full.download_zero_state(&id),
        )
        .await
        .expect("direct T0 prepare must not wait on the unavailable ADNL endpoint")
        .err()
        .expect("unavailable zerostate must be rejected");
        assert!(missing.to_string().contains("NotFoundState"), "{missing}");
        provider_engine.serve_state(&id, bytes.clone(), "");
        let (received, raw) = requester.full.download_zero_state(&id).await.unwrap();
        assert_eq!(received.block_id(), &id);
        assert_eq!(raw, bytes);
        received.verify_zerostate(&id).unwrap();

        // The original file hash must be checked before BOC admission, even
        // when this same peer prepared the exact full zerostate ID.
        let other = ShardStateUnsplit::with_ident(ShardIdent::full(0));
        provider_engine.serve_state(&id, write_boc(&other.serialize().unwrap()).unwrap(), "");
        let mismatch = requester
            .full
            .download_zero_state(&id)
            .await
            .err()
            .expect("mismatched file hash must be rejected");
        assert!(mismatch.to_string().contains("file hash"), "{mismatch}");
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_quic_key_block_request_preserves_typed_error() {
    let shard = ShardIdent::masterchain();
    let raw = include_bytes!("../../startup_sync/testdata/zerostate.boc");
    let root = rtos_block::read_single_root_boc(raw).unwrap();
    let tip = BlockIdExt::with_params(
        shard.clone(),
        0,
        root.repr_hash().clone(),
        rtos_block::UInt256::calc_file_hash(raw),
    );
    let from =
        wire_node("wire_keys_from", 4660, &shard, Arc::new(MemoryBlocks::new(Vec::new()))).await;
    let to = wire_node(
        "wire_keys_to",
        4661,
        &shard,
        Arc::new(MemoryBlocks::new(vec![(tip.clone(), StoredBlock::default())])),
    )
    .await;
    let idle_socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let idle_adnl = adnl::node::IpAddress::from_versioned_string(
        &idle_socket.local_addr().unwrap().to_string(),
        None,
    )
    .unwrap();
    connect_with_adnl_address(&from, &to, Some(&idle_adnl));
    let nodes = vec![from, to];
    let outcome = std::panic::AssertUnwindSafe(async {
        let (from, to) = (&nodes[0], &nodes[1]);
        assert_eq!(from.network.context().stack.overlay.wire_profile(), rtos_api::WireProfile::T0);
        let state = crate::shard_state::ShardStateStuff::deserialize_zerostate(
            tip.clone(),
            raw,
            #[cfg(feature = "telemetry")]
            &to.network.context().engine_telemetry,
            &to.network.context().engine_allocated,
        )
        .unwrap();
        *to.engine.key_provider_state.lock().unwrap() = Some((tip.clone(), state));
        let at_tip = from.full.download_next_key_blocks_ids(&tip, 5).await.unwrap();
        assert!(at_tip.is_empty());

        let mut wrong = tip.clone();
        wrong.file_hash = rtos_block::UInt256::default();
        let error = from.full.download_next_key_blocks_ids(&wrong, 5).await.unwrap_err();
        assert!(error.to_string().contains("the answer carries the error flag"), "{error}");

        // Discovery can authenticate a key without applying its state. The
        // serving side still answers from the applied genesis, as TOS does.
        let mut discovered = tip.clone();
        discovered.seq_no = 2;
        let mut intermediate = tip.clone();
        intermediate.seq_no = 1;
        to.engine.key_provider_state.lock().unwrap().as_mut().unwrap().0 = discovered.clone();
        for requested in [&intermediate, &discovered] {
            let actual = from.full.download_next_key_blocks_ids(requested, 5).await;
            assert!(
                actual.is_ok_and(|ids| ids.is_empty()),
                "an anchor above the applied key must receive a successful empty reply: {requested}"
            );
        }
        let error = from.full.download_next_key_blocks_ids(&wrong, 5).await.unwrap_err();
        assert!(error.to_string().contains("the answer carries the error flag"), "{error}");
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_next_masterchain_batch_downloads_consecutive_full_proofs() {
    native_next_masterchain_batch_fixture(false, 4662).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_next_masterchain_batch_keeps_the_applied_prefix_of_a_bad_suffix() {
    native_next_masterchain_batch_fixture(true, 4664).await;
}

async fn native_next_masterchain_batch_fixture(malformed_suffix: bool, port: u16) {
    let shard = ShardIdent::masterchain();
    let fixtures = [
        (
            3_082_181,
            include_bytes!("../../tests/static/test_master_block_proof/key_block__3082181")
                .as_slice(),
            include_bytes!("../../tests/static/test_master_block_proof/key_proof__3082181")
                .as_slice(),
        ),
        (
            3_082_182,
            include_bytes!("../../tests/static/test_master_block_proof/block__3082182").as_slice(),
            include_bytes!("../../tests/static/test_master_block_proof/proof__3082182").as_slice(),
        ),
        (
            3_082_183,
            include_bytes!("../../tests/static/test_master_block_proof/block__3082183").as_slice(),
            include_bytes!("../../tests/static/test_master_block_proof/proof__3082183").as_slice(),
        ),
    ];
    let ids: Vec<_> = fixtures
        .iter()
        .map(|(seqno, block, _)| {
            BlockIdExt::with_params(
                shard.clone(),
                *seqno,
                rtos_block::read_single_root_boc(block).unwrap().repr_hash().clone(),
                rtos_block::UInt256::calc_file_hash(block),
            )
        })
        .collect();
    let chain = fixtures
        .iter()
        .enumerate()
        .map(|(i, (_, block, proof))| {
            (
                ids[i].clone(),
                StoredBlock {
                    data: block.to_vec(),
                    proof: if malformed_suffix && i == 2 {
                        fixtures[1].2.to_vec()
                    } else {
                        proof.to_vec()
                    },
                    has_data: true,
                    has_proof: true,
                    next: ids.get(i + 1).cloned(),
                    ..Default::default()
                },
            )
        })
        .collect();
    let from = wire_node(
        &format!("wire_batch_requester_{port}"),
        port,
        &shard,
        Arc::new(MemoryBlocks::new(vec![])),
    )
    .await;
    let to = wire_node(
        &format!("wire_batch_provider_{port}"),
        port + 1,
        &shard,
        Arc::new(MemoryBlocks::new(chain)),
    )
    .await;
    connect(&from, &to);
    let nodes = vec![from, to];
    let outcome = std::panic::AssertUnwindSafe(async {
        let mut batch =
            nodes[0].full.download_native_next_masterchain(&ids[0]).await.unwrap().unwrap();
        assert_eq!(batch.entries.len(), 2);
        if malformed_suffix {
            let mut predecessor = rtos_block::ShardStateUnsplit::with_ident(shard.clone());
            predecessor.set_seq_no(ids[0].seq_no());
            let context = nodes[0].network.context();
            let engine = Arc::new(BatchApplyFixture {
                state: crate::shard_state::ShardStateStuff::from_state(
                    ids[0].clone(),
                    predecessor,
                    #[cfg(feature = "telemetry")]
                    &context.engine_telemetry,
                    &context.engine_allocated,
                )
                .unwrap(),
                blocks: MemoryBlocks::new(vec![(
                    ids[1].clone(),
                    StoredBlock { has_data: true, has_proof: true, ..Default::default() },
                )]),
                applied: Default::default(),
            });
            let applied = crate::full_node::shard_client::apply_native_masterchain_batch(
                &(engine.clone() as Arc<dyn EngineOperations>),
                &ids[0],
                batch,
            )
            .await
            .unwrap();
            assert_eq!(applied, ids[1]);
            assert_eq!(*engine.applied.lock().unwrap(), vec![ids[1].clone()]);
            assert!(nodes[0].full.test_active_peers().is_empty());
            return;
        }
        let engine: Arc<dyn EngineOperations> = nodes[0].engine.clone();
        let mut prev = &ids[0];
        let entries = std::mem::take(&mut batch.entries);
        for (entry, expected) in entries.into_iter().zip(&ids[1..]) {
            let (block, proof) = batch.decode(&engine, entry, prev).await.unwrap();
            assert_eq!(block.id(), expected);
            assert_eq!(proof.id(), expected);
            assert!(!proof.is_link());
            assert_eq!(&block.construct_prev_id().unwrap().0, prev);
            prev = expected;
        }
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

struct BatchApplyFixture {
    state: Arc<crate::shard_state::ShardStateStuff>,
    blocks: MemoryBlocks,
    applied: std::sync::Mutex<Vec<BlockIdExt>>,
}

#[async_trait::async_trait]
impl EngineOperations for BatchApplyFixture {
    fn check_stop(&self) -> bool {
        false
    }

    fn load_shard_client_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        Ok(None)
    }

    fn load_block_handle(&self, id: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
        self.blocks.load_block_handle(id)
    }

    async fn wait_state(
        self: Arc<Self>,
        id: &BlockIdExt,
        _: Option<u64>,
        _: bool,
    ) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
        assert_eq!(id, self.state.block_id());
        Ok(self.state.clone())
    }

    async fn check_masterchain_proof(
        &self,
        proof: &crate::block_proof::BlockProofStuff,
    ) -> Result<()> {
        assert!(!proof.is_link());
        // These paired fixtures predate the current validator-set commitment.
        // The isolated native replay exercises signature checking and real application.
        proof.virtualize_block()?;
        Ok(())
    }

    async fn apply_block(
        self: Arc<Self>,
        handle: &Arc<BlockHandle>,
        block: &crate::block::BlockStuff,
        mc_seq_no: u32,
        pre_apply: bool,
    ) -> Result<()> {
        assert_eq!(handle.id(), block.id());
        assert_eq!(mc_seq_no, handle.id().seq_no());
        assert!(!pre_apply);
        self.applied.lock().unwrap().push(handle.id().clone());
        Ok(())
    }
}

/// The native responses and the original predecessor state are generated from
/// retained Epoch-5 archives. The state BOC is too large for the test source tree.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires RTOS_NATIVE_V2_FIXTURES and RTOS_NATIVE_V2_PREDECESSOR"]
async fn native_next_masterchain_v2_uses_the_just_applied_state() {
    let dir = std::path::PathBuf::from(std::env::var_os("RTOS_NATIVE_V2_FIXTURES").unwrap());
    let initial = std::fs::read(std::env::var_os("RTOS_NATIVE_V2_PREDECESSOR").unwrap()).unwrap();
    let profile = rtos_api::WireProfile::T0;
    let mut ids = Vec::new();
    let mut entries = Vec::new();
    let mut expected_roots = Vec::new();
    for seq in [564911, 564912] {
        let fixture = dir.join(format!("mc{seq}"));
        let wire = std::fs::read(fixture.join("algorithm-2.tl")).unwrap();
        let reply: rtos_api::ton::ton_node::DataFull = profile.deserialize_value(&wire).unwrap();
        assert_eq!(profile.serialize(&reply).unwrap(), wire);
        let rtos_api::ton::ton_node::DataFull::TonNode_DataFullCompressedV2(value) = &reply else {
            panic!("C++ vector is not DataFullCompressedV2");
        };
        ids.push(value.id.clone());
        entries.push(reply);
        let state = std::fs::read(fixture.join("applied-state.boc")).unwrap();
        let root = rtos_block::read_single_root_boc(&state).unwrap();
        expected_roots.push(root.repr_hash().clone());
    }
    let entry = match &entries[0] {
        rtos_api::ton::ton_node::DataFull::TonNode_DataFullCompressedV2(value) => value,
        _ => unreachable!(),
    };
    let proof =
        crate::block_proof::BlockProofStuff::deserialize(&entry.id, entry.proof.clone(), false)
            .unwrap();
    let previous = crate::block::construct_and_check_prev_stuff(
        &proof.virtualize_block().unwrap().1,
        &entry.id,
        false,
    )
    .unwrap()
    .1
    .prev
    .remove(0);
    assert_eq!(previous.seq_no(), 564910);
    let shard = ShardIdent::masterchain();
    let from =
        wire_node("wire_v2_batch_requester", 4666, &shard, Arc::new(MemoryBlocks::new(vec![])))
            .await;
    let to = wire_node_with_consumer(
        "wire_v2_batch_provider",
        4667,
        &shard,
        Arc::new(MemoryBlocks::new(vec![])),
        FullNodeRateLimits::default(),
        Some(Arc::new(V2BatchProvider { previous: previous.clone(), entries })),
    )
    .await;
    connect(&from, &to);
    let nodes = vec![from, to];
    let outcome = std::panic::AssertUnwindSafe(async {
        let context = nodes[0].network.context().clone();
        let initial = crate::shard_state::ShardStateStuff::deserialize_state(
            previous.clone(),
            &initial,
            #[cfg(feature = "telemetry")]
            &context.engine_telemetry,
            &context.engine_allocated,
        )
        .unwrap();
        let engine = Arc::new(V2BatchEngine {
            blocks: MemoryBlocks::new(
                ids.iter()
                    .cloned()
                    .map(|id| {
                        (id, StoredBlock { has_data: true, has_proof: true, ..Default::default() })
                    })
                    .collect(),
            ),
            context,
            state: std::sync::Mutex::new(initial),
            decoded_from: std::sync::Mutex::new(Vec::new()),
            applied_roots: std::sync::Mutex::new(Vec::new()),
        });
        let batch =
            nodes[0].full.download_native_next_masterchain(&previous).await.unwrap().unwrap();
        assert_eq!(batch.entries.len(), 2);
        let applied = crate::full_node::shard_client::apply_native_masterchain_batch(
            &(engine.clone() as Arc<dyn EngineOperations>),
            &previous,
            batch,
        )
        .await
        .unwrap();
        assert_eq!(applied, ids[1]);
        assert_eq!(*engine.decoded_from.lock().unwrap(), [previous, ids[0].clone()]);
        assert_eq!(*engine.applied_roots.lock().unwrap(), expected_roots);
    })
    .catch_unwind()
    .await;
    finish(nodes, outcome).await;
}

struct V2BatchProvider {
    previous: BlockIdExt,
    entries: Vec<rtos_api::ton::ton_node::DataFull>,
}

#[async_trait::async_trait]
impl Subscriber for V2BatchProvider {
    async fn try_consume_query(&self, query: TLObject, _: &AdnlPeers) -> Result<QueryResult> {
        let request = match query.downcast::<DownloadNextBlocksFull>() {
            Ok(request) => request,
            Err(query) => return Ok(QueryResult::Rejected(query)),
        };
        assert_eq!(request.prev_block, self.previous);
        QueryResult::consume(
            rtos_api::ton::ton_node::nextblocksfull::NextBlocksFull {
                blocks: self.entries.clone(),
            },
            #[cfg(feature = "telemetry")]
            None,
        )
    }
}

struct V2BatchEngine {
    blocks: MemoryBlocks,
    context: Arc<crate::network::node_network::NetworkContext>,
    state: std::sync::Mutex<Arc<crate::shard_state::ShardStateStuff>>,
    decoded_from: std::sync::Mutex<Vec<BlockIdExt>>,
    applied_roots: std::sync::Mutex<Vec<rtos_block::UInt256>>,
}

#[async_trait::async_trait]
impl EngineOperations for V2BatchEngine {
    fn check_stop(&self) -> bool {
        false
    }

    fn load_shard_client_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        Ok(None)
    }

    fn load_block_handle(&self, id: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
        self.blocks.load_block_handle(id)
    }

    async fn load_and_pin_state(
        &self,
        id: &BlockIdExt,
    ) -> Result<crate::shard_states_keeper::PinnedShardStateGuard> {
        let state = self.state.lock().unwrap().clone();
        assert_eq!(state.block_id(), id);
        self.decoded_from.lock().unwrap().push(id.clone());
        Ok(crate::shard_states_keeper::PinnedShardStateGuard::from_owned_test_state(state))
    }

    async fn wait_state(
        self: Arc<Self>,
        id: &BlockIdExt,
        _: Option<u64>,
        _: bool,
    ) -> Result<Arc<crate::shard_state::ShardStateStuff>> {
        let state = self.state.lock().unwrap().clone();
        assert_eq!(state.block_id(), id);
        Ok(state)
    }

    async fn check_masterchain_proof(
        &self,
        proof: &crate::block_proof::BlockProofStuff,
    ) -> Result<()> {
        let state = self.state.lock().unwrap().clone();
        proof.check_with_master_state(&state)
    }

    async fn apply_block(
        self: Arc<Self>,
        handle: &Arc<BlockHandle>,
        block: &crate::block::BlockStuff,
        mc_seq_no: u32,
        pre_apply: bool,
    ) -> Result<()> {
        assert_eq!(handle.id(), block.id());
        assert_eq!(mc_seq_no, block.id().seq_no());
        assert!(!pre_apply);
        let mut state = self.state.lock().unwrap();
        let (root, _) = block.block()?.read_state_update()?.apply_for(state.root_cell())?;
        self.applied_roots.lock().unwrap().push(root.repr_hash().clone());
        *state = crate::shard_state::ShardStateStuff::from_root_cell(
            block.id().clone(),
            root,
            #[cfg(feature = "telemetry")]
            &self.context.engine_telemetry,
            &self.context.engine_allocated,
        )?;
        Ok(())
    }
}
