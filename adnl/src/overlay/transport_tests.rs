// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: LGPL-2.0-or-later
use super::*;
use crate::node::AdnlNodeConfig;
use rtos_block::{Ed25519KeyOption, ZeroizingBytes};
use std::collections::BTreeMap;

#[derive(Default)]
struct Edge {
    messages: std::sync::Mutex<Vec<Vec<u8>>>,
    methods: std::sync::Mutex<Vec<BroadcastTransportMethod>>,
}
#[async_trait::async_trait]
impl OverlayBroadcastTransport for Edge {
    fn has_peer(&self, _: &[u8; 32], _: &[u8; 32]) -> bool {
        true
    }
    async fn send_message(
        &self,
        data: &[u8],
        _: &AdnlPeers,
        method: BroadcastTransportMethod,
    ) -> Result<()> {
        self.messages.lock().unwrap().push(data.to_vec());
        self.methods.lock().unwrap().push(method);
        Ok(())
    }
}
fn key(seed: u8) -> Arc<dyn KeyOption> {
    Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[seed; 32]).unwrap()
}
async fn node(seed: u8) -> (Arc<AdnlNode>, Arc<OverlayNode>, Arc<dyn KeyOption>) {
    node_with_clock(seed, Arc::new(SystemBroadcastClock)).await
}
async fn node_with_clock(
    seed: u8,
    clock: Arc<dyn BroadcastClock>,
) -> (Arc<AdnlNode>, Arc<OverlayNode>, Arc<dyn KeyOption>) {
    let (_, config) =
        AdnlNodeConfig::from_ip_address_and_private_keys("127.0.0.1:0", vec![([seed; 32], 0)])
            .unwrap();
    let adnl = AdnlNode::with_config(
        config,
        #[cfg(feature = "dump")]
        None,
    )
    .await
    .unwrap();
    let overlay = OverlayNode::with_params_profile_and_clock(
        adnl.clone(),
        &[0; 32],
        0,
        rtos_api::WireProfile::T0,
        clock,
    )
    .unwrap();
    (adnl, overlay, key(seed))
}

struct QuicOverlaySubscriber(std::sync::Weak<OverlayNode>);

#[async_trait::async_trait]
impl Subscriber for QuicOverlaySubscriber {
    async fn try_consume_custom(&self, data: &[u8], peers: &AdnlPeers) -> Result<bool> {
        let Some(overlay) = self.0.upgrade() else {
            return Ok(false);
        };
        overlay.try_consume_custom(data, peers).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_tos_broadcasts_origin_and_relay_over_authenticated_quic() {
    let id = OverlayShortId::from_data([190; 32]);
    let mut nodes = Vec::new();
    for seed in 191..=193 {
        let (adnl, overlay, key) = node(seed).await;
        let quic = QuicNode::new(
            vec![Arc::new(QuicOverlaySubscriber(Arc::downgrade(&overlay)))],
            tokio_util::sync::CancellationToken::new(),
            tokio::runtime::Handle::current(),
            None,
        );
        quic.add_key(&[seed; 32], key.id(), "127.0.0.1:0".parse().unwrap()).unwrap();
        overlay.set_quic(quic.clone()).unwrap();
        overlay.use_quic_for_ordinary_broadcasts().unwrap();
        nodes.push((adnl, overlay, key, quic));
    }
    let routes: [&[usize]; 3] = [&[1], &[0, 2], &[1]];
    for (index, (adnl, overlay, key, _)) in nodes.iter().enumerate() {
        let mut neighbours = Vec::new();
        for &neighbour in routes[index] {
            let (remote_adnl, _, remote_key, remote_quic) = &nodes[neighbour];
            let quic_address = remote_quic.local_addr(remote_key.id()).unwrap();
            let quic_address =
                IpAddress::from_versioned_string(&quic_address.to_string(), None).unwrap();
            adnl.add_peer(key.id(), remote_adnl.ip_address_adnl(), Some(&quic_address), remote_key)
                .unwrap();
            neighbours.push(remote_key.id().clone());
        }
        overlay
            .add_fixed_member_overlay(
                OverlayParams::with_id_only(&id),
                key,
                &neighbours,
                OverlayPrivacyRules::new(MAX_SIMPLE_BROADCAST_SIZE, 3, BTreeMap::new()),
            )
            .unwrap();
    }
    let outcome = async {
        let mut relay = nodes[1].1.subscribe_broadcast(&id)?;
        let mut receiver = nodes[2].1.subscribe_broadcast(&id)?;
        for subscription in [&mut relay, &mut receiver] {
            let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
        }
        // No ADNL socket is started. The destination is reachable only from the
        // intermediate peer, so successful delivery also exercises QUIC relay.
        for (fec, size) in [(false, 40), (true, 1500), (false, MAX_SIMPLE_BROADCAST_SIZE as usize)]
        {
            let data = vec![size as u8; size];
            let tagged = TaggedByteSlice {
                object: &data,
                #[cfg(feature = "telemetry")]
                tag: 0,
            };
            if fec {
                nodes[0].1.broadcast_fec(&id, &tagged, None, 0).await?;
            } else {
                nodes[0].1.broadcast(&id, &tagged, None, 0, AdnlSendMethod::Fast).await?;
            }
            for (hop, subscription) in [("relay", &mut relay), ("destination", &mut receiver)] {
                let result = tokio::time::timeout(Duration::from_secs(4), subscription.recv())
                    .await
                    .map_err(|_| error!("{hop} did not receive the {size}-byte broadcast"))??
                    .ok_or_else(|| error!("Broadcast closed"))?;
                assert_eq!(result.data, data);
                assert_eq!(result.recv_from, *nodes[0].2.id());
                assert_eq!(result.packets > 1, fec);
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let result = tokio::time::timeout(Duration::from_secs(15), outcome).await;
    for (adnl, overlay, _, quic) in nodes {
        let generation = overlay.overlay_generation(&id).unwrap();
        overlay.delete_private_overlay_checked(&generation).await.unwrap();
        quic.shutdown_and_wait().await.unwrap();
        adnl.stop_checked().await.unwrap();
    }
    result.unwrap().unwrap();
}

#[tokio::test]
async fn owned_broadcast_transport_is_bound_before_generation_and_drains() {
    let (adnl, node, source) = node(201).await;
    let edge = Arc::new(Edge::default());
    node.install_broadcast_transport(edge.clone()).unwrap();
    let id = OverlayShortId::from_data([202; 32]);
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &source,
        &[key(203).id().clone()],
        OverlayPrivacyRules::new(1024, 3, BTreeMap::new()),
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let data = TaggedByteSlice {
        object: b"owned transport",
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    let sent = node.broadcast(&id, &data, None, 0, AdnlSendMethod::Fast).await.unwrap();
    assert_eq!(sent.send_to, 1);
    assert_eq!(edge.messages.lock().unwrap().len(), 1);
    assert!(node.install_broadcast_transport(Arc::new(Edge::default())).is_err());
    node.delete_private_overlay_checked(&generation).await.unwrap();
    assert!(node.broadcast(&id, &data, None, 0, AdnlSendMethod::Fast).await.is_err());
    assert_eq!(edge.messages.lock().unwrap().len(), 1);
    adnl.stop_checked().await.unwrap();

    // A first binding after an overlay already exists must also be refused:
    // that generation would otherwise retain a different edge than new ones.
    let (adnl, node, source) = self::node(204).await;
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &source,
        &[],
        OverlayPrivacyRules::new(1024, 3, BTreeMap::new()),
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let late = node.install_broadcast_transport(Arc::new(Edge::default())).is_err();
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    assert!(late);
}

/// The largest simple broadcast, framed as the QUIC message a neighbour reads,
/// fits the reference node's default inbound QUIC allowance (5120 bytes: the
/// 4096-byte broadcast limit plus a 1024-byte envelope), which every neighbour
/// grants without raising it. It does not fit the former 2048-byte default.
#[tokio::test]
async fn largest_simple_broadcast_fits_the_reference_default_quic_allowance() {
    const REFERENCE_DEFAULT_QUIC_PEER_MTU: usize = 5120;
    const FORMER_REFERENCE_DEFAULT_QUIC_PEER_MTU: usize = 2048;
    let (adnl, node, source) = node(207).await;
    let edge = Arc::new(Edge::default());
    node.install_broadcast_transport(edge.clone()).unwrap();
    let id = OverlayShortId::from_data([208; 32]);
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &source,
        &[key(209).id().clone()],
        OverlayPrivacyRules::new(MAX_SIMPLE_BROADCAST_SIZE, 3, BTreeMap::new()),
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let payload = vec![0x5a; MAX_SIMPLE_BROADCAST_SIZE as usize];
    let data = TaggedByteSlice {
        object: &payload,
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    let sent = node.broadcast(&id, &data, None, 0, AdnlSendMethod::Fast).await.unwrap();
    let messages = edge.messages.lock().unwrap().clone();
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();

    assert_eq!(sent.send_to, 1);
    assert_eq!(messages.len(), 1, "one simple broadcast message, not FEC parts");
    let wire = serialize_boxed(
        &rtos_api::ton::quic::request::Message { data: messages[0].clone().into() }.into_boxed(),
    )
    .unwrap();
    println!("EVIDENCE largest simple broadcast QUIC wire={}", wire.len());
    assert!(wire.len() <= REFERENCE_DEFAULT_QUIC_PEER_MTU, "{}", wire.len());
    assert!(wire.len() > FORMER_REFERENCE_DEFAULT_QUIC_PEER_MTU, "{}", wire.len());
}

#[tokio::test]
async fn fixed_member_rules_ignore_source_certificate_and_explicit_fec_stays_fec() {
    let (adnl, node, source) = node(205).await;
    let edge = Arc::new(Edge::default());
    node.install_broadcast_transport(edge.clone()).unwrap();
    let id = OverlayShortId::from_data([206; 32]);
    let issuer = key(207);
    let ephemeral = key(208);
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &source,
        &[key(209).id().clone()],
        OverlayPrivacyRules::new(
            0,
            0,
            BTreeMap::from([(*issuer.id().data(), 1024), (*source.id().data(), 1024)]),
        ),
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let certificate = OverlayCertificate::sign(
        &issuer,
        id.data(),
        ephemeral.id().data(),
        Version::get() + 3600,
        1024,
        3,
    )
    .unwrap();
    node.update_certificate(&id, ephemeral.id(), Some(certificate)).unwrap();
    let data = TaggedByteSlice {
        object: &[9; 50],
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    assert!(node.broadcast_fec(&id, &data, Some(&ephemeral), 0).await.is_err());
    assert!(edge.messages.lock().unwrap().is_empty());
    node.broadcast_fec(&id, &data, Some(&source), 0).await.unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(packet) = edge.messages.lock().unwrap().first().cloned() {
                break packet;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    let (_, offset) = rtos_api::WireProfile::T0.deserialize_with_suffix(&packet).unwrap();
    let payload = rtos_api::WireProfile::T0
        .deserialize(&packet[offset..])
        .unwrap()
        .downcast::<Broadcast>()
        .unwrap();
    assert!(matches!(payload, Broadcast::Overlay_BroadcastFec(_)));
}

#[tokio::test]
async fn tos_fec_source_decodes_own_parts_and_completes_four_symbol_waves() {
    let (adnl, node, source) = node(210).await;
    let edge = Arc::new(Edge::default());
    node.install_broadcast_transport(edge.clone()).unwrap();
    let id = OverlayShortId::from_data([211; 32]);
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &source,
        &[key(212).id().clone()],
        OverlayPrivacyRules::new(2048, 3, BTreeMap::new()),
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let mut subscription = node.subscribe_broadcast(&id).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
    let mut observations = Vec::new();
    for size in [50, 1500] {
        let data = vec![size as u8; size];
        let tagged = TaggedByteSlice {
            object: &data,
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        let sent = node.broadcast_fec(&id, &tagged, None, 0).await.unwrap();
        let decoded = tokio::time::timeout(Duration::from_secs(1), subscription.recv()).await;
        observations.push((size, sent.packets, decoded, edge.messages.lock().unwrap().len()));
    }
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    for (index, (size, packets, received, emitted)) in observations.into_iter().enumerate() {
        let received = received.expect("source bypassed its decoder").unwrap().unwrap();
        assert_eq!(received.data, vec![size as u8; size]);
        assert_eq!(received.recv_from, *source.id());
        assert_eq!(packets, 4);
        assert_eq!(emitted, (index + 1) * 4);
    }
}

struct CountingCheck {
    calls: std::sync::atomic::AtomicUsize,
    accept: std::sync::atomic::AtomicBool,
}
#[async_trait::async_trait]
impl PublicBroadcastCheck for CountingCheck {
    async fn check_broadcast(&self, _: &Arc<KeyId>, _: &[u8]) -> Result<()> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.accept.load(Ordering::SeqCst) {
            Ok(())
        } else {
            fail!("application refused")
        }
    }
}

#[tokio::test]
async fn tos_local_simple_and_fec_check_application_once_before_delivery_and_relay() {
    let (adnl, node, source) = node(213).await;
    let edge = Arc::new(Edge::default());
    node.install_broadcast_transport(edge.clone()).unwrap();
    let id = OverlayShortId::from_data([214; 32]);
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &source,
        &[key(215).id().clone()],
        OverlayPrivacyRules::new(2048, 1, BTreeMap::new()),
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let check = Arc::new(CountingCheck { calls: 0.into(), accept: true.into() });
    node.set_broadcast_check(&id, Some(check.clone())).unwrap();
    let mut subscription = node.subscribe_broadcast(&id).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
    let mut observations = Vec::new();
    for fec in [false, true] {
        for accept in [true, false] {
            check.accept.store(accept, Ordering::SeqCst);
            let before = check.calls.load(Ordering::SeqCst);
            let emitted = edge.messages.lock().unwrap().len();
            let data = [fec as u8, accept as u8];
            let tagged = TaggedByteSlice {
                object: &data,
                #[cfg(feature = "telemetry")]
                tag: 0,
            };
            let sent = if fec {
                node.broadcast_fec(&id, &tagged, None, 0).await
            } else {
                node.broadcast(&id, &tagged, None, 0, AdnlSendMethod::Fast).await
            };
            let received =
                tokio::time::timeout(Duration::from_millis(100), subscription.recv()).await;
            observations.push((
                fec,
                accept,
                sent.is_ok(),
                received.ok().and_then(|r| r.ok().flatten()).map(|r| r.data),
                check.calls.load(Ordering::SeqCst) - before,
                edge.messages.lock().unwrap().len() - emitted,
            ));
        }
    }
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    for (fec, accept, sent, received, calls, emitted) in observations {
        assert!(sent, "TOS source admission completes before the asynchronous application verdict");
        assert_eq!(calls, 1, "fec={fec}, accept={accept}");
        assert_eq!(received, accept.then(|| vec![fec as u8, accept as u8]));
        assert_eq!(
            emitted,
            if accept {
                if fec {
                    4
                } else {
                    1
                }
            } else {
                0
            }
        );
    }
}

async fn first_packet(edge: &Edge) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(packet) = edge.messages.lock().unwrap().first().cloned() {
                break packet;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap()
}
fn broadcast_payload(packet: &[u8]) -> Broadcast {
    let (_, offset) = rtos_api::WireProfile::T0.deserialize_with_suffix(packet).unwrap();
    rtos_api::WireProfile::T0.deserialize(&packet[offset..]).unwrap().downcast().unwrap()
}

#[tokio::test]
async fn tos_twostep_mode_gates_ingress_and_keeps_signing_source_distinct_from_adnl() {
    use crate::common::Subscriber;
    let (sender_adnl, sender, sender_key) = node(216).await;
    let (receiver_adnl, receiver, receiver_key) = node(217).await;
    let signing_key = key(218);
    let edge = Arc::new(Edge::default());
    sender.install_broadcast_transport(edge.clone()).unwrap();
    receiver.install_broadcast_transport(Arc::new(Edge::default())).unwrap();
    let id = OverlayShortId::from_data([219; 32]);
    let rules = OverlayPrivacyRules::new(2048, 3, BTreeMap::new());
    sender
        .add_fixed_member_overlay_with_options(
            OverlayParams::with_id_only(&id),
            &sender_key,
            &[receiver_key.id().clone()],
            rules.clone(),
            FixedMemberOverlayOptions { twostep: true, ..Default::default() },
        )
        .unwrap();
    receiver
        .add_fixed_member_overlay(
            OverlayParams::with_id_only(&id),
            &receiver_key,
            &[sender_key.id().clone()],
            rules.clone(),
        )
        .unwrap();
    let sender_generation = sender.overlay_generation(&id).unwrap();
    let old_generation = receiver.overlay_generation(&id).unwrap();
    let data = TaggedByteSlice {
        object: b"separate signing source",
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    sender.broadcast_fec(&id, &data, Some(&signing_key), 1).await.unwrap();
    let packet = first_packet(&edge).await;
    let peers = AdnlPeers::with_keys(receiver_key.id().clone(), sender_key.id().clone());
    let disabled = receiver.try_consume_custom(&packet, &peers).await.is_err();
    receiver.delete_private_overlay_checked(&old_generation).await.unwrap();
    receiver
        .add_fixed_member_overlay_with_options(
            OverlayParams::with_id_only(&id),
            &receiver_key,
            &[sender_key.id().clone()],
            rules,
            FixedMemberOverlayOptions { twostep: true, ..Default::default() },
        )
        .unwrap();
    let receiver_generation = receiver.overlay_generation(&id).unwrap();
    let mut subscription = receiver.subscribe_broadcast(&id).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
    let consumed = receiver.try_consume_custom(&packet, &peers).await;
    let delivered = tokio::time::timeout(Duration::from_secs(1), subscription.recv()).await;
    sender.delete_private_overlay_checked(&sender_generation).await.unwrap();
    receiver.delete_private_overlay_checked(&receiver_generation).await.unwrap();
    sender_adnl.stop_checked().await.unwrap();
    receiver_adnl.stop_checked().await.unwrap();
    assert!(disabled);
    assert!(consumed.unwrap());
    let delivered = delivered.unwrap().unwrap().unwrap();
    assert_eq!(delivered.recv_from, *signing_key.id());
    assert_ne!(delivered.recv_from, *sender_key.id());
    assert_eq!(delivered.data, data.object);
    assert!(matches!(
        edge.methods.lock().unwrap().first(),
        Some(BroadcastTransportMethod::Sender { reliable: true })
    ));
}

#[tokio::test]
async fn tos_twostep_selection_uses_five_intermediates_half_recovery_and_no_twostep_flag() {
    let mut observations = Vec::new();
    for (neighbours, size, flags) in [(4, 513, 0), (5, 513, 0), (7, 2000, 1), (1, 50, 256)] {
        let (adnl, node, source) = node(220).await;
        let edge = Arc::new(Edge::default());
        node.install_broadcast_transport(edge.clone()).unwrap();
        let id = OverlayShortId::from_data([221; 32]);
        let peers = (0..neighbours).map(|i| key(222 + i).id().clone()).collect::<Vec<_>>();
        node.add_fixed_member_overlay_with_options(
            OverlayParams::with_id_only(&id),
            &source,
            &peers,
            OverlayPrivacyRules::new(4096, 3, BTreeMap::new()),
            FixedMemberOverlayOptions { twostep: true, ..Default::default() },
        )
        .unwrap();
        let generation = node.overlay_generation(&id).unwrap();
        let bytes = vec![size as u8; size];
        let data = TaggedByteSlice {
            object: &bytes,
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        node.broadcast_fec(&id, &data, None, flags).await.unwrap();
        let payload = broadcast_payload(&first_packet(&edge).await);
        observations.push((neighbours, flags, payload));
        node.delete_private_overlay_checked(&generation).await.unwrap();
        adnl.stop_checked().await.unwrap();
    }
    for (neighbours, flags, payload) in observations {
        match (neighbours, flags, payload) {
            (4, 0, Broadcast::Overlay_BroadcastTwostepSimple(_)) => (),
            (5, 0, Broadcast::Overlay_BroadcastTwostepFec(v)) => assert_eq!(v.part.len(), 257),
            (7, 1, Broadcast::Overlay_BroadcastTwostepFec(v)) => assert_eq!(v.part.len(), 667),
            (1, 256, Broadcast::Overlay_BroadcastFec(v)) => assert_eq!(v.flags, 0),
            value => panic!("wrong TOS carrier/threshold: {value:?}"),
        }
    }
}

#[tokio::test]
async fn tos_twostep_without_sender_falls_back_to_ordinary_fec() {
    let (adnl, node, source) = node(230).await;
    let id = OverlayShortId::from_data([231; 32]);
    node.add_fixed_member_overlay_with_options(
        OverlayParams::with_id_only(&id),
        &source,
        &[key(232).id().clone()],
        OverlayPrivacyRules::new(1024, 3, BTreeMap::new()),
        FixedMemberOverlayOptions { twostep: true, ..Default::default() },
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let enabled = node
        .get_overlay(&id, "sender fallback test")
        .unwrap()
        .overlay_type
        .twostep_sender_enabled();
    let mut subscription = node.subscribe_broadcast(&id).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
    let data = TaggedByteSlice {
        object: &[3; 50],
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    let sent = node.broadcast_fec(&id, &data, None, 0).await;
    let received = tokio::time::timeout(Duration::from_secs(1), subscription.recv()).await;
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    assert!(!enabled, "missing sender must disable two-step, as in CPP");
    assert_eq!(sent.unwrap().packets, 4);
    assert_eq!(received.unwrap().unwrap().unwrap().data, data.object);
}

#[derive(Default)]
struct RepairEdge {
    edge: Edge,
    queries: std::sync::atomic::AtomicUsize,
    entered: tokio::sync::Notify,
}
#[async_trait::async_trait]
impl OverlayBroadcastTransport for RepairEdge {
    fn has_peer(&self, _: &[u8; 32], _: &[u8; 32]) -> bool {
        true
    }
    async fn send_message(
        &self,
        data: &[u8],
        peers: &AdnlPeers,
        method: BroadcastTransportMethod,
    ) -> Result<()> {
        self.edge.send_message(data, peers, method).await
    }
    async fn query(
        &self,
        data: &[u8],
        _: &AdnlPeers,
        answer_limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        assert!(!data.is_empty());
        assert!(answer_limit > 0);
        self.queries.fetch_add(1, Ordering::AcqRel);
        self.entered.notify_one();
        std::future::pending().await
    }
}
fn edge_plumtree_policy(original_sender: bool) -> PlumtreeConfig {
    PlumtreeConfig {
        authorized_keys: BTreeMap::new(),
        max_untrusted_size: 1 << 20,
        untrusted_flags: 3,
        fixed_members: true,
        original_sender,
        eager_limit: if original_sender { 1 } else { 4 },
        max_retained_bytes: 32 << 20,
        max_broadcasts: 1024,
    }
}

#[tokio::test]
async fn plumtree_owned_edge_publishes_native_carriers_and_cancels_pending_repair() {
    let id = OverlayShortId::from_data([235; 32]);
    let (adnl_a, a, source) = node(236).await;
    let (adnl_b, b, receiver) = node(237).await;
    let edge_a = Arc::new(Edge::default());
    let edge_b = Arc::new(RepairEdge::default());
    a.install_broadcast_transport(edge_a.clone()).unwrap();
    b.install_broadcast_transport(edge_b.clone()).unwrap();
    for (node, local, remote) in [(&a, &source, &receiver), (&b, &receiver, &source)] {
        node.add_fixed_member_overlay(
            OverlayParams::with_id_only(&id),
            local,
            &[remote.id().clone()],
            OverlayPrivacyRules::new(1 << 20, 3, BTreeMap::new()),
        )
        .unwrap();
    }
    let ga = a.overlay_generation(&id).unwrap();
    let gb = b.overlay_generation(&id).unwrap();
    // The actual subscription must be active, not just allocated.
    assert!(a
        .configure_plumtree(&id, edge_plumtree_policy(true), &tokio::runtime::Handle::current())
        .is_err());
    let mut sa = a.subscribe_broadcast(&id).unwrap();
    let mut sb = b.subscribe_broadcast(&id).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(1), sa.recv()).await;
    let _ = tokio::time::timeout(Duration::from_millis(1), sb.recv()).await;
    a.configure_plumtree(&id, edge_plumtree_policy(true), &tokio::runtime::Handle::current())
        .unwrap();
    b.configure_plumtree(&id, edge_plumtree_policy(false), &tokio::runtime::Handle::current())
        .unwrap();
    let invalid = a
        .broadcast_plumtree(
            &id,
            &source,
            rtos_api::ton::overlay::Certificate::Overlay_EmptyCertificate,
            0,
            Some([1; 32]),
            &[],
        )
        .await
        .unwrap_err();
    assert!(matches!(
        invalid.downcast_ref::<PlumtreeRefusal>(),
        Some(PlumtreeRefusal::InvalidSendSize)
    ));
    let unauthorized = a
        .broadcast_plumtree(
            &id,
            &source,
            rtos_api::ton::overlay::Certificate::Overlay_EmptyCertificate,
            1,
            Some([1; 32]),
            &[7; 50],
        )
        .await
        .unwrap_err();
    assert!(matches!(
        unauthorized.downcast_ref::<PlumtreeRefusal>(),
        Some(PlumtreeRefusal::SourceNotAllowed)
    ));
    assert!(edge_a.messages.lock().unwrap().is_empty());
    assert!(tokio::time::timeout(Duration::from_millis(1), sa.recv()).await.is_err());
    for fec in [false, true] {
        let data = vec![if fec { 9 } else { 7 }; if fec { 6000 } else { 50 }];
        a.broadcast_plumtree(
            &id,
            &source,
            rtos_api::ton::overlay::Certificate::Overlay_EmptyCertificate,
            0,
            if fec { None } else { Some(rtos_block::sha256_digest(&data)) },
            &data,
        )
        .await
        .unwrap();
        let delivered = tokio::time::timeout(Duration::from_secs(1), sa.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(delivered.data, data);
        assert_eq!(delivered.recv_from, source.id().clone());
    }
    let messages = edge_a.messages.lock().unwrap().clone();
    assert_eq!(messages.len(), 46, "one simple plus45native FEC advertisements");
    assert!(edge_a
        .methods
        .lock()
        .unwrap()
        .iter()
        .all(|m| matches!(m, BroadcastTransportMethod::Sender { reliable: true })));
    for message in &messages {
        let (_, offset) = rtos_api::WireProfile::T0.deserialize_with_suffix(message).unwrap();
        assert!(matches!(
            rtos_api::WireProfile::T0
                .deserialize(&message[offset..])
                .unwrap()
                .downcast::<rtos_api::ton::overlay::Broadcast>()
                .unwrap(),
            rtos_api::ton::overlay::Broadcast::Overlay_BroadcastPlumtreeIHave(_)
        ));
    }
    let peers = AdnlPeers::with_keys(receiver.id().clone(), source.id().clone());
    b.try_consume_custom(&messages[0], &peers).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), edge_b.entered.notified()).await.unwrap();
    assert_eq!(edge_b.queries.load(Ordering::Acquire), 1);
    // Deleting this generation must cancel the indefinitely blocked edge query.
    tokio::time::timeout(Duration::from_secs(1), b.delete_private_overlay_checked(&gb))
        .await
        .unwrap()
        .unwrap();
    assert!(sb.recv().await.unwrap().is_none());
    a.delete_private_overlay_checked(&ga).await.unwrap();
    adnl_a.stop_checked().await.unwrap();
    adnl_b.stop_checked().await.unwrap();
}

struct SignBoundaryClock(f64);
impl BroadcastClock for SignBoundaryClock {
    fn unix_seconds(&self) -> f64 {
        self.0
    }
}

#[tokio::test]
async fn tos_broadcast_dates_cross_signed_boundary_without_overflow_or_false_age() {
    let boundary = f64::from(i32::MAX);
    for (source_offset, receiver_offset, accepted) in [
        (-1.0, -1.0, true),
        (1.0, -1.0, true),
        (-1.0, 1.0, true),
        (19.0, -1.0, true),
        (20.0, -1.0, false),
    ] {
        let (adnl_a, a, source) =
            node_with_clock(238, Arc::new(SignBoundaryClock(boundary + source_offset))).await;
        let (adnl_b, b, receiver) =
            node_with_clock(239, Arc::new(SignBoundaryClock(boundary + receiver_offset))).await;
        let id = OverlayShortId::from_data([240; 32]);
        let edge_a = Arc::new(Edge::default());
        let edge_b = Arc::new(Edge::default());
        a.install_broadcast_transport(edge_a.clone()).unwrap();
        b.install_broadcast_transport(edge_b).unwrap();
        for (node, local, remote) in [(&a, &source, &receiver), (&b, &receiver, &source)] {
            node.add_fixed_member_overlay(
                OverlayParams::with_id_only(&id),
                local,
                &[remote.id().clone()],
                OverlayPrivacyRules::new(4096, 3, BTreeMap::new()),
            )
            .unwrap();
        }
        let ga = a.overlay_generation(&id).unwrap();
        let gb = b.overlay_generation(&id).unwrap();
        let mut subscription = b.subscribe_broadcast(&id).unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
        let mut observations = Vec::new();
        for (fec, size) in [(false, 50), (true, 1500)] {
            edge_a.messages.lock().unwrap().clear();
            let data = vec![size as u8; size];
            let tagged = TaggedByteSlice {
                object: &data,
                #[cfg(feature = "telemetry")]
                tag: 0,
            };
            if fec {
                a.broadcast_fec(&id, &tagged, None, 0).await.unwrap();
            } else {
                a.broadcast(&id, &tagged, None, 0, AdnlSendMethod::Fast).await.unwrap();
            }
            // FEC publication is an owned worker; observe its completed wave
            // before handing messages to the other node.
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if edge_a.messages.lock().unwrap().len() >= if fec { 4 } else { 1 } {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let messages = edge_a.messages.lock().unwrap().clone();
            assert!(!messages.is_empty());
            let peers = AdnlPeers::with_keys(receiver.id().clone(), source.id().clone());
            for message in &messages {
                b.try_consume_custom(message, &peers).await.unwrap();
            }
            let received =
                tokio::time::timeout(Duration::from_millis(100), subscription.recv()).await;
            observations.push((data, received.ok().and_then(|v| v.unwrap())));
        }
        a.delete_private_overlay_checked(&ga).await.unwrap();
        b.delete_private_overlay_checked(&gb).await.unwrap();
        adnl_a.stop_checked().await.unwrap();
        adnl_b.stop_checked().await.unwrap();
        for (data, received) in observations {
            assert_eq!(
                received.map(|v| v.data),
                if accepted { Some(data) } else { None },
                "source offset {source_offset}, receiver offset {receiver_offset}"
            );
        }
    }
}

#[derive(Default)]
struct UnicastApplication(std::sync::Mutex<Vec<(Vec<u8>, [u8; 32])>>);
#[async_trait::async_trait]
impl Subscriber for UnicastApplication {
    async fn try_consume_custom(&self, data: &[u8], peers: &AdnlPeers) -> Result<bool> {
        self.0.lock().unwrap().push((data.to_vec(), *peers.other().data()));
        Ok(true)
    }
}

#[tokio::test]
async fn tos_unicast_delivers_inner_payload_and_transport_source_after_membership() {
    use rtos_api::{
        ton::overlay::{broadcast::Unicast, Broadcast},
        IntoBoxed,
    };
    let (adnl, node, local) = node(241).await;
    let peer = key(242);
    let id = OverlayShortId::from_data([243; 32]);
    node.install_broadcast_transport(Arc::new(Edge::default())).unwrap();
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &local,
        &[peer.id().clone()],
        OverlayPrivacyRules::new(0, 0, BTreeMap::new()),
    )
    .unwrap();
    // Neither broadcast source rules nor receive-broadcast flags apply to
    // unicast. The authenticated transport peer must still be a member.
    node.set_member_flags(&id, 3, 0).unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let app = Arc::new(UnicastApplication::default());
    node.add_consumer(&id, app.clone()).unwrap();
    let prefix = node.get_overlay(&id, "unicast test").unwrap().message_prefix.clone();
    let nested = rtos_api::WireProfile::T0
        .serialize(&Unicast { data: b"nested".to_vec() }.into_boxed())
        .unwrap();
    let payloads = [Vec::new(), b"opaque\0\xffpayload".to_vec(), nested];
    let mut results = Vec::new();
    for payload in &payloads {
        let message: Broadcast = Unicast { data: payload.clone() }.into_boxed();
        let mut bytes = prefix.clone();
        bytes.extend(rtos_api::WireProfile::T0.serialize(&message).unwrap());
        let peers = AdnlPeers::with_keys(local.id().clone(), peer.id().clone());
        results.push(node.try_consume_custom(&bytes, &peers).await);
        // Repeated unicasts are messages, not deduplicated broadcasts.
        results.push(node.try_consume_custom(&bytes, &peers).await);
        let unknown = AdnlPeers::with_keys(local.id().clone(), key(244).id().clone());
        results.push(node.try_consume_custom(&bytes, &unknown).await);
    }
    for control in [
        rtos_api::ton::overlay::fec::broadcast::Received { hash: [7; 32].into() }.into_boxed(),
        rtos_api::ton::overlay::fec::broadcast::Completed { hash: [8; 32].into() }.into_boxed(),
    ] {
        let mut bytes = prefix.clone();
        bytes.extend(rtos_api::WireProfile::T0.serialize(&control).unwrap());
        results.push(
            node.try_consume_custom(
                &bytes,
                &AdnlPeers::with_keys(local.id().clone(), peer.id().clone()),
            )
            .await,
        );
    }
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    for result in results {
        assert!(result.unwrap());
    }
    let expected: Vec<_> = payloads
        .iter()
        .flat_map(|payload| std::iter::repeat_n((payload.clone(), *peer.id().data()), 2))
        .collect();
    assert_eq!(*app.0.lock().unwrap(), expected);
}

#[derive(Default)]
struct AddressedEdge {
    sent: std::sync::Mutex<Vec<(Arc<KeyId>, Vec<u8>)>>,
}
#[async_trait::async_trait]
impl OverlayBroadcastTransport for AddressedEdge {
    fn has_peer(&self, _: &[u8; 32], _: &[u8; 32]) -> bool {
        true
    }
    async fn send_message(
        &self,
        data: &[u8],
        peers: &AdnlPeers,
        _: BroadcastTransportMethod,
    ) -> Result<()> {
        self.sent.lock().unwrap().push((peers.other().clone(), data.to_vec()));
        Ok(())
    }
}
impl AddressedEdge {
    async fn wait_for(&self, count: usize) -> Vec<(Arc<KeyId>, Vec<u8>)> {
        let wait = async {
            loop {
                let sent = self.sent.lock().unwrap().clone();
                if sent.len() >= count {
                    break sent;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(2), wait).await.unwrap()
    }
}

/// Destinations of every first hop a two-step origin sends, with its carrier.
async fn twostep_first_hops(
    seed: u8,
    peers: &[Arc<KeyId>],
    relays: &[Arc<KeyId>],
    size: usize,
) -> (Vec<Arc<KeyId>>, Vec<Broadcast>) {
    let (adnl, node, source) = node(seed).await;
    let edge = Arc::new(AddressedEdge::default());
    node.install_broadcast_transport(edge.clone()).unwrap();
    let id = OverlayShortId::from_data([seed; 32]);
    assert!(node
        .add_private_overlay_with_twostep_relays(
            OverlayParams::with_id_only(&id),
            &source,
            peers,
            false,
            None,
            relays,
        )
        .unwrap());
    let generation = node.overlay_generation(&id).unwrap();
    let bytes = vec![7u8; size];
    let data = TaggedByteSlice {
        object: &bytes,
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    let info = node.broadcast_twostep(&id, &data, None, 0, Vec::new()).await.unwrap();
    // Both carriers send one first-hop packet per destination.
    let packets = edge.wait_for(info.send_to as usize).await;
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    let mut dsts: Vec<_> = packets.iter().map(|(dst, _)| dst.clone()).collect();
    dsts.sort_unstable_by(|a, b| a.data().cmp(b.data()));
    (dsts, packets.iter().map(|(_, packet)| broadcast_payload(packet)).collect())
}

fn sorted(ids: &[Arc<KeyId>]) -> Vec<Arc<KeyId>> {
    let mut ids = ids.to_vec();
    ids.sort_unstable_by(|a, b| a.data().cmp(b.data()));
    ids
}

#[tokio::test]
async fn twostep_first_hop_reaches_current_total_set_and_never_observers() {
    let current = (0..5).map(|i| key(100 + i).id().clone()).collect::<Vec<_>>();
    let observers = (0..2).map(|i| key(110 + i).id().clone()).collect::<Vec<_>>();
    let members = current.iter().chain(&observers).cloned().collect::<Vec<_>>();
    // FEC carrier: k derives from the five relays, one part per relay.
    let (dsts, carriers) = twostep_first_hops(120, &members, &current, 2000).await;
    assert_eq!(dsts, sorted(&current));
    let mut seqnos = Vec::new();
    for carrier in carriers {
        match carrier {
            Broadcast::Overlay_BroadcastTwostepFec(v) => {
                assert_eq!(v.part.len(), 1000, "k=(5-1)/2 over the relay set only");
                seqnos.push(v.seqno);
            }
            other => panic!("expected two-step FEC, got {other:?}"),
        }
    }
    seqnos.sort_unstable();
    assert_eq!(seqnos, vec![0, 1, 2, 3, 4]);
    // Simple carrier: the same relay set.
    let (dsts, carriers) = twostep_first_hops(121, &members, &current, 100).await;
    assert_eq!(dsts, sorted(&current));
    assert!(carriers.iter().all(|c| matches!(c, Broadcast::Overlay_BroadcastTwostepSimple(_))));
    // The local node in the snapshot is allowed and never addressed.
    let with_local = current.iter().cloned().chain([key(122).id().clone()]).collect::<Vec<_>>();
    let (dsts, _) = twostep_first_hops(122, &members, &with_local, 100).await;
    assert_eq!(dsts, sorted(&current));
}

#[tokio::test]
async fn twostep_without_relay_snapshot_takes_legacy_relays() {
    let current = (0..3).map(|i| key(130 + i).id().clone()).collect::<Vec<_>>();
    let observers = (0..3).map(|i| key(140 + i).id().clone()).collect::<Vec<_>>();
    let members = current.iter().chain(&observers).cloned().collect::<Vec<_>>();
    // No snapshot: every member is a first-hop relay, and six members reach
    // the FEC threshold that three relays would not.
    let (dsts, carriers) = twostep_first_hops(150, &members, &[], 2000).await;
    assert_eq!(dsts, sorted(&members));
    assert!(carriers.iter().all(|c| matches!(c, Broadcast::Overlay_BroadcastTwostepFec(_))));
    // A snapshot naming a non-member is refused as a whole.
    let stranger = key(160).id().clone();
    let bad = current.iter().cloned().chain([stranger]).collect::<Vec<_>>();
    let (dsts, _) = twostep_first_hops(151, &members, &bad, 100).await;
    assert_eq!(dsts, sorted(&members));
    // Three relays fall below the FEC threshold: a simple carrier to them only.
    let (dsts, carriers) = twostep_first_hops(152, &members, &current, 2000).await;
    assert_eq!(dsts, sorted(&current));
    assert!(carriers.iter().all(|c| matches!(c, Broadcast::Overlay_BroadcastTwostepSimple(_))));
}

#[tokio::test]
async fn twostep_relay_rebroadcasts_first_hop_to_observers() {
    let (source_adnl, source, source_key) = node(170).await;
    let (relay_adnl, relay, relay_key) = node(171).await;
    let others = (0..3).map(|i| key(172 + i).id().clone()).collect::<Vec<_>>();
    let observers = (0..2).map(|i| key(180 + i).id().clone()).collect::<Vec<_>>();
    let id = OverlayShortId::from_data([185; 32]);
    let source_edge = Arc::new(AddressedEdge::default());
    let relay_edge = Arc::new(AddressedEdge::default());
    source.install_broadcast_transport(source_edge.clone()).unwrap();
    relay.install_broadcast_transport(relay_edge.clone()).unwrap();
    let current = [source_key.id().clone(), relay_key.id().clone()]
        .into_iter()
        .chain(others.iter().cloned())
        .collect::<Vec<_>>();
    let all = current.iter().chain(&observers).cloned().collect::<Vec<_>>();
    let peers_of = |me: &Arc<KeyId>| all.iter().filter(|p| *p != me).cloned().collect::<Vec<_>>();
    for (node, key) in [(&source, &source_key), (&relay, &relay_key)] {
        node.add_private_overlay_with_twostep_relays(
            OverlayParams::with_id_only(&id),
            key,
            &peers_of(key.id()),
            false,
            None,
            &current,
        )
        .unwrap();
    }
    let source_generation = source.overlay_generation(&id).unwrap();
    let relay_generation = relay.overlay_generation(&id).unwrap();
    let data = TaggedByteSlice {
        object: &[9u8; 100],
        #[cfg(feature = "telemetry")]
        tag: 0,
    };
    source.broadcast_twostep(&id, &data, None, 0, Vec::new()).await.unwrap();
    let first_hops = source_edge.wait_for(current.len() - 1).await;
    let to_relay = first_hops
        .iter()
        .find(|(dst, _)| dst == relay_key.id())
        .map(|(_, packet)| packet.clone())
        .unwrap();
    let mut subscription = relay.subscribe_broadcast(&id).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
    let peers = AdnlPeers::with_keys(relay_key.id().clone(), source_key.id().clone());
    assert!(relay.try_consume_custom(&to_relay, &peers).await.unwrap());
    let delivered = tokio::time::timeout(Duration::from_secs(1), subscription.recv()).await;
    let relayed = relay_edge.wait_for(all.len() - 2).await;
    source.delete_private_overlay_checked(&source_generation).await.unwrap();
    relay.delete_private_overlay_checked(&relay_generation).await.unwrap();
    source_adnl.stop_checked().await.unwrap();
    relay_adnl.stop_checked().await.unwrap();
    assert_eq!(delivered.unwrap().unwrap().unwrap().data, data.object);
    let first: Vec<_> = first_hops.iter().map(|(dst, _)| dst.clone()).collect();
    assert!(observers.iter().all(|o| !first.contains(o)), "observer was a first-hop relay");
    let mut relayed: Vec<_> = relayed.into_iter().map(|(dst, _)| dst).collect();
    relayed.sort_unstable_by(|a, b| a.data().cmp(b.data()));
    // The relay forwards to every member except the source and itself.
    let mut expected = others.iter().chain(&observers).cloned().collect::<Vec<_>>();
    expected.sort_unstable_by(|a, b| a.data().cmp(b.data()));
    assert_eq!(relayed, expected);
}

/// Takes payloads that begin with `R` and remembers how each arrived.
#[derive(Default)]
struct TakingConsumer(std::sync::Mutex<Vec<([u8; 32], bool, usize, i32, Vec<u8>)>>);
impl SimpleBroadcastConsumer for TakingConsumer {
    fn take(&self, facts: &SimpleBroadcastFacts<'_>, data: &[u8]) -> bool {
        if !data.starts_with(b"R") {
            return false;
        }
        self.0.lock().unwrap().push((
            *facts.source.data(),
            facts.source_key_ed25519,
            facts.signature_length,
            facts.flags,
            data.to_vec(),
        ));
        true
    }
}

/// What the consumer takes never enters the shared queue and is relayed all
/// the same; a broadcast it does not take, one sent as FEC and one whose source
/// needs the application's approval go the ordinary way. What was taken is
/// forgotten like any other broadcast, so a flood of it holds no memory.
#[tokio::test]
async fn a_direct_consumer_takes_simple_broadcasts_without_stopping_their_relay() {
    let (adnl, node, source) = node(216).await;
    let edge = Arc::new(Edge::default());
    node.install_broadcast_transport(edge.clone()).unwrap();
    let id = OverlayShortId::from_data([217; 32]);
    node.add_fixed_member_overlay(
        OverlayParams::with_id_only(&id),
        &source,
        &[key(218).id().clone()],
        OverlayPrivacyRules::new(
            2048,
            1,
            BTreeMap::from([(*source.id().data(), MAX_SIMPLE_BROADCAST_SIZE)]),
        ),
    )
    .unwrap();
    let generation = node.overlay_generation(&id).unwrap();
    let consumer = Arc::new(TakingConsumer::default());
    node.set_simple_broadcast_consumer(&id, consumer.clone()).unwrap();
    assert!(node.set_simple_broadcast_consumer(&id, consumer.clone()).is_err());
    assert_eq!(node.broadcast_neighbour_count(&id).unwrap(), 1);
    let check = Arc::new(CountingCheck { calls: 0.into(), accept: false.into() });
    node.set_broadcast_check(&id, Some(check.clone())).unwrap();
    let mut subscription = node.subscribe_broadcast(&id).unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
    let mut observed = Vec::new();
    let overlay = node.get_overlay(&id, "the overlay of the test").unwrap();
    let remembered = || overlay.owned_broadcasts.iter().map(|entry| *entry.key());
    let mut taken_ids = Vec::new();
    for (data, fec, signer) in [
        (&b"Record"[..], false, &source),
        (b"other", false, &source),
        (b"R as fec", true, &source),
        (b"R of a stranger", false, &key(219)),
    ] {
        let tagged = TaggedByteSlice {
            object: data,
            #[cfg(feature = "telemetry")]
            tag: 0,
        };
        let emitted = edge.messages.lock().unwrap().len();
        if fec {
            node.broadcast_fec(&id, &tagged, Some(signer), 0).await.unwrap();
        } else {
            node.broadcast(&id, &tagged, Some(signer), 0, AdnlSendMethod::Fast).await.unwrap();
        }
        let queued = tokio::time::timeout(Duration::from_millis(200), subscription.recv())
            .await
            .ok()
            .and_then(|result| result.ok().flatten())
            .map(|info| info.data);
        observed.push((
            queued.is_some(),
            consumer.0.lock().unwrap().len(),
            edge.messages.lock().unwrap().len() > emitted,
        ));
        if taken_ids.is_empty() {
            taken_ids.extend(remembered());
        }
    }
    // The overlay keeps the latest broadcasts beyond their time. As many as it
    // keeps count as expired already, so each further one is due at its time.
    overlay.purge_broadcasts_count.store(Overlay::MAX_BROADCAST_LOG, Ordering::Relaxed);
    let purge_time = Duration::from_secs(Overlay::TIMEOUT_ONE_TIME_BROADCAST_SEC);
    let deadline = Instant::now() + purge_time + Duration::from_secs(20);
    let held = || taken_ids.iter().any(|id| overlay.owned_broadcasts.get(id).is_some());
    let held_at_first = held();
    while held() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let held_at_last = held();
    drop(overlay);
    node.delete_private_overlay_checked(&generation).await.unwrap();
    adnl.stop_checked().await.unwrap();
    assert_eq!(
        observed,
        // queued, taken so far, relayed
        [(false, 1, true), (true, 1, true), (true, 1, true), (false, 1, false)]
    );
    assert_eq!(check.calls.load(Ordering::SeqCst), 1);
    assert_eq!((taken_ids.len(), held_at_first, held_at_last), (1, true, false));
    let taken = consumer.0.lock().unwrap();
    assert_eq!(taken[0], (*source.id().data(), true, 64, 0, b"Record".to_vec()));
}
