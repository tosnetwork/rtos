// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A non-channel packet that names its source key with `from` is accepted only
//! when its signature verifies under that key. These tests drive real datagrams
//! through a started node's receive path and observe what reaches subscribers.
use super::*;
use std::{collections::BTreeSet, net::UdpSocket};
use tokio::sync::mpsc;

struct Recorder(mpsc::UnboundedSender<Vec<u8>>);

#[async_trait::async_trait]
impl Subscriber for Recorder {
    async fn try_consume_custom(&self, data: &[u8], _peers: &AdnlPeers) -> Result<bool> {
        self.0.send(data.to_vec()).map_err(|_| error!("recorder closed"))?;
        Ok(true)
    }
}

struct StartedNode(Arc<AdnlNode>);
impl Drop for StartedNode {
    fn drop(&mut self) {
        self.0.tasks.close();
    }
}

enum Signing<'a> {
    /// Signed by the key the packet names.
    Valid,
    /// Signed by another key.
    By(&'a Arc<dyn KeyOption>),
    /// Correct length, arbitrary bytes.
    Garbage,
    /// No signature at all.
    Unsigned,
}

fn packet_to(
    receiver: &Arc<dyn KeyOption>,
    source: &Arc<dyn KeyOption>,
    payload: &[u8],
    signing: Signing<'_>,
) -> Result<Vec<u8>> {
    let mut pkt = AdnlPacketContents {
        rand1: AdnlNode::gen_rand().into(),
        from: Some(source.try_into()?),
        from_short: Some(AdnlIdShort { id: UInt256::with_array(*source.id().data()) }),
        message: Some(AdnlCustomMessage { data: payload.to_vec().into() }.into_boxed()),
        rand2: AdnlNode::gen_rand().into(),
        ..Default::default()
    };
    let to_sign = serialize_boxed(&pkt.clone().into_boxed())?;
    pkt.signature = match signing {
        Signing::Valid => Some(source.sign(&to_sign)?),
        Signing::By(other) => Some(other.sign(&to_sign)?),
        Signing::Garbage => Some(vec![0x5a; 64].into()),
        Signing::Unsigned => None,
    };
    let mut data = serialize_boxed(&pkt.into_boxed())?;
    let ephemeral = Ed25519KeyOption::<ZeroizingBytes>::generate()?;
    AdnlHandshake::build_packet(&mut data, &ephemeral, receiver, None)?;
    Ok(data)
}

async fn received_within(
    rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    wanted: &[u8],
    seen: &mut BTreeSet<Vec<u8>>,
) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(data)) => {
                let found = data == wanted;
                seen.insert(data);
                if found {
                    return true;
                }
            }
            Ok(None) | Err(_) => return false,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn from_keyed_packet_is_delivered_only_with_a_valid_signature() {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let reservation = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    let (_, config) = AdnlNodeConfig::from_ip_address_and_private_keys(
        &format!("127.0.0.1:{port}"),
        vec![([71; 32], 0)],
    )
    .unwrap();
    let node = StartedNode(
        AdnlNode::with_config(
            config,
            #[cfg(feature = "dump")]
            None,
        )
        .await
        .unwrap(),
    );
    drop(reservation);
    let (tx, mut rx) = mpsc::unbounded_channel();
    node.0.start_over_udp(vec![Arc::new(Recorder(tx))]).await.unwrap();

    let receiver = node.0.key_by_tag(0).unwrap();
    let source = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[72; 32]).unwrap();
    let impostor = Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[73; 32]).unwrap();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let source_address = IpAddress::from_versioned_string(
        &format!("127.0.0.1:{}", socket.local_addr().unwrap().port()),
        None,
    )
    .unwrap();
    // A known peer: the packet takes the `from` path without an address list,
    // so the signature check is the only thing between it and the subscriber.
    node.0.add_peer(receiver.id(), &source_address, None, &source).unwrap();
    let destination = (Ipv4Addr::LOCALHOST, port);

    let refused: [(&[u8], Signing<'_>); 3] = [
        (b"forged-garbage-signature", Signing::Garbage),
        (b"forged-other-signer", Signing::By(&impostor)),
        (b"forged-unsigned", Signing::Unsigned),
    ];
    for (payload, signing) in refused {
        let data = packet_to(&receiver, &source, payload, signing).unwrap();
        socket.send_to(&data, destination).unwrap();
    }
    // Give the refused packets time to be fully processed before the control.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let accepted: &[u8] = b"valid-signature";
    let data = packet_to(&receiver, &source, accepted, Signing::Valid).unwrap();
    socket.send_to(&data, destination).unwrap();

    let mut seen = BTreeSet::new();
    let delivered = received_within(&mut rx, accepted, &mut seen).await;
    // Anything still queued behind the control is collected too.
    tokio::time::sleep(Duration::from_millis(300)).await;
    while let Ok(data) = rx.try_recv() {
        seen.insert(data);
    }
    node.0.stop_checked().await.unwrap();
    assert!(delivered, "positive control: a correctly signed packet must be delivered");
    let expected: BTreeSet<Vec<u8>> = [accepted.to_vec()].into_iter().collect();
    assert_eq!(
        seen.iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect::<Vec<_>>(),
        expected.iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect::<Vec<_>>(),
        "only the correctly signed packet may reach a subscriber"
    );
}
