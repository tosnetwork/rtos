/*
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 */
//! A private overlay authorizes its listed members before their ADNL
//! addresses are resolved, as the reference overlay does: it inserts every
//! listed node as a permanent peer at creation and checks only that list.
//! An unlisted peer stays refused.

use super::*;
use crate::node::{AdnlNode, AdnlNodeConfig};

async fn node(seed: u8) -> (Arc<AdnlNode>, Arc<OverlayNode>) {
    let _socket_lifecycle = crate::test_process::socket_lifecycle().await;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let (_, config) = AdnlNodeConfig::from_ip_address_and_private_keys(
        &format!("127.0.0.1:{port}"),
        vec![([seed; 32], 0)],
    )
    .unwrap();
    let adnl = AdnlNode::with_config(
        config,
        #[cfg(feature = "dump")]
        None,
    )
    .await
    .unwrap();
    let overlay = OverlayNode::with_params_and_profile(
        adnl.clone(),
        &[seed; 32],
        0,
        rtos_api::WireProfile::T0,
    )
    .unwrap();
    (adnl, overlay)
}

fn ping_bundle(overlay_id: &Arc<OverlayShortId>) -> Vec<TLObject> {
    vec![
        OverlayQuery { overlay: UInt256::with_array(*overlay_id.data()) }.into_tl_object(),
        Ping.into_tl_object(),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listed_member_without_address_is_authorized() {
    let (adnl, node) = node(0x41).await;
    let local = adnl.key_by_tag(0).unwrap();
    let listed = KeyId::from_data([0x51; 32]);
    let unlisted = KeyId::from_data([0x52; 32]);
    let id = OverlayShortId::from_data([0x61; 32]);
    assert!(node
        .add_private_overlay(
            OverlayParams::with_id_only(&id),
            &local,
            &[local.id().clone(), listed.clone()],
            true,
            None,
        )
        .unwrap());
    let overlay = node.get_overlay(&id, "test").unwrap();
    // The listed member has no ADNL address: it is pending, not known.
    assert!(!overlay.known_peers.all().contains(&listed));
    overlay.check_peer(&listed, None).unwrap();
    overlay.check_peer(local.id(), None).unwrap();
    assert!(overlay.check_peer(&unlisted, None).is_err());

    // The inbound query path answers the listed member and refuses the other.
    let answer = node
        .try_consume_query_bundle(
            ping_bundle(&id),
            &AdnlPeers::with_keys(local.id().clone(), listed.clone()),
        )
        .await
        .unwrap();
    assert!(matches!(answer, QueryResult::Consumed(QueryAnswer::Ready(Some(_)))));
    let refused = node
        .try_consume_query_bundle(
            ping_bundle(&id),
            &AdnlPeers::with_keys(local.id().clone(), unlisted.clone()),
        )
        .await;
    assert!(refused.is_err());
    adnl.stop_checked().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_overlay_keeps_no_member_list() {
    let (adnl, node) = node(0x42).await;
    let id = OverlayShortId::from_data([0x62; 32]);
    assert!(node.add_local_workchain_overlay(OverlayParams::with_id_only(&id)).unwrap());
    let overlay = node.get_overlay(&id, "test").unwrap();
    assert!(overlay.private_members.get().is_none());
    overlay.check_peer(&KeyId::from_data([0x53; 32]), None).unwrap();
    adnl.stop_checked().await.unwrap();
}
