/*
 * RTOS project modifications (2026-10-10): project and crate naming; explicit target wire profile integration; owned consumer readiness and authenticated finality recovery.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::*;
use crate::test_helper::create_network;
use adnl::{common::TaggedTlObject, node::IpAddress};
use rtos_api::{
    ton::{adnl::Pong as AdnlPongBoxed, rpc::adnl::Ping as AdnlPing},
    AnyBoxedSerialize,
};
use rtos_block::{Ed25519KeyOption, ZeroizingBytes};

#[test]
fn test_calc_new_shards() {
    let result = calc_new_shards(0, 1).unwrap();
    assert_eq!(result.len(), 2);
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x4000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xc000_0000_0000_0000).unwrap()
    ));

    let result = calc_new_shards(0, 2).unwrap();
    assert_eq!(result.len(), 6);
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x4000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xc000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x2000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x6000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xa000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xe000_0000_0000_0000).unwrap()
    ));

    let result = calc_new_shards(1, 2).unwrap();
    assert_eq!(result.len(), 4);
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x2000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x6000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xa000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xe000_0000_0000_0000).unwrap()
    ));

    let result = calc_new_shards(0, 3).unwrap();
    assert_eq!(result.len(), 14);
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x4000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xc000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x2000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x6000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xa000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xe000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x1000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x3000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x5000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x7000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x9000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xb000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xd000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xf000_0000_0000_0000).unwrap()
    ));

    let result = calc_new_shards(2, 3).unwrap();
    assert_eq!(result.len(), 8);
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x1000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x3000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x5000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x7000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0x9000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xb000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xd000_0000_0000_0000).unwrap()
    ));
    assert!(result.contains(
        &ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, 0xf000_0000_0000_0000).unwrap()
    ));

    let result = calc_new_shards(1, 1).unwrap();
    assert_eq!(result.len(), 0);

    let result = calc_new_shards(2, 1).unwrap();
    assert_eq!(result.len(), 0);
}

#[test]
fn test_trim_shard() {
    fn test(shard: u64, min_split: u8, expected: u64) {
        let shard = ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, shard).unwrap();
        let shard = trim_shard(&shard, min_split).unwrap();
        assert_eq!(shard, ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, expected).unwrap());
    }
    test(0x8000_0000_0000_0000, 0, 0x8000_0000_0000_0000);
    test(0x8000_0000_0000_0000, 1, 0x8000_0000_0000_0000);
    test(0x8000_0000_0000_0000, 2, 0x8000_0000_0000_0000);
    test(0x8000_0000_0000_0000, 3, 0x8000_0000_0000_0000);

    test(0x2000_0000_0000_0000, 0, 0x8000_0000_0000_0000);
    test(0x2000_0000_0000_0000, 1, 0x4000_0000_0000_0000);
    test(0x2000_0000_0000_0000, 2, 0x2000_0000_0000_0000);
    test(0x2000_0000_0000_0000, 3, 0x2000_0000_0000_0000);

    test(0xf000_0000_0000_0000, 0, 0x8000_0000_0000_0000);
    test(0xf000_0000_0000_0000, 1, 0xc000_0000_0000_0000);
    test(0xf000_0000_0000_0000, 2, 0xe000_0000_0000_0000);
    test(0xf000_0000_0000_0000, 3, 0xf000_0000_0000_0000);
    test(0xf000_0000_0000_0000, 4, 0xf000_0000_0000_0000);

    test(0x4600_0000_0000_0000, 0, 0x8000_0000_0000_0000);
    test(0x4600_0000_0000_0000, 1, 0x4000_0000_0000_0000);
    test(0x4600_0000_0000_0000, 2, 0x6000_0000_0000_0000);
    test(0x4600_0000_0000_0000, 3, 0x5000_0000_0000_0000);
    test(0x4600_0000_0000_0000, 4, 0x4800_0000_0000_0000);
    test(0x4600_0000_0000_0000, 5, 0x4400_0000_0000_0000);
    test(0x4600_0000_0000_0000, 6, 0x4600_0000_0000_0000);
    test(0x4600_0000_0000_0000, 7, 0x4600_0000_0000_0000);
    test(0x4600_0000_0000_0000, 8, 0x4600_0000_0000_0000);
}

/// External messages are routed by the shard of their destination account,
/// whatever its leading bits; the all-zero masterchain account included.
#[test]
fn test_account_shard_routes_every_destination() {
    let route = |workchain_id: i32, prefix: u64, min_split: u8| {
        let to = AccountIdPrefixFull { workchain_id, prefix };
        trim_shard(&account_shard(&to).unwrap(), min_split).unwrap()
    };
    assert_eq!(route(-1, 0, 0), ShardIdent::MASTERCHAIN);
    assert_eq!(route(-1, 0x85a7_5a34_cbf7_b05e, 0), ShardIdent::MASTERCHAIN);
    assert_eq!(route(BASE_WORKCHAIN_ID, 0, 0), ShardIdent::full(BASE_WORKCHAIN_ID));
    assert_eq!(route(BASE_WORKCHAIN_ID, u64::MAX, 0), ShardIdent::full(BASE_WORKCHAIN_ID));
    let shard = |tagged| ShardIdent::with_tagged_prefix(BASE_WORKCHAIN_ID, tagged).unwrap();
    assert_eq!(route(BASE_WORKCHAIN_ID, 0, 2), shard(0x2000_0000_0000_0000));
    assert_eq!(route(BASE_WORKCHAIN_ID, 0x9d7f_340d_ca3a_8580, 2), shard(0xa000_0000_0000_0000));
    let leaf = account_shard(&AccountIdPrefixFull { workchain_id: 0, prefix: 0 }).unwrap();
    assert_eq!(leaf.prefix_len(), MAX_SPLIT_DEPTH);
    assert!(leaf.contains_full_prefix(&AccountIdPrefixFull { workchain_id: 0, prefix: 0 }));
}

#[test]
fn test_trim_shard_special() {
    assert_eq!(trim_shard(&ShardIdent::MASTERCHAIN, 0).unwrap(), ShardIdent::MASTERCHAIN);
    assert_eq!(trim_shard(&ShardIdent::MASTERCHAIN, 1).unwrap(), ShardIdent::MASTERCHAIN);
    assert_eq!(trim_shard(&ShardIdent::MASTERCHAIN, 5).unwrap(), ShardIdent::MASTERCHAIN);
    assert_eq!(
        trim_shard(&ShardIdent::with_tagged_prefix(12, 0xc000_0000_0000_0000).unwrap(), 0).unwrap(),
        ShardIdent::full(12)
    );
    assert_eq!(trim_shard(&ShardIdent::full(12), 0).unwrap(), ShardIdent::full(12));
    assert_eq!(
        trim_shard(&ShardIdent::with_tagged_prefix(12, 0xc000_0000_0000_0000).unwrap(), 3).unwrap(),
        ShardIdent::full(12)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn test_overlay_client() {
    const IP_NODE: &str = "127.0.0.1:4000";
    const KEY_TAG: usize = 2;
    const QUERY_ERROR: &str = "No reply to query \
        (TLObject tl_id:#1faaa1bf Ping { value: 1 } in 1 attempts";
    const SHARD: i64 = 0x8000000000000000u64 as i64;
    const WORKCHAIN: i32 = 0;
    let network = create_network(None, Some("test_overlay_client"), IP_NODE).await.unwrap();
    network.start().await.unwrap();
    let context = network.context().clone();
    let client = OverlayClient::new_public(
        context.stack.overlay.calc_overlay_short_id(WORKCHAIN, SHARD).unwrap(),
        context.stack.overlay.calc_overlay_id(WORKCHAIN, SHARD).unwrap(),
        context.clone(),
        network.cancellation_token().clone(),
        DhtSearchPolicy::default(),
        None,
        Arc::new(crate::types::owned_tasks::OwnedTasks::new(
            network.cancellation_token().child_token(),
        )),
        None,
        None,
    )
    .await
    .unwrap();
    let peer_key = Ed25519KeyOption::<ZeroizingBytes>::generate().unwrap();
    let this_key = context.stack.adnl.key_by_tag(KEY_TAG).unwrap();
    let peer = context
        .stack
        .adnl
        .add_peer(
            this_key.id(),
            &IpAddress::from_versioned_string("127.0.0.1:5000", None).unwrap(),
            None,
            &peer_key,
        )
        .unwrap()
        .unwrap();
    let neighbours = client.neighbours();
    assert!(neighbours.add(peer).unwrap());
    let reply = client
        .send_adnl_query::<AdnlPongBoxed>(
            &TaggedTlObject {
                object: AdnlPing { value: 1 }.into_tl_object(),
                #[cfg(feature = "telemetry")]
                tag: 1,
            },
            Some(1),
            Some(10),
            None,
        )
        .await;
    // The runtime waits for owned ADNL thread joins. Close the network before
    // checking the reply so a failed assertion cannot leave those threads live.
    network.stop_adnl().await.unwrap();
    match reply {
        Ok(_) => assert!(false),
        Err(e) => {
            println!("Error: {}", e);
            assert!(e.to_string().starts_with(QUERY_ERROR))
        }
    }
}

#[test]
fn test_monitor_split_bound() {
    for value in 0..=crate::engine::Engine::MAX_MONITOR_MIN_SPLIT {
        super::check_monitor_min_split(value).unwrap();
    }
    assert!(super::check_monitor_min_split(7).is_err());
    assert!(super::check_monitor_min_split(u8::MAX).is_err());
}

#[test]
fn test_monitor_position_initial_zero_and_conflicting_identity() {
    let mut id = rtos_block::BlockIdExt::with_params(
        rtos_block::ShardIdent::masterchain(),
        0,
        rtos_block::UInt256::from([1; 32]),
        rtos_block::UInt256::from([2; 32]),
    );
    assert!(super::monitor_update_needed(None, &id).unwrap());
    assert!(!super::monitor_update_needed(Some(&id), &id).unwrap());
    let original = id.clone();
    id.file_hash = rtos_block::UInt256::from([3; 32]);
    assert!(super::monitor_update_needed(Some(&original), &id).is_err());
    id.seq_no = 1;
    assert!(super::monitor_update_needed(Some(&original), &id).unwrap());
    assert!(!super::monitor_update_needed(Some(&id), &original).unwrap());
    id.shard_id = rtos_block::ShardIdent::full(0);
    assert!(super::monitor_update_needed(None, &id).is_err());
}

#[test]
fn public_broadcast_flags_follow_each_kind() {
    use adnl::{BROADCAST_FLAG_ANY_SENDER as ANY, BROADCAST_FLAG_FIXED_NEIGHBOURS as FIXED};
    let limit = adnl::MAX_SIMPLE_BROADCAST_SIZE as usize;
    for (kind, small, large) in [
        (PublicBroadcastKind::Block, ANY, ANY),
        (PublicBroadcastKind::ShardBlock, 0, ANY),
        // External messages are never sent as any sender.
        (PublicBroadcastKind::ExternalMessage, 0, FIXED),
    ] {
        assert_eq!(kind.flags(limit), small, "{kind:?} at simple limit");
        assert_eq!(kind.flags(limit + 1), large, "{kind:?} above simple limit");
    }
}
