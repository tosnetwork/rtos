// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The broadcast constructors every full-node overlay accepts, against the
//! reference schema. The reference `tosNode.Broadcast` type has only the
//! constructors below; the block and shard-block broadcasts are gone, so the
//! reference fetch of one fails and the overlay drops it before any handler.
use super::*;
use rtos_api::ton::ton_node::{broadcast, Broadcast};

/// The `tosNode.Broadcast` constructors of the reference schema, as CRC32 of
/// their normalized declarations in tl/generate/scheme/tos_api.tl.
const REFERENCE_BROADCASTS: [(u32, &str); 7] = [
    (0x8f47_31ef, "tosNode.blockFinalityBroadcast"),
    (0x3d53_902e, "tosNode.ihrMessageBroadcast"),
    (0x8bee_deb2, "tosNode.externalMessageBroadcast"),
    (0x869e_7e67, "tosNode.newBlockCandidateBroadcast"),
    (0xa40f_eb13, "tosNode.newBlockCandidateBroadcastCompressed"),
    (0x735e_4059, "tosNode.newBlockCandidateBroadcastCompressedV2"),
    (0xf686_8905, "tosNode.outMsgQueueProofBroadcast"),
];

/// One value of every constructor this build can decode. The exhaustive match
/// makes a new constructor fail to compile here until it is classified.
fn every_broadcast() -> Vec<Broadcast> {
    let all = vec![
        Broadcast::TonNode_BlockBroadcast(broadcast::BlockBroadcast::default()),
        Broadcast::TonNode_BlockBroadcastCompressed(broadcast::BlockBroadcastCompressed::default()),
        Broadcast::TonNode_BlockBroadcastCompressedV2(
            broadcast::BlockBroadcastCompressedV2::default(),
        ),
        Broadcast::TonNode_BlockFinalityBroadcast(broadcast::BlockFinalityBroadcast::default()),
        Broadcast::TonNode_ExternalMessageBroadcast(broadcast::ExternalMessageBroadcast::default()),
        Broadcast::TonNode_IhrMessageBroadcast(broadcast::IhrMessageBroadcast::default()),
        Broadcast::TonNode_NewBlockCandidateBroadcast(
            broadcast::NewBlockCandidateBroadcast::default(),
        ),
        Broadcast::TonNode_NewBlockCandidateBroadcastCompressed(
            broadcast::NewBlockCandidateBroadcastCompressed::default(),
        ),
        Broadcast::TonNode_NewBlockCandidateBroadcastCompressedV2(
            broadcast::NewBlockCandidateBroadcastCompressedV2::default(),
        ),
        Broadcast::TonNode_NewShardBlockBroadcast(broadcast::NewShardBlockBroadcast::default()),
        Broadcast::TonNode_OutMsgQueueProofBroadcast(
            broadcast::OutMsgQueueProofBroadcast::default(),
        ),
    ];
    for value in &all {
        match value {
            Broadcast::TonNode_BlockBroadcast(_)
            | Broadcast::TonNode_BlockBroadcastCompressed(_)
            | Broadcast::TonNode_BlockBroadcastCompressedV2(_)
            | Broadcast::TonNode_BlockFinalityBroadcast(_)
            | Broadcast::TonNode_ExternalMessageBroadcast(_)
            | Broadcast::TonNode_IhrMessageBroadcast(_)
            | Broadcast::TonNode_NewBlockCandidateBroadcast(_)
            | Broadcast::TonNode_NewBlockCandidateBroadcastCompressed(_)
            | Broadcast::TonNode_NewBlockCandidateBroadcastCompressedV2(_)
            | Broadcast::TonNode_NewShardBlockBroadcast(_)
            | Broadcast::TonNode_OutMsgQueueProofBroadcast(_) => {}
        }
    }
    all
}

/// The constructor a broadcast carries on the T0 wire.
fn t0_constructor(value: &Broadcast) -> u32 {
    let bytes = WireProfile::T0.serialize(value).unwrap();
    u32::from_le_bytes(bytes[..4].try_into().unwrap())
}

#[test]
fn reference_schema_decides_which_broadcasts_reach_a_handler() {
    let mut kept = 0;
    let mut dropped = 0;
    for value in every_broadcast() {
        let constructor = t0_constructor(&value);
        let reference = REFERENCE_BROADCASTS.iter().find(|(id, _)| *id == constructor);
        assert_eq!(
            removed_from_reference_schema(&value),
            reference.is_none(),
            "constructor {constructor:08x} ({:?})",
            reference.map(|(_, name)| *name)
        );
        if reference.is_some() {
            kept += 1;
        } else {
            dropped += 1;
        }
    }
    // Every reference constructor has a decoder here; exactly the block and
    // shard-block broadcasts are dropped.
    assert_eq!(kept, REFERENCE_BROADCASTS.len());
    assert_eq!(dropped, 4);
}

#[test]
fn removed_broadcasts_round_trip_but_are_dropped() {
    // The shared TL crate still decodes the removed constructors; the drop
    // happens at each overlay consumer, before any handler.
    for value in every_broadcast().into_iter().filter(removed_from_reference_schema) {
        let bytes = WireProfile::T0.serialize(&value).unwrap();
        let decoded: Broadcast = WireProfile::T0.deserialize_typed(&bytes).unwrap();
        assert!(removed_from_reference_schema(&decoded));
    }
}
