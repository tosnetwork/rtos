// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::network::node_build_record::{MemberSets, CLIENT_RUST};
use adnl::SimpleBroadcastFacts;
use rtos_api::{
    deserialize_boxed, serialize_boxed, ton::lite_server::NodeBuildRecords as AnswerEnum, IntoBoxed,
};
use rtos_block::{base64_decode, KeyId};
use serde_json::{json, Value};

/// Every stored case that has the fields of a whole answer.
const CASES: [(&str, &str); 12] = [
    ("empty-cache", include_str!("data/node-infos/empty-cache.json")),
    ("set-over-member-limit", include_str!("data/node-infos/error-set-over-member-limit.json")),
    ("summary-overflow", include_str!("data/node-infos/error-summary-overflow.json")),
    ("incomplete-left-out", include_str!("data/node-infos/incomplete-left-out.json")),
    ("incomplete-unlisted", include_str!("data/node-infos/incomplete-unlisted.json")),
    ("next-set-empty", include_str!("data/node-infos/next-set-empty.json")),
    ("shared-key", include_str!("data/node-infos/next-set-shares-a-transport-key.json")),
    ("not-yet-warm", include_str!("data/node-infos/not-yet-warm.json")),
    ("received-at-bounds", include_str!("data/node-infos/received-at-bounds.json")),
    ("sets-not-loaded", include_str!("data/node-infos/sets-not-loaded.json")),
    ("three-states", include_str!("data/node-infos/three-states.json")),
    ("warm-at-660", include_str!("data/node-infos/warm-at-660.json")),
];

fn answer_bytes(case: &str) -> Vec<u8> {
    let case: Value = serde_json::from_str(case).unwrap();
    base64_decode(case["answer"]["bytes"].as_str().unwrap()).unwrap()
}

fn parse(bytes: &[u8]) -> NodeBuildRecords {
    deserialize_boxed(bytes).unwrap().downcast::<AnswerEnum>().unwrap().only()
}

fn seats_json(seats: &[Seat]) -> Value {
    seats
        .iter()
        .map(|seat| {
            json!({
                "validator_id": hex::encode(seat.member.pair.validator_id),
                "weight": seat.member.weight.to_string(),
                "record": seat.record.as_ref().map(|stored| json!({
                    "client": stored.record.client,
                    "commit": hex::encode(stored.record.commit),
                    "supported_version": stored.record.supported_version,
                    "issued_at": stored.record.issued_at,
                    "received_at": stored.received_at,
                })),
            })
        })
        .collect()
}

/// The stored bytes, the stored fields and a reading say the same, both ways.
#[test]
fn stored_answers_are_read_and_written_byte_for_byte() {
    for (name, text) in CASES {
        let bytes = answer_bytes(text);
        let reading = Reading::from_answer(&parse(&bytes)).unwrap();
        let sets = reading.sets.as_ref();
        let fields = json!({
            "zero_state_file_hash": hex::encode(reading.zero_state_file_hash),
            "now": reading.now,
            "cache_warm": reading.warm,
            "sets_seqno": sets.map(|sets| sets.key_block_seqno),
            "left_out": sets.map_or(0, |sets| sets.left_out),
            "unlisted": sets.map_or(0, |sets| sets.unlisted),
            "current": sets.map_or(json!([]), |sets| seats_json(&sets.current)),
            "next": sets.and_then(|sets| sets.next.as_ref()).map(|next| seats_json(next)),
        });
        let case: Value = serde_json::from_str(text).unwrap();
        assert_eq!(fields, case["answer"]["fields"], "{name}");
        let written = serialize_boxed(&reading.to_answer().unwrap().into_boxed()).unwrap();
        assert_eq!(written, bytes, "{name}");
    }
}

#[test]
fn an_answer_no_node_gives_is_refused_whole() {
    let good = || parse(&answer_bytes(include_str!("data/node-infos/received-at-bounds.json")));
    let unloaded = || parse(&answer_bytes(include_str!("data/node-infos/sets-not-loaded.json")));
    assert!(Reading::from_answer(&good()).is_ok());
    assert!(Reading::from_answer(&unloaded()).is_ok());
    type Change = fn(&mut NodeBuildRecords);
    let changes: [(&str, Change); 14] = [
        ("answer mode", |a| a.mode |= 4),
        ("left_out", |a| a.left_out = -1),
        ("unlisted", |a| a.unlisted = -1),
        ("seqno", |a| a.sets_seqno = Some(-1)),
        ("next without its bit", |a| a.next = Some(Vec::new())),
        ("next bit without a set", |a| a.mode |= MODE_NEXT),
        ("seat mode", |a| a.current[0].mode |= 2),
        ("record without its bit", |a| a.current[0].mode = 0),
        ("record bit without a record", |a| a.current[0].record = None),
        ("commit padding", |a| {
            let record = a.current[0].record.as_mut().unwrap();
            let mut commit = *record.commit.as_array();
            commit[31] = 1;
            record.commit = commit.into();
        }),
        ("issued_at", |a| {
            let record = a.current[0].record.as_mut().unwrap();
            record.issued_at = 0;
            record.received_at = 0;
        }),
        ("supported_version", |a| {
            a.current[0].record.as_mut().unwrap().supported_version = -1;
        }),
        ("received_at", |a| a.current[0].record.as_mut().unwrap().received_at += 1),
        ("too many seats", |a| {
            let seat = a.current[0].clone();
            a.current = vec![seat; CACHE_CAPACITY + 1];
        }),
    ];
    for (name, change) in changes {
        let mut answer = good();
        change(&mut answer);
        assert!(Reading::from_answer(&answer).is_err(), "{name}");
    }
    let changes: [(&str, Change); 5] = [
        ("warm", |a| a.cache_warm = true.into()),
        ("next", |a| {
            a.mode = MODE_NEXT;
            a.next = Some(Vec::new());
        }),
        ("left_out", |a| a.left_out = 1),
        ("unlisted", |a| a.unlisted = 1),
        ("seat", |a| a.current.push(NodeBuildSeat::default())),
    ];
    for (name, change) in changes {
        let mut answer = unloaded();
        change(&mut answer);
        assert!(Reading::from_answer(&answer).is_err(), "{name} without sets");
    }
}

/// From a received record to the bytes and back.
#[test]
fn a_reading_lists_what_the_receiver_holds() {
    let now = 1_000_000;
    let pair = |id: u8| MemberPair { validator_id: [id; 32], adnl_id: [id + 100; 32] };
    let member = |id: u8, weight| Member { pair: pair(id), weight };
    let mut receiver = BuildRecordReceiver::new([9; 32]);
    let cold = Reading::of(&receiver, now, Duration::ZERO);
    assert_eq!((cold.warm, cold.sets.is_none()), (false, true));
    assert_eq!(Reading::from_answer(&cold.to_answer().unwrap()).unwrap(), cold);

    receiver.set_members(
        77,
        MemberSets {
            previous: vec![member(3, 1)],
            current: vec![member(1, 5), member(2, u64::MAX)],
            next: Some(vec![member(2, 6)]),
            unlisted: 1,
        },
    );
    receiver.observe_reception(Some(1), Duration::ZERO);
    let record = BuildRecord {
        network: [9; 32],
        validator_id: [2; 32],
        issued_at: now as i32,
        client: CLIENT_RUST,
        commit: [7; 20],
        supported_version: 17,
    };
    let source = KeyId::from_data([102; 32]);
    let facts = SimpleBroadcastFacts {
        source: &source,
        source_key_ed25519: true,
        signature_length: 64,
        flags: 0,
    };
    let delivery =
        super::super::receiver::Delivery::new(&facts, &record.encode().unwrap()).unwrap();
    receiver.receive(&delivery, now + 2);

    let reading = Reading::of(&receiver, now + 3, Duration::from_secs(660));
    assert!(reading.warm);
    let sets = reading.sets.as_ref().unwrap();
    assert_eq!((sets.key_block_seqno, sets.left_out, sets.unlisted), (77, 0, 1));
    let stored = Some(StoredRecord { record, received_at: now + 2 });
    assert_eq!(sets.current[0].record, None);
    assert_eq!(sets.current[1].record, stored);
    assert_eq!(sets.next.as_ref().unwrap()[0].record, stored);

    let read = Reading::from_answer(&reading.to_answer().unwrap()).unwrap();
    let weights: Vec<u64> =
        read.sets.as_ref().unwrap().current.iter().map(|seat| seat.member.weight).collect();
    assert_eq!(weights, [5, u64::MAX]);
    assert_eq!(read.sets.unwrap().current[1].record, stored);
}
