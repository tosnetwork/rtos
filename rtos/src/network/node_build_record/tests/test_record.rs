// SPDX-License-Identifier: GPL-3.0-only

use super::*;
use rtos_api::{ton::nodeinfo::buildrecord::BuildRecord as TlBuildRecord, IntoBoxed, WireProfile};
use serde_json::Value;

const ENCODING: &str = include_str!("data/record/encoding.json");
const ACCEPTANCE: &str = include_str!("data/record/acceptance.json");
const CACHE: &str = include_str!("data/record/cache.json");

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn cases<'a>(value: &'a Value, field: &str) -> &'a Vec<Value> {
    value[field].as_array().unwrap()
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field].as_str().unwrap_or_else(|| panic!("no text field {field} in {value}"))
}

fn number(value: &Value, field: &str) -> i64 {
    value[field].as_i64().unwrap_or_else(|| panic!("no number field {field} in {value}"))
}

fn int(value: &Value, field: &str) -> i32 {
    number(value, field).try_into().unwrap()
}

fn bytes<const N: usize>(value: &Value, field: &str) -> [u8; N] {
    hex::decode(text(value, field)).unwrap().try_into().unwrap()
}

fn members(value: &Value) -> Vec<Member> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|member| Member {
            pair: MemberPair {
                validator_id: bytes(member, "validator_id"),
                adnl_id: bytes(member, "adnl_id"),
            },
            weight: text(member, "weight").parse().unwrap(),
        })
        .collect()
}

fn entry(value: &Value) -> EntryFacts {
    let entry = &value["entry"];
    EntryFacts {
        simple_broadcast: text(entry, "broadcast") == "simple",
        source_key_ed25519: text(entry, "source_key") == "ed25519",
        signature_length: number(entry, "signature_length").try_into().unwrap(),
        // The vectors write the bits of the field as an unsigned number.
        flags: u32::try_from(number(entry, "flags")).unwrap() as i32,
    }
}

fn verdict<T>(result: &std::result::Result<T, Verdict>) -> &'static str {
    match result {
        Ok(_) => Verdict::Accept.name(),
        Err(verdict) => verdict.name(),
    }
}

fn tally(value: &Value) -> Tally {
    Tally {
        seats: number(value, "seats").try_into().unwrap(),
        weight: text(value, "weight").parse().unwrap(),
    }
}

fn sample() -> (EntryFacts, Id, BuildRecord, Vec<Member>) {
    let entry = EntryFacts {
        simple_broadcast: true,
        source_key_ed25519: true,
        signature_length: 64,
        flags: 0,
    };
    let record = BuildRecord {
        network: [5; 32],
        validator_id: [1; 32],
        issued_at: 1_000_000,
        client: CLIENT_RUST,
        commit: [7; 20],
        supported_version: 17,
    };
    let pair = MemberPair { validator_id: [1; 32], adnl_id: [2; 32] };
    (entry, [2; 32], record, vec![Member { pair, weight: 1 }])
}

#[test]
fn every_encoding_vector_has_its_bytes_and_verdict() {
    let file = parse(ENCODING);
    assert_eq!(number(&file, "constructor"), i64::from(CONSTRUCTOR));
    assert_eq!(number(&file, "record_size"), RECORD_SIZE as i64);
    let cases = cases(&file, "cases");
    assert_eq!(cases.len(), 26);
    for case in cases {
        let name = text(case, "name");
        let payload = hex::decode(text(case, "payload")).unwrap();
        let decoded = BuildRecord::decode(&payload);
        assert_eq!(verdict(&decoded), text(case, "verdict"), "{name}");
        let Ok(record) = decoded else {
            assert!(case.get("record").is_none(), "{name}");
            continue;
        };
        let fields = &case["record"];
        let expected = BuildRecord {
            network: bytes(fields, "network"),
            validator_id: bytes(fields, "validator_id"),
            issued_at: int(fields, "issued_at"),
            client: int(fields, "client"),
            commit: bytes(fields, "commit"),
            supported_version: int(fields, "supported_version"),
        };
        assert_eq!(record, expected, "{name}");
        assert_eq!(expected.encode().unwrap().as_slice(), payload, "{name}");

        // The schema's own encoder gives the same bytes under the same constructor.
        let mut commit = [0u8; 32];
        commit[..COMMIT_SIZE].copy_from_slice(&expected.commit);
        let typed = TlBuildRecord {
            network: expected.network.into(),
            validator_id: expected.validator_id.into(),
            issued_at: expected.issued_at,
            client: expected.client,
            commit: commit.into(),
            supported_version: expected.supported_version,
        }
        .into_boxed();
        assert_eq!(WireProfile::T0.serialize(&typed).unwrap(), payload, "{name}");
    }
}

#[test]
fn every_acceptance_vector_has_its_verdict() {
    let file = parse(ACCEPTANCE);
    let cases = cases(&file, "cases");
    assert_eq!(cases.len(), 68);
    let mut seen = BTreeSet::new();
    for case in cases {
        let name = text(case, "name");
        let payload = hex::decode(text(case, "payload")).unwrap();
        let view = &case["view"];
        let (previous, current, next) =
            (members(&view["previous"]), members(&view["current"]), members(&view["next"]));
        let network = bytes(view, "zero_state_file_hash");
        let result = check_build_record(
            &entry(case),
            &bytes(case, "sender"),
            &payload,
            &LocalView {
                zero_state_file_hash: &network,
                now: number(view, "now"),
                previous: &previous,
                current: &current,
                next: &next,
            },
            case["stored_issued_at"].as_i64().map(|value| value.try_into().unwrap()),
        );
        assert_eq!(verdict(&result), text(case, "verdict"), "{name}");
        if let Ok(record) = result {
            assert_eq!(record.encode().unwrap().as_slice(), payload, "{name}");
        }
        seen.insert(text(case, "verdict").to_owned());
    }
    // Every rule of the function is exercised by at least one stored case.
    assert_eq!(seen.len(), 15);
}

fn check_seats(step: &Value, seats: Option<Vec<Seat>>, name: &str) {
    let now = number(step, "now");
    let Some(seats) = seats else {
        assert!(step["seats"].is_null() && step["summary"].is_null(), "{name}");
        return;
    };
    let expected = cases(step, "seats");
    assert_eq!(seats.len(), expected.len(), "{name}");
    for (seat, expected) in seats.iter().zip(expected) {
        assert_eq!(seat.member.pair.validator_id, bytes(expected, "validator_id"), "{name}");
        assert_eq!(seat.member.pair.adnl_id, bytes(expected, "adnl_id"), "{name}");
        assert_eq!(seat.member.weight, text(expected, "weight").parse::<u64>().unwrap(), "{name}");
        assert_eq!(seat.state(now).name(), text(expected, "state"), "{name}");
        let Some(stored) = &seat.record else {
            assert!(expected["record"].is_null(), "{name}");
            continue;
        };
        let record = &expected["record"];
        assert_eq!(stored.record.issued_at, int(record, "issued_at"), "{name}");
        assert_eq!(stored.record.client, int(record, "client"), "{name}");
        assert_eq!(stored.record.commit, bytes(record, "commit"), "{name}");
        assert_eq!(stored.record.supported_version, int(record, "supported_version"), "{name}");
        assert_eq!(stored.received_at, number(record, "received_at"), "{name}");
    }
    let expected = &step["summary"];
    let summary = summarize(&seats, now).unwrap();
    assert_eq!(summary.total, tally(&expected["total"]), "{name}");
    assert_eq!(summary.missing, tally(&expected["none"]), "{name}");
    assert_eq!(summary.stale, tally(&expected["stale"]), "{name}");
    let versions: Vec<_> = cases(expected, "by_supported_version")
        .iter()
        .map(|row| (int(row, "supported_version"), tally(row)))
        .collect();
    assert_eq!(summary.by_supported_version.into_iter().collect::<Vec<_>>(), versions, "{name}");
    let builds: Vec<_> = cases(expected, "by_build")
        .iter()
        .map(|row| ((int(row, "client"), bytes(row, "commit")), tally(row)))
        .collect();
    assert_eq!(summary.by_build.into_iter().collect::<Vec<_>>(), builds, "{name}");
}

#[test]
fn every_cache_scenario_gives_its_seats_records_and_summary() {
    let file = parse(CACHE);
    assert_eq!(number(&file, "capacity"), CACHE_CAPACITY as i64);
    let scenarios = cases(&file, "scenarios");
    assert_eq!(scenarios.len(), 7);
    for scenario in scenarios {
        let mut cache = BuildRecordCache::new(bytes(scenario, "zero_state_file_hash"));
        for step in cases(scenario, "steps") {
            let name = format!("{}: {}", text(scenario, "name"), text(step, "note"));
            match text(step, "op") {
                "set_members" => {
                    cache.set_members(MemberSets {
                        previous: members(&step["previous"]),
                        current: members(&step["current"]),
                        next: (!step["next"].is_null()).then(|| members(&step["next"])),
                        unlisted: 0,
                    });
                    assert_eq!(cache.seat_count() as i64, number(step, "seats"), "{name}");
                    assert_eq!(cache.left_out() as i64, number(step, "left_out"), "{name}");
                    assert_eq!(cache.record_count() as i64, number(step, "records"), "{name}");
                    assert_eq!(Some(cache.incomplete()), step["incomplete"].as_bool(), "{name}");
                }
                "offer" => {
                    let payload = hex::decode(text(step, "payload")).unwrap();
                    let verdict = cache.offer(
                        &entry(step),
                        &bytes(step, "sender"),
                        &payload,
                        number(step, "now"),
                    );
                    assert_eq!(verdict.name(), text(step, "verdict"), "{name}");
                }
                "seats" => {
                    let seats = match text(step, "set") {
                        "current" => Some(cache.current()),
                        "next" => cache.next(),
                        other => panic!("unknown set {other}"),
                    };
                    check_seats(step, seats, &name);
                }
                other => panic!("unknown step {other}"),
            }
        }
    }
}

#[test]
fn values_no_receiver_accepts_are_not_encoded() {
    let (_, _, record, _) = sample();
    assert!(record.encode().is_ok());
    for issued_at in [0, -1, i32::MIN] {
        assert!(BuildRecord { issued_at, ..record.clone() }.encode().is_err());
    }
    for supported_version in [-1, i32::MIN] {
        assert!(BuildRecord { supported_version, ..record.clone() }.encode().is_err());
    }
}

/// The clock is an argument, so no value of it may overflow the comparison.
#[test]
fn extreme_clocks_are_refused_without_overflow() {
    let (entry, sender, record, members) = sample();
    let payload = record.encode().unwrap();
    for (now, expected) in [(i64::MIN, "issued_at_too_new"), (i64::MAX, "issued_at_too_old")] {
        let view = LocalView {
            zero_state_file_hash: &record.network,
            now,
            previous: &[],
            current: &members,
            next: &[],
        };
        let result = check_build_record(&entry, &sender, &payload, &view, None);
        assert_eq!(verdict(&result), expected);
        record_state(i32::MAX, now);
    }
}

/// However many records valid seats offer, the cache holds one per admitted
/// seat, and a refused offer leaves it unchanged.
#[test]
fn a_full_cache_takes_no_further_pair() {
    let (entry, _, record, _) = sample();
    let member = |index: usize| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        Member { pair: MemberPair { validator_id: id, adnl_id: id }, weight: 1 }
    };
    let mut cache = BuildRecordCache::new(record.network);
    let extra = 40;
    cache.set_members(MemberSets {
        current: (0..CACHE_CAPACITY + extra).map(member).collect(),
        ..Default::default()
    });
    assert_eq!((cache.seat_count(), cache.left_out()), (CACHE_CAPACITY, extra));
    assert!(cache.incomplete());
    for index in 0..CACHE_CAPACITY + extra {
        let pair = member(index).pair;
        let offered = BuildRecord { validator_id: pair.validator_id, ..record.clone() };
        let verdict = cache.offer(&entry, &pair.adnl_id, &offered.encode().unwrap(), 1_000_000);
        let expected =
            if index < CACHE_CAPACITY { Verdict::Accept } else { Verdict::UnknownMemberPair };
        assert_eq!(verdict, expected);
    }
    assert_eq!(cache.record_count(), CACHE_CAPACITY);
    assert_eq!(cache.current().len(), CACHE_CAPACITY);
}

#[test]
fn a_summary_that_does_not_fit_is_an_error() {
    let seat =
        |weight| Seat { member: Member { pair: MemberPair::default(), weight }, record: None };
    assert_eq!(summarize(&[seat(u64::MAX)], 0).unwrap().total.weight, u64::MAX);
    assert!(summarize(&[seat(u64::MAX), seat(1)], 0).is_err());
}
