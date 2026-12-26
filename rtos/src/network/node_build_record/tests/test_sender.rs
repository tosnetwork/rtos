// SPDX-License-Identifier: GPL-3.0-only

use super::*;

const NETWORK: Id = [9; 32];
/// Unix time at second zero of the invented clock.
const EPOCH: i64 = 1_000_000;

fn at(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn pair(id: u8) -> MemberPair {
    MemberPair { validator_id: [id; 32], adnl_id: [id + 100; 32] }
}

fn eligible(ids: &[u8]) -> Eligibility {
    Eligibility { pairs: ids.iter().map(|id| pair(*id)).collect(), key_not_registered: 0 }
}

fn sender() -> BuildRecordSender {
    let build = LocalBuild::new(Some("0123456789abcdef0123456789abcdef01234567"), 17);
    BuildRecordSender::new(NETWORK, build, at(0))
}

/// Run the schedule from `from` to `to` the way the node does, by sleeping until
/// each wakeup, and list what was sent: the second, and the ids of the pairs.
fn run(sender: &mut BuildRecordSender, from: u64, to: u64) -> Vec<(u64, Vec<u8>)> {
    let mut sent = Vec::new();
    let mut now = at(from);
    while now <= at(to) {
        let seconds = now.as_secs();
        let records = sender.poll(now, EPOCH + seconds as i64, || Some(3));
        if !records.is_empty() {
            sent.push((seconds, records.iter().map(|r| r.pair.validator_id[0]).collect()));
        }
        let next = sender.next_wakeup();
        assert!(next > now, "the schedule must not ask to be polled again at once");
        now = next;
    }
    sent
}

#[test]
fn rounds_follow_the_burst_and_then_the_period() {
    let mut sender = sender();
    sender.set_eligibility(eligible(&[1, 2]), at(100));
    let both = || vec![1, 2];
    assert_eq!(
        run(&mut sender, 100, 2000),
        [110, 170, 230, 830, 1430].map(|second| (second, both()))
    );
    assert_eq!(sender.total(SendResult::HandedOver), 10);
}

#[test]
fn a_record_carries_the_seat_and_the_build() {
    let mut sender = sender();
    sender.set_eligibility(eligible(&[1]), at(0));
    let sent = sender.poll(at(10), EPOCH, || Some(1));
    let record = BuildRecord::decode(&sent[0].payload).unwrap();
    assert_eq!(record.network, NETWORK);
    assert_eq!(record.validator_id, [1; 32]);
    assert_eq!(i64::from(record.issued_at), EPOCH);
    assert_eq!((record.client, record.supported_version), (2, 17));
    assert_eq!(hex::encode(record.commit), "0123456789abcdef0123456789abcdef01234567");
    assert_eq!(sent[0].pair, pair(1));
}

#[test]
fn a_node_without_a_seat_sends_nothing_and_counts_its_rounds() {
    let mut sender = sender();
    sender.set_eligibility(Eligibility { key_not_registered: 2, ..Default::default() }, at(0));
    assert_eq!(run(&mut sender, 0, 1300), []);
    assert_eq!(sender.total(SendResult::NoEligiblePair), 2);
    assert_eq!(sender.total(SendResult::KeyNotRegistered), 4);
}

#[test]
fn a_new_pair_gets_its_own_record_and_a_kept_one_none() {
    let mut sender = sender();
    sender.set_eligibility(eligible(&[1]), at(0));
    assert_eq!(run(&mut sender, 0, 200).len(), 3);
    // Pair 1 stays through the key block; pair 2 is new.
    sender.set_eligibility(eligible(&[1, 2]), at(300));
    sender.set_eligibility(eligible(&[1, 2]), at(305));
    assert_eq!(run(&mut sender, 305, 800), [(310, vec![2]), (730, vec![1, 2])]);
    // One that leaves before its time is not sent at all.
    sender.set_eligibility(eligible(&[1, 2, 3]), at(900));
    sender.set_eligibility(eligible(&[1, 2]), at(905));
    assert_eq!(run(&mut sender, 905, 1300), []);
}

#[test]
fn before_the_first_round_no_pair_is_sent_sooner_than_its_delay() {
    let mut sender = sender();
    sender.set_eligibility(eligible(&[1]), at(0));
    sender.set_eligibility(eligible(&[1, 2]), at(6));
    assert_eq!(run(&mut sender, 6, 80), [(10, vec![1]), (16, vec![1, 2]), (76, vec![1, 2])]);
}

/// A broadcast without a neighbour reaches nobody, and one through an overlay
/// that is not there is lost: the attempt waits instead.
#[test]
fn nothing_is_sent_before_the_overlay_has_a_neighbour() {
    let mut sender = sender();
    sender.set_eligibility(eligible(&[1]), at(0));
    assert_eq!(sender.poll(at(10), EPOCH, || None), []);
    assert_eq!(sender.next_wakeup(), at(20));
    assert_eq!(sender.poll(at(15), EPOCH, || panic!("asked while waiting")), []);
    assert_eq!(sender.poll(at(20), EPOCH, || Some(0)), []);
    assert_eq!(sender.poll(at(30), EPOCH, || Some(1)).len(), 1);
    // The burst counts from the first round that was sent.
    assert_eq!(sender.next_wakeup(), at(90));
    assert_eq!(sender.total(SendResult::OverlayNotReady), 1);
    assert_eq!(sender.total(SendResult::NoNeighbour), 1);
    assert_eq!(sender.total(SendResult::HandedOver), 1);
}

#[test]
fn issued_at_always_grows_and_stays_near_the_clock() {
    let mut sender = sender();
    sender.set_eligibility(eligible(&[1]), at(0));
    let mut issued = |now: u64, system: i64| -> Option<i64> {
        let sent = sender.poll(at(now), system, || Some(1));
        sent.first().map(|out| BuildRecord::decode(&out.payload).unwrap().issued_at.into())
    };
    assert_eq!(issued(10, EPOCH), Some(EPOCH));
    // The clock was set back by four seconds, then by five.
    assert_eq!(issued(70, EPOCH - 4), Some(EPOCH + 1));
    assert_eq!(issued(130, EPOCH - 5), None);
    assert_eq!(issued(140, EPOCH - 3), Some(EPOCH + 2));
    assert_eq!(issued(740, EPOCH + 700), Some(EPOCH + 700));
    assert_eq!(sender.total(SendResult::ClockBehind), 1);
}

#[test]
fn values_a_record_cannot_carry_are_not_sent() {
    for clock in [i64::MIN, -1, 0, 1 << 31, i64::MAX] {
        let mut sender = sender();
        sender.set_eligibility(eligible(&[1]), at(0));
        assert_eq!(sender.poll(at(10), clock, || Some(1)), []);
        assert_eq!(sender.total(SendResult::OutOfRange), 1);
        assert_eq!(sender.next_wakeup(), at(20));
    }
    let build = LocalBuild::new(None, u32::MAX);
    let mut sender = BuildRecordSender::new(NETWORK, build, at(0));
    sender.set_eligibility(eligible(&[1]), at(0));
    assert_eq!(sender.poll(at(10), EPOCH, || Some(1)), []);
    assert_eq!(sender.total(SendResult::OutOfRange), 1);
}

#[test]
fn only_a_full_lowercase_commit_id_is_a_known_commit() {
    let known = "0123456789abcdef0123456789abcdef01234567";
    assert_ne!(LocalBuild::new(Some(known), 1).commit, [0; 20]);
    let upper = known.to_uppercase();
    let dirty = format!("{known}-dirty");
    for unknown in [None, Some(""), Some("UNKNOWN"), Some(&known[..39]), Some(&upper), Some(&dirty)]
    {
        assert_eq!(LocalBuild::new(unknown, 1).commit, [0; 20]);
    }
}
