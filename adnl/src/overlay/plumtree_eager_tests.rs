/*
 * RTOS project additions (2026-12-21): Plumtree eager-peer bookkeeping.
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 */
//! The eager-peer rules of the reference Plumtree: promotion on payload and
//! on useful feedback, uniform eviction from a full tree, trimming, the
//! receive check before every full send, the per-peer reference count over
//! trees and the per-peer inactivity rule.

use super::*;
use rtos_block::{Ed25519KeyOption, ZeroizingBytes};

const OVERLAY: [u8; 32] = [9; 32];
const NOW: f64 = 1_700_000_000.0;

fn key(seed: u8) -> Arc<dyn KeyOption> {
    Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[seed; 32]).unwrap()
}

fn policy(signer: &Arc<dyn KeyOption>, original_sender: bool) -> PlumtreeConfig {
    PlumtreeConfig {
        authorized_keys: BTreeMap::from([(*signer.id().data(), MAX_PLUMTREE_PAYLOAD)]),
        max_untrusted_size: 0,
        untrusted_flags: 0,
        fixed_members: true,
        original_sender,
        eager_limit: 4,
        max_retained_bytes: MAX_PLUMTREE_PAYLOAD * 8,
        max_broadcasts: 64,
    }
}

fn engine(signer: &Arc<dyn KeyOption>, original_sender: bool) -> Engine {
    Engine::new(policy(signer, original_sender), OVERLAY).unwrap()
}

fn peer(i: u8) -> [u8; 32] {
    [i; 32]
}

fn simple_key(id: u8) -> PartKey {
    PartKey { id: [id; 32], part: 0, tree: 0 }
}

/// Publish a simple broadcast `id` to `neighbours` and return the peers sent
/// a full payload and those sent an IHAVE.
fn publish(
    engine: &mut Engine,
    signer: &Arc<dyn KeyOption>,
    id: u8,
    neighbours: &[[u8; 32]],
    mono: Instant,
) -> (BTreeSet<[u8; 32]>, BTreeSet<[u8; 32]>) {
    let actions = engine
        .publish(
            signer,
            Certificate::Overlay_EmptyCertificate,
            0,
            Some([id; 32]),
            &[id; 64],
            neighbours,
            NOW,
            mono,
        )
        .unwrap();
    let mut full = BTreeSet::new();
    let mut ihave = BTreeSet::new();
    for action in actions {
        if let Action::Send { peer, message } = action {
            match message {
                Broadcast::Overlay_BroadcastPlumtreeSimple(_) => full.insert(peer),
                Broadcast::Overlay_BroadcastPlumtreeIHave(_) => ihave.insert(peer),
                _ => panic!("unexpected carrier"),
            };
        }
    }
    (full, ihave)
}

fn useful(key: PartKey) -> Broadcast {
    BroadcastPlumtreeUseful {
        broadcast_id: key.id.into(),
        timestamp: NOW.into(),
        part_index: key.part,
        tree_index: key.tree,
    }
    .into_boxed()
}

fn prune(key: PartKey) -> Broadcast {
    BroadcastPlumtreePrune {
        broadcast_id: key.id.into(),
        timestamp: NOW.into(),
        part_index: key.part,
        tree_index: key.tree,
    }
    .into_boxed()
}

/// A peer that repaired a part and answered useful becomes eager, as a
/// reference receiver of a repair response does to its sender.
fn make_eager(
    engine: &mut Engine,
    signer: &Arc<dyn KeyOption>,
    id: u8,
    who: [u8; 32],
    mono: Instant,
) {
    let (_, ihave) = publish(engine, signer, id, &[who], mono);
    assert!(ihave.contains(&who), "the peer is advertised the part");
    let answer = engine.repair_query(who, simple_key(id).query(NOW), NOW, mono).unwrap();
    assert!(matches!(answer, Broadcast::Overlay_BroadcastPlumtreeSimple(_)));
    assert!(engine.slots[0].pending.contains_key(&who), "a repaired peer awaits feedback");
    engine.receive(who, useful(simple_key(id)), None, &[who], NOW, mono).unwrap();
    assert!(engine.slots[0].eager.contains(&who));
}

fn refs(engine: &Engine, who: [u8; 32]) -> u32 {
    engine.eager_refs.get(&who).copied().unwrap_or(0)
}

fn sent_since_active(engine: &Engine, who: [u8; 32]) -> Option<u32> {
    engine.eager_activity.get(&who).map(|activity| activity.sent_since_active)
}

/// Reference `process_useful`: only a peer awaiting feedback is promoted, and
/// only into a free position; useful from an eager peer only marks it active
/// and is never a second promotion.
#[test]
fn useful_promotes_only_a_pending_peer_into_a_free_position() {
    let signer = key(1);
    let mono = Instant::now();
    let mut engine = engine(&signer, false);
    make_eager(&mut engine, &signer, 10, peer(1), mono);
    assert_eq!(refs(&engine, peer(1)), 1);

    // Useful from the eager peer: no second reference, activity reset.
    let (full, _) = publish(&mut engine, &signer, 11, &[peer(1)], mono);
    assert!(full.contains(&peer(1)));
    assert_eq!(sent_since_active(&engine, peer(1)), Some(1));
    engine.receive(peer(1), useful(simple_key(11)), None, &[peer(1)], NOW, mono).unwrap();
    assert_eq!(refs(&engine, peer(1)), 1);
    assert_eq!(sent_since_active(&engine, peer(1)), Some(0));

    // Useful from a peer never sent the part changes nothing.
    engine.receive(peer(2), useful(simple_key(11)), None, &[peer(2)], NOW, mono).unwrap();
    assert!(!engine.slots[0].eager.contains(&peer(2)));

    // Fill the tree; a pending peer's useful then finds no free position.
    for i in 2..=4 {
        make_eager(&mut engine, &signer, 20 + i, peer(i), mono);
    }
    assert_eq!(engine.slots[0].eager.len(), 4);
    let late = peer(5);
    engine.slots[0].pending.insert(late, mono);
    let state = engine.states.get_mut(&[24; 32]).unwrap();
    state.parts.get_mut(&0).unwrap().sent.insert(late);
    engine.receive(late, useful(simple_key(24)), None, &[late], NOW, mono).unwrap();
    assert!(!engine.slots[0].eager.contains(&late), "useful never evicts");
    assert!(!engine.slots[0].pending.contains_key(&late), "the feedback is consumed");
    assert_eq!(engine.slots[0].eager.len(), 4);
}

/// Reference `promote_eager(force = true)`: a full tree gives up a uniformly
/// chosen eager peer, not a fixed one.
#[test]
fn forced_promotion_evicts_a_uniformly_chosen_eager_peer() {
    let signer = key(2);
    let mono = Instant::now();
    let mut counts = BTreeMap::<[u8; 32], u32>::new();
    let trials = 4000;
    let mut engine = engine(&signer, false);
    engine.rng = SmallRng::seed_from_u64(0x5eed);
    for _ in 0..trials {
        for i in 1..=4 {
            engine.promote(0, peer(i), mono, true);
        }
        assert_eq!(engine.slots[0].eager.len(), 4);
        engine.promote(0, peer(5), mono, true);
        let slot = &engine.slots[0];
        assert_eq!(slot.eager.len(), 4);
        assert!(slot.eager.contains(&peer(5)));
        let victim = (1..=4).map(peer).find(|p| !slot.eager.contains(p)).unwrap();
        *counts.entry(victim).or_default() += 1;
        assert_eq!(refs(&engine, victim), 0, "the victim loses its reference");
        assert!(engine.eager_activity.get(&victim).is_none());
        engine.remove_peer(peer(5));
        engine.remove_peer(victim);
    }
    assert_eq!(counts.len(), 4, "every eager peer can be evicted: {counts:?}");
    // Each victim has probability 1/4; 4000 trials put each count within
    // 1000 +- 200 far beyond five standard deviations (27.4).
    for (victim, count) in &counts {
        assert!((800..=1200).contains(count), "victim {:?} chosen {count} times", victim[0]);
    }
    // Without force a full tree stays as it is.
    for i in 1..=4 {
        engine.promote(0, peer(i), mono, true);
    }
    engine.promote(0, peer(6), mono, false);
    assert!(!engine.slots[0].eager.contains(&peer(6)));
    assert_eq!(engine.slots[0].eager.len(), 4);
}

/// Reference `add_eager_peer_ref`/`remove_eager_peer_ref`: a peer is in the
/// eager union (the set a reference receiver raises its stream allowance
/// for) while it is eager in any tree; its activity record lives as long.
#[test]
fn eager_reference_count_is_the_union_over_trees() {
    let signer = key(3);
    let mono = Instant::now();
    let mut engine = engine(&signer, false);
    engine.promote(0, peer(1), mono, true);
    engine.promote(3, peer(1), mono, true);
    engine.promote(3, peer(1), mono, true);
    assert_eq!(refs(&engine, peer(1)), 2, "a repeated promotion is no new reference");
    assert_eq!(engine.eager_peers(), BTreeSet::from([peer(1)]));
    engine.remove_eager(0, &peer(1));
    assert_eq!(engine.eager_peers(), BTreeSet::from([peer(1)]));
    engine.remove_eager(0, &peer(1));
    assert_eq!(refs(&engine, peer(1)), 1, "removing an absent peer releases nothing");
    engine.remove_eager(3, &peer(1));
    assert!(engine.eager_peers().is_empty());
    assert!(engine.eager_activity.is_empty());

    // Peer removal clears every tree and the pending feedback.
    for tree in [0, 1, 7, PARTS as i32] {
        engine.promote(tree, peer(2), mono, true);
    }
    engine.slots[5].pending.insert(peer(2), mono);
    assert_eq!(refs(&engine, peer(2)), 4);
    engine.remove_peer(peer(2));
    assert!(engine.eager_refs.is_empty() && engine.eager_activity.is_empty());
    assert!(engine.slots.iter().all(|slot| slot.eager.is_empty() && slot.pending.is_empty()));
}

/// Reference `is_inactive_eager_peer`, checked only before a forward on the
/// tree: inactive means 30 s without activity and either no longer receiving
/// Plumtree or more than 50 full sends since the last activity.
#[test]
fn inactive_eager_peers_leave_only_before_a_forward() {
    let signer = key(4);
    let mono = Instant::now();
    let later = mono + EAGER_PEER_INACTIVITY_TTL;
    let mut engine = engine(&signer, false);
    for i in 1..=4 {
        engine.promote(0, peer(i), mono, true);
    }
    let all: Vec<_> = (1..=4).map(peer).collect();
    engine.eager_activity.get_mut(&peer(1)).unwrap().sent_since_active = 51;
    engine.eager_activity.get_mut(&peer(2)).unwrap().sent_since_active = 50;
    // Peer 3 stops receiving with no sends; peer 4 stays active.
    engine.eager_activity.get_mut(&peer(4)).unwrap().last_active = later - Duration::from_secs(1);
    engine.set_receivers(Some(BTreeSet::from([peer(1), peer(2), peer(4)])));

    // The periodic gc never drops an eager peer.
    engine.gc(later + Duration::from_secs(60));
    assert_eq!(engine.slots[0].eager.len(), 4);
    // Just under the TTL nobody is inactive.
    engine.remove_inactive_eager_peers(0, later - Duration::from_millis(1));
    assert_eq!(engine.slots[0].eager.len(), 4);

    let (full, _) = publish(&mut engine, &signer, 30, &all, later);
    assert_eq!(engine.slots[0].eager, BTreeSet::from([peer(2), peer(4)]));
    assert_eq!(full, BTreeSet::from([peer(2), peer(4)]));
    assert_eq!(refs(&engine, peer(1)), 0);
    assert_eq!(refs(&engine, peer(3)), 0);

    // The inactivity is per peer: another tree drops it at its next forward,
    // and a later activity (prune, useful or payload) resets it.
    let mut engine = self::engine(&signer, false);
    engine.promote(0, peer(1), mono, true);
    engine.promote(1, peer(1), mono, true);
    engine.eager_activity.get_mut(&peer(1)).unwrap().sent_since_active = 51;
    engine.note_eager_peer_active(&peer(1), mono + Duration::from_secs(10));
    engine.remove_inactive_eager_peers(0, later);
    engine.remove_inactive_eager_peers(1, later);
    assert_eq!(refs(&engine, peer(1)), 2, "activity restarted the 30 s");
}

/// Reference `register_full_payload_send`: a full send to an eager peer
/// counts toward its inactivity in every tree; a send to another peer makes
/// it pending feedback for five seconds.
#[test]
fn full_sends_count_per_peer_across_trees() {
    let signer = key(5);
    let mono = Instant::now();
    let mut engine = engine(&signer, false);
    engine.promote(0, peer(1), mono, true);
    engine.promote(3, peer(1), mono, true);
    let (full, _) = publish(&mut engine, &signer, 40, &[peer(1)], mono);
    assert!(full.contains(&peer(1)));
    // A FEC broadcast pushes its part of tree 3 to the same peer.
    let actions = engine
        .publish(
            &signer,
            Certificate::Overlay_EmptyCertificate,
            0,
            None,
            &[7; 3000],
            &[peer(1)],
            NOW,
            mono,
        )
        .unwrap();
    let pushed = actions
        .iter()
        .filter(|action| {
            matches!(
                action,
                Action::Send { message: Broadcast::Overlay_BroadcastPlumtreeFec(_), .. }
            )
        })
        .count();
    assert_eq!(pushed, 1, "only tree 3 holds the peer as eager");
    assert_eq!(sent_since_active(&engine, peer(1)), Some(2));

    // A repaired, non-eager peer is pending until its feedback or the TTL.
    let (_, ihave) = publish(&mut engine, &signer, 41, &[peer(2)], mono);
    assert!(ihave.contains(&peer(2)));
    engine.repair_query(peer(2), simple_key(41).query(NOW), NOW, mono).unwrap();
    assert!(engine.slots[0].pending.contains_key(&peer(2)));
    engine.gc(mono + PENDING_FEEDBACK_TTL - Duration::from_millis(1));
    assert!(engine.slots[0].pending.contains_key(&peer(2)));
    engine.gc(mono + PENDING_FEEDBACK_TTL);
    assert!(!engine.slots[0].pending.contains_key(&peer(2)));
}

/// Reference `trim_eager_to_capacity` before each forward: an over-limit
/// tree is reduced to the limit, releasing each removed peer's reference.
#[test]
fn forward_trims_an_over_limit_tree() {
    let signer = key(6);
    let mono = Instant::now();
    let mut engine = engine(&signer, false);
    for i in 1..=7 {
        engine.slots[0].eager.insert(peer(i));
        engine.add_eager_ref(peer(i), mono);
    }
    let all: Vec<_> = (1..=7).map(peer).collect();
    let (full, _) = publish(&mut engine, &signer, 50, &all, mono);
    assert_eq!(engine.slots[0].eager.len(), 4);
    assert_eq!(engine.eager_refs.len(), 4);
    assert_eq!(full, engine.slots[0].eager);
}

/// Reference `prepare_payload_for_peer` and `process_repair_query`: a full
/// payload goes only to a peer that receives Plumtree; a repair with no free
/// eager position answers "not found", one from a non-receiving peer fails.
#[test]
fn full_payloads_go_only_to_receiving_peers_with_a_position() {
    let signer = key(7);
    let mono = Instant::now();
    let mut engine = engine(&signer, false);
    engine.promote(0, peer(1), mono, true);
    engine.set_receivers(Some(BTreeSet::from([peer(2)])));
    let (full, ihave) = publish(&mut engine, &signer, 60, &[peer(1), peer(2)], mono);
    assert!(full.is_empty(), "the eager peer does not receive Plumtree");
    assert_eq!(ihave, BTreeSet::from([peer(2)]));

    // The advertised peer stops receiving before it repairs.
    engine.set_receivers(Some(BTreeSet::new()));
    assert!(engine.repair_query(peer(2), simple_key(60).query(NOW), NOW, mono).is_err());

    // A full tree answers "not found" to a new peer.
    engine.set_receivers(None);
    for i in 3..=5 {
        engine.promote(0, peer(i), mono, true);
    }
    let (_, ihave) = publish(&mut engine, &signer, 61, &[peer(6)], mono);
    assert!(ihave.is_empty(), "no IHAVE without an eager position");
    let state = engine.states.get_mut(&[61; 32]).unwrap();
    state.parts.get_mut(&0).unwrap().advertised.insert(peer(6));
    let answer = engine.repair_query(peer(6), simple_key(61).query(NOW), NOW, mono).unwrap();
    assert!(matches!(answer, Broadcast::Overlay_BroadcastNotFound));
}

/// Reference original sender: one eager peer per tree, so one full send per
/// part, and every received part is pruned.
#[test]
fn original_sender_keeps_one_eager_peer_per_tree() {
    let signer = key(8);
    let mono = Instant::now();
    let mut engine = engine(&signer, true);
    let all: Vec<_> = (1..=5).map(peer).collect();
    let (_, ihave) = publish(&mut engine, &signer, 70, &all, mono);
    assert_eq!(ihave.len(), 5);
    let first = engine.repair_query(peer(1), simple_key(70).query(NOW), NOW, mono).unwrap();
    assert!(matches!(first, Broadcast::Overlay_BroadcastPlumtreeSimple(_)));
    let second = engine.repair_query(peer(2), simple_key(70).query(NOW), NOW, mono).unwrap();
    assert!(matches!(second, Broadcast::Overlay_BroadcastNotFound));
    engine.receive(peer(1), useful(simple_key(70)), None, &all, NOW, mono).unwrap();
    assert_eq!(engine.slots[0].eager, BTreeSet::from([peer(1)]));
    let (full, ihave) = publish(&mut engine, &signer, 71, &all, mono);
    assert_eq!(full, BTreeSet::from([peer(1)]));
    assert!(ihave.is_empty(), "the single full send exhausts the part");

    // A part pushed to an original sender is pruned and its peer dropped.
    let other = key(9);
    let mut relay = Engine::new(policy(&signer, false), OVERLAY).unwrap();
    relay
        .publish(
            &signer,
            Certificate::Overlay_EmptyCertificate,
            0,
            Some([72; 32]),
            b"x",
            &[],
            NOW,
            mono,
        )
        .unwrap();
    let wire = relay.states[&[72; 32]].parts[&0].wire.clone();
    let actions = engine.receive(peer(1), wire, None, &all, NOW, mono).unwrap();
    assert!(matches!(
        actions.as_slice(),
        [Action::Send { message: Broadcast::Overlay_BroadcastPlumtreePrune(_), .. }]
    ));
    assert!(engine.slots[0].eager.is_empty());
    drop(other);
}

/// Reference payload receipt: a push from a non-eager peer is pruned and
/// changes nothing; a duplicate removes the eager peer; a new part makes the
/// sender eager (evicting if full), answers useful and marks it active.
#[test]
fn payload_receipt_prunes_promotes_and_marks_activity() {
    let signer = key(10);
    let mono = Instant::now();
    let mut source = engine(&signer, false);
    source
        .publish(
            &signer,
            Certificate::Overlay_EmptyCertificate,
            0,
            Some([80; 32]),
            b"a",
            &[],
            NOW,
            mono,
        )
        .unwrap();
    source
        .publish(
            &signer,
            Certificate::Overlay_EmptyCertificate,
            0,
            Some([81; 32]),
            b"b",
            &[],
            NOW,
            mono,
        )
        .unwrap();
    let wire = |id: u8| source.states[&[id; 32]].parts[&0].wire.clone();

    let mut engine = engine(&signer, false);
    let actions = engine.receive(peer(1), wire(80), None, &[], NOW, mono).unwrap();
    assert!(matches!(
        actions.as_slice(),
        [Action::Send { message: Broadcast::Overlay_BroadcastPlumtreePrune(_), .. }]
    ));
    assert!(engine.slots[0].eager.is_empty() && engine.states.is_empty());

    engine.promote(0, peer(1), mono, true);
    engine.promote(0, peer(2), mono, true);
    engine.eager_activity.get_mut(&peer(1)).unwrap().sent_since_active = 9;
    let actions = engine.receive(peer(1), wire(80), None, &[], NOW, mono).unwrap();
    assert!(actions.iter().any(|a| matches!(
        a,
        Action::Send { message: Broadcast::Overlay_BroadcastPlumtreeUseful(_), .. }
    )));
    assert_eq!(sent_since_active(&engine, peer(1)), Some(0));
    // The same part again from the other eager peer: pruned and removed.
    let actions = engine.receive(peer(2), wire(80), None, &[], NOW, mono).unwrap();
    assert!(matches!(
        actions.as_slice(),
        [Action::Send { message: Broadcast::Overlay_BroadcastPlumtreePrune(_), .. }]
    ));
    assert_eq!(engine.slots[0].eager, BTreeSet::from([peer(1)]));
    assert_eq!(refs(&engine, peer(2)), 0);

    // A prune for a part sent to the peer removes it from that tree only.
    engine.promote(4, peer(1), mono, true);
    let (full, _) = publish(&mut engine, &signer, 82, &[peer(1)], mono);
    assert!(full.contains(&peer(1)));
    engine.receive(peer(1), prune(simple_key(82)), None, &[], NOW, mono).unwrap();
    assert!(engine.slots[0].eager.is_empty());
    assert_eq!(refs(&engine, peer(1)), 1);
    assert_eq!(sent_since_active(&engine, peer(1)), Some(0));
}

/// The eager bookkeeping is bounded without a periodic eager gc: references
/// and activity records never outnumber the eager positions of all trees.
#[test]
fn eager_state_is_bounded_by_the_eager_positions() {
    let signer = key(11);
    let mono = Instant::now();
    let mut engine = engine(&signer, false);
    engine.rng = SmallRng::seed_from_u64(7);
    let limit = engine.local_eager_limit();
    for round in 0..20_000u32 {
        let tree = (round % (PARTS as u32 + 1)) as i32;
        let who = peer((round % 251) as u8 + 1);
        engine.promote(tree, who, mono, round % 3 != 0);
        if round % 7 == 0 {
            engine.remove_eager(tree as usize, &peer((round % 13) as u8 + 1));
        }
    }
    let positions: usize = engine.slots.iter().map(|slot| slot.eager.len()).sum();
    assert!(engine.slots.iter().all(|slot| slot.eager.len() <= limit));
    assert!(positions <= (PARTS + 1) * limit);
    assert!(engine.eager_refs.len() <= positions);
    assert_eq!(engine.eager_refs.values().map(|n| *n as usize).sum::<usize>(), positions);
    assert_eq!(
        engine.eager_activity.keys().collect::<Vec<_>>(),
        engine.eager_refs.keys().collect::<Vec<_>>()
    );
}
