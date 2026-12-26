// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::{
    define_HashmapAugE, error, fail, hm_label, Augmentation, BuilderData, Coins,
    CurrencyCollection, Deserializable, HashmapAugType, HashmapFilterResult,
    HashmapFilterSplitResult, HashmapRemover, HashmapSubtree, HashmapType, IBitstring, MerkleProof,
    Serializable,
};
use std::{collections::BTreeMap, fmt};

define_HashmapAugE!(Sums, 8, u8, u32, Coins);
impl HashmapSubtree for Sums {}
define_HashmapAugE!(Times, 64, u64, u64, Latest);
define_HashmapAugE!(Balances, 8, u8, CurrencyCollection, CurrencyCollection);

impl Augmentation<CurrencyCollection> for CurrencyCollection {
    fn aug(&self) -> Result<CurrencyCollection> {
        Ok(self.clone())
    }
}

/// An extra whose sum with itself is itself.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Latest(u64);

impl Augmentable for Latest {
    fn calc(&mut self, other: &Self) -> Result<bool> {
        self.0 = self.0.max(other.0);
        Ok(true)
    }
}

impl Serializable for Latest {
    fn write_to(&self, cell: &mut BuilderData) -> Result<()> {
        self.0.write_to(cell)
    }
}

impl Deserializable for Latest {
    fn construct_from(slice: &mut SliceData) -> Result<Self> {
        Ok(Self(u64::construct_from(slice)?))
    }
}

impl Augmentation<Latest> for u64 {
    fn aug(&self) -> Result<Latest> {
        Ok(Latest(*self))
    }
}

impl Augmentation<Coins> for u32 {
    fn aug(&self) -> Result<Coins> {
        Ok(Coins::new(u64::from(*self)))
    }
}

fn dictionary(entries: &BTreeMap<u8, u32>) -> Sums {
    let mut sums = Sums::default();
    for (key, value) in entries {
        sums.set(key, value, &value.aug().unwrap()).unwrap();
    }
    sums
}

fn entries(list: &[(u8, u32)]) -> BTreeMap<u8, u32> {
    list.iter().copied().collect()
}

/// The values that the walk reads in the new dictionary, which are distinct in these tests.
fn visited(old: &Sums, new: &Sums) -> Vec<u32> {
    let mut found = vec![];
    compare_changed_nodes::<Coins>(
        old.data(),
        new.data(),
        8,
        NodeChecks::default(),
        |_, _, new| {
            if let Some(mut entry) = new {
                Coins::construct_from(&mut entry)?;
                found.push(u32::construct_from_full_slice(entry)?);
            }
            Ok(())
        },
    )
    .unwrap();
    found
}

fn check(old: &Sums, new: &Sums) -> Result<()> {
    old.check_changes(new, |_, _, _| Ok(()))
}

/// The root of the dictionary, which must be a fork, with this sum and something after it.
fn with_fork(sums: &Sums, sum: u64, after: &[bool]) -> Cell {
    let root = sums.data().unwrap();
    let (_, mut body) = read_node(root, 8).unwrap();
    let mut whole = SliceData::load_cell_ref(root).unwrap();
    let label = whole.remaining_bits() - body.remaining_bits();
    let mut fork = BuilderData::new();
    for _ in 0..label {
        fork.append_bit_bool(whole.get_next_bit().unwrap()).unwrap();
    }
    fork.checked_append_reference(body.checked_drain_reference().unwrap()).unwrap();
    fork.checked_append_reference(body.checked_drain_reference().unwrap()).unwrap();
    Coins::new(sum).write_to(&mut fork).unwrap();
    for bit in after {
        fork.append_bit_bool(*bit).unwrap();
    }
    fork.into_cell().unwrap()
}

fn with_root(root: Cell, extra: u64) -> Sums {
    let mut sums = Sums::default();
    *sums.data_mut() = Some(root);
    sums.set_root_extra(Coins::new(extra));
    sums
}

#[test]
fn every_changed_entry_is_given_in_the_order_of_the_keys() {
    let mut state = 1u64;
    let mut next = |below: u64| {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (state >> 33) % below
    };
    for round in 0..500u32 {
        let size = next(24);
        let mut old = BTreeMap::new();
        for i in 0..size {
            old.insert(next(256) as u8, i as u32 + 1);
        }
        let mut new = old.clone();
        for i in 0..next(5) {
            let key = next(256) as u8;
            if next(3) == 0 {
                let present = new.keys().next().copied().unwrap_or(key);
                new.remove(&present);
            } else {
                new.insert(key, 1000 + i as u32);
            }
        }
        let (old_sums, new_sums) = (dictionary(&old), dictionary(&new));
        let mut given = vec![];
        old_sums
            .check_changes(&new_sums, |key, old, new| {
                given.push((key, old.map(|(value, _)| value), new.map(|(value, _)| value)));
                Ok(())
            })
            .unwrap();
        let expected: Vec<_> = (0..=255u8)
            .map(|key| (key, old.get(&key).copied(), new.get(&key).copied()))
            .filter(|(_, old, new)| old != new)
            .collect();
        assert_eq!(given, expected, "round {round}");
    }
}

#[test]
fn unchanged_parts_are_not_read() {
    let old = entries(&(0..=255u8).map(|i| (i, u32::from(i) + 1)).collect::<Vec<_>>());
    let mut new = old.clone();
    assert!(visited(&dictionary(&old), &dictionary(&new)).is_empty());
    new.insert(77, 5000);
    assert_eq!(visited(&dictionary(&old), &dictionary(&new)), [5000]);
    // A new fork above an old part: the entries of the part keep their cells.
    let old = entries(&[(0x80, 1), (0x81, 2), (0xC0, 3), (0xC1, 4)]);
    let mut new = old.clone();
    new.insert(0x00, 9);
    let visited = visited(&dictionary(&old), &dictionary(&new));
    assert!(visited.contains(&9));
    assert_eq!(visited.len(), 1);
}

#[test]
fn a_changed_fork_must_hold_exactly_the_sum() {
    let empty = Sums::default();
    let honest = dictionary(&entries(&[(0x10, 3), (0x90, 4)]));
    check(&empty, &with_root(with_fork(&honest, 7, &[]), 7)).unwrap();
    for (sum, after) in [(8, &[][..]), (6, &[]), (7, &[false]), (7, &[true])] {
        let forged = with_root(with_fork(&honest, sum, after), sum);
        assert!(check(&empty, &forged).is_err(), "{sum} {after:?}");
        assert!(check(&honest, &forged).is_err(), "{sum} {after:?}");
        // What the old dictionary has already is not judged again.
        check(&forged, &forged).unwrap();
    }
}

#[test]
fn the_extra_beside_the_dictionary_is_that_of_the_root() {
    let honest = dictionary(&entries(&[(0x10, 3), (0x90, 4)]));
    let root = honest.data().unwrap().clone();
    assert!(check(&honest, &with_root(root, 8)).is_err());
    let mut nothing = Sums::default();
    check(&honest, &nothing).unwrap();
    nothing.set_root_extra(Coins::new(1));
    assert!(check(&honest, &nothing).is_err());
}

#[test]
fn a_changed_entry_must_be_the_whole_of_its_cell() {
    let old = Sums::default();
    let mut value = BuilderData::new();
    5u32.write_to(&mut value).unwrap();
    value.append_bit_zero().unwrap();
    let value = SliceData::load_builder(value).unwrap();
    let mut new = Sums::default();
    new.set_serialized(SliceData::new(vec![0x10, 0x80]), &value, &Coins::new(5)).unwrap();
    assert!(check(&old, &new).is_err());
    check(&new, &new).unwrap();
}

#[test]
fn a_changed_entry_must_be_kept_beside_its_own_value() {
    let old = dictionary(&entries(&[(0x10, 3), (0x90, 4)]));
    let mut new = old.clone();
    // The fork and the total are the sum of what is kept, so only the entry shows it.
    new.set(&0x10, &5, &Coins::new(6)).unwrap();
    assert_eq!(new.root_extra(), &Coins::new(10));
    assert!(check(&old, &new).is_err());
    check(&new, &new).unwrap();
    new.set(&0x10, &5, &Coins::new(5)).unwrap();
    check(&old, &new).unwrap();
}

/// The cell as a proof shows it that leaves `hidden` out.
fn without(root: &Cell, hidden: &Cell) -> Cell {
    let proof = MerkleProof::create(root, |hash| hash != hidden.repr_hash()).unwrap();
    proof.proof.virtualize(1)
}

/// The writer of a dictionary adds the changed child to its sibling, and does not read all that
/// the sibling holds. What it did not read may be missing, on either side.
#[test]
fn what_the_writer_does_not_read_may_be_pruned() {
    let balance = |currencies: &[(u32, u128)]| {
        let mut balance = CurrencyCollection::with_coins(1);
        for (id, amount) in currencies {
            balance.set_other(*id, *amount).unwrap();
        }
        balance
    };
    let sibling = balance(&[(0, 5), (1 << 31, 6)]);
    let dictionary = sibling.other.clone().inner();
    let currencies = dictionary.data().unwrap();
    let second = currencies.reference(1).unwrap();
    for (name, before, after, hidden) in [
        ("no currencies", balance(&[]), CurrencyCollection::with_coins(2), currencies),
        ("another currency", balance(&[(0, 1)]), balance(&[(0, 2)]), &second),
    ] {
        for (changed, unchanged) in [(0x10, 0x90), (0x90, 0x10)] {
            let mut old = Balances::default();
            old.set(&unchanged, &sibling, &sibling).unwrap();
            old.set(&changed, &before, &before).unwrap();
            let mut new = old.clone();
            new.set(&changed, &after, &after).unwrap();
            let shown = |full: &Balances| {
                let mut part = Balances::default();
                *part.data_mut() = Some(without(full.data().unwrap(), hidden));
                part.set_root_extra(full.root_extra().clone());
                part
            };
            shown(&old).check_changes(&shown(&new), |_, _, _| Ok(())).unwrap_or_else(|e| {
                panic!("{name}, changed {changed:x}: {e}");
            });
        }
    }
}

/// The dictionary with the labels of all nodes written out bit by bit.
fn with_long_labels(cell: &Cell, bits: usize) -> Cell {
    let (label, mut body) = read_node(cell, bits).unwrap();
    let mut node = BuilderData::new();
    node.append_bits(0b10, 2).unwrap();
    let length = usize::BITS - bits.leading_zeros();
    node.append_bits(label.remaining_bits(), length as usize).unwrap();
    node.append_bytestring(&label).unwrap();
    if let Some(below) = bits.checked_sub(label.remaining_bits() + 1) {
        for _ in 0..2 {
            let child = body.checked_drain_reference().unwrap();
            node.checked_append_reference(with_long_labels(&child, below)).unwrap();
        }
    }
    node.append_bytestring(&body).unwrap();
    node.into_cell().unwrap()
}

#[test]
fn labels_are_compared_with_those_of_the_writer_on_request() {
    let canonical = NodeChecks { canonical_labels: true, ..Default::default() };
    let check = |old: &Sums, new: &Sums| old.check_changes_with(new, canonical, |_, _, _| Ok(()));
    let empty = Sums::default();
    // Labels of all forms: none, short, long and with the same bit again and again.
    let mut state = 1u64;
    for size in 1..200u32 {
        let mut honest = Sums::default();
        for i in 0..size % 20 + 1 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            honest.set(&((state >> 40) as u8), &i, &Coins::new(u64::from(i))).unwrap();
        }
        check(&empty, &honest).unwrap();
        check(&honest, &empty).unwrap();
        // Every way in which a block changes its queue.
        let (left, right) = honest.split(&SliceData::default()).unwrap();
        let mut merged = left.clone();
        merged.merge(&right, &SliceData::default()).unwrap();
        let mut combined = left.clone();
        combined.combine_with(&right).unwrap();
        for part in [&left, &right, &merged, &combined] {
            // The caller takes the total from the root.
            let mut part = part.clone();
            part.update_root_extra().unwrap();
            check(&empty, &part).unwrap();
        }
        assert_eq!((merged.data(), combined.data()), (honest.data(), honest.data()));
        let mut filtered = honest.clone();
        filtered
            .hashmap_filter(|_, mut entry| {
                Coins::skip(&mut entry)?;
                let stays = u32::construct_from(&mut entry)? % 3 == 1;
                Ok(if stays { HashmapFilterResult::Accept } else { HashmapFilterResult::Remove })
            })
            .unwrap();
        check(&honest, &filtered).unwrap();
        let mut stayed = honest.clone();
        let moved = stayed
            .hashmap_filter_split(|key, _| {
                let left = key.data()[0] < 0x80;
                Ok(if left {
                    HashmapFilterSplitResult::Stay
                } else {
                    HashmapFilterSplitResult::Move
                })
            })
            .unwrap();
        check(&empty, &stayed).unwrap();
        check(&empty, &moved).unwrap();
        for prefix in ["8_", "c_", "2_", "6_"] {
            let prefix = SliceData::from_string(prefix).unwrap();
            let mut below = honest.clone();
            below.into_subtree_with_prefix(&prefix, &mut 0).unwrap();
            below.update_root_extra().unwrap();
            check(&empty, &below).unwrap();
        }
        while let Some((key, _)) = honest.get_min(false).unwrap() {
            let before = honest.clone();
            honest.del(&key).unwrap();
            check(&before, &honest).unwrap();
            check(&empty, &honest).unwrap();
        }
    }
    for list in [&[(0x15, 3)][..], &[(0x15, 3), (0x95, 4)], &[(0, 3), (1, 4)], &[(0xff, 3)]] {
        let honest = dictionary(&entries(list));
        let mut written = honest.clone();
        *written.data_mut() = Some(with_long_labels(honest.data().unwrap(), 8));
        let same = written.data() == honest.data();
        assert_eq!(check(&empty, &written).is_ok(), same, "{list:?}");
        // What the old dictionary has already is not judged again.
        check(&written, &written).unwrap();
        check(&written, &honest).unwrap();
        empty.check_changes(&written, |_, _, _| Ok(())).unwrap();
    }
}

#[test]
fn the_sums_of_replaced_nodes_are_checked_on_request() {
    let checks = NodeChecks { old_sums: true, ..Default::default() };
    let check = |old: &Sums, new: &Sums| old.check_changes_with(new, checks, |_, _, _| Ok(()));
    let honest = dictionary(&entries(&[(0x10, 3), (0x90, 4)]));
    let mut later = honest.clone();
    later.set(&0x10, &5, &Coins::new(5)).unwrap();
    check(&honest, &later).unwrap();
    let forged = with_root(with_fork(&honest, 8, &[]), 8);
    forged.check_changes(&later, |_, _, _| Ok(())).unwrap();
    assert!(check(&forged, &later).is_err());
    let mut beside = honest.clone();
    beside.set(&0x10, &3, &Coins::new(4)).unwrap();
    beside.check_changes(&later, |_, _, _| Ok(())).unwrap();
    assert!(check(&beside, &later).is_err());
}

/// 2^`depth` entries of 64-bit keys in `depth + 1` cells.
fn repeated(value: u64, depth: usize) -> Times {
    let rest = 64 - depth;
    let zeros = BuilderData::with_raw(vec![0; 8], rest).unwrap();
    let mut leaf = hm_label(&SliceData::load_bitstring(zeros).unwrap(), rest).unwrap();
    value.write_to(&mut leaf).unwrap();
    value.write_to(&mut leaf).unwrap();
    let mut node = leaf.into_cell().unwrap();
    for _ in 0..depth {
        let mut fork = BuilderData::new();
        fork.append_bits(0, 2).unwrap();
        fork.checked_append_reference(node.clone()).unwrap();
        fork.checked_append_reference(node).unwrap();
        value.write_to(&mut fork).unwrap();
        node = fork.into_cell().unwrap();
    }
    let mut times = Times::default();
    *times.data_mut() = Some(node);
    times.set_root_extra(Latest(value));
    times
}

#[test]
fn an_entry_that_is_refused_ends_the_walk_over_repeated_cells() {
    let empty = Times::default();
    // All is as it should be but for the keys.
    let mut keys = vec![];
    let accept = |key, _, _| {
        keys.push(key);
        Ok(())
    };
    empty.check_changes(&repeated(5, 4), accept).unwrap();
    assert_eq!(keys, (0..16u64).map(|key| key << 60).collect::<Vec<_>>());
    let mut calls = 0;
    let refusal = empty.check_changes(&repeated(5, 40), |key, _, new: Option<(u64, Latest)>| {
        calls += 1;
        if new.is_some_and(|(value, _)| value != key) {
            fail!("another key")
        }
        Ok(())
    });
    assert!(refusal.unwrap_err().to_string().contains("another key"));
    assert_eq!(calls, 1);
}
