// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::{
    define_HashmapAugE, error, fail, Augmentation, BuilderData, Coins, CurrencyCollection,
    Deserializable, HashmapAugType, HashmapType, IBitstring, MerkleProof, Serializable,
};
use std::{collections::BTreeMap, fmt};

define_HashmapAugE!(Sums, 8, u8, u32, Coins);
define_HashmapAugE!(Balances, 8, u8, u16, CurrencyCollection);

impl Augmentation<CurrencyCollection> for u16 {
    fn aug(&self) -> Result<CurrencyCollection> {
        Ok(CurrencyCollection::with_coins(u64::from(*self)))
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

/// The keys whose cells the walk reads, found through their distinct values.
fn visited(old: &Sums, new: &Sums) -> Vec<u32> {
    let mut found = vec![];
    check_changed_nodes::<Coins>(old.data(), new.data(), 8, |mut entry| {
        Coins::construct_from(&mut entry)?;
        found.push(u32::construct_from_full_slice(entry)?);
        Ok(())
    })
    .unwrap();
    found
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
fn every_changed_entry_is_visited_and_honest_dictionaries_pass() {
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
        old_sums.check_changed_nodes(&new_sums).unwrap();
        let visited = visited(&old_sums, &new_sums);
        for (key, value) in &new {
            if old.get(key) != Some(value) {
                assert!(visited.contains(value), "round {round}: {key} -> {value}");
            }
        }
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
    empty.check_changed_nodes(&with_root(with_fork(&honest, 7, &[]), 7)).unwrap();
    for (sum, after) in [(8, &[][..]), (6, &[]), (7, &[false]), (7, &[true])] {
        let forged = with_root(with_fork(&honest, sum, after), sum);
        assert!(empty.check_changed_nodes(&forged).is_err(), "{sum} {after:?}");
        assert!(honest.check_changed_nodes(&forged).is_err(), "{sum} {after:?}");
        // What the old dictionary has already is not judged again.
        forged.check_changed_nodes(&forged).unwrap();
    }
}

#[test]
fn the_extra_beside_the_dictionary_is_that_of_the_root() {
    let honest = dictionary(&entries(&[(0x10, 3), (0x90, 4)]));
    let root = honest.data().unwrap().clone();
    assert!(honest.check_changed_nodes(&with_root(root, 8)).is_err());
    let mut nothing = Sums::default();
    honest.check_changed_nodes(&nothing).unwrap();
    nothing.set_root_extra(Coins::new(1));
    assert!(honest.check_changed_nodes(&nothing).is_err());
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
    assert!(old.check_changed_nodes(&new).is_err());
    new.check_changed_nodes(&new).unwrap();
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
        ("no currencies", balance(&[]), balance(&[]), currencies),
        ("another currency", balance(&[(0, 1)]), balance(&[(0, 2)]), &second),
    ] {
        for (changed, unchanged) in [(0x10, 0x90), (0x90, 0x10)] {
            let mut old = Balances::default();
            old.set(&unchanged, &7, &sibling).unwrap();
            old.set(&changed, &1, &before).unwrap();
            let mut new = old.clone();
            new.set(&changed, &2, &after).unwrap();
            let shown = |full: &Balances| {
                let mut part = Balances::default();
                *part.data_mut() = Some(without(full.data().unwrap(), hidden));
                part.set_root_extra(full.root_extra().clone());
                part
            };
            shown(&old).check_changed_nodes(&shown(&new)).unwrap_or_else(|e| {
                panic!("{name}, changed {changed:x}: {e}");
            });
        }
    }
}
