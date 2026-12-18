// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Encodings the reference's descriptor augmentation checks accept or refuse.
use super::{check_dictionary, check_out_msg_descr, DescrCheck};
use rtos_block::{
    hm_label, Augmentable, BuilderData, Cell, Coins, CurrencyCollection, Deserializable,
    ExtraCurrencyCollection, IBitstring, Result, Serializable, SliceData,
};

fn label(bits: &[bool], max: usize) -> BuilderData {
    let mut key = BuilderData::new();
    for bit in bits {
        key.append_bit_bool(*bit).unwrap();
    }
    hm_label(&SliceData::load_builder(key).unwrap(), max).unwrap()
}

fn append(builder: &mut BuilderData, value: &impl Serializable) {
    builder.append_builder(&value.write_to_new_cell().unwrap()).unwrap();
}

/// A one-entry extra-currency dictionary for currency 0 whose label is the
/// valid long form for 32 zero bits, not the shorter form a fresh insert
/// would write.
fn long_label_extra(amount: u8) -> Cell {
    let mut leaf = BuilderData::new();
    leaf.append_bits(0b10, 2).unwrap(); // hml_long
    leaf.append_bits(32, 6).unwrap(); // label length
    leaf.append_bits(0, 32).unwrap(); // label bits
    leaf.append_bits(1, 5).unwrap(); // amount length in bytes
    leaf.append_bits(amount as usize, 8).unwrap();
    leaf.into_cell().unwrap()
}

fn coins(amount: u64, extra: Option<Cell>) -> CurrencyCollection {
    CurrencyCollection {
        coins: Coins::new(amount),
        other: ExtraCurrencyCollection::with_hashmap(extra),
    }
}

/// A leaf whose record is the augmentation itself, optionally followed by a
/// stray bit.
fn leaf(value: &CurrencyCollection, stray_bit: bool) -> Cell {
    let mut cell = label(&[], 0);
    append(&mut cell, value);
    append(&mut cell, value);
    if stray_bit {
        cell.append_bit_one().unwrap();
    }
    cell.into_cell().unwrap()
}

/// A dictionary with 1-bit keys holding `left` and `right`, every extra
/// stored as `sum`.
fn two_leaves(left: Cell, right: Cell, sum: &CurrencyCollection) -> Cell {
    let mut fork = label(&[], 1);
    fork.checked_append_reference(left).unwrap();
    fork.checked_append_reference(right).unwrap();
    append(&mut fork, sum);
    let mut dictionary = BuilderData::new();
    dictionary.append_bit_one().unwrap();
    dictionary.checked_append_reference(fork.into_cell().unwrap()).unwrap();
    append(&mut dictionary, sum);
    dictionary.into_cell().unwrap()
}

fn eval(slice: &mut SliceData) -> Result<Option<CurrencyCollection>> {
    Ok(Some(CurrencyCollection::construct_from(slice)?))
}

#[test]
fn fork_sum_keeps_the_only_extra_currency_dictionary_as_encoded() {
    let left = coins(3, None);
    let right = coins(7, Some(long_label_extra(5)));
    // The reference adds an empty dictionary to this one by keeping its cell.
    let sum = coins(10, Some(long_label_extra(5)));
    let dictionary = two_leaves(leaf(&left, false), leaf(&right, false), &sum);
    assert_eq!(check_dictionary(&dictionary, 1, &eval), DescrCheck::Valid);

    // Re-inserting the entry would write the short label instead, so a sum
    // built that way would not match the stored extra.
    let mut reinserted = left.clone();
    assert!(reinserted.calc(&right).unwrap());
    assert_ne!(reinserted.serialize().unwrap(), sum.serialize().unwrap());
    let dictionary = two_leaves(leaf(&left, false), leaf(&right, false), &reinserted);
    assert_eq!(check_dictionary(&dictionary, 1, &eval), DescrCheck::Inconsistent);
}

#[test]
fn fork_sum_adds_amounts_of_the_same_extra_currency() {
    let left = coins(3, Some(long_label_extra(5)));
    let right = coins(7, Some(long_label_extra(6)));
    // Both labels match, so the merged leaf is rebuilt with a fresh label.
    let mut merged = left.clone();
    assert!(merged.calc(&right).unwrap());
    let dictionary = two_leaves(leaf(&left, false), leaf(&right, false), &merged);
    assert_eq!(check_dictionary(&dictionary, 1, &eval), DescrCheck::Valid);
}

#[test]
fn every_dictionary_cell_must_be_read_to_its_end() {
    let empty = |stray_bit: bool| {
        let mut cell = BuilderData::new();
        cell.append_bit_zero().unwrap();
        append(&mut cell, &CurrencyCollection::default());
        if stray_bit {
            cell.append_bit_one().unwrap();
        }
        cell.into_cell().unwrap()
    };
    assert_eq!(check_out_msg_descr(&empty(false), 16), DescrCheck::Valid);
    assert_eq!(check_out_msg_descr(&empty(true), 16), DescrCheck::Malformed);

    let value = coins(3, None);
    let sum = coins(6, None);
    let clean = two_leaves(leaf(&value, false), leaf(&value, false), &sum);
    assert_eq!(check_dictionary(&clean, 1, &eval), DescrCheck::Valid);
    let stray = two_leaves(leaf(&value, false), leaf(&value, true), &sum);
    assert_eq!(check_dictionary(&stray, 1, &eval), DescrCheck::Malformed);
    // A stray bit is refused before any augmentation is compared.
    let stray = two_leaves(leaf(&value, false), leaf(&value, true), &value);
    assert_eq!(check_dictionary(&stray, 1, &eval), DescrCheck::Malformed);
}

/// A dictionary with a 0-bit key holding the single record `value`.
fn single(value: &CurrencyCollection) -> Cell {
    let mut dictionary = BuilderData::new();
    dictionary.append_bit_one().unwrap();
    dictionary.checked_append_reference(leaf(value, false)).unwrap();
    append(&mut dictionary, value);
    dictionary.into_cell().unwrap()
}

#[test]
fn every_extra_currency_cell_must_be_read_to_its_end() {
    let mut cell = BuilderData::from_cell(&long_label_extra(5)).unwrap();
    cell.append_bit_one().unwrap();
    let stray = coins(3, Some(cell.into_cell().unwrap()));
    assert_eq!(check_dictionary(&single(&stray), 0, &eval), DescrCheck::Malformed);
    assert_eq!(
        check_dictionary(&single(&coins(3, Some(long_label_extra(5)))), 0, &eval),
        DescrCheck::Valid
    );
}

/// An extra-currency dictionary of `2^depth` entries (currencies below
/// `2^depth`, each holding 1) in `depth + 1` cells: both references of every
/// fork are the same subtree.
fn shared_extra(depth: usize) -> Cell {
    let mut leaf = label(&[], 0);
    leaf.append_bits(1, 5).unwrap();
    leaf.append_bits(1, 8).unwrap();
    let mut node = leaf.into_cell().unwrap();
    for bits in 1..depth {
        let mut fork = label(&[], bits);
        fork.checked_append_reference(node.clone()).unwrap();
        fork.checked_append_reference(node).unwrap();
        node = fork.into_cell().unwrap();
    }
    // The top label holds the leading zero bits of every key.
    let mut top = label(&vec![false; 32 - depth], 32);
    top.checked_append_reference(node.clone()).unwrap();
    top.checked_append_reference(node).unwrap();
    top.into_cell().unwrap()
}

#[test]
fn shared_extra_currency_subtrees_are_counted_per_visit() {
    // 2^10 entries: well inside the visit budget.
    let small = coins(3, Some(shared_extra(10)));
    assert_eq!(check_dictionary(&single(&small), 0, &eval), DescrCheck::Valid);

    // 2^32 entries in 33 cells: the reference's pass gives up after its
    // budget of visits; this check must refuse it as quickly, without
    // walking or collecting every entry.
    let huge = coins(3, Some(shared_extra(32)));
    let started = std::time::Instant::now();
    assert_eq!(check_dictionary(&single(&huge), 0, &eval), DescrCheck::Malformed);
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());

    // 2^24 entries: past the budget by itself.
    let over = coins(3, Some(shared_extra(24)));
    assert_eq!(check_dictionary(&single(&over), 0, &eval), DescrCheck::Malformed);
}
