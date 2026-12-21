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

// Record references charged against the visit budget. The fixtures hold every
// record shape of both descriptors, every reference type the reference's
// handwritten pass follows, and one heavy message whose extra-currency
// dictionary is sized so that the descriptor costs exactly the budget, or
// one visit more.

pub(crate) mod record_budget {
    use super::{
        super::{
            check_account_blocks_with, check_in_msg_descr, check_in_msg_descr_with,
            check_out_msg_descr, check_out_msg_descr_with, DescrCheck, Walk, VISIT_BUDGET,
        },
        label,
    };
    use rtos_block::{BuilderData, Cell, IBitstring, UInt256};

    const GLOBAL_VERSION: u32 = 12;

    fn zeros(b: &mut BuilderData, bits: usize) {
        b.append_raw(&vec![0u8; bits.div_ceil(8)], bits).unwrap();
    }

    fn put(b: &mut BuilderData, value: usize, bits: usize) {
        b.append_bits(value, bits).unwrap();
    }

    fn reference(b: &mut BuilderData, cell: Cell) {
        b.checked_append_reference(cell).unwrap();
    }

    fn finish(b: BuilderData) -> Cell {
        b.into_cell().unwrap()
    }

    fn plain(tag: usize) -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, tag, 8);
        finish(b)
    }

    /// addr_std$10 anycast:nothing workchain_id:0 address:0
    fn address(b: &mut BuilderData) {
        put(b, 0b100, 3);
        zeros(b, 8 + 256);
    }

    fn state_init() -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0b00, 2); // no fixed prefix length, not special
        put(&mut b, 1, 1);
        reference(&mut b, plain(1)); // code
        put(&mut b, 1, 1);
        reference(&mut b, plain(2)); // data
        put(&mut b, 0, 1); // no library
        finish(b)
    }

    /// An internal message of zero value with an optional extra-currency
    /// dictionary, an optional referenced StateInit and an optional
    /// referenced body.
    fn message(extra: Option<Cell>, init_ref: bool, body_ref: bool) -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0b0100, 4); // int_msg_info$0 ihr_disabled bounce bounced
        address(&mut b);
        address(&mut b);
        put(&mut b, 0, 4); // value
        match extra {
            Some(extra) => {
                put(&mut b, 1, 1);
                reference(&mut b, extra);
            }
            None => put(&mut b, 0, 1),
        }
        put(&mut b, 0, 4 + 4); // extra_flags, fwd_fee
        zeros(&mut b, 64 + 32);
        if init_ref {
            put(&mut b, 0b11, 2);
            reference(&mut b, state_init());
        } else {
            put(&mut b, 0, 1);
        }
        if body_ref {
            put(&mut b, 1, 1);
            reference(&mut b, plain(3));
        } else {
            put(&mut b, 0, 1);
            put(&mut b, 0xab, 8);
        }
        finish(b)
    }

    fn envelope(msg: Cell, v2: bool) -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, if v2 { 5 } else { 4 }, 4);
        put(&mut b, 0, 8); // cur_addr: interm_addr_regular$0 use_dest_bits:0
        put(&mut b, 0, 8); // next_addr
        put(&mut b, 0, 4); // fwd_fee_remaining
        reference(&mut b, msg);
        if v2 {
            put(&mut b, 1, 1);
            zeros(&mut b, 64); // emitted_lt
            put(&mut b, 1, 1);
            put(&mut b, 0, 4 + 32); // msg_metadata#0 depth
            address(&mut b);
            zeros(&mut b, 64);
        }
        finish(b)
    }

    fn storage_phase(b: &mut BuilderData) {
        put(b, 0, 4); // storage_fees_collected
        put(b, 0, 1); // no storage_fees_due
        put(b, 0, 1); // acst_unchanged
    }

    fn descr_storage() -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0b0001, 4);
        storage_phase(&mut b);
        finish(b)
    }

    fn compute_details() -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0, 3 + 3 + 1); // gas_used, gas_limit, no gas_credit
        zeros(&mut b, 8 + 32);
        put(&mut b, 0, 1); // no exit_arg
        zeros(&mut b, 32 + 256 + 256);
        finish(b)
    }

    fn action_phase() -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0, 3 + 1 + 1 + 1); // flags, unchanged, no fees
        zeros(&mut b, 32);
        put(&mut b, 0, 1); // no result_arg
        zeros(&mut b, 16 * 4 + 256);
        put(&mut b, 0, 3 + 3); // tot_msg_size
        finish(b)
    }

    /// An ordinary transaction description with every optional phase,
    /// whose credit carries `credit_extra`.
    fn descr_ord(credit_extra: Cell) -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0, 4 + 1); // trans_ord$0000 credit_first
        put(&mut b, 1, 1);
        storage_phase(&mut b);
        put(&mut b, 1, 1); // credit phase
        put(&mut b, 0, 1 + 4); // no due_fees_collected, zero credit
        put(&mut b, 1, 1);
        reference(&mut b, credit_extra);
        put(&mut b, 0b1000, 4); // tr_phase_compute_vm$1 flags
        put(&mut b, 0, 4); // gas_fees
        reference(&mut b, compute_details());
        put(&mut b, 1, 1);
        reference(&mut b, action_phase());
        put(&mut b, 0, 1); // aborted
        put(&mut b, 1, 1); // bounce phase
        put(&mut b, 1, 1); // tr_phase_bounce_ok$1
        put(&mut b, 0, 3 + 3 + 4 + 4);
        put(&mut b, 0, 1); // destroyed
        finish(b)
    }

    /// A split install whose preparing transaction is `prepare`.
    fn descr_split_install(prepare: Cell) -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0b0101, 4);
        put(&mut b, 0, 6); // cur_shard_pfx_len
        put(&mut b, 1, 6); // acc_split_depth
        zeros(&mut b, 256); // this_addr
        put(&mut b, 1, 1); // sibling_addr differs in bit 0
        zeros(&mut b, 255);
        reference(&mut b, prepare);
        put(&mut b, 1, 1); // installed
        finish(b)
    }

    fn hash_update() -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0x72, 8);
        zeros(&mut b, 512);
        finish(b)
    }

    fn transaction(in_msg: Option<Cell>, out_msgs: Vec<Cell>, descr: Cell) -> Cell {
        let mut aux = BuilderData::new();
        match in_msg {
            Some(msg) => {
                put(&mut aux, 1, 1);
                reference(&mut aux, msg);
            }
            None => put(&mut aux, 0, 1),
        }
        if out_msgs.is_empty() {
            put(&mut aux, 0, 1);
        } else {
            let entries = out_msgs
                .into_iter()
                .enumerate()
                .map(|(index, msg)| {
                    let mut value = BuilderData::new();
                    reference(&mut value, msg);
                    (key(index, 15), value)
                })
                .collect::<Vec<_>>();
            put(&mut aux, 1, 1);
            reference(&mut aux, node(&entries, &BuilderData::new()));
        }
        let mut b = BuilderData::new();
        put(&mut b, 0b0111, 4);
        zeros(&mut b, 256 + 64 + 256 + 64 + 32 + 15 + 2 + 2);
        reference(&mut b, finish(aux));
        put(&mut b, 0, 4 + 1); // total_fees
        reference(&mut b, hash_update());
        reference(&mut b, descr);
        finish(b)
    }

    /// A `bits`-bit key whose leading byte is `index`.
    fn key(index: usize, bits: usize) -> Vec<bool> {
        (0..bits).map(|i| i < 8 && (index >> (7 - i)) & 1 == 1).collect()
    }

    /// A dictionary node over `entries`, keys of equal length; every fork
    /// stores `fork_extra` after its references.
    fn node(entries: &[(Vec<bool>, BuilderData)], fork_extra: &BuilderData) -> Cell {
        let bits = entries[0].0.len();
        if let [(key, value)] = entries {
            let mut b = label(key, bits);
            b.append_builder(value).unwrap();
            return finish(b);
        }
        let common = (0..bits)
            .take_while(|&i| entries.iter().all(|(key, _)| key[i] == entries[0].0[i]))
            .count();
        let side = |bit: bool| {
            entries
                .iter()
                .filter(|(key, _)| key[common] == bit)
                .map(|(key, value)| (key[common + 1..].to_vec(), value.clone()))
                .collect::<Vec<_>>()
        };
        let mut b = label(&entries[0].0[..common], bits);
        reference(&mut b, node(&side(false), fork_extra));
        reference(&mut b, node(&side(true), fork_extra));
        b.append_builder(fork_extra).unwrap();
        finish(b)
    }

    /// An extra-currency subtree of `2^depth` entries over `bits` key bits;
    /// both references of every fork are the same subtree.
    fn full_extra(depth: usize, bits: usize) -> Cell {
        let mut b = label(&vec![false; bits - depth], bits);
        if depth == 0 {
            put(&mut b, 1, 5);
            put(&mut b, 1, 8);
        } else {
            let child = full_extra(depth - 1, depth - 1);
            reference(&mut b, child.clone());
            reference(&mut b, child);
        }
        finish(b)
    }

    /// An extra-currency subtree over `bits` key bits that costs exactly
    /// `visits` visits, an odd number.
    fn extra_with_visits(visits: usize, bits: usize) -> Cell {
        assert_eq!(visits % 2, 1);
        if visits == 1 {
            return full_extra(0, bits);
        }
        let depth = (0..bits - 1).rev().find(|depth| (2usize << depth) - 1 <= visits - 2).unwrap();
        let left = full_extra(depth, bits - 1);
        let right = extra_with_visits(visits - 1 - ((2usize << depth) - 1), bits - 1);
        let mut b = label(&[], bits);
        reference(&mut b, left);
        reference(&mut b, right);
        finish(b)
    }

    struct Parts {
        msg_a: Cell,
        msg_b: Cell,
        tx_ord: Cell,
        tx_storage: Cell,
        tx_split: Cell,
    }

    fn parts() -> Parts {
        let msg_a = message(None, false, false);
        let msg_b = message(None, true, true);
        let out_msgs = vec![msg_a.clone(), msg_b.clone(), message(None, false, true)];
        let tx_storage = transaction(None, vec![], descr_storage());
        Parts {
            tx_ord: transaction(Some(msg_a.clone()), out_msgs, descr_ord(full_extra(3, 32))),
            tx_split: transaction(None, vec![], descr_split_install(tx_storage.clone())),
            msg_a,
            msg_b,
            tx_storage,
        }
    }

    fn record(tag: usize, tag_bits: usize, build: impl FnOnce(&mut BuilderData)) -> BuilderData {
        let mut b = BuilderData::new();
        put(&mut b, tag, tag_bits);
        build(&mut b);
        b
    }

    /// The InMsgDescr records other than the heavy one.
    fn in_records(p: &Parts) -> Vec<BuilderData> {
        let env = |msg: &Cell, v2| envelope(msg.clone(), v2);
        vec![
            // msg_import_imm$011
            record(0b011, 3, |b| {
                reference(b, env(&p.msg_a, false));
                reference(b, p.tx_storage.clone());
                put(b, 0, 4);
            }),
            // msg_import_fin$100
            record(0b100, 3, |b| {
                reference(b, env(&p.msg_b, true));
                reference(b, p.tx_split.clone());
                put(b, 0, 4);
            }),
            // msg_import_tr$101
            record(0b101, 3, |b| {
                reference(b, env(&p.msg_a, false));
                reference(b, env(&p.msg_b, false));
                put(b, 0, 4);
            }),
            // msg_discard_fin$110
            record(0b110, 3, |b| {
                reference(b, env(&p.msg_b, false));
                zeros(b, 64);
                put(b, 0, 4);
            }),
            // msg_discard_tr$111
            record(0b111, 3, |b| {
                reference(b, env(&p.msg_a, false));
                zeros(b, 64);
                put(b, 0, 4);
                reference(b, plain(4));
            }),
            // msg_import_deferred_fin$00100
            record(0b00100, 5, |b| {
                reference(b, env(&p.msg_a, true));
                reference(b, p.tx_ord.clone());
                put(b, 0, 4);
            }),
            // msg_import_deferred_tr$00101
            record(0b00101, 5, |b| {
                reference(b, env(&p.msg_b, true));
                reference(b, env(&p.msg_a, false));
            }),
        ]
    }

    /// The OutMsgDescr records other than the heavy one.
    fn out_records(p: &Parts) -> Vec<BuilderData> {
        let env = |msg: &Cell| envelope(msg.clone(), false);
        let reimport = finish(record(0b011, 3, |b| {
            reference(b, env(&p.msg_a));
            reference(b, p.tx_storage.clone());
            put(b, 0, 4);
        }));
        let imported = finish(record(0b101, 3, |b| {
            reference(b, env(&p.msg_b));
            reference(b, env(&p.msg_a));
            put(b, 0, 4);
        }));
        let deferred = finish(record(0b00101, 5, |b| {
            reference(b, envelope(p.msg_a.clone(), true));
            reference(b, env(&p.msg_b));
        }));
        vec![
            // msg_export_new$001
            record(0b001, 3, |b| {
                reference(b, env(&p.msg_a));
                reference(b, p.tx_ord.clone());
            }),
            // msg_export_imm$010
            record(0b010, 3, |b| {
                reference(b, env(&p.msg_b));
                reference(b, p.tx_split.clone());
                reference(b, reimport.clone());
            }),
            // msg_export_tr$011
            record(0b011, 3, |b| {
                reference(b, env(&p.msg_a));
                reference(b, imported.clone());
            }),
            // msg_export_deq_imm$100
            record(0b100, 3, |b| {
                reference(b, env(&p.msg_a));
                reference(b, reimport.clone());
            }),
            // msg_export_deq$1100
            record(0b1100, 4, |b| {
                reference(b, env(&p.msg_b));
                zeros(b, 63);
            }),
            // msg_export_deq_short$1101
            record(0b1101, 4, |b| zeros(b, 256 + 32 + 64 + 64)),
            // msg_export_tr_req$111
            record(0b111, 3, |b| {
                reference(b, env(&p.msg_b));
                reference(b, imported.clone());
            }),
            // msg_export_new_defer$10100
            record(0b10100, 5, |b| {
                reference(b, env(&p.msg_a));
                reference(b, p.tx_storage.clone());
            }),
            // msg_export_deferred_tr$10101
            record(0b10101, 5, |b| {
                reference(b, env(&p.msg_b));
                reference(b, deferred.clone());
            }),
        ]
    }

    /// A descriptor of `records`, all evaluating to a zero augmentation of
    /// `zero_bits` bits, behind an `ext` record (tag `000` in both
    /// descriptors) whose message carries an extra-currency dictionary of
    /// `extra_visits` visits and, when `init_ref`, a referenced StateInit.
    fn descriptor(
        records: Vec<BuilderData>,
        zero_bits: usize,
        extra_visits: usize,
        init_ref: bool,
        tx: &Cell,
    ) -> Cell {
        let mut zero = BuilderData::new();
        put(&mut zero, 0, zero_bits);
        let heavy = message(Some(extra_with_visits(extra_visits, 32)), init_ref, false);
        let heavy = record(0b000, 3, |b| {
            reference(b, heavy);
            reference(b, tx.clone());
        });
        let entries = std::iter::once(heavy)
            .chain(records)
            .enumerate()
            .map(|(index, value)| {
                let mut leaf = zero.clone();
                leaf.append_builder(&value).unwrap();
                (key(index, 256), leaf)
            })
            .collect::<Vec<_>>();
        let mut b = BuilderData::new();
        put(&mut b, 1, 1);
        reference(&mut b, node(&entries, &zero));
        b.append_builder(&zero).unwrap();
        finish(b)
    }

    /// Zero `ImportFees` and zero `CurrencyCollection`, in bits.
    const IN_ZERO_BITS: usize = 4 + 4 + 1;
    const OUT_ZERO_BITS: usize = 4 + 1;

    pub(crate) fn in_descr(extra_visits: usize, init_ref: bool) -> Cell {
        let p = parts();
        descriptor(in_records(&p), IN_ZERO_BITS, extra_visits, init_ref, &p.tx_ord)
    }

    fn out_descr(extra_visits: usize, init_ref: bool) -> Cell {
        let p = parts();
        descriptor(out_records(&p), OUT_ZERO_BITS, extra_visits, init_ref, &p.tx_storage)
    }

    fn in_visits(descr: &Cell) -> (DescrCheck, usize) {
        let mut walk = Walk::with_budget(usize::MAX);
        let check = check_in_msg_descr_with(descr, GLOBAL_VERSION, &mut walk);
        (check, walk.visits)
    }

    fn out_visits(descr: &Cell) -> (DescrCheck, usize) {
        let mut walk = Walk::with_budget(usize::MAX);
        let check = check_out_msg_descr_with(descr, GLOBAL_VERSION, &mut walk);
        (check, walk.visits)
    }

    /// The descriptor that costs exactly `target` visits: the heavy
    /// dictionary takes the rest, and a referenced StateInit fixes parity.
    fn at(
        build: fn(usize, bool) -> Cell,
        count: fn(&Cell) -> (DescrCheck, usize),
        target: usize,
    ) -> Cell {
        let (check, base) = count(&build(1, false));
        assert_eq!(check, DescrCheck::Valid);
        let rest = target - (base - 1);
        let descr = if rest % 2 == 1 { build(rest, false) } else { build(rest - 1, true) };
        assert_eq!(count(&descr), (DescrCheck::Valid, target));
        descr
    }

    /// An inline AccountBlock holding `transactions`, every fee zero.
    fn account_block(transactions: Vec<Cell>) -> BuilderData {
        let mut zero = BuilderData::new();
        put(&mut zero, 0, OUT_ZERO_BITS);
        let entries = transactions
            .into_iter()
            .enumerate()
            .map(|(index, tx)| {
                let mut leaf = zero.clone();
                reference(&mut leaf, tx);
                (key(index, 64), leaf)
            })
            .collect::<Vec<_>>();
        let mut b = BuilderData::new();
        put(&mut b, 5, 4); // acc_trans#5
        zeros(&mut b, 256);
        // The transactions root is inline.
        b.append_builder(&BuilderData::from_cell(&node(&entries, &zero)).unwrap()).unwrap();
        reference(&mut b, hash_update());
        b
    }

    /// A ShardAccountBlocks of two accounts, every fee zero: the first holds
    /// one transaction importing a message whose extra-currency dictionary
    /// costs `extra_visits` visits and, when `init_ref`, a referenced
    /// StateInit; the second holds two transactions.
    pub(crate) fn accounts(extra_visits: usize, init_ref: bool) -> Cell {
        let p = parts();
        let mut zero = BuilderData::new();
        put(&mut zero, 0, OUT_ZERO_BITS);
        let heavy = message(Some(extra_with_visits(extra_visits, 32)), init_ref, false);
        let heavy = transaction(Some(heavy), vec![], descr_storage());
        let entries = [account_block(vec![heavy]), account_block(vec![p.tx_ord, p.tx_split])]
            .into_iter()
            .enumerate()
            .map(|(index, value)| {
                let mut leaf = zero.clone();
                leaf.append_builder(&value).unwrap();
                (key(index, 256), leaf)
            })
            .collect::<Vec<_>>();
        let mut b = BuilderData::new();
        put(&mut b, 1, 1);
        reference(&mut b, node(&entries, &zero));
        b.append_builder(&zero).unwrap();
        finish(b)
    }

    fn accounts_visits(blocks: &Cell) -> (DescrCheck, usize) {
        let mut walk = Walk::with_budget(usize::MAX);
        let check = check_account_blocks_with(blocks, &mut walk);
        (check, walk.visits)
    }

    /// A ShardAccountBlocks of one account whose only transaction is `tx`,
    /// every fee zero.
    fn one_transaction(tx: Cell) -> Cell {
        let mut leaf = BuilderData::new();
        put(&mut leaf, 0, OUT_ZERO_BITS);
        leaf.append_builder(&account_block(vec![tx])).unwrap();
        let mut b = BuilderData::new();
        put(&mut b, 1, 1);
        reference(&mut b, node(&[(key(0, 256), leaf)], &BuilderData::new()));
        put(&mut b, 0, OUT_ZERO_BITS);
        finish(b)
    }

    /// A split install whose split information has prefix length
    /// `prefix_len`, split depth `depth`, and addresses that differ in the
    /// bits of `diff`.
    fn split_install(prefix_len: usize, depth: usize, diff: &[usize]) -> Cell {
        let tx_storage = transaction(None, vec![], descr_storage());
        let mut b = BuilderData::new();
        put(&mut b, 0b0101, 4);
        put(&mut b, prefix_len, 6);
        put(&mut b, depth, 6);
        zeros(&mut b, 256); // this_addr
        let mut sibling = [0u8; 32];
        for bit in diff {
            sibling[bit / 8] |= 0x80 >> (bit % 8);
        }
        b.append_raw(&sibling, 256).unwrap();
        reference(&mut b, tx_storage);
        put(&mut b, 1, 1); // installed
        transaction(None, vec![], finish(b))
    }

    /// A storage transaction whose collected storage fee is a zero amount
    /// stored in one byte, not in none.
    fn non_minimal_fee() -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0b0001, 4);
        put(&mut b, 1, 4); // storage_fees_collected: one byte
        put(&mut b, 0, 8);
        put(&mut b, 0, 1 + 1); // no storage_fees_due, acst_unchanged
        transaction(None, vec![], finish(b))
    }

    /// A transaction importing an internal message whose source is an
    /// `addr_var` in workchain 0 with a 256-bit address, a form the
    /// handwritten validator reserves for `addr_std`.
    fn addr_var_source() -> Cell {
        let mut msg = BuilderData::new();
        put(&mut msg, 0b0100, 4); // int_msg_info$0 ihr_disabled bounce bounced
        put(&mut msg, 0b110, 3); // addr_var$11 anycast:nothing
        put(&mut msg, 256, 9);
        put(&mut msg, 0, 32); // workchain_id 0
        zeros(&mut msg, 256);
        address(&mut msg);
        put(&mut msg, 0, 4 + 1 + 4 + 4); // value, no extras, extra_flags, fwd_fee
        zeros(&mut msg, 64 + 32);
        put(&mut msg, 0, 1 + 1); // no init, inline empty body
        transaction(Some(finish(msg)), vec![], descr_storage())
    }

    /// The ShardAccountBlocks fixtures by name: a small one, one at the
    /// budget and one visit past it, and transactions the handwritten
    /// transaction validator refuses (or, for the control, accepts).
    pub(crate) fn account_fixtures() -> Vec<(&'static str, Cell)> {
        vec![
            ("accounts_split_info_valid", one_transaction(split_install(3, 5, &[3]))),
            ("accounts_split_prefix_at_depth", one_transaction(split_install(5, 5, &[5]))),
            ("accounts_split_other_bit", one_transaction(split_install(3, 5, &[3, 200]))),
            ("accounts_non_minimal_fee", one_transaction(non_minimal_fee())),
            ("accounts_addr_var_workchain_zero", one_transaction(addr_var_source())),
            ("accounts_small", accounts(1, false)),
            ("accounts_under", at(accounts, accounts_visits, VISIT_BUDGET)),
            ("accounts_over", at(accounts, accounts_visits, VISIT_BUDGET + 1)),
        ]
    }

    /// A descriptor holding only `record`, whose augmentation is zero.
    fn single(record: BuilderData, zero_bits: usize) -> Cell {
        let mut leaf = BuilderData::new();
        put(&mut leaf, 0, zero_bits);
        leaf.append_builder(&record).unwrap();
        let mut b = BuilderData::new();
        put(&mut b, 1, 1);
        reference(&mut b, node(&[(key(0, 256), leaf)], &BuilderData::new()));
        put(&mut b, 0, zero_bits);
        finish(b)
    }

    /// An inbound external message to a workchain 0 account, its destination
    /// an `addr_std` or the same address as an `addr_var`.
    fn ext_in(addr_var: bool) -> Cell {
        let mut b = BuilderData::new();
        put(&mut b, 0b10, 2); // ext_in_msg_info$10
        put(&mut b, 0b00, 2); // src: addr_none
        if addr_var {
            put(&mut b, 0b110, 3); // addr_var$11 anycast:nothing
            put(&mut b, 256, 9);
            put(&mut b, 0, 32);
            zeros(&mut b, 256);
        } else {
            address(&mut b);
        }
        put(&mut b, 0, 4); // import_fee
        put(&mut b, 0, 1 + 1); // no init, inline empty body
        finish(b)
    }

    /// `msg_import_ext` of `msg` with a storage transaction.
    fn import_ext(msg: Cell) -> Cell {
        let p = parts();
        single(
            record(0b000, 3, |b| {
                reference(b, msg);
                reference(b, p.tx_storage);
            }),
            IN_ZERO_BITS,
        )
    }

    /// An envelope of `msg` whose fields are given: `cur_addr` as encoded
    /// bits, `fwd_fee_remaining` with a non-minimal encoding when asked, and
    /// for a version 2 envelope an initiator address as an `addr_var` in
    /// workchain 0 when asked.
    fn envelope_with(
        cur_addr: &[(usize, usize)],
        fee_non_minimal: bool,
        metadata_addr_var: bool,
    ) -> Cell {
        let p = parts();
        let mut b = BuilderData::new();
        put(&mut b, if metadata_addr_var { 5 } else { 4 }, 4);
        for (value, bits) in cur_addr {
            put(&mut b, *value, *bits);
        }
        put(&mut b, 0, 8); // next_addr: interm_addr_regular$0 use_dest_bits:0
        if fee_non_minimal {
            put(&mut b, 1, 4); // fwd_fee_remaining: a zero stored in one byte
            put(&mut b, 0, 8);
        } else {
            put(&mut b, 0, 4);
        }
        reference(&mut b, p.msg_a);
        if metadata_addr_var {
            put(&mut b, 0, 1); // no emitted_lt
            put(&mut b, 1, 1);
            put(&mut b, 0, 4 + 32); // msg_metadata#0 depth
            put(&mut b, 0b110, 3); // initiator_addr: addr_var$11 anycast:nothing
            put(&mut b, 256, 9);
            put(&mut b, 0, 32);
            zeros(&mut b, 256);
            zeros(&mut b, 64);
        }
        finish(b)
    }

    /// `interm_addr_regular$0 use_dest_bits:0`.
    const REGULAR: &[(usize, usize)] = &[(0, 8)];

    /// `interm_addr_ext$11` in workchain `workchain`, prefix zero.
    fn interm_ext(workchain: i32) -> [(usize, usize); 4] {
        [(0b11, 2), (workchain as u32 as usize, 32), (0, 32), (0, 32)]
    }

    /// `msg_discard_fin` of `envelope`, with a fee stored in one byte when
    /// asked.
    fn discard_fin(envelope: Cell, fee_non_minimal: bool) -> Cell {
        single(
            record(0b110, 3, |b| {
                reference(b, envelope);
                zeros(b, 64); // transaction_id
                if fee_non_minimal {
                    put(b, 1, 4);
                    put(b, 0, 8);
                } else {
                    put(b, 0, 4);
                }
            }),
            IN_ZERO_BITS,
        )
    }

    /// `msg_export_deq` of `envelope`.
    fn export_deq(envelope: Cell) -> Cell {
        single(
            record(0b1100, 4, |b| {
                reference(b, envelope);
                zeros(b, 63);
            }),
            OUT_ZERO_BITS,
        )
    }

    /// Single-record descriptors whose record the reference's handwritten
    /// validators refuse, each next to the control it differs from.
    pub(crate) fn record_fixtures() -> Vec<(&'static str, Cell)> {
        let regular = || envelope_with(REGULAR, false, false);
        vec![
            ("in_ext_dest_addr_std", import_ext(ext_in(false))),
            ("in_ext_dest_addr_var_workchain_zero", import_ext(ext_in(true))),
            ("in_discard_fin", discard_fin(regular(), false)),
            ("in_discard_fin_fee_non_minimal", discard_fin(regular(), true)),
            (
                "in_discard_fin_envelope_fee_non_minimal",
                discard_fin(envelope_with(REGULAR, true, false), false),
            ),
            (
                "in_discard_fin_interm_ext_workchain_zero",
                discard_fin(envelope_with(&interm_ext(0), false, false), false),
            ),
            (
                "in_discard_fin_interm_ext_workchain_1000",
                discard_fin(envelope_with(&interm_ext(1000), false, false), false),
            ),
            (
                "in_discard_fin_metadata_addr_var",
                discard_fin(envelope_with(REGULAR, false, true), false),
            ),
            ("out_deq", export_deq(regular())),
            (
                "out_deq_interm_ext_workchain_minus_one",
                export_deq(envelope_with(&interm_ext(-1), false, false)),
            ),
        ]
    }

    /// The fixtures by name.
    pub(crate) fn fixtures() -> Vec<(&'static str, Cell)> {
        vec![
            ("in_small", in_descr(1, false)),
            ("in_under", at(in_descr, in_visits, VISIT_BUDGET)),
            ("in_over", at(in_descr, in_visits, VISIT_BUDGET + 1)),
            ("out_small", out_descr(1, false)),
            ("out_under", at(out_descr, out_visits, VISIT_BUDGET)),
            ("out_over", at(out_descr, out_visits, VISIT_BUDGET + 1)),
        ]
    }

    /// The reference's verdicts on the fixtures, from
    /// `ci/conformance/descr_record_budget_reference.py` at TOS 36126bf18:
    /// SHA-256 of the bag of cells, whether its handwritten descriptor pass
    /// accepts within the validator's budget, and the visits that pass
    /// charges without a budget.
    const NATIVE: [(&str, &str, bool, usize); 6] = [
        ("in_small", "3d70ef977272d2a53a1d8c915a2bcb3c6a734ca7db68a75d99866c9c1db86c02", true, 113),
        (
            "in_under",
            "b3fc0fb0ef19cb164fcde36867c946738efbe928748fad23bbe7d51393aeb63a",
            true,
            10_000_000,
        ),
        (
            "in_over",
            "9fce780ae9ab20dfc31a9fd4e3c6ec6c2c3776bbf7bd8db2828a556c258fb789",
            false,
            10_000_001,
        ),
        (
            "out_small",
            "af7b78c255b31dd40f45335352501ab6673b8baa90c1321bb8a5208b3da5dc25",
            true,
            120,
        ),
        (
            "out_under",
            "cf4077bf77577457be12347de86021325ccaaa1f08083a60ba5b8e96f7d628e8",
            true,
            10_000_000,
        ),
        (
            "out_over",
            "2298bb84e84ec5f2d7fc77990211063b53fe77ee6a45ff4319bb32a172887aa4",
            false,
            10_000_001,
        ),
    ];

    #[test]
    fn record_references_are_charged_as_the_reference_charges_them() {
        for ((name, cell), (native_name, sha256, accepted, visits)) in
            fixtures().into_iter().zip(NATIVE)
        {
            assert_eq!(name, native_name);
            let boc = rtos_block::write_boc(&cell).unwrap();
            assert_eq!(UInt256::calc_file_hash(&boc).as_hex_string(), sha256, "{name}");
            let (count, check) = if name.starts_with("in") {
                (in_visits(&cell), check_in_msg_descr(&cell, GLOBAL_VERSION))
            } else {
                (out_visits(&cell), check_out_msg_descr(&cell, GLOBAL_VERSION))
            };
            assert_eq!(count, (DescrCheck::Valid, visits), "{name}");
            let expected = if accepted { DescrCheck::Valid } else { DescrCheck::Malformed };
            assert_eq!(check, expected, "{name}");
        }
    }

    #[test]
    fn message_references_past_the_budget_refuse_the_descriptor() {
        // The heavy message alone takes the descriptor from the budget to one
        // visit past it.
        let under = at(in_descr, in_visits, VISIT_BUDGET);
        let over = at(in_descr, in_visits, VISIT_BUDGET + 1);
        assert_eq!(check_in_msg_descr(&under, GLOBAL_VERSION), DescrCheck::Valid);
        assert_eq!(check_in_msg_descr(&over, GLOBAL_VERSION), DescrCheck::Malformed);
        // Without its records the same descriptor is far inside the budget.
        let mut walk = Walk::default();
        assert_eq!(
            super::super::check_descr::<rtos_block::ImportFees>(
                &over,
                256,
                &|slice: &mut rtos_block::SliceData, _: &mut Walk| {
                    <rtos_block::InMsg as rtos_block::Deserializable>::construct_from(slice)?;
                    Ok(Some(Default::default()))
                },
                &mut walk,
            ),
            DescrCheck::Valid
        );
        assert!(walk.visits < 100, "{}", walk.visits);
    }

    /// The reference's verdicts on the record fixtures, from
    /// `ci/conformance/descr_record_budget_reference.py` at TOS 36126bf18:
    /// SHA-256 of the bag of cells, whether its handwritten descriptor pass
    /// accepts, and the visits that pass charges when it does. The generated
    /// schema pass accepts every one of them.
    const NATIVE_RECORDS: [(&str, &str, bool, usize); 10] = [
        (
            "in_ext_dest_addr_std",
            "7d760113d22722424b7924d69da0a7d5e6031b487c30afecc07ec7a5886f1147",
            true,
            6,
        ),
        (
            "in_ext_dest_addr_var_workchain_zero",
            "5eae2b7455c13fec1dd867d0411bf9986f3442b0d4c9a56f907b2b9f89b4511d",
            false,
            0,
        ),
        (
            "in_discard_fin",
            "07f374f6db4c06934e12ad2a90eca4e4ca117350f357e61ac9935f1dee7395c2",
            true,
            3,
        ),
        (
            "in_discard_fin_fee_non_minimal",
            "9cd09d0f65c122cdc0f9442fe09073e1e9b239f3d537898e23ae91107c0f5db7",
            false,
            0,
        ),
        (
            "in_discard_fin_envelope_fee_non_minimal",
            "c005a29facb4186cd90fec40304284bac33b6e1f185b26833e0213676af117a5",
            false,
            0,
        ),
        (
            "in_discard_fin_interm_ext_workchain_zero",
            "013e17a3cf1ece5bec78b2382798c5debedb46657915218bc74b0b442d6fe898",
            false,
            0,
        ),
        (
            "in_discard_fin_interm_ext_workchain_1000",
            "4a6440cf08778fd76960eff7198e7491afb937224ce90dc72ccc4bb073ad8e53",
            true,
            3,
        ),
        (
            "in_discard_fin_metadata_addr_var",
            "03bf2f2ebdd3836661b4b554f4b4aa9144339e761a88210e47b0e997d6b24032",
            true,
            3,
        ),
        ("out_deq", "d501cd538a1393881db9f6e04a19e112ec77f5208fe0496672dccfb8ae5e9412", true, 3),
        (
            "out_deq_interm_ext_workchain_minus_one",
            "27bed5295b88d68b2deafcdedc0d752909aaf091b76a24cd91ddf4d2d52b194d",
            false,
            0,
        ),
    ];

    #[test]
    fn records_are_validated_with_the_handwritten_rules() {
        for ((name, cell), (native_name, sha256, accepted, visits)) in
            record_fixtures().into_iter().zip(NATIVE_RECORDS)
        {
            assert_eq!(name, native_name);
            let boc = rtos_block::write_boc(&cell).unwrap();
            assert_eq!(UInt256::calc_file_hash(&boc).as_hex_string(), sha256, "{name}");
            let schema = if name.starts_with("in") {
                rtos_block::config_param_schema::TlbType::InMsgDescr
            } else {
                rtos_block::config_param_schema::TlbType::OutMsgDescr
            };
            assert!(
                rtos_block::config_param_schema::tlb_type_pass(
                    schema,
                    rtos_block::config_param_schema::TlbProfile::Generated,
                    cell.clone(),
                    u32::MAX,
                )
                .accepted,
                "{name}"
            );
            let (check, charged) =
                if name.starts_with("in") { in_visits(&cell) } else { out_visits(&cell) };
            if accepted {
                assert_eq!((check, charged), (DescrCheck::Valid, visits), "{name}");
            } else {
                // Refused with the handwritten message, as the reference does.
                assert_eq!(check, DescrCheck::Inconsistent, "{name}");
            }
        }
    }

    /// Writes the fixtures for the native probe into `RECORD_BUDGET_FIXTURES`.
    #[test]
    #[ignore]
    fn write_record_budget_fixtures() {
        let dir = std::path::PathBuf::from(std::env::var("RECORD_BUDGET_FIXTURES").unwrap());
        std::fs::create_dir_all(&dir).unwrap();
        let fixtures = fixtures().into_iter().chain(record_fixtures());
        for (name, cell) in fixtures {
            let boc = rtos_block::write_boc(&cell).unwrap();
            std::fs::write(dir.join(format!("{name}.boc")), boc).unwrap();
            let visits = if name.starts_with("in") { in_visits(&cell) } else { out_visits(&cell) };
            println!("{name} {visits:?}");
        }
    }
}
