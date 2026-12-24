// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The limits on an inbound external message, at the last size that is taken
//! and the first that is not. They hold for special accounts as well. Then where
//! it may go, how deep the proofs of a state and of a library may nest, and that
//! the proof of a block may leave out the cells of an old state that is replaced.
use super::OrdinaryTransactionExecutor;
use crate::{
    blockchain_config::BlockchainConfig, error::ExecutorError, ExecuteParams, TransactionExecutor,
};
use rtos_block::{
    AccStatusChange, Account, AccountStatus, AnycastInfo, BuilderData, Cell, ComputeSkipReason,
    ConfigParam31, ConfigParam8, ConfigParamEnum, CurrencyCollection, Deserializable,
    ExternalInboundMessageHeader, GetRepresentationHash, IBitstring, InternalMessageHeader,
    MerkleProof, Message, MsgAddressInt, Serializable, SizeLimitsConfig, SliceData, StateInit,
    StorageStatDict, TrComputePhase, TransactionDescr, UInt256, UsageTree, MAX_MSG_MERKLE_DEPTH,
};
mod common;
use common::create_config;

fn cell(bits: usize, tag: usize, references: &[Cell]) -> Cell {
    let mut builder = BuilderData::new();
    builder.append_bits(tag, 16).unwrap();
    for _ in 16..bits {
        builder.append_bit_zero().unwrap();
    }
    for reference in references {
        builder.checked_append_reference(reference.clone()).unwrap();
    }
    builder.into_cell().unwrap()
}

/// `count` different cells of `bits` each, and `more` bits in the root. The
/// children of cell `i` are the cells `4 * i + 1` to `4 * i + 4`.
fn tree(count: usize, bits: usize, more: usize) -> Cell {
    let mut cells = vec![Cell::default(); count];
    for i in (0..count).rev() {
        let children = (4 * i + 1).min(count)..(4 * i + 5).min(count);
        let bits = if i == 0 { bits + more } else { bits };
        cells[i] = cell(bits, i, &cells[children]);
    }
    cells.swap_remove(0)
}

fn chain(length: usize) -> Cell {
    (1..length).fold(cell(16, 0, &[]), |below, i| cell(16, i, &[below]))
}

fn nested(depth: u32, within: &Cell) -> Cell {
    (0..depth).fold(within.clone(), |proof, _| {
        MerkleProof { hash: proof.repr_hash().clone(), depth: proof.repr_depth(), proof }
            .serialize()
            .unwrap()
    })
}

fn config(special: Option<&MsgAddressInt>, version: Option<u32>) -> BlockchainConfig {
    let mut raw = create_config("real_boc/config.boc").unwrap();
    raw.set_config(ConfigParamEnum::ConfigParam43(SizeLimitsConfig::default())).unwrap();
    if let Some(address) = special {
        let mut p31 = ConfigParam31::default();
        p31.add_address(address.address().clone());
        raw.set_config(ConfigParamEnum::ConfigParam31(p31)).unwrap();
    }
    if let Some(version) = version {
        let mut p8 = ConfigParam8 { global_version: raw.get_global_version().unwrap() };
        p8.global_version.version = version;
        raw.set_config(ConfigParamEnum::ConfigParam8(p8)).unwrap();
    }
    BlockchainConfig::with_config(raw).unwrap()
}

fn at_block() -> ExecuteParams {
    ExecuteParams {
        block_unixtime: 200,
        block_lt: 2_000_000_000,
        last_tr_lt: 2_000_000_001,
        ..Default::default()
    }
}

/// Whether a contract that takes every message is given this one, whose body
/// is below the root.
fn taken(body: Cell, special: bool) -> bool {
    let mut state = StateInit::default();
    state.set_code(rtos_assembler::compile_code_to_cell("ACCEPT").unwrap());
    state.set_data(Cell::default());
    let hash = state.hash().unwrap();
    let address = MsgAddressInt::with_standart(None, -1, hash.into()).unwrap();
    let config = config(special.then_some(&address), None);
    let balance = CurrencyCollection::with_coins(1_000_000_000_000u64);
    let paid = if special { 0 } else { 100 };
    let mut account = Account::active(address.clone(), balance, 0, paid, state, 26).unwrap();
    let header = ExternalInboundMessageHeader { dst: address, ..Default::default() };
    let mut message = Message::with_ext_in_header(header);
    message.set_body(SliceData::load_cell(body).unwrap());
    let (message, _, _) = message.serialize_with_params(Some(true), Some(true)).unwrap();
    let before = account.clone();
    match OrdinaryTransactionExecutor::new(config).execute_with_params(
        Some(message.into_cell().unwrap()),
        &mut account,
        at_block(),
    ) {
        Ok(_) => true,
        Err(error) => {
            let error = error.downcast_ref::<ExecutorError>();
            assert!(matches!(error, Some(ExecutorError::InvalidExtMessage)), "{error:?}");
            assert_eq!(account, before);
            false
        }
    }
}

fn limit(last: Cell, first_refused: Cell) {
    for special in [false, true] {
        assert!(taken(last.clone(), special), "special: {special}");
        assert!(!taken(first_refused.clone(), special), "special: {special}");
    }
}

#[test]
fn cells_are_limited() {
    let most = SizeLimitsConfig::default().max_msg_cells as usize;
    limit(tree(most, 16, 0), tree(most + 1, 16, 0));
}

#[test]
fn bits_are_limited() {
    let most = SizeLimitsConfig::default().max_msg_bits as usize;
    let cells = 4096;
    assert_eq!(most % cells, 0);
    limit(tree(cells, most / cells, 0), tree(cells, most / cells, 1));
}

#[test]
fn depth_is_limited() {
    let most = usize::from(SizeLimitsConfig::default().max_ext_msg_depth);
    limit(chain(most), chain(most + 1));
}

#[test]
fn proofs_are_nested_to_a_limit() {
    let inner = cell(16, 1, &[]);
    let most = nested(MAX_MSG_MERKLE_DEPTH, &inner);
    limit(cell(16, 2, &[most.clone()]), cell(16, 2, &[nested(1, &most)]));
    // The same, when the reader has met the nested proofs before.
    limit(
        cell(16, 2, &[most.clone(), most.clone()]),
        cell(16, 2, &[most.clone(), nested(1, &most)]),
    );
}

/// The action phase result of a contract that nests an empty cell in `count`
/// proofs and ends with `rest`, or `None` when no action phase came about.
fn nests(count: u32, rest: &str, special: bool) -> Option<(bool, i32)> {
    let code = format!(
        "ACCEPT NEWC ENDC PUSHINT {count} PUSHCONT {{ DUP CDEPTH OVER HASHCU PUSHINT 3 \
         NEWC STU 8 STU 256 STU 16 STREF TRUE ENDXC }} REPEAT {rest}"
    );
    let mut state = StateInit::default();
    state.set_code(rtos_assembler::compile_code_to_cell(&code).unwrap());
    state.set_data(Cell::default());
    let hash = state.hash().unwrap();
    let address = MsgAddressInt::with_standart(None, -1, hash.into()).unwrap();
    let config = config(special.then_some(&address), Some(16));
    let balance = CurrencyCollection::with_coins(1_000_000_000_000u64);
    let paid = if special { 0 } else { 100 };
    let mut account = Account::active(address.clone(), balance, 0, paid, state, 26).unwrap();
    let header = ExternalInboundMessageHeader { dst: address, ..Default::default() };
    let message = Message::with_ext_in_header(header).serialize().unwrap();
    let transaction = OrdinaryTransactionExecutor::new(config)
        .execute_with_params(Some(message), &mut account, at_block())
        .unwrap();
    let TransactionDescr::Ordinary(description) = transaction.read_description().unwrap() else {
        panic!("an ordinary transaction");
    };
    description.action.map(|action| (action.success, action.result_code))
}

/// Also where a count of eight bits comes round to nothing.
#[test]
fn a_state_nests_proofs_to_a_limit() {
    assert_eq!(nests(2, "POP c4", false), Some((true, 0)));
    for count in [3, 4, 255, 256, 257, 258, 259, 400] {
        assert_eq!(nests(count, "POP c4", false), Some((false, 50)), "{count}");
    }
}

#[test]
fn a_library_nests_proofs_to_a_limit() {
    assert_eq!(nests(2, "PUSHINT 2 SETLIBCODE", true), Some((true, 0)));
    for count in [3, 4, 255, 256, 257, 258, 259, 400] {
        assert_eq!(nests(count, "PUSHINT 2 SETLIBCODE", true), Some((false, 43)), "{count}");
    }
}

#[test]
fn an_external_message_goes_to_a_plain_address() {
    let mut state = StateInit::default();
    state.set_code(rtos_assembler::compile_code_to_cell("ACCEPT").unwrap());
    state.set_data(Cell::default());
    let hash = state.hash().unwrap();
    let whole = hash.write_to_bitstring().unwrap();
    let anycast = AnycastInfo::with_rewrite_pfx(whole.get_slice(0, 5).unwrap()).unwrap();
    let plain = MsgAddressInt::with_standart(None, 0, hash.clone().into()).unwrap();
    let prefixed = MsgAddressInt::with_standart(Some(anycast), 0, hash.into()).unwrap();
    let variable = MsgAddressInt::with_variant(None, 0, whole).unwrap();
    for (version, dst, taken) in [
        (9, &prefixed, true),
        (10, &plain, true),
        (10, &prefixed, false),
        (10, &variable, false),
        (16, &plain, true),
        (16, &prefixed, false),
        (16, &variable, false),
    ] {
        let balance = CurrencyCollection::with_coins(1_000_000_000_000u64);
        let mut account =
            Account::active(plain.clone(), balance, 0, 100, state.clone(), 26).unwrap();
        let header = ExternalInboundMessageHeader { dst: dst.clone(), ..Default::default() };
        let message = Message::with_ext_in_header(header).serialize().unwrap();
        let result = OrdinaryTransactionExecutor::new(config(None, Some(version)))
            .execute_with_params(Some(message), &mut account, at_block());
        assert_eq!(result.is_ok(), taken, "{version} {dst}");
        if let Err(error) = result {
            let error = error.downcast_ref::<ExecutorError>();
            assert!(matches!(error, Some(ExecutorError::InvalidExtMessage)), "{error:?}");
        }
    }
}

/// Ends of a contract that takes a message: its action phase and its status.
/// It has `unread` below its code, which it does not come to, and `pruned` is left
/// out of the state that is executed.
fn replaces(
    code: &str,
    unread: &Cell,
    data: &Cell,
    pruned: Option<&Cell>,
) -> (Option<(bool, i32)>, AccountStatus, bool) {
    let mut state = StateInit::default();
    let mut code = rtos_assembler::compile_code_to_builder(code).unwrap();
    code.checked_append_reference(unread.clone()).unwrap();
    state.set_code(code.into_cell().unwrap());
    state.set_data(data.clone());
    let hash = state.hash().unwrap();
    let address = MsgAddressInt::with_standart(None, 0, hash.into()).unwrap();
    let mut balance = CurrencyCollection::with_coins(1_000_000_000_000u64);
    balance.set_other(7, 5).unwrap();
    let mut account = Account::active(address.clone(), balance, 0, 100, state, 26).unwrap();
    account.prepare_storage_stat_for_transaction().unwrap();
    let dictionary = account.finalize_storage_stat(16, 26).unwrap().unwrap();
    let mut root = account.serialize().unwrap();
    if let Some(pruned) = pruned {
        root = MerkleProof::create(&root, |hash| hash != pruned.repr_hash()).unwrap().proof;
        root = root.virtualize(1);
    }
    let mut account = Account::construct_from_cell(root).unwrap();
    account.import_storage_stat_dict(dictionary).unwrap();
    let header = ExternalInboundMessageHeader { dst: address, ..Default::default() };
    let message = Message::with_ext_in_header(header).serialize().unwrap();
    let transaction = OrdinaryTransactionExecutor::new(config(None, Some(16)))
        .execute_with_params(Some(message), &mut account, at_block())
        .unwrap();
    let TransactionDescr::Ordinary(description) = transaction.read_description().unwrap() else {
        panic!("an ordinary transaction");
    };
    let dictionary = account.finalize_storage_stat(16, 26).unwrap();
    let action = description.action.map(|action| (action.success, action.result_code));
    (action, transaction.end_status, dictionary.is_some())
}

fn nest(count: u32) -> String {
    format!(
        "ACCEPT NEWC ENDC PUSHINT {count} PUSHCONT {{ DUP CDEPTH OVER HASHCU PUSHINT 3 \
         NEWC STU 8 STU 256 STU 16 STREF TRUE ENDXC }} REPEAT POP c4 RET"
    )
}

#[test]
fn a_state_nested_too_deep_is_refused_without_the_old_one() {
    let refused = (Some((false, 50)), AccountStatus::AccStateActive, true);
    // Without a cell in common: one that stays is not counted down to its end.
    let (unread, data) = (chain(40), tree(31, 32, 0));
    for pruned in [None, Some(&unread), Some(&data)] {
        assert_eq!(replaces(&nest(3), &unread, &data, pruned), refused, "{pruned:?}");
    }
}

/// The account sends all it has but an extra currency, which keeps it alive
/// without a state.
#[test]
fn a_state_is_given_up_without_the_old_one() {
    let code = "ACCEPT NEWC ENDC POP c4 PUSHINT 24 NEWC STU 6 MYADDR STSLICER PUSHINT 0 STGRAMS \
                PUSHINT 0 SWAP STU 107 ENDC PUSHINT 160 SENDRAWMSG RET";
    let given_up = (Some((true, 0)), AccountStatus::AccStateUninit, false);
    let unread = chain(40);
    for pruned in [None, Some(&unread)] {
        assert_eq!(replaces(code, &unread, &chain(30), pruned), given_up, "{pruned:?}");
    }
}

/// Only what is new in a state is held to the limit.
#[test]
fn an_old_part_of_a_state_is_not_judged_again() {
    let code = "ACCEPT NEWC ENDC SETCODE RET";
    let kept = (Some((true, 0)), AccountStatus::AccStateActive, true);
    assert_eq!(replaces(code, &chain(40), &nested(3, &chain(30)), None), kept);
}

/// The state that comes with a message is held to the limit whether or not the
/// account is there already.
#[test]
fn a_state_from_a_message_nests_proofs_to_a_limit() {
    let source = MsgAddressInt::with_standart(None, 0, UInt256::from([7; 32]).into()).unwrap();
    for (count, there) in [(2, false), (2, true), (3, false), (3, true)] {
        let mut state = StateInit::default();
        state.set_code(rtos_assembler::compile_code_to_cell("ACCEPT").unwrap());
        state.set_data(nested(count, &cell(16, 1, &[])));
        let hash = state.hash().unwrap();
        let address = MsgAddressInt::with_standart(None, 0, hash.into()).unwrap();
        let value = CurrencyCollection::with_coins(10_000_000_000u64);
        let mut account = if there {
            Account::uninit(address.clone(), value.clone(), 0, 100)
        } else {
            Account::default()
        };
        let mut header = InternalMessageHeader::with_addresses(source.clone(), address, value);
        header.bounce = false;
        let mut message = Message::with_int_header(header);
        message.set_state_init(state);
        let transaction = OrdinaryTransactionExecutor::new(config(None, Some(16)))
            .execute_with_params(Some(message.serialize().unwrap()), &mut account, at_block())
            .unwrap();
        let TransactionDescr::Ordinary(description) = transaction.read_description().unwrap()
        else {
            panic!("an ordinary transaction");
        };
        let (status, skipped) = match count {
            2 => (AccountStatus::AccStateActive, false),
            _ => (AccountStatus::AccStateUninit, true),
        };
        assert_eq!(transaction.end_status, status, "{count} {there}");
        let bad = matches!(&description.compute_ph, TrComputePhase::Skipped(phase)
            if phase.reason == ComputeSkipReason::BadState);
        assert_eq!(bad, skipped, "{count} {there}");
    }
}

/// Code and data both change and one of them is nested too deep. The reference
/// counts them by their hashes and ends at the one that is too deep, so a proof
/// of the dictionary holds what was read up to there and no more. This node must
/// manage with such a proof, and read as much for one of its own.
#[test]
fn new_parts_of_a_state_are_counted_by_their_hashes() {
    let kept = tree(31, 32, 0);
    let nest = "NEWC ENDC PUSHINT 3 PUSHCONT { DUP CDEPTH OVER HASHCU PUSHINT 3 NEWC STU 8 \
                STU 256 STU 16 STREF TRUE ENDXC } REPEAT";
    let deep = nested(3, &Cell::default());
    let mut orders = [[0; 2]; 2];
    for deep_code in [false, true] {
        for salt in 0..12 {
            let mut other = BuilderData::new();
            other.append_u32(salt).unwrap();
            other.checked_append_reference(kept.clone()).unwrap();
            let other = other.into_cell().unwrap();
            let (deep_to, other_to) =
                if deep_code { ("SETCODE", "POP c4") } else { ("POP c4", "SETCODE") };
            let code = format!(
                "ACCEPT PUSHCTR c4 PUSHINT {salt} NEWC STU 32 STREF ENDC {other_to} \
                 {nest} {deep_to} RET"
            );
            let mut state = StateInit::default();
            state.set_code(rtos_assembler::compile_code_to_cell(&code).unwrap());
            state.set_data(kept.clone());
            let hash = state.hash().unwrap();
            let address = MsgAddressInt::with_standart(None, 0, hash.into()).unwrap();
            let balance = CurrencyCollection::with_coins(1_000_000_000_000u64);
            let mut account = Account::active(address.clone(), balance, 0, 100, state, 26).unwrap();
            account.prepare_storage_stat_for_transaction().unwrap();
            let whole = account.finalize_storage_stat(16, 26).unwrap().unwrap();
            let root = account.serialize().unwrap();
            let run = |dictionary: Cell| {
                let mut account = Account::construct_from_cell(root.clone()).unwrap();
                account.import_storage_stat_dict(dictionary).unwrap();
                let header =
                    ExternalInboundMessageHeader { dst: address.clone(), ..Default::default() };
                let message = Message::with_ext_in_header(header).serialize().unwrap();
                let transaction = OrdinaryTransactionExecutor::new(config(None, Some(16)))
                    .execute_with_params(Some(message), &mut account, at_block())
                    .unwrap();
                account.finalize_storage_stat(16, 26).unwrap();
                let TransactionDescr::Ordinary(description) =
                    transaction.read_description().unwrap()
                else {
                    panic!("an ordinary transaction");
                };
                description.action.map(|action| (action.success, action.result_code))
            };
            let proof_of = |usage: &UsageTree| {
                let proof = MerkleProof::create_by_usage_tree(&whole, usage).unwrap();
                proof.proof.virtualize(1)
            };
            let other_first = other.repr_hash() < deep.repr_hash();
            orders[usize::from(deep_code)][usize::from(other_first)] += 1;

            // What the reference reads: the old parts, then the new ones in order.
            let usage = UsageTree::with_params(whole.clone(), true);
            let read = StorageStatDict::with_hashmap(Some(usage.root_cell()));
            for old in account.storage_roots() {
                read.get(old.repr_hash()).unwrap();
            }
            if other_first {
                read.get(other.repr_hash()).unwrap();
                read.get(kept.repr_hash()).unwrap();
            }
            let mut below = deep.clone();
            read.get(below.repr_hash()).unwrap();
            while below.references_count() != 0 {
                below = below.reference(0).unwrap();
                read.get(below.repr_hash()).unwrap();
            }
            assert_eq!(run(proof_of(&usage)), Some((false, 50)), "{deep_code} {salt}");

            // What this node reads must be enough for the reference.
            let usage = UsageTree::with_params(whole.clone(), true);
            assert_eq!(run(usage.root_cell()), Some((false, 50)));
            let read = StorageStatDict::with_hashmap(Some(proof_of(&usage)));
            assert!(read.get(deep.repr_hash()).is_ok(), "{deep_code} {salt}");
            if other_first {
                assert!(read.get(other.repr_hash()).is_ok(), "{deep_code} {salt}");
            }
        }
    }
    assert!(orders.iter().flatten().all(|&count| count > 0), "{orders:?}");
}

/// What the transactions of one block read of the storage dictionary of an account
/// must hold what the reference reads and no more, because the proof made by the
/// reference holds no more. After each plan: the parts whose counts it reads, and
/// the status the account ends in.
#[test]
fn a_block_reads_what_the_reference_reads() {
    let part = tree(31, 32, 0);
    let around = |tag| cell(16, tag, &[part.clone()]);
    let code = "ACCEPT DROP DUP SEMPTY PUSHCONT { DROP RET } IFJMP LDU 8 SWAP \
        DUP PUSHINT 0 EQUAL PUSHCONT { 2DROP PUSHCTR c4 CTOS DROP RET } IFJMP \
        DUP PUSHINT 1 EQUAL PUSHCONT { DROP PLDREF NEWC STREF ENDC POP c4 RET } IFJMP \
        DUP PUSHINT 2 EQUAL PUSHCONT { DROP PLDREF POP c4 RET } IFJMP \
        2DROP PUSHINT 24 NEWC STU 6 MYADDR STSLICER PUSHINT 0 STGRAMS PUSHINT 0 SWAP STU 107 \
        ENDC PUSHINT 160 SENDRAWMSG RET";
    let mut state = StateInit::default();
    state.set_code(rtos_assembler::compile_code_to_cell(code).unwrap());
    state.set_data(around(77));
    let hash = state.hash().unwrap();
    let address = MsgAddressInt::with_standart(None, 0, hash.into()).unwrap();
    let (code, data) = (state.code().unwrap().clone(), state.data().unwrap().clone());
    let all = [&code, &data, &part];
    let (active, uninit) = (AccountStatus::AccStateActive, AccountStatus::AccStateUninit);
    for (plan, frozen, read, status) in [
        // Changed by a part of the state that came with the message, with and
        // without having looked at the state before.
        ("1", false, &all[..], active.clone()),
        ("01", false, &all[..], active.clone()),
        ("001", false, &all[..], active.clone()),
        // Changed without having loaded a cell of the state.
        ("2", false, &all[..], active.clone()),
        // Frozen without being run, and brought back.
        ("t", true, &all[..2], AccountStatus::AccStateUninit),
        ("tD", true, &all[..2], active.clone()),
        // Destroyed, and then a transfer or the same state again.
        ("3T", false, &all[..2], uninit),
        ("3D", false, &all[..2], active.clone()),
        ("03D", false, &all[..2], active.clone()),
        // The same state again, looked at in the run that comes with it, and then
        // changed: the look says that the part below was there.
        ("3A1", false, &all[..2], active),
    ] {
        let coins = if frozen { 1000u64 } else { 1_000_000_000_000 };
        let balance = CurrencyCollection::with_coins(coins);
        let mut account =
            Account::active(address.clone(), balance, 0, 100, state.clone(), 26).unwrap();
        if frozen {
            account.set_due_payment(Some(900_000_000_000u64.into()));
        }
        account.prepare_storage_stat_for_transaction().unwrap();
        let whole = account.finalize_storage_stat(16, 26).unwrap().unwrap();
        let mut account = Account::construct_from_cell(account.serialize().unwrap()).unwrap();
        let usage = UsageTree::with_params(whole.clone(), true);
        account.import_storage_stat_dict(usage.root_cell()).unwrap();
        for (sent, step) in (0..).zip(plan.chars()) {
            let message = if let Some(what) = step.to_digit(10) {
                let mut body = BuilderData::new();
                body.append_u8(what as u8).unwrap();
                body.checked_append_reference(if what == 2 { around(78) } else { part.clone() })
                    .unwrap();
                let header =
                    ExternalInboundMessageHeader { dst: address.clone(), ..Default::default() };
                let mut message = Message::with_ext_in_header(header);
                message.set_body(SliceData::load_cell(body.into_cell().unwrap()).unwrap());
                message
            } else {
                let coins = if step == 't' { 1000u64 } else { 5_000_000_000_000 };
                let mut header = InternalMessageHeader::with_addresses(
                    MsgAddressInt::with_standart(None, 0, UInt256::from([7; 32]).into()).unwrap(),
                    address.clone(),
                    CurrencyCollection::with_coins(coins),
                );
                header.bounce = false;
                let mut message = Message::with_int_header(header);
                if step == 'A' {
                    let mut body = BuilderData::new();
                    body.append_u8(0).unwrap();
                    body.checked_append_reference(part.clone()).unwrap();
                    message.set_body(SliceData::load_cell(body.into_cell().unwrap()).unwrap());
                }
                if matches!(step, 'A' | 'D') {
                    message.set_state_init(state.clone());
                }
                message
            };
            let mut params = at_block();
            params.last_tr_lt += 1000 * sent;
            OrdinaryTransactionExecutor::new(config(None, Some(16)))
                .execute_with_params(Some(message.serialize().unwrap()), &mut account, params)
                .unwrap();
            account.finalize_storage_stat(16, 26).unwrap();
        }
        assert_eq!(account.status(), status, "{plan}");
        let proof = MerkleProof::create_by_usage_tree(&whole, &usage).unwrap();
        let proof = StorageStatDict::with_hashmap(Some(proof.proof.virtualize(1)));
        for (i, part) in all.iter().enumerate() {
            assert_eq!(proof.get(part.repr_hash()).is_ok(), i < read.len(), "{plan} {i}");
        }
    }
}

/// Totals that came with an account and were never counted do not pass to the
/// account that takes its place, also when it has the same state.
#[test]
fn totals_that_were_never_counted_end_with_the_account() {
    let code = "ACCEPT DROP DUP SEMPTY PUSHCONT { DROP RET } IFJMP DROP \
        PUSHINT 24 NEWC STU 6 MYADDR STSLICER PUSHINT 0 STGRAMS PUSHINT 0 SWAP STU 107 \
        ENDC PUSHINT 160 SENDRAWMSG";
    let mut state = StateInit::default();
    state.set_code(rtos_assembler::compile_code_to_cell(code).unwrap());
    state.set_data(cell(16, 77, &[]));
    let address = MsgAddressInt::with_standart(None, 0, state.hash().unwrap().into()).unwrap();
    let make = |balance| Account::active(address.clone(), balance, 0, 100, state.clone(), 26);

    // Counted with a currency, which is gone since.
    let mut balance = CurrencyCollection::with_coins(1_000_000_000_000);
    balance.set_other(7, 5).unwrap();
    let mut account = make(balance).unwrap();
    account.configure_storage_stat_version(9);
    account.finalize_storage_stat(9, 26).unwrap();
    account.set_balance(CurrencyCollection::with_coins(1_000_000_000_000));
    let mut account = Account::construct_from_cell(account.serialize().unwrap()).unwrap();

    let mut body = BuilderData::new();
    body.append_u8(1).unwrap();
    let header = ExternalInboundMessageHeader { dst: address.clone(), ..Default::default() };
    let mut destroy = Message::with_ext_in_header(header);
    destroy.set_body(SliceData::load_builder(body).unwrap());
    let mut header = InternalMessageHeader::with_addresses(
        MsgAddressInt::with_standart(None, 0, UInt256::from([7; 32]).into()).unwrap(),
        address.clone(),
        CurrencyCollection::with_coins(5_000_000_000_000),
    );
    header.bounce = false;
    let mut deploy = Message::with_int_header(header);
    deploy.set_state_init(state.clone());
    let ends = [AccountStatus::AccStateNonexist, AccountStatus::AccStateActive];
    for ((sent, message), end) in (0..).zip([destroy, deploy]).zip(ends) {
        let mut params = at_block();
        params.last_tr_lt += 1000 * sent;
        OrdinaryTransactionExecutor::new(config(None, Some(16)))
            .execute_with_params(Some(message.serialize().unwrap()), &mut account, params)
            .unwrap();
        account.finalize_storage_stat(16, 26).unwrap();
        assert_eq!(account.status(), end);
    }
    let mut plain = make(account.balance().unwrap().clone()).unwrap();
    plain.finalize_storage_stat(16, 26).unwrap();
    assert_eq!(account.storage_info().unwrap().used(), plain.storage_info().unwrap().used());
}

/// The storage debt of an account that is deleted stays for the rest of the block
/// and is collected from what comes in. After each plan: what is left and owed.
#[test]
fn the_debt_of_a_deleted_account_is_collected_in_the_block() {
    let mut state = StateInit::default();
    state.set_code(rtos_assembler::compile_code_to_cell("ACCEPT").unwrap());
    let address = MsgAddressInt::with_standart(None, 0, state.hash().unwrap().into()).unwrap();
    let tos = 1_000_000_000u64;
    let steps = |plan: &str, debt: u64| {
        let mut account = Account::active(
            address.clone(),
            CurrencyCollection::default(),
            0,
            // Paid up to this block, so that no rent adds to the debt.
            at_block().block_unixtime,
            state.clone(),
            26,
        )
        .unwrap();
        account.set_due_payment(Some(debt.into()));
        account.finalize_storage_stat(16, 26).unwrap();
        let mut last = None;
        for (sent, step) in (0..).zip(plan.chars()) {
            let mut header = InternalMessageHeader::with_addresses(
                MsgAddressInt::with_standart(None, 0, UInt256::from([7; 32]).into()).unwrap(),
                address.clone(),
                CurrencyCollection::with_coins(if "tb".contains(step) { 1000 } else { 5000 * tos }),
            );
            header.bounce = step == 'b';
            let mut message = Message::with_int_header(header);
            if step == 'D' {
                message.set_state_init(state.clone());
            }
            let mut params = at_block();
            params.last_tr_lt += 1000 * sent;
            let done = OrdinaryTransactionExecutor::new(config(None, Some(16)))
                .execute_with_params(Some(message.serialize().unwrap()), &mut account, params)
                .unwrap();
            last = Some(done.read_description().unwrap());
            account.finalize_storage_stat(16, 26).unwrap();
        }
        let Some(TransactionDescr::Ordinary(last)) = last else { panic!("no transaction") };
        (account, last)
    };
    // Frozen, deleted, and still owing what the two messages did not cover.
    let debt = 900 * tos;
    let (gone, _) = steps("tt", debt);
    assert_eq!(gone.status(), AccountStatus::AccStateNonexist);
    assert_eq!(gone.due_payment().map(|due| due.as_u128()), Some(u128::from(debt) - 2000));
    // The place counts as deleted again as long as too much is owed.
    let (more, last) = steps("ttt", debt);
    assert!(last.destroyed);
    assert_eq!(last.storage_ph.unwrap().status_change, AccStatusChange::Deleted);
    assert_eq!(more.status(), AccountStatus::AccStateNonexist);
    assert_eq!(more.due_payment().map(|due| due.as_u128()), Some(u128::from(debt) - 3000));

    let (back, _) = steps("ttT", debt);
    assert_eq!(back.status(), AccountStatus::AccStateUninit);
    assert_eq!(back.balance().unwrap().coins.as_u128(), u128::from(4100 * tos + 2000));
    assert_eq!(back.due_payment(), None);

    let (made, _) = steps("ttD", debt);
    assert_eq!(made.status(), AccountStatus::AccStateActive);
    assert!(made.balance().unwrap().coins.as_u128() <= u128::from(4100 * tos + 2000));
    assert_eq!(made.due_payment(), None);

    // What came in went to the debt, so there is no gas; that comes before the state.
    let (_, last) = steps("tb", debt);
    let TrComputePhase::Skipped(skipped) = last.compute_ph else { panic!("the VM ran") };
    assert_eq!(skipped.reason, ComputeSkipReason::NoGas);
}

/// How a tick leaves a masterchain account that owes `debt`: the status told by the
/// transaction, whether it says that the account was destroyed, and the status.
fn after_ticks(count: u64, code: &str, balance: u64, debt: u64) -> (AccountStatus, bool, Account) {
    let mut state = StateInit::default();
    state.special = Some(rtos_block::TickTock::with_values(true, true));
    state.set_code(rtos_assembler::compile_code_to_cell(code).unwrap());
    state.set_data(cell(16, 7, &[]));
    let address = MsgAddressInt::with_standart(None, -1, state.hash().unwrap().into()).unwrap();
    let balance = CurrencyCollection::with_coins(balance);
    let mut account = Account::active(address, balance, 0, 200, state, 26).unwrap();
    account.set_due_payment((debt > 0).then(|| debt.into()));
    let mut end = None;
    for i in 0..count {
        let mut params = at_block();
        params.last_tr_lt += 1_000_000 * i;
        params.block_lt = params.last_tr_lt;
        let done = crate::TickTockTransactionExecutor::new(
            config(None, Some(16)),
            rtos_block::TransactionTickTock::Tick,
        )
        .execute_with_params(None, &mut account, params)
        .unwrap();
        let TransactionDescr::TickTock(told) = done.read_description().unwrap() else {
            panic!("not a tick")
        };
        end = Some((done.end_status, told.destroyed));
    }
    let (status, destroyed) = end.unwrap();
    (status, destroyed, account)
}

/// A tick ends an account by the same rules as a message does.
#[test]
fn a_tick_deletes_and_freezes_as_a_message_does() {
    let tos = 1_000_000_000;
    let gone = "ACCEPT PUSHINT 24 NEWC STU 6 MYADDR STSLICER PUSHINT 0 STGRAMS \
        PUSHINT 0 SWAP STU 107 ENDC PUSHINT 160 SENDRAWMSG";
    let (status, destroyed, account) = after_ticks(1, gone, 1000 * tos, 0);
    assert_eq!((status, destroyed), (AccountStatus::AccStateNonexist, true));
    assert!(account.is_none());
    // Frozen to the hash that is its own address, so stored without a state.
    let (status, destroyed, account) = after_ticks(1, "ACCEPT", 1000, 900 * tos);
    assert_eq!((status, destroyed), (AccountStatus::AccStateUninit, false));
    assert_eq!(account.status(), AccountStatus::AccStateUninit);
    // The next one finds that too much is owed for a place without a state.
    let (status, destroyed, account) = after_ticks(2, "ACCEPT", 1000, 900 * tos);
    assert_eq!((status, destroyed), (AccountStatus::AccStateNonexist, true));
    assert!(account.is_none());
}

/// Accounts whose state and storage dictionary come from the proof that the
/// reference made of what it read itself, everything else pruned. A line holds
/// the name, the two proofs, the messages of one block and, for each of them,
/// the reference's hashes of the account and of the transaction. The accounts
/// are deleted, frozen, made anew and given states that are refused; some owe more
/// than they hold, and some have moved on from the state that a message brings back.
#[test]
fn a_block_runs_on_the_proofs_of_the_reference() {
    let read = |text: &str| {
        rtos_block::read_single_root_boc(rtos_block::base64_decode(text).unwrap()).unwrap()
    };
    let open =
        |text: &str| MerkleProof::construct_from_cell(read(text)).unwrap().proof.virtualize(1);
    let mut count = 0;
    for line in include_str!("data/pruned_account.txt").lines() {
        let [name, shard, dictionary, messages, expected] =
            line.split(' ').collect::<Vec<_>>().try_into().unwrap();
        let shard = rtos_block::ShardAccount::construct_from_cell(open(shard)).unwrap();
        let mut account = Account::construct_from_cell(shard.account_cell()).unwrap();
        let dictionary = open(dictionary);
        let usage = UsageTree::with_params(dictionary.clone(), true);
        let counted = account.dict_hash().is_some();
        if counted {
            account.import_storage_stat_dict(usage.root_cell()).unwrap();
        }
        let mut last = (shard.last_trans_lt(), shard.last_trans_hash().clone());
        let mut hash = account.serialize().unwrap().repr_hash().clone();
        let mut results = Vec::new();
        for (message, lt) in messages.split(',').zip((1_000_000..).step_by(1_000_000)) {
            let params = ExecuteParams { block_lt: lt, last_tr_lt: lt, ..at_block() };
            let mut transaction = OrdinaryTransactionExecutor::new(config(None, Some(16)))
                .execute_with_params(Some(read(message)), &mut account, params)
                .unwrap_or_else(|err| panic!("{name}: {err:?}"));
            account.finalize_storage_stat(16, 26).unwrap();
            let new = account.serialize().unwrap().repr_hash().clone();
            transaction.set_prev_trans_lt(last.0);
            transaction.set_prev_trans_hash(last.1);
            let update = rtos_block::HashUpdate::with_hashes(hash, new.clone());
            transaction.write_state_update(&update).unwrap();
            let root = transaction.serialize().unwrap();
            last = (transaction.logical_time(), root.repr_hash().clone());
            results.push(format!("{new:x}:{:x}", last.1));
            hash = new;
        }
        assert_eq!(results.join(","), expected, "{name}");
        // A proof made by this node has to hold all that the reference reads.
        let read = usage.build_visited_set();
        let mut cells = if counted { vec![dictionary] } else { vec![] };
        while let Some(cell) = cells.pop() {
            // A proof never prunes a leaf, so one may be there without having been read.
            if cell.is_pruned() || cell.references_count() == 0 {
                continue;
            }
            assert!(read.contains(cell.repr_hash()), "{name}: not read");
            cells.extend((0..cell.references_count()).map(|i| cell.reference(i).unwrap()));
        }
        count += 1;
    }
    assert_eq!(count, 21);
}
