// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The limits on an inbound external message, at the last size that is taken
//! and the first that is not. They hold for special accounts as well.
use super::OrdinaryTransactionExecutor;
use crate::{
    blockchain_config::BlockchainConfig, error::ExecutorError, ExecuteParams, TransactionExecutor,
};
use rtos_block::{
    Account, BuilderData, Cell, ConfigParam31, ConfigParamEnum, CurrencyCollection,
    ExternalInboundMessageHeader, GetRepresentationHash, IBitstring, MerkleProof, Message,
    MsgAddressInt, Serializable, SizeLimitsConfig, SliceData, StateInit, MAX_MSG_MERKLE_DEPTH,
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

/// Whether a contract that takes every message is given this one, whose body
/// is below the root.
fn taken(body: Cell, special: bool) -> bool {
    let mut state = StateInit::default();
    state.set_code(rtos_assembler::compile_code_to_cell("ACCEPT").unwrap());
    state.set_data(Cell::default());
    let hash = state.hash().unwrap();
    let address = MsgAddressInt::with_standart(None, -1, hash.into()).unwrap();
    let mut raw = create_config("real_boc/config.boc").unwrap();
    raw.set_config(ConfigParamEnum::ConfigParam43(SizeLimitsConfig::default())).unwrap();
    if special {
        let mut p31 = ConfigParam31::default();
        p31.add_address(address.address().clone());
        raw.set_config(ConfigParamEnum::ConfigParam31(p31)).unwrap();
    }
    let config = BlockchainConfig::with_config(raw).unwrap();
    let balance = CurrencyCollection::with_coins(1_000_000_000_000u64);
    let paid = if special { 0 } else { 100 };
    let mut account = Account::active(address.clone(), balance, 0, paid, state, 26).unwrap();
    let header = ExternalInboundMessageHeader { dst: address, ..Default::default() };
    let mut message = Message::with_ext_in_header(header);
    message.set_body(SliceData::load_cell(body).unwrap());
    let (message, _, _) = message.serialize_with_params(Some(true), Some(true)).unwrap();
    let params = ExecuteParams {
        block_unixtime: 200,
        block_lt: 2_000_000_000,
        last_tr_lt: 2_000_000_001,
        ..Default::default()
    };
    let before = account.clone();
    match OrdinaryTransactionExecutor::new(config).execute_with_params(
        Some(message.into_cell().unwrap()),
        &mut account,
        params,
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
