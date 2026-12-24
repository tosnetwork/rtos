/*
 * RTOS project modifications (2026-10-10): naming, frozen-state admission,
 * fixed-prefix canonicalization, historical address normalization, and
 * historical send-mode/error-priority compatibility.
 * Copyright (C) 2019-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
#![allow(clippy::too_many_arguments)]

use crate::{blockchain_config::BlockchainConfig, error::ExecutorError};
use rtos_block::{
    error, fail, time_checker, unpack_out_action_slices, AccStatusChange, Account, AccountId,
    AccountStatus, AddSub, BlockError, BouncedByPhase, BuilderData, Cell, ChildCell, Coins,
    ComputeSkipReason, CurrencyCollection, Deserializable, ExceptionCode, ExtraCurrencyCollection,
    ExtraCurrencyEncoding, GasLimitsPrices, GetRepresentationHash, GlobalCapabilities, HashmapE,
    HashmapFilterResult, IBitstring, Mask, Message, MsgAddressInt, NewBounceBody,
    NewBounceComputePhaseInfo, NewBounceOriginalInfo, OutAction, Result, Serializable, SimpleLib,
    SizeLimitsConfig, SliceData, StateInit, StorageUsageCalc, TrActionPhase, TrBouncePhase,
    TrComputePhase, TrComputePhaseVm, TrCreditPhase, TrStoragePhase, Transaction, UInt256,
    VarUInteger16, VarUInteger32, WorkchainFormat, CHANGE_SET_LIB_BOUNCE_IF_FAIL, MASTERCHAIN_ID,
    MAX_MERKLE_DEPTH, MAX_MSG_MERKLE_DEPTH, RESERVE_ALL_BUT, RESERVE_BOUNCE_IF_FAIL,
    RESERVE_IGNORE_ERROR, RESERVE_PLUS_ORIG, RESERVE_REVERSE, RESERVE_VALID_MODES,
    SENDMSG_ALL_BALANCE, SENDMSG_BOUNCE_IF_FAIL, SENDMSG_DELETE_IF_EMPTY, SENDMSG_IGNORE_ERROR,
    SENDMSG_PAY_FEE_SEPARATELY, SENDMSG_REMAINING_MSG_BALANCE, SENDMSG_VALID_FLAGS,
    SET_LIB_CODE_ADD_PUBLIC,
};
use rtos_vm::{
    error::tvm_exception_full,
    executor::{gas::gas_state::Gas, BehaviorModifiers, Engine, TraceCallback},
    smart_contract_info::{PrevBlocksInfo, SmartContractInfo},
    stack::{savelist::SaveList, Stack, StackItem},
};
use std::{
    collections::HashMap,
    convert::TryInto,
    sync::{Arc, LazyLock},
};

pub const RESULT_CODE_SKIPPED: i32 = 1;
pub const RESULT_CODE_ACTIONLIST_INVALID: i32 = 32;
pub const RESULT_CODE_TOO_MANY_ACTIONS: i32 = 33;
pub const RESULT_CODE_UNKNOWN_OR_INVALID_ACTION: i32 = 34;
pub const RESULT_CODE_INCORRECT_SRC_ADDRESS: i32 = 35;
pub const RESULT_CODE_INCORRECT_DST_ADDRESS: i32 = 36;
pub const RESULT_CODE_NOT_ENOUGH_COINS: i32 = 37;
pub const RESULT_CODE_NOT_ENOUGH_EXTRA: i32 = 38;
pub const RESULT_CODE_CANNOT_PACK: i32 = 39;
pub const RESULT_CODE_INVALID_BALANCE: i32 = 40;
pub const RESULT_CODE_BAD_ACCOUNT_STATE: i32 = 41;
pub const RESULT_CODE_NON_ZERO_CELL_LEVEL: i32 = 42;
pub const RESULT_CODE_TOO_MANY_EXTRA: i32 = 44;
/// Result code indicating that invalid or unsupported extra flags were provided in a message or transaction.
pub const RESULT_CODE_INVALID_EXTRA_FLAGS: i32 = 45;
pub const RESULT_CODE_TOTAL_MESSAGE_LIMIT: i32 = 47;
pub const RESULT_CODE_EXCEEDED_LIMITS: i32 = 50;
pub const RESULT_CODE_UNSUPPORTED: i32 = -1;

/// Extra flag indicating that the new bounce message format should be used.
pub const EXTRA_FLAG_NEW_BOUNCE_FORMAT: u8 = 0x1;
/// Extra flag indicating that the full message body should be included in the bounce.
pub const EXTRA_FLAG_FULL_BODY_BOUNCE: u8 = 0x2;
/// Bitmask of all supported extra flags for message processing (combines all valid extra flags).
pub const SUPPORTED_EXTRA_FLAGS: u8 = EXTRA_FLAG_NEW_BOUNCE_FORMAT | EXTRA_FLAG_FULL_BODY_BOUNCE;

const RESULT_CODE_LIB_BAD_CELL: i32 = 41;
const RESULT_CODE_LIB_BAD_ACCOUNT_STATE: i32 = 42;
const RESULT_CODE_LIB_EXCEEDED_LIMITS: i32 = 43;
const RESULT_CODE_LIB_FORBIDDEN: i32 = 46;

/// Two things in a message to send are well formed and refused only when it runs, and
/// `Message` cannot hold either: an external source, after the mode, state, value and
/// flags, and coins of more bytes than they need, after the mode and state. This puts
/// in their place what is refused at the same point: a variable source of no bits, and
/// a currency of no amount. The body is not looked at before that point: it is left out,
/// so that the result fits a cell.
fn with_refusals_that_decode(cell: Cell) -> Result<Cell> {
    let mut rest = SliceData::load_cell(cell.clone())?;
    let internal = !rest.get_next_bit()?;
    let kind = rest.get_next_int(if internal { 3 } else { 1 })?;
    let external_source = rest.get_int(2)? == 1;
    rtos_block::skip_source_address(&mut rest)?;
    rtos_block::skip_source_address(&mut rest)?;
    let long_coins = internal && {
        let mut coins = rest.clone();
        coins.get_next_int(4)? != 0 && coins.get_next_byte()? == 0
    };
    if !external_source && !long_coins {
        return Ok(cell);
    }
    let mut short = BuilderData::new();
    let refused = |builder: &mut BuilderData| -> Result<()> {
        // addr_var$11 without anycast, of length 0 in workchain 0
        builder.append_bits(0b110, 3)?.append_bits(0, 9)?.append_bits(0, 32)?;
        Ok(())
    };
    if internal {
        short.append_bits(kind as usize, 4)?;
        refused(&mut short)?;
        refused(&mut short)?;
    } else {
        short.append_bits(0b11, 2)?;
        refused(&mut short)?;
        short.append_bits(0, 2)?;
    }
    if long_coins {
        CurrencyCollection::skip(&mut rest)?;
        let mut nothing = CurrencyCollection::default();
        nothing.other.set(&0u32, &VarUInteger32::default())?;
        nothing.write_to(&mut short)?;
    }
    let mut middle = rest.clone();
    if internal {
        if !long_coins {
            CurrencyCollection::skip(&mut rest)?;
        }
        for _ in 0..2 {
            let len = rest.get_next_int(4)? as usize;
            rest.move_by(len * 8)?;
        }
    }
    rest.move_by(64 + 32)?;
    if rest.get_next_bit()? {
        if rest.get_next_bit()? {
            rest.checked_drain_reference()?;
        } else {
            StateInit::skip(&mut rest)?;
        }
    }
    middle.shrink_by_remainder(&rest);
    short.append_builder(&middle.as_builder()?)?;
    short.append_bit_zero()?;
    short.into_cell()
}

// Action validation uses structural currency encodings, while execution ignores
// user forwarding fees from version 8 onward. Keep this normalization local:
// shared message codecs and transaction ingress still require canonical values.
fn decode_action(slice: &mut SliceData, version: i32) -> Result<OutAction> {
    let mut header = slice.clone();
    if version < 8 || header.get_next_u32()? != rtos_block::ACTION_SEND_MSG {
        return OutAction::construct_from(slice);
    }
    let mode = header.get_next_byte()?;
    let mut decode = || -> Result<Message> {
        let cell = with_refusals_that_decode(header.checked_drain_reference()?)?;
        let original = SliceData::load_cell(cell.clone())?;
        let mut rest = original.clone();
        if rest.get_next_bit()? {
            return Message::construct_from_cell(cell);
        }
        rest.get_next_int(3)?;
        rtos_block::MsgAddressIntOrNone::skip(&mut rest)?;
        MsgAddressInt::skip(&mut rest)?;
        CurrencyCollection::construct_from(&mut rest)?;
        let mut prefix = original;
        prefix.shrink_by_remainder(&rest);
        let mut read_raw = || -> Result<(u128, bool)> {
            let len = rest.get_next_int(4)?;
            let mut value = 0u128;
            let mut canonical = true;
            for i in 0..len {
                let byte = rest.get_next_byte()?;
                if i == 0 && byte == 0 {
                    canonical = false;
                }
                value = (value << 8) | byte as u128;
            }
            Ok((value, canonical))
        };
        let (flags, canonical) = read_raw()?;
        read_raw()?;
        // A failed handwritten flags decode is an execution error (45), not
        // an invalid action list. The unsupported sentinel preserves that path.
        let flags = if version < 12 {
            0
        } else if canonical {
            flags
        } else {
            4
        };
        let mut rebuilt = prefix.as_builder()?;
        VarUInteger16::try_from(flags)?.write_to(&mut rebuilt)?;
        Coins::zero().write_to(&mut rebuilt)?;
        rebuilt.append_builder(&rest.as_builder()?)?;
        Message::construct_from_cell(rebuilt.into_cell()?)
    };
    match decode() {
        Ok(message) => Ok(OutAction::new_send(mode, message)),
        Err(err) => fail!(BlockError::OutActionError(err, mode)),
    }
}

// Committed and frozen account states omit explicit zero-valued options.
pub(crate) fn normalize_account_state_options(account: &mut Account) {
    if let Some(state) = account.state_init_mut() {
        if state.fixed_prefix_length().is_some_and(|n| n.as_u32() == 0) {
            state.fixed_prefix_length = None;
        }
        if state.special.as_ref().is_some_and(|flags| !flags.tick && !flags.tock) {
            state.special = None;
        }
    }
}

/// Whether the storage phase deleted the account, as the description tells it.
pub(crate) fn deleted_for_debt(version: i32, storage: &TrStoragePhase) -> bool {
    version >= 13 && storage.status_change == AccStatusChange::Deleted
}

/// Carries out the deletion that a successful action phase asked for, and says
/// whether there was one.
pub(crate) fn delete_on_request(
    account: &mut Account,
    balance: &CurrencyCollection,
    phase: &TrActionPhase,
) -> Result<bool> {
    if phase.status_change != AccStatusChange::Deleted {
        return Ok(false);
    }
    if balance.is_zero()? || account.is_none() {
        account.delete();
    } else {
        // Extra currencies are not sent by mode 128, so a deletion
        // request leaves the account uninitialized. It keeps its
        // storage debt and storage statistics, which are then
        // finalized from the original account like any other state.
        account.uninit_account();
    }
    Ok(true)
}

/// The status a transaction leaves. An account frozen to the hash that is its own
/// address is stored without a state; before version 13 it is still told as frozen.
pub(crate) fn settle_end_status(
    version: i32,
    account: &mut Account,
    account_id: &SliceData,
) -> AccountStatus {
    let status = account.status();
    if account.frozen_hash().is_some_and(|hash| account_id.contains_bytes(hash.as_slice())) {
        account.uninit_account();
        if version >= 13 {
            return account.status();
        }
    }
    status
}

pub(crate) const MAX_ACTIONS: usize = 255;

/// Cell visits of a reference validation of one currency value or action.
const CURRENCY_VALIDATION_BUDGET: usize = 1024;

/// Whether the extra currencies of `value` are minimal positive amounts in a
/// well-formed dictionary. The account and inbound-message consumers check
/// them as part of a larger structure whose shared visit budget is not
/// modelled here, so no budget applies.
pub(crate) fn extra_currencies_are_canonical(value: &CurrencyCollection) -> bool {
    value.other.values_are_valid(ExtraCurrencyEncoding::Strict, usize::MAX)
}

/// Refuses an account whose stored balance has invalid extra currencies: the
/// reference refuses such an account state before any transaction.
pub(crate) fn check_account_extra_currencies(account: &Account) -> Result<()> {
    if account.balance().is_some_and(|balance| !extra_currencies_are_canonical(balance)) {
        fail!(ExecutorError::TrExecutorError(
            "account balance has invalid extra currencies".to_string()
        ))
    }
    Ok(())
}

/// The value of a send-message action or the currency of a reserve action,
/// read only to check its extra currencies, with the cells the action schema
/// check visits besides its dictionary (the action cell, and for a send those of
/// the message and of a state or body in its own cell). None for other actions
/// and for external outbound messages.
fn action_currency(slice: &SliceData) -> Result<Option<(ExtraCurrencyCollection, usize)>> {
    // The coins are any VarUInteger 16 encoding here (the action schema).
    fn extras_after_coins(slice: &mut SliceData) -> Result<ExtraCurrencyCollection> {
        let len = slice.get_next_int(4)? as usize;
        slice.move_by(len * 8)?;
        ExtraCurrencyCollection::construct_from(slice)
    }
    let mut action = slice.clone();
    match action.get_next_u32()? {
        rtos_block::ACTION_SEND_MSG => {
            action.get_next_byte()?;
            let cell = action.checked_drain_reference()?;
            let mut message = SliceData::load_cell(cell.clone())?;
            if message.get_next_bit()? {
                return Ok(None);
            }
            message.get_next_int(3)?;
            rtos_block::skip_source_address(&mut message)?;
            MsgAddressInt::skip(&mut message)?;
            let visited = 1 + rtos_block::check_message_to_send(cell)?;
            Ok(Some((extras_after_coins(&mut message)?, visited)))
        }
        rtos_block::ACTION_RESERVE => {
            action.get_next_byte()?;
            Ok(Some((extras_after_coins(&mut action)?, 1)))
        }
        _ => Ok(None),
    }
}

static SPECIAL_LIMIT_ACCOUNTS: LazyLock<HashMap<MsgAddressInt, (u32, u64)>> = LazyLock::new(|| {
    let limits = [
        ("UQBeSl-dumOHieZ3DJkNKVkjeso7wZ0VpzR4LCbLGTQ8xr57", 1740787200, 70_000_000),
        ("EQC3VcQ-43klww9UfimR58TBjBzk7GPupXQ3CNuthoNp-uTR", 1740787200, 70_000_000),
        ("EQBhwBb8jvokGvfreHRRoeVxI237PrOJgyrsAhLA-4rBC_H5", 1740787200, 70_000_000),
        ("EQCkoRp4OE-SFUoMEnYfL3vF43T3AzNfW8jyTC4yzk8cJqMS", 1740787200, 70_000_000),
        ("UQBN5ICras79U8FYEm71ws34n-ZNIQ0LRNpckOUsIV3OebnC", 1740787200, 70_000_000),
        ("EQBDanbCeUqI4_v-xrnAN0_I2wRvEIaLg1Qg2ZN5c6Zl1KOh", 1740787200, 225_000_000),
    ];
    limits
        .into_iter()
        .map(|(addr, until, new_limit)| (addr.parse().unwrap(), (until, new_limit)))
        .collect()
});

#[derive(Eq, PartialEq, Debug)]
pub enum IncorrectCheckRewrite {
    Anycast,
    WrongWorkchain,
    HandWriteCheck,
    Other,
}

#[cfg(test)]
#[path = "tests/plain_dispatch.rs"]
mod plain_dispatch;
#[cfg(test)]
#[path = "tests/test_tr_phases.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/test_transaction_executor_with_real_data.rs"]
mod tests_with_real_data;

#[derive(Clone, Default)]
pub struct ExecuteParams {
    pub state_libs: HashmapE,
    pub block_unixtime: u32,
    pub block_lt: u64,
    pub last_tr_lt: u64,
    pub seed_block: UInt256,
    pub debug: bool,
    pub trace_callback: Option<Arc<TraceCallback>>,
    pub behavior_modifiers: Option<BehaviorModifiers>,
    pub prev_blocks_info: PrevBlocksInfo,
    /// c7 parameter 14 built once for the block by
    /// `SmartContractInfo::unpacked_config`; built per transaction when absent.
    pub unpacked_config: Option<StackItem>,
    /// The state before the block has no entry for the account. Such an account is an
    /// ordinary one until the end of the block, even if the configuration lists it as
    /// special, as in the reference.
    pub new_in_block: bool,
}

pub struct ActionPhaseResult {
    pub phase: TrActionPhase,
    pub messages: Vec<Message>,
    pub bounce: bool,
}

impl ActionPhaseResult {
    fn new(phase: TrActionPhase, messages: Vec<Message>, bounce: bool) -> ActionPhaseResult {
        ActionPhaseResult { phase, messages, bounce }
    }

    fn from_phase(phase: TrActionPhase, bounce: bool) -> ActionPhaseResult {
        ActionPhaseResult { phase, messages: vec![], bounce }
    }
}

pub trait TransactionExecutor {
    fn execute_with_params(
        &self,
        in_msg_cell: Option<Cell>,
        account: &mut Account,
        params: ExecuteParams,
    ) -> Result<Transaction>;

    fn ordinary_transaction(&self) -> bool;
    fn config(&self) -> &BlockchainConfig;

    fn build_stack(&self, in_msg: Option<&Message>, account: &Account) -> Result<Stack>;

    /// Implementation of transaction's storage phase.
    /// If account does not exist - phase skipped.
    /// Calculates storage fees and substracts them from account balance.
    /// If account balance becomes negative after that, then account is frozen.
    /// is_special - flag indicating that account is in list of special smart contracts, for which storage fees are not applied
    fn storage_phase(
        &self,
        acc: &mut Account,
        acc_balance: &mut CurrencyCollection,
        tr: &mut Transaction,
        is_masterchain: bool,
        is_special: bool,
    ) -> Result<TrStoragePhase> {
        log::debug!(target: "executor", "storage_phase");
        if tr.now() < acc.last_paid() {
            fail!("transaction timestamp must be greater then account timestamp")
        }
        let original_due_payment = acc.due_payment().cloned();
        let mut fee = match acc.storage_info() {
            Some(storage_info) if !is_special => {
                self.config().calc_storage_fees(storage_info, is_masterchain, tr.now())?
            }
            _ => Default::default(),
        };
        if let Some(due_payment) = acc.due_payment() {
            fee.add(due_payment)?;
            acc.set_due_payment(None);
        }

        if acc_balance.coins >= fee {
            log::debug!(target: "executor", "acc_balance: {}, storage fee: {}", acc_balance.coins, fee);
            acc_balance.coins.sub(&fee)?;
            tr.add_fee_coins(&fee)?;
            Ok(TrStoragePhase::with_params(fee, None, AccStatusChange::Unchanged))
        } else {
            log::debug!(target: "executor", "acc_balance: {} is storage fee from total: {}", acc_balance.coins, fee);
            let storage_fees_collected = std::mem::take(&mut acc_balance.coins);
            tr.add_fee_coins(&storage_fees_collected)?;
            fee.sub(&storage_fees_collected)?;
            if is_special {
                log::debug!(target: "executor", "special account, due payment {fee} still active");
                acc.set_due_payment(original_due_payment);
                return Ok(TrStoragePhase::with_params(
                    storage_fees_collected,
                    Some(fee),
                    AccStatusChange::Unchanged,
                ));
            }
            let need_freeze = acc.is_active()
                && fee > self.config().get_gas_config(is_masterchain).freeze_due_limit;
            // An account that is not there counts as one without a state.
            let need_delete = !acc.is_active()
                && acc_balance.other.is_empty()
                && fee > self.config().get_gas_config(is_masterchain).delete_due_limit;
            if need_delete {
                log::debug!(target: "executor", "due payment {} have to delete", fee);
                tr.total_fees_mut().add(acc_balance)?;
                acc.set_due_payment(Some(fee));
                acc.delete();
                acc_balance.other = Default::default();
                Ok(TrStoragePhase::with_params(
                    storage_fees_collected,
                    Some(fee),
                    AccStatusChange::Deleted,
                ))
            } else if need_freeze {
                log::debug!(target: "executor", "due payment {} have to freeze", fee);
                acc.set_due_payment(Some(fee));
                if acc.status() == AccountStatus::AccStateActive {
                    normalize_account_state_options(acc);
                    acc.try_freeze()?;
                    Ok(TrStoragePhase::with_params(
                        storage_fees_collected,
                        Some(fee),
                        AccStatusChange::Frozen,
                    ))
                } else {
                    Ok(TrStoragePhase::with_params(
                        storage_fees_collected,
                        Some(fee),
                        AccStatusChange::Unchanged,
                    ))
                }
            } else {
                log::debug!(target: "executor", "due payment {} still active", fee);
                acc.set_due_payment(Some(fee));
                Ok(TrStoragePhase::with_params(
                    storage_fees_collected,
                    Some(fee),
                    AccStatusChange::Unchanged,
                ))
            }
        }
    }

    /// Implementation of transaction's credit phase.
    /// Increases account balance by the amount that appears in the internal message header.
    /// If account does not exist - phase skipped.
    /// If message is not internal - phase skipped.
    fn credit_phase(
        &self,
        msg_balance: &CurrencyCollection,
        acc_balance: &mut CurrencyCollection,
    ) -> Result<TrCreditPhase> {
        log::debug!(
            target: "executor",
            "credit_phase: add funds {} to {}",
            msg_balance.coins, acc_balance.coins
        );
        // The credited balance may exceed the serialized coins maximum: it is
        // kept as is and checked when the transaction result is serialized, so
        // fees, outbound values or a bounce can still bring it back into range.
        if !acc_balance.add_with_transient_coins(msg_balance)? {
            fail!(ExecutorError::TrExecutorError(
                "cannot credit currency collection to account".to_string()
            ))
        }
        Ok(TrCreditPhase::new(msg_balance.clone()))
    }

    /// Implementation of transaction's computing phase.
    /// Evaluates new accout state and invokes TVM if account has contract code.
    fn compute_phase(
        &self,
        msg: Option<&Message>,
        acc: &mut Account,
        acc_balance: &mut CurrencyCollection,
        msg_balance: &CurrencyCollection,
        mut smc_info: SmartContractInfo,
        stack: Stack,
        is_masterchain: bool,
        is_special: bool,
        was_deleted_or_frozen: bool,
        params: &ExecuteParams,
    ) -> Result<(TrComputePhase, Option<Cell>, Option<Cell>)> {
        log::debug!(target: "executor", "acc balance: {}", acc_balance.coins);
        log::debug!(target: "executor", "msg balance: {}", msg_balance.coins);
        let is_ordinary = self.ordinary_transaction();
        if acc_balance.coins.is_zero() {
            log::debug!(target: "executor", "skip computing phase no gas");
            return Ok((TrComputePhase::skipped(ComputeSkipReason::NoGas), None, None));
        }
        let mut vm_phase = TrComputePhaseVm::default();
        let is_external = if let Some(msg) = msg {
            if let Some(int_header) = msg.int_header() {
                log::debug!(target: "executor", "msg internal, bounce: {}", int_header.bounce);
                false
            } else {
                log::debug!(target: "executor", "msg external");
                if let Some(state_init) = msg.state_init() {
                    if let Some(addr) = acc.get_addr() {
                        if msg.is_inbound_external()
                            && (self.config().block_version() < 8 || acc.is_active())
                            && !addr
                                .address()
                                .contains_bytes(state_init.serialize()?.repr_hash().as_slice())
                        {
                            log::error!(target: "executor", "in_msg_state hash mismatch in external message");
                            return Ok((
                                TrComputePhase::skipped(ComputeSkipReason::BadState),
                                None,
                                None,
                            ));
                        }
                    }
                }
                true
            }
        } else {
            debug_assert!(!acc.is_none());
            false
        };
        let gas_config = self.config().get_gas_config(is_masterchain);
        let mut gas = init_gas(
            acc,
            params.block_unixtime,
            acc_balance.coins.as_u128(),
            msg_balance.coins.as_u128(),
            is_external,
            is_special,
            is_ordinary,
            self.config().block_version(),
            gas_config,
        )?;
        if gas.get_gas_limit() == 0 && gas.get_gas_credit() == 0 {
            log::debug!(target: "executor", "skip computing phase no gas");
            return Ok((TrComputePhase::skipped(ComputeSkipReason::NoGas), None, None));
        }
        if acc.is_none() && was_deleted_or_frozen {
            if let Some(msg) = msg.filter(|_| !is_external) {
                log::debug!(target: "executor", "account was deleted, skip computing phase");
                let reason = if msg.state_init().is_none() {
                    ComputeSkipReason::NoState
                } else {
                    ComputeSkipReason::BadState
                };
                return Ok((TrComputePhase::skipped(reason), None, None));
            }
        }

        let use_msg_state = !acc.is_active();
        let mut libraries = vec![];
        let mut result_acc = acc.clone();
        if let Some(msg) = msg {
            if let Some(state_init) = msg.state_init() {
                if self.config().block_version() < 15 {
                    libraries.push(state_init.libraries().clone().inner());
                }
            }
            if let Some(reason) = compute_new_state(
                &mut result_acc,
                msg,
                self.config(),
                params.block_unixtime,
                was_deleted_or_frozen,
            )? {
                *acc = result_acc;
                return Ok((TrComputePhase::skipped(reason), None, None));
            }
        } else if !acc.is_active() {
            return Ok((TrComputePhase::skipped(ComputeSkipReason::NoState), None, None));
        }

        // Match the reference's address-normalization point, including tick/tock
        // transactions with no inbound message. A later precompiled-cost check
        // may still skip compute. Before version 10, MYADDR retains the rewrite.
        if let Some(address) = acc.get_addr().filter(|addr| addr.rewrite_pfx().is_some()) {
            let address = if self.config().block_version() >= 10 {
                let (workchain, id) = address.extract_std_address(true)?;
                MsgAddressInt::with_params(workchain, id)?
            } else {
                address.clone()
            };
            smc_info.myself = address.write_to_bitstring()?;
            if self.config().block_version() >= 10 {
                acc.set_addr(address.clone());
                result_acc.set_addr(address);
            }
        }

        let initial_credit = gas.get_gas_credit();
        let initial_limit = gas.get_gas_limit();
        // External rejection precedes serialization of the initial gas fields.
        let serialize_limits = |phase: &mut TrComputePhaseVm| -> Result<()> {
            phase.gas_credit = match u32::try_from(initial_credit) {
                Ok(0) => None,
                Ok(value) => Some(value.try_into()?),
                Err(_) => fail!("gas credit {} does not fit VarUInteger 3", initial_credit),
            };
            phase.gas_limit = u64::try_from(initial_limit)
                .map_err(|_| error!("gas limit {} does not fit VarUInteger 7", initial_limit))?
                .try_into()?;
            Ok(())
        };
        if !is_external {
            serialize_limits(&mut vm_phase)?;
        }

        let code = if let Some(code) = result_acc.get_code() {
            code
        } else {
            vm_phase.exit_code = -13;
            if is_external {
                fail!(ExecutorError::NoAcceptError(vm_phase.exit_code, None))
            } else {
                vm_phase.exit_arg = None;
                vm_phase.success = false;
                vm_phase.gas_fees =
                    Coins::try_from(if is_special { 0 } else { gas_config.calc_gas_fee(0)? })?;
                if !acc_balance.coins.sub(&vm_phase.gas_fees)? {
                    log::debug!(
                        target: "executor",
                        "can't sub funds: {} from acc_balance: {}",
                        vm_phase.gas_fees, acc_balance.coins
                    );
                    fail!("can't sub funds: from acc_balance")
                }
                // A null code cell still used the inbound state to initialize
                // the VM. Activation follows the same version gate as execution.
                vm_phase.msg_state_used = use_msg_state;
                vm_phase.account_activated = use_msg_state && self.config().block_version() < 14;
                if use_msg_state && !vm_phase.account_activated {
                    result_acc = acc.clone();
                }
                if vm_phase.account_activated {
                    if let Some(state) = result_acc.state_init_mut() {
                        if state.fixed_prefix_length().is_some_and(|n| n.as_u32() == 0) {
                            state.fixed_prefix_length = None;
                        }
                    }
                }
                *acc = result_acc;
                return Ok((TrComputePhase::Vm(vm_phase), None, None));
            }
        };
        let data = result_acc.get_data().unwrap_or_default();
        if self.config().block_version() < 15 {
            libraries.push(result_acc.libraries().inner());
        }
        libraries.push(params.state_libs.clone());

        let code_hash = code.repr_hash();
        let precompiled = self.config().raw_config().precompiled_contracts_list()?;
        // The reference applies configured precompiled costs only to ordinary
        // transactions; tick/tock executes the account's code at normal VM cost.
        let precompiled = if let Some(list) = precompiled.filter(|_| is_ordinary) {
            list.get(&code_hash)?
        } else {
            None
        };
        if let Some(precompiled) = precompiled.as_ref() {
            // Upstream 495113c8: external credit has no limit until ACCEPT;
            // admission depends on the gas the account can purchase.
            let available =
                if is_external { gas.get_gas_max() } else { gas.get_gas_limit() } as u64;
            if precompiled.gas_usage > available {
                log::debug!(target: "executor", "skip computing phase no gas for precompiled contract");
                return Ok((TrComputePhase::skipped(ComputeSkipReason::NoGas), None, None));
            }
            smc_info.set_precompiled_gas_usage(precompiled.gas_usage);
            // Contract is marked as precompiled in global config, but implementation is not available
            // In this case we run TVM and override gas_used
            log::info!(
                target: "executor",
                "Unknown precompiled contract (code_hash={code_hash:x}, gas_usage={}), running VM",
                precompiled.gas_usage
            );
            let gas_limit =
                if is_special { gas_config.special_gas_limit } else { gas_config.gas_limit };
            // The fallback starts unaccepted externals on credit alone.
            let gas_credit = if gas.get_gas_credit() != 0 { gas_limit } else { 0 };
            gas = Gas::new(
                if gas_credit != 0 { 0 } else { gas_limit as i64 },
                gas_credit as i64,
                gas_limit as i64,
                gas_config.get_real_gas_price() as i64,
            );
        }
        smc_info.set_mycode(code.clone());
        let mut ctrls = SaveList::new();
        ctrls.put(7, smc_info.as_temp_data_item()).unwrap();
        ctrls.put(4, StackItem::Cell(data)).unwrap();
        #[cfg(debug_assertions)]
        check_vm_init_params(&ctrls, &stack);

        let mut vm = Engine::with_capabilities(self.config().capabilites())
            .setup_checked(code.clone(), ctrls, stack, gas, libraries)
            .map_err(|err| error!("Cannot init TVM: {}", err))?;
        if params.debug {
            #[cfg(not(feature = "cross_check"))]
            vm.set_trace(Engine::TRACE_ALL);
        } else {
            vm.set_trace(0);
        }
        if let Some(trace_callback) = params.trace_callback.clone() {
            vm.set_arc_trace_callback(trace_callback);
        }
        vm.set_block_version(self.config().block_version());
        if let Some(limit) = self.config().size_limits_config().max_transaction_library_loads {
            vm.set_max_library_loads(limit);
        }
        if let Some(modifiers) = params.behavior_modifiers.clone() {
            vm.modify_behavior(modifiers);
        }

        //TODO: set vm_init_state_hash

        let result = vm.execute();
        log::trace!(target: "executor", "execute result: {:?}", result);
        vm_phase.success = vm.is_committed_state();
        let mut raw_exit_arg = None;
        match result {
            Ok(exit_code) => vm_phase.exit_code = exit_code,
            Err(err) => {
                log::debug!(target: "executor", "VM terminated with exception: {}", err);
                let (exception, value) = tvm_exception_full(err)?;
                vm_phase.exit_code = if let Some(code) = exception.custom_code() {
                    code
                } else {
                    match exception.exception_code() {
                        Some(ExceptionCode::OutOfGas) => !(ExceptionCode::OutOfGas as i32), // correct error code according cpp code
                        Some(error_code) => error_code as i32,
                        None => ExceptionCode::UnknownError as i32,
                    }
                };
                // set exit_arg only if phase is !success
                if let Ok(v) = value.as_integer_value(i32::MIN..=i32::MAX) {
                    if v != 0 && !vm_phase.success {
                        vm_phase.exit_arg = Some(v);
                    }
                }
                raw_exit_arg = Some(value);
            }
        };
        log::debug!(target: "executor", "VM terminated with exit code {}", vm_phase.exit_code);

        // Unknown-precompiled fallback exhaustion is an execution setup
        // failure in the reference, before external acceptance classification.
        if precompiled.is_some() && vm_phase.exit_code == !(ExceptionCode::OutOfGas as i32) {
            fail!(ExecutorError::TrExecutorError(
                "precompiled contract exhausted gas in TVM".to_string()
            ));
        }

        // calc gas fees
        let gas = vm.get_gas();
        let credit = gas.get_gas_credit();
        //for external messages gas will not be exacted if VM throws the exception and gas_credit != 0
        if is_external && credit != 0 {
            fail!(ExecutorError::NoAcceptError(vm_phase.exit_code, raw_exit_arg));
        }
        if let Some(precompiled) = precompiled.as_ref() {
            vm_phase.gas_used = precompiled.gas_usage.try_into()?;
            vm_phase.vm_steps = 0;
        } else {
            let used = gas.get_gas_used() as u64;
            vm_phase.gas_used = used.try_into()?;
            vm_phase.vm_steps = vm.steps();
        }
        if credit != 0 {
            vm_phase.gas_fees = Coins::zero();
        } else {
            // credit == 0 means contract accepted
            let gas_fees =
                if is_special { 0 } else { gas_config.calc_gas_fee(vm_phase.gas_used.as_u64())? };
            vm_phase.gas_fees = gas_fees.try_into()?;
        };

        if is_external {
            serialize_limits(&mut vm_phase)?;
        }

        log::debug!(
            target: "executor",
            "gas after: gl: {}, gc: {}, gu: {}, fees: {}",
            gas.get_gas_limit() as u64, credit, vm_phase.gas_used.as_u64(), vm_phase.gas_fees
        );

        //set mode
        vm_phase.mode = 0;
        //TODO: vm_final_state_hash
        log::debug!(target: "executor", "acc_balance: {}, gas fees: {}", acc_balance.coins, vm_phase.gas_fees);
        if !acc_balance.coins.sub(&vm_phase.gas_fees)? {
            log::error!(
                target: "executor",
                "This situation is unreachable: can't sub funds: {} from acc_balance: {}",
                vm_phase.gas_fees, acc_balance.coins
            );
            fail!("can't sub funds: from acc_balance")
        }

        vm_phase.msg_state_used = use_msg_state;
        vm_phase.account_activated = use_msg_state
            && if self.config().block_version() >= 14 { vm_phase.success } else { credit == 0 };
        if use_msg_state && !vm_phase.account_activated {
            result_acc = acc.clone();
        }
        if vm_phase.account_activated {
            // Hash authorization uses the original StateInit above. Only the
            // committed account representation canonicalizes an explicit zero
            // fixed prefix to the absent form, as the reference serializer does.
            if let Some(state) = result_acc.state_init_mut() {
                if state.fixed_prefix_length().is_some_and(|n| n.as_u32() == 0) {
                    state.fixed_prefix_length = None;
                }
            }
        }

        // Seed VM-loaded cells as a storage-stat hint before the recalc in
        // `check_account_size_limits` (cpp `add_hint(compute_phase->vm_loaded_cells)`).
        let visited_cells = vm.take_visited_cells();
        let (new_data, out_actions) = vm.get_committed_state().unzip();
        *acc = result_acc;
        acc.add_storage_stat_hint(visited_cells);
        Ok((TrComputePhase::Vm(vm_phase), out_actions, new_data))
    }

    /// Implementation of transaction's action phase.
    /// If computing phase is successful then action phase is started.
    /// If TVM invoked in computing phase returned some output actions,
    /// then they will be added to transaction's output message list.
    /// Total value from all outbound internal messages will be collected and
    /// substracted from account balance. If account has enough funds this
    /// will be succeded, otherwise action phase is failed, transaction will be
    /// marked as aborted, account changes will be rollbacked.
    fn action_phase(
        &self,
        tr: &mut Transaction,
        acc: &mut Account,
        original_acc_balance: &CurrencyCollection,
        acc_balance: &mut CurrencyCollection,
        msg_remaining_balance: &mut CurrencyCollection, // it could be zero for tick tock transactions
        compute_phase_fees: &Coins,
        actions_cell: Cell,
        new_data: Option<Cell>,
        my_addr: &MsgAddressInt,
        is_special: bool,
        had_state: bool,
    ) -> Result<ActionPhaseResult> {
        let mut out_msgs = vec![];
        let mut acc_copy = acc.clone();
        // The limits compare with the state before the transaction. One that the
        // message has just given is new here as well and is counted now, on what the
        // account holds of this block.
        let without_state = Account::default();
        let mut pending_code = None;
        let mut acc_remaining_balance = acc_balance.clone();
        let mut phase = TrActionPhase::default();
        let mut total_reserved_value = Coins::default();
        // Successful sends incur this deferred fine only if the action phase later fails.
        let mut fail_action_fine = Coins::zero();
        let msg_balance_before_actions = msg_remaining_balance.clone();
        let mut bounce = false;
        phase.action_list_hash = actions_cell.repr_hash().clone();
        let action_slices = match unpack_out_action_slices(actions_cell, MAX_ACTIONS) {
            Ok(actions) => actions,
            Err((position, err)) => {
                log::debug!(
                    target: "executor",
                    "action list invalid at position {position}: {err}"
                );
                phase.result_code = RESULT_CODE_ACTIONLIST_INVALID;
                phase.result_arg = Some(position as i32);
                return Ok(ActionPhaseResult::from_phase(phase, bounce));
            }
        };
        if action_slices.len() > MAX_ACTIONS {
            log::debug!(target: "executor", "too many actions: {}", action_slices.len());
            phase.result_code = RESULT_CODE_TOO_MANY_ACTIONS;
            phase.result_arg = Some(MAX_ACTIONS as i32 + 1);
            return Ok(ActionPhaseResult::from_phase(phase, bounce));
        }
        phase.tot_actions = action_slices.len() as i16;

        let mut account_deleted = false;

        if phase.result_code != 0 {
            return Ok(ActionPhaseResult::from_phase(phase, bounce));
        }
        let limits = self.config().size_limits_config();

        let mut parsed_actions = Vec::with_capacity(action_slices.len());
        for (i, slice) in action_slices.into_iter().enumerate() {
            let mut remainder = slice.clone();
            let parsed = OutAction::skip(&mut remainder).and_then(|_| {
                // A send action contains MessageRelaxed, which excludes ext_in.
                // Keep this structural rejection in preprocessing, before modes.
                let mut header = slice.clone();
                if header.get_next_u32()? == rtos_block::ACTION_SEND_MSG {
                    header.get_next_byte()?;
                    let mut message = SliceData::load_cell(header.checked_drain_reference()?)?;
                    if message.get_next_int(2)? == 2 {
                        fail!("Outbound action contains an inbound external message");
                    }
                }
                if !remainder.is_empty_cell() {
                    fail!("Trailing data in action")
                }
                // The action schema check covers the extra-currency dictionary
                // of a send or reserve value (any value encoding, exact leaves)
                // within the visit budget of the action, which has already
                // visited the action cell and, for a send, the message cell.
                if let Some((extras, visited)) = action_currency(&slice)? {
                    let budget = CURRENCY_VALIDATION_BUDGET.saturating_sub(visited);
                    if !extras.values_are_valid(ExtraCurrencyEncoding::Structural, budget) {
                        fail!("Invalid extra currencies in action")
                    }
                }
                Ok(())
            });
            if let Err(err) = parsed {
                log::debug!(
                    target: "executor",
                    "invalid action {i} found while preprocessing action list: {err:?}"
                );
                let mut header = slice.clone();
                if self.config().block_version() >= 8
                    && header.get_next_u32().ok() == Some(rtos_block::ACTION_SEND_MSG)
                {
                    if let Ok(mode) = header.get_next_byte() {
                        if mode.bit(SENDMSG_IGNORE_ERROR) {
                            phase.skipped_actions += 1;
                            // When no action follows that runs, a state above its limits
                            // is told with the index of the last one skipped.
                            phase.result_arg = Some(i as i32);
                            parsed_actions.push(None);
                            continue;
                        } else if mode.bit(SENDMSG_BOUNCE_IF_FAIL) {
                            bounce = true;
                        }
                    }
                }
                phase.result_code = RESULT_CODE_UNKNOWN_OR_INVALID_ACTION;
                if i != 0 {
                    phase.result_arg = Some(i as i32);
                }
                return finish_action_phase_with_fine(
                    tr,
                    phase,
                    Some(msg_remaining_balance),
                    acc_balance,
                    bounce,
                    self.config().block_version(),
                );
            }
            parsed_actions.push(Some(slice));
        }

        phase.valid = true;
        for (i, slice) in parsed_actions.into_iter().enumerate() {
            let Some(mut slice) = slice else {
                continue;
            };
            // set result_arg to index of failed action in case of error
            phase.result_arg = Some(i as i32);
            let mut init_balance = acc_remaining_balance.clone();
            let mut err_code = match decode_action(&mut slice, self.config().block_version()) {
                Ok(OutAction::SendMsg { mode, mut out_msg }) => {
                    log::debug!(
                        target: "executor",
                        "\nAction #{i}\nType: SendMsg flag: {mode}, value: {}\nInitial balance: {}",
                        balance_display(out_msg.value()),
                        balance_display(Some(&acc_remaining_balance))
                    );
                    let result = outmsg_action_handler(
                        &mut phase,
                        mode,
                        &mut out_msg,
                        &mut acc_remaining_balance,
                        msg_remaining_balance,
                        compute_phase_fees,
                        self.config(),
                        is_special,
                        my_addr,
                        &total_reserved_value,
                        &mut account_deleted,
                        &mut fail_action_fine,
                    );
                    match result {
                        Ok(_) => {
                            phase.msgs_created += 1;
                            out_msgs.push(out_msg);
                            0
                        }
                        Err(code) => {
                            log::debug!(
                                target: "executor",
                                "outmsg_action_handler failed with code {code}"
                            );
                            if self.config().block_version() >= 4
                                && code != RESULT_CODE_SKIPPED
                                && (SENDMSG_BOUNCE_IF_FAIL & mode) != 0
                            {
                                bounce = true;
                            }
                            code
                        }
                    }
                }
                Ok(OutAction::ReserveCurrency { mode, value }) => {
                    log::debug!(
                        target: "executor",
                        "\nAction #{i}\nType: ReserveCurrency flag: \
                        {mode} value: {}\nInitial balance: {}",
                        balance_display(Some(&value)),
                        balance_display(Some(&acc_remaining_balance))
                    );
                    match reserve_action_handler(
                        mode,
                        &value,
                        original_acc_balance,
                        &mut acc_remaining_balance,
                    ) {
                        Ok(reserved_value) => {
                            phase.spec_actions += 1;
                            match total_reserved_value.add(&reserved_value) {
                                Ok(_) => 0,
                                Err(_) => RESULT_CODE_INVALID_BALANCE,
                            }
                        }
                        Err(code) => {
                            if code != RESULT_CODE_SKIPPED && (RESERVE_BOUNCE_IF_FAIL & mode) != 0 {
                                bounce = true;
                            }
                            code
                        }
                    }
                }
                Ok(OutAction::SetCode { new_code }) => {
                    log::debug!(
                        target: "executor",
                        "\nAction #{i}\nType: SetCode {:x}\nInitial balance: {}",
                        new_code.repr_hash(),
                        balance_display(Some(&acc_remaining_balance))
                    );
                    let mut code_candidate = acc_copy.clone();
                    match setcode_action_handler(&mut code_candidate, new_code) {
                        None => {
                            pending_code = code_candidate.get_code();
                            phase.spec_actions += 1;
                            0
                        }
                        Some(code) => code,
                    }
                }
                Ok(OutAction::ChangeLibrary { mode, code, hash }) => {
                    log::debug!(
                        target: "executor",
                        "\nAction #{i}\nType: ChangeLibrary flag: {mode}\nInitial balance: {}",
                        balance_display(Some(&acc_remaining_balance))
                    );
                    let mode = mode >> 1;
                    let code = change_library_action_handler(
                        limits,
                        &mut acc_copy,
                        mode,
                        code,
                        hash,
                        self.config().block_version(),
                        is_special,
                    )
                    .unwrap_or_else(|err| {
                        log::debug!(
                            target: "executor",
                            "change_library_action_handler failed: {err}"
                        );
                        RESULT_CODE_LIB_BAD_ACCOUNT_STATE
                    });
                    if code == 0 {
                        phase.spec_actions += 1;
                    } else if mode.bit(CHANGE_SET_LIB_BOUNCE_IF_FAIL) {
                        bounce = true;
                    }
                    code
                }
                Ok(OutAction::None) => RESULT_CODE_UNKNOWN_OR_INVALID_ACTION,
                Err(err) => {
                    let msg = match err.downcast_ref() {
                        Some(BlockError::OutActionError(err, mode)) => {
                            // Sends and reserves have the flag at the same place.
                            if self.config().block_version() >= 4
                                && mode.bit(SENDMSG_BOUNCE_IF_FAIL)
                            {
                                bounce = true;
                            }
                            err.to_string()
                        }
                        _ => err.to_string(),
                    };
                    log::debug!(
                        target: "executor",
                        "cannot parse outbound message in action {i}: format is invalid, err: {msg}"
                    );
                    RESULT_CODE_UNSUPPORTED
                }
            };
            init_balance.sub(&acc_remaining_balance)?;
            log::debug!(target: "executor", "Final balance:   {}\nDelta:           {}",
                balance_display(Some(&acc_remaining_balance)),
                balance_display(Some(&init_balance))
            );
            if err_code == RESULT_CODE_UNSUPPORTED {
                err_code = RESULT_CODE_UNKNOWN_OR_INVALID_ACTION;
            }
            if err_code == RESULT_CODE_SKIPPED {
                if self.config().block_version() >= 8 {
                    phase.skipped_actions += 1;
                }
            } else if err_code != 0 {
                log::debug!(target: "executor", "action failed: error_code={}", err_code);
                phase.valid = true;
                phase.result_code = err_code;
                if err_code == RESULT_CODE_NOT_ENOUGH_COINS
                    || err_code == RESULT_CODE_NOT_ENOUGH_EXTRA
                {
                    phase.no_funds = true;
                }
                // Library changes survive an action failure unless the changed state exceeds limits.
                tr.set_account_updates(acc_copy.storage_roots());
                if is_special
                    || check_changed_state_limits(
                        limits,
                        &mut acc_copy,
                        if had_state { acc } else { &without_state },
                        self.config().block_version(),
                    )?
                {
                    if let Some(library) = acc.library_mut() {
                        *library = acc_copy.libraries();
                    }
                } else {
                    phase.result_code = RESULT_CODE_EXCEEDED_LIMITS;
                    bounce = true;
                }
                // Roll back forwarding modes before charging the fine used by bounce.
                if self.config().block_version() >= 14 {
                    *msg_remaining_balance = msg_balance_before_actions.clone();
                }
                phase.action_fine += fail_action_fine;
                return finish_action_phase_with_fine(
                    tr,
                    phase,
                    Some(msg_remaining_balance),
                    acc_balance,
                    bounce,
                    self.config().block_version(),
                );
            }
        }

        //calc new account balance
        if !total_reserved_value.is_zero() {
            log::debug!(
                target: "executor",
                "\nReturn reserved balance:\nInitial:  {}\nReserved: {}",
                balance_display(Some(&acc_remaining_balance)),
                total_reserved_value
            );
            if let Err(err) = acc_remaining_balance.coins.add(&total_reserved_value) {
                log::debug!(
                    target: "executor",
                    "failed to add account balance with reserved value {err}"
                );
                fail!("failed to add account balance with reserved value {}", err)
            }
        }

        log::debug!(
            target: "executor",
            "Final:    {}", balance_display(Some(&acc_remaining_balance))
        );

        msg_remaining_balance.coins.sub_checked(&phase.action_fine);

        phase.valid = true;

        if let Some(new_code) = pending_code {
            acc_copy.set_code(new_code);
        }
        if let Some(new_data) = new_data {
            acc_copy.set_data(new_data);
        }
        // Roots the stat ran over : the candidate state — tentative on
        // a limit rollback, final on success.
        tr.set_account_updates(acc_copy.storage_roots());
        if !is_special
            && !check_changed_state_limits(
                limits,
                &mut acc_copy,
                if had_state { acc } else { &without_state },
                self.config().block_version(),
            )?
        {
            log::debug!(
                target: "executor",
                "Account size limits exceeded. Taking fine and rolling back state"
            );
            phase.result_code = RESULT_CODE_EXCEEDED_LIMITS;
            phase.action_fine += fail_action_fine;
            if self.config().block_version() >= 14 {
                *msg_remaining_balance = msg_balance_before_actions;
                return finish_action_phase_with_fine(
                    tr,
                    phase,
                    Some(msg_remaining_balance),
                    acc_balance,
                    true,
                    self.config().block_version(),
                );
            }
            return finish_action_phase_with_fine(
                tr,
                phase,
                None,
                acc_balance,
                true,
                self.config().block_version(),
            );
        }

        if account_deleted {
            log::debug!(target: "executor", "\nAccount deleted");
            phase.status_change = AccStatusChange::Deleted;
        }

        phase.add_action_fine();
        let fee = phase.total_action_fees();
        log::debug!(target: "executor", "Total action fees: {}", fee);
        tr.add_fee_coins(&fee)?;

        // Reset result_arg on success
        phase.result_arg = None;
        phase.success = true;
        *acc_balance = acc_remaining_balance;
        *acc = acc_copy;
        Ok(ActionPhaseResult::new(phase, out_msgs, bounce))
    }

    /// Implementation of transaction's bounce phase.
    /// Bounce phase occurs only if transaction 'aborted' flag is set and
    /// if inbound message is internal message with field 'bounce=true'.
    /// Generates outbound internal message for original message sender, with value equal
    /// to value of original message minus gas payments and forwarding fees
    /// and empty body. Generated message is added to transaction's output message list.
    fn bounce_phase(
        &self,
        mut remaining_msg_balance: CurrencyCollection,
        fine_above_value: bool,
        acc_balance: &mut CurrencyCollection,
        compute_phase: &TrComputePhase,
        action_phase: Option<&TrActionPhase>,
        msg: &Message,
        tr: &mut Transaction,
        my_addr: &MsgAddressInt,
    ) -> Result<(TrBouncePhase, Option<Message>)> {
        let Some(mut int_header) = msg.int_header().cloned() else {
            fail!("Not found msg internal header")
        };
        if !int_header.bounce {
            fail!("Bounce flag not set")
        }
        // create bounced message and swap src and dst addresses
        int_header.dst =
            check_rewrite_dest_addr(int_header.src()?, self.config()).map_err(|reason| {
                error!("Invalid destination address in a bounced message: {reason:?}")
            })?;
        int_header.set_src(my_addr.clone());
        // create header for new bounced message and swap src and dst addresses
        int_header.ihr_disabled = true;
        int_header.bounce = false;
        int_header.bounced = true;
        // Before version 12 the inbound field is the legacy IHR fee, not flags: the bounce
        // carries no flags and keeps the old format.
        let extra_flags = if self.config().block_version() >= 12 {
            (int_header.extra_flags.inner() & SUPPORTED_EXTRA_FLAGS as u128) as u8
        } else {
            0
        };
        int_header.extra_flags = VarUInteger16::from(extra_flags as u64);

        // The bounced message size counts the extra-currency dictionary only
        // without the version-2 extra-currency rules (from version 10) or
        // before version 13. The rules are not configurable separately.
        let version = self.config().block_version();
        let extra_currency_v2 = version >= 10;
        let mut calc = StorageUsageCalc::with_limits(0, 0);
        if !extra_currency_v2 || version < 13 {
            if let Some(root) = int_header.value.other.root() {
                calc.append_cell(root, true, &mut 0)?;
            }
        }
        let body = if extra_flags.bit(EXTRA_FLAG_NEW_BOUNCE_FORMAT) {
            let original_body = if let Some(body) = msg.body() {
                if extra_flags.bit(EXTRA_FLAG_FULL_BODY_BOUNCE) {
                    body.clone().into_cell()?
                } else {
                    body.get_slice(0, body.remaining_bits())?.into_cell()?
                }
            } else {
                Cell::default()
            };
            let (bounced_by_phase, exit_code, compute) = match &compute_phase {
                TrComputePhase::Vm(phase) => {
                    let compute = NewBounceComputePhaseInfo {
                        gas_used: phase.gas_used.inner() as u32,
                        vm_steps: phase.vm_steps,
                    };
                    if let Some(action) = action_phase {
                        (BouncedByPhase::Action, action.result_code, Some(compute))
                    } else {
                        (BouncedByPhase::Compute, phase.exit_code, Some(compute))
                    }
                }
                TrComputePhase::Skipped(skipped) => {
                    (BouncedByPhase::ComputeSkip, -(skipped.reason as i32), None)
                }
            };
            let bounce_body = NewBounceBody {
                original_body,
                original_info: ChildCell::with_struct(&NewBounceOriginalInfo {
                    value: int_header.value.clone(),
                    created_at: int_header.created_at,
                    created_lt: int_header.created_lt,
                })?,
                bounced_by_phase,
                exit_code,
                compute_phase: compute,
            };
            Some(bounce_body.write_to_new_cell()?)
        } else if self.config().has_capability(GlobalCapabilities::CapBounceMsgBody) {
            let mut builder = (-1i32).write_to_new_cell()?;
            if let Some(body) = msg.body() {
                let mut body_copy = body.clone();
                body_copy.shrink_data(0..256);
                builder.append_bytestring(&body_copy)?;
            }
            Some(builder)
        } else {
            None
        };

        let mut bounce_msg = Message::with_int_header(int_header);
        if let Some(body) = body {
            for cell in body.references() {
                calc.append_cell(cell, true, &mut 0)?;
            }
            bounce_msg.set_body(SliceData::load_builder(body)?);
        }
        let msg_size = calc.storage_used()?;

        let is_masterchain = msg.is_masterchain();
        let fwd_prices = self.config().get_fwd_prices(is_masterchain);
        let fwd_full_fees =
            fwd_prices.calc_fwd_fee(msg_size.bits(), msg_size.cells()).try_into()?;
        let fwd_mine_fees = fwd_prices.mine_fee_checked(&fwd_full_fees)?;
        let fwd_fees = fwd_full_fees - fwd_mine_fees;

        let compute_phase_fees = compute_phase.gas_fees();
        // A value that did not cover the fine pays for no bounce, not even for a
        // free one: putting the old balance back would undo a fine already collected.
        if fine_above_value || remaining_msg_balance.coins < fwd_full_fees + compute_phase_fees {
            log::debug!(
                target: "executor",
                "bounce phase - not enough value {} to get compute fee \
                {compute_phase_fees} and fwd fee {fwd_full_fees}",
                remaining_msg_balance.coins
            );
            return Ok((TrBouncePhase::no_funds(msg_size, fwd_full_fees), None));
        }

        log::debug!(
            target: "executor",
            "get compute fee {compute_phase_fees} and forward fee {fwd_full_fees} \
            from bounce msg {remaining_msg_balance}"
        );

        acc_balance.sub(&remaining_msg_balance)?;
        remaining_msg_balance.coins.sub(&fwd_full_fees)?;
        remaining_msg_balance.coins.sub(&compute_phase_fees)?;
        let Some(int_header) = bounce_msg.int_header_mut() else {
            fail!("Error during getting message header")
        };
        int_header.value = remaining_msg_balance.clone();
        int_header.fwd_fee = fwd_fees;

        log::debug!(
            target: "executor",
            "bounce fees: {} bounce value: {}",
            fwd_full_fees, bounce_msg.value().unwrap().coins
        );
        tr.add_fee_coins(&fwd_mine_fees)?;
        Ok((TrBouncePhase::ok(msg_size, fwd_mine_fees, fwd_fees), Some(bounce_msg)))
    }

    fn add_messages(
        &self,
        tr: &mut Transaction,
        out_msgs: Vec<Message>,
        mut lt: u64,
    ) -> Result<u64> {
        lt += 1;
        for mut msg in out_msgs {
            msg.set_at_and_lt(tr.now(), lt);
            tr.add_out_message(&msg)?;
            lt += 1;
        }
        Ok(lt)
    }

    fn create_transaction(&self, account_id: AccountId) -> Transaction {
        Transaction::with_address_and_status(account_id, AccountStatus::AccStateNonexist)
    }
}

/// Calculate new account state according to inbound message and current account state.
/// If account does not exist - it can be created with uninitialized state.
/// If account is uninitialized - it can be created with active state.
/// If account exists - it can be frozen.
/// Returns computed initial phase.
fn compute_new_state(
    acc: &mut Account,
    in_msg: &Message,
    config: &BlockchainConfig,
    now: u32,
    was_deleted_or_frozen: bool,
) -> Result<Option<ComputeSkipReason>> {
    log::debug!(target: "executor", "compute_account_state");
    let original_state = acc.clone();
    match acc.status() {
        AccountStatus::AccStateNonexist => {
            log::error!(target: "executor", "account must exist");
            Ok(Some(if in_msg.state_init().is_none() {
                ComputeSkipReason::NoState
            } else {
                ComputeSkipReason::BadState
            }))
        }
        //Account exists, but can be in different states.
        AccountStatus::AccStateActive => {
            //account is active, just return it
            log::debug!(target: "executor", "account state: AccountActive");
            Ok(None)
        }
        AccountStatus::AccStateUninit => {
            log::debug!(target: "executor", "AccountUninit");
            if let Some(state_init) = in_msg.state_init() {
                let addr = acc.get_addr().ok_or_else(|| error!("account must have address"))?;
                if let Some(suspended_address_list) =
                    config.raw_config().suspended_address_list()?
                {
                    if suspended_address_list.is_address_suspended(addr, now)? {
                        log::debug!(target: "executor", "account is suspended");
                        return Ok(Some(ComputeSkipReason::Suspended));
                    }
                }
                // if msg is a constructor message then
                // borrow code and data from it and switch account state to 'active'.
                log::debug!(target: "executor", "message for uninitialized: activated");
                let text = "Cannot construct account from message with hash";
                if !check_deploy_state_init(
                    state_init,
                    config,
                    addr.is_masterchain(),
                    text,
                    &in_msg.hash()?,
                ) {
                    return Ok(Some(ComputeSkipReason::BadState));
                }
                if let Some(prefix) = state_init.fixed_prefix_length() {
                    if config.check_fixed_prefix_length(prefix.as_u32()).is_err() {
                        return Ok(Some(ComputeSkipReason::BadState));
                    }
                }
                match acc.try_activate(state_init) {
                    Err(err) => {
                        log::debug!(target: "executor", "reason: {}", err);
                        Ok(Some(ComputeSkipReason::BadState))
                    }
                    Ok(_) => {
                        if message_state_fits(
                            config.size_limits_config(),
                            acc,
                            &original_state,
                            config.block_version(),
                        )? {
                            Ok(None)
                        } else {
                            *acc = original_state;
                            Ok(Some(ComputeSkipReason::BadState))
                        }
                    }
                }
            } else {
                log::debug!(target: "executor", "message for uninitialized: skip computing phase");
                Ok(Some(ComputeSkipReason::NoState))
            }
        }
        AccountStatus::AccStateFrozen => {
            log::debug!(target: "executor", "AccountFrozen");
            //account balance was credited and if it positive after that
            //and inbound message bear code and data then make some check and unfreeze account
            if let Some(state_init) = in_msg.state_init() {
                if was_deleted_or_frozen {
                    log::debug!(target: "executor", "account was frozen, skip computing phase");
                    return Ok(Some(ComputeSkipReason::BadState));
                }
                if let Some(due) = acc.due_payment() {
                    log::warn!(target: "executor", "unfreeze account with due payment {}", due);
                    // return Ok(Some(ComputeSkipReason::BadState))
                }
                let text = "Cannot unfreeze account from message with hash";
                if !check_state_init(state_init, false, text, &in_msg.hash()?) {
                    return Ok(Some(ComputeSkipReason::BadState));
                }
                // Before version 16 a frozen account retains the rewrite length
                // parsed from its stored address. A standard address has length
                // zero even if the frozen StateInit used a nonzero fixed prefix.
                if config.block_version() < 16 {
                    let prefix = state_init.fixed_prefix_length().map_or(0, |n| n.as_u32());
                    let rewrite = acc
                        .get_addr()
                        .and_then(|addr| addr.rewrite_pfx())
                        .map_or(0, |anycast| anycast.depth.as_u32());
                    if prefix != rewrite {
                        return Ok(Some(ComputeSkipReason::BadState));
                    }
                }
                if let Err(err) = acc.try_activate(state_init) {
                    log::debug!(target: "executor", "reason: {}", err);
                    Ok(Some(ComputeSkipReason::BadState))
                } else {
                    log::debug!(target: "executor", "message for frozen: activated");
                    if message_state_fits(
                        config.size_limits_config(),
                        acc,
                        &original_state,
                        config.block_version(),
                    )? {
                        Ok(None)
                    } else {
                        *acc = original_state;
                        Ok(Some(ComputeSkipReason::BadState))
                    }
                }
            } else {
                Ok(Some(ComputeSkipReason::NoState))
            }
        }
    }
}

fn check_replace_src_addr<'a>(
    src: &'a Option<MsgAddressInt>,
    acc_addr: &'a MsgAddressInt,
) -> Option<&'a MsgAddressInt> {
    match src {
        None => Some(acc_addr),
        Some(src) => match src {
            MsgAddressInt::AddrStd(_) => {
                if src != acc_addr {
                    None
                } else {
                    Some(src)
                }
            }
            MsgAddressInt::AddrVar(_) => None,
        },
    }
}

fn is_valid_addr_len(
    addr_len: u16,
    min_addr_len: u16,
    max_addr_len: u16,
    addr_len_step: u16,
) -> bool {
    (addr_len >= min_addr_len)
        && (addr_len <= max_addr_len)
        && ((addr_len == min_addr_len)
            || (addr_len == max_addr_len)
            || ((addr_len_step != 0) && (addr_len - min_addr_len).is_multiple_of(addr_len_step)))
}

fn check_rewrite_dest_addr(
    dst: &MsgAddressInt,
    config: &BlockchainConfig,
) -> std::result::Result<MsgAddressInt, IncorrectCheckRewrite> {
    let repack;
    let (anycast_opt, addr_len, workchain_id, address) = match dst {
        MsgAddressInt::AddrVar(dst) => {
            repack = (dst.addr_len.as_u32() == 256)
                && (dst.workchain_id >= -128)
                && (dst.workchain_id < 128);
            (&dst.anycast, dst.addr_len.as_u16(), dst.workchain_id, &dst.address)
        }
        MsgAddressInt::AddrStd(dst) => {
            repack = false;
            (&dst.anycast, 256, dst.workchain_id as i32, &dst.address)
        }
    };

    let is_masterchain = workchain_id == MASTERCHAIN_ID;
    if !is_masterchain {
        let workchains = config.raw_config().workchains().unwrap_or_default();
        if let Ok(Some(wc)) = workchains.get(&workchain_id) {
            if !wc.accept_msgs {
                log::debug!(
                    target: "executor",
                    "destination address belongs to workchain {} not accepting new messages",
                    workchain_id
                );
                return Err(IncorrectCheckRewrite::Other);
            }
            let (min_addr_len, max_addr_len, addr_len_step) = match wc.format {
                WorkchainFormat::Extended(wf) => {
                    (wf.min_addr_len(), wf.max_addr_len(), wf.addr_len_step())
                }
                WorkchainFormat::Basic(_) => (256, 256, 0),
            };
            if !is_valid_addr_len(addr_len, min_addr_len, max_addr_len, addr_len_step) {
                log::debug!(
                    target: "executor",
                    "destination address has length {} invalid for destination workchain {}",
                    addr_len, workchain_id
                );
                return Err(IncorrectCheckRewrite::HandWriteCheck);
            }
        } else {
            log::debug!(
                target: "executor",
                "destination address contains unknown workchain_id {}",
                workchain_id
            );
            return Err(IncorrectCheckRewrite::WrongWorkchain);
        }
    } else if addr_len != 256 {
        log::debug!(
            target: "executor",
            "destination address has length {} invalid for destination workchain {}",
            addr_len, workchain_id
        );
        return Err(IncorrectCheckRewrite::Other);
    }

    if anycast_opt.is_some() {
        log::debug!(target: "executor", "address cannot be anycast");
        return Err(IncorrectCheckRewrite::Anycast);
    }

    if !repack {
        Ok(dst.clone())
    } else if addr_len == 256 && (-128..128).contains(&workchain_id) {
        // repack as an addr_std
        MsgAddressInt::with_standart(anycast_opt.clone(), workchain_id as i8, address.clone())
            .map_err(|_| IncorrectCheckRewrite::Other)
    } else {
        // repack as an addr_var
        MsgAddressInt::with_variant(anycast_opt.clone(), workchain_id, address.clone())
            .map_err(|_| IncorrectCheckRewrite::Other)
    }
}

// Size accounting of outbound and inbound external messages is bounded by cells,
// but must retain the first over-limit cell and count exotic payload bytes
// without resolving them.
// This is distinct from account-state statistics and VM SENDMSG load charging.
pub(crate) struct ActionMessageStorage {
    cells: u64,
    bits: u64,
    limit: u64,
    max_merkle_depth: u32,
    seen: std::collections::HashMap<rtos_block::UInt256, u32>,
}
impl ActionMessageStorage {
    pub(crate) fn new(limit: u64) -> Self {
        Self { cells: 0, bits: 0, limit, max_merkle_depth: 0, seen: Default::default() }
    }
    pub(crate) fn cells(&self) -> u64 {
        self.cells
    }
    pub(crate) fn bits(&self) -> u64 {
        self.bits
    }
    pub(crate) fn max_merkle_depth(&self) -> u32 {
        self.max_merkle_depth
    }
    pub(crate) fn append_cell(&mut self, cell: &Cell, count_root: bool) -> Result<()> {
        if let Some(depth) = self.visit(cell, count_root)? {
            self.max_merkle_depth = self.max_merkle_depth.max(depth);
        }
        Ok(())
    }
    fn visit(&mut self, cell: &Cell, count_root: bool) -> Result<Option<u32>> {
        enum Frame {
            Enter(Cell, bool),
            Exit(Option<rtos_block::UInt256>, usize, bool),
        }
        let mut pending = vec![Frame::Enter(cell.clone(), count_root)];
        let mut depths: Vec<u32> = Vec::new();
        while let Some(frame) = pending.pop() {
            match frame {
                Frame::Enter(cell, count_root) => {
                    if count_root {
                        if let Some(depth) = self.seen.get(cell.repr_hash()) {
                            depths.push(*depth);
                            continue;
                        }
                        self.seen.insert(cell.repr_hash().clone(), 0);
                        self.cells += 1;
                        if self.cells > self.limit {
                            return Ok(None);
                        }
                        self.bits += cell.bit_length() as u64;
                    }
                    let slice = SliceData::load_cell(cell.clone())?;
                    pending.push(Frame::Exit(
                        count_root.then(|| cell.repr_hash().clone()),
                        slice.remaining_references(),
                        cell.is_merkle(),
                    ));
                    for i in (0..slice.remaining_references()).rev() {
                        pending.push(Frame::Enter(slice.reference(i)?, true));
                    }
                }
                Frame::Exit(hash, children, merkle) => {
                    let depth = depths.drain(depths.len() - children..).max().unwrap_or(0)
                        + u32::from(merkle);
                    if let Some(hash) = hash {
                        self.seen.insert(hash, depth);
                    }
                    depths.push(depth);
                }
            }
        }
        Ok(depths.pop())
    }
}

// Validate StateInitWithLibs with the fixed 1024 typed-cell budget. Dictionary
// iteration alone is insufficient: it tolerates trailing data in fork cells.
fn validate_send_message_libraries(msg: &Message) -> Result<bool> {
    let Some(root) = msg.state_init().and_then(|init| init.libraries().root()) else {
        return Ok(true);
    };
    let mut remaining_cells = 1024 - usize::from(msg.serialization_params().1.unwrap_or(false));
    let mut pending = vec![(root.clone(), 256usize)];
    while let Some((cell, mut key_bits)) = pending.pop() {
        if remaining_cells == 0
            || cell.cell_type() != rtos_block::CellType::Ordinary
            || cell.bit_length() == 0
        {
            return Ok(false);
        }
        remaining_cells -= 1;
        let mut label = rtos_block::LabelReader::with_cell(&cell)?;
        label.skip_label(&mut key_bits)?;
        let rest = label.remainder()?;
        if key_bits == 0 {
            // SimpleLib: public bit followed by an opaque root reference.
            if rest.remaining_bits() != 1 || rest.remaining_references() != 1 {
                return Ok(false);
            }
        } else {
            if rest.remaining_bits() != 0 || rest.remaining_references() != 2 {
                return Ok(false);
            }
            pending.push((rest.reference(1)?, key_bits - 1));
            pending.push((rest.reference(0)?, key_bits - 1));
        }
    }
    Ok(true)
}

#[path = "plain_fields.rs"]
mod plain_fields;
#[path = "plain_send.rs"]
mod plain_send;

/// Whether the body and the state of a message are in cells of their own, in each layout
/// that is tried. A message keeps the layout it has when it fits a cell. Otherwise a state
/// of two references or more moves to a cell of its own, and when that is not enough, or
/// there is no such state, the body does. Nothing else moves.
///
/// The reference makes no transaction at all when the header alone does not fit a cell.
/// Here that is a message that fits in no layout. It takes a destination of nearly 500
/// bits, which only a workchain with such addresses would accept, and there is none.
fn message_layouts(msg: &Message, init: Option<&Cell>) -> Vec<(bool, bool)> {
    let (body_to_ref, init_to_ref) = msg.serialization_params();
    let (body_to_ref, init_to_ref) =
        (body_to_ref.unwrap_or_default(), init_to_ref.unwrap_or_default());
    let large_init = !init_to_ref && init.is_some_and(|cell| cell.references_count() >= 2);
    let mut layouts = vec![(body_to_ref, init_to_ref)];
    if large_init {
        layouts.push((body_to_ref, true));
    }
    layouts.push((body_to_ref || msg.body().is_some(), init_to_ref || large_init));
    layouts
}

fn outmsg_action_handler(
    phase: &mut TrActionPhase,
    mut mode: u8,
    msg: &mut Message,
    acc_balance: &mut CurrencyCollection,
    msg_balance: &mut CurrencyCollection,
    compute_phase_fees: &Coins,
    config: &BlockchainConfig,
    is_special: bool,
    my_addr: &MsgAddressInt,
    reserved_value: &Coins,
    account_deleted: &mut bool,
    fail_action_fine: &mut Coins,
) -> std::result::Result<CurrencyCollection, i32> {
    let had_extra = msg.int_header().is_some_and(|h| !h.value.other.is_empty());
    let check_skip_invalid = move |code: i32| {
        if mode.bit(SENDMSG_IGNORE_ERROR) {
            Err(RESULT_CODE_SKIPPED)
        } else {
            Err(code)
        }
    };
    // Bounce-on-action-failure is a flag only from version 4. General mode
    // validation precedes message-specific checks; +2 suppresses it from v13.
    let valid_flags = if config.block_version() >= 4 {
        SENDMSG_VALID_FLAGS
    } else {
        SENDMSG_VALID_FLAGS & !SENDMSG_BOUNCE_IF_FAIL
    };
    if mode & !valid_flags != 0 || mode.bit(SENDMSG_REMAINING_MSG_BALANCE | SENDMSG_ALL_BALANCE) {
        return if config.block_version() >= 13 {
            check_skip_invalid(RESULT_CODE_UNSUPPORTED)
        } else {
            Err(RESULT_CODE_UNSUPPORTED)
        };
    }
    if msg.is_inbound_external() {
        return Err(RESULT_CODE_UNKNOWN_OR_INVALID_ACTION);
    }
    // Valid nonempty libraries are allowed; malformed dictionaries become
    // skippable only at version 13, after general mode validation.
    if !validate_send_message_libraries(msg).unwrap_or(false) {
        return if config.block_version() >= 13 {
            check_skip_invalid(RESULT_CODE_UNKNOWN_OR_INVALID_ACTION)
        } else {
            Err(RESULT_CODE_UNKNOWN_OR_INVALID_ACTION)
        };
    }
    // External messages still reject carry/delete modes even when +2 is set.
    if msg.ext_out_header().is_some()
        && mode & !(SENDMSG_PAY_FEE_SEPARATELY | SENDMSG_IGNORE_ERROR | SENDMSG_BOUNCE_IF_FAIL) != 0
    {
        return Err(RESULT_CODE_UNSUPPORTED);
    }
    // Flags are evaluated before address rewriting in the action consumer.
    if let Some(int_header) = msg.int_header() {
        // The value is validated with minimal positive extra currencies before
        // its flags; a failure is not skippable with +2.
        if !int_header
            .value
            .other
            .values_are_valid(ExtraCurrencyEncoding::Strict, CURRENCY_VALIDATION_BUDGET)
        {
            return Err(RESULT_CODE_UNSUPPORTED);
        }
        if config.block_version() >= 12
            && int_header.extra_flags.inner() > SUPPORTED_EXTRA_FLAGS as u128
        {
            return check_skip_invalid(RESULT_CODE_INVALID_EXTRA_FLAGS);
        }
    }
    if let Some(new_src) = check_replace_src_addr(&msg.src(), my_addr) {
        msg.set_src_address(new_src.clone());
    } else {
        log::warn!(target: "executor", "Incorrect source address {:?}", msg.src());
        return if config.block_version() >= 13 {
            check_skip_invalid(RESULT_CODE_INCORRECT_SRC_ADDRESS)
        } else {
            Err(RESULT_CODE_INCORRECT_SRC_ADDRESS)
        };
    }

    if let Some(int_header) = msg.int_header_mut() {
        match check_rewrite_dest_addr(&int_header.dst, config) {
            Ok(new_dst) => int_header.dst = new_dst,
            Err(IncorrectCheckRewrite::Anycast) => {
                log::warn!(target: "executor", "Incorrect destination anycast address {}", int_header.dst);
                return check_skip_invalid(RESULT_CODE_INCORRECT_DST_ADDRESS);
            }
            Err(IncorrectCheckRewrite::WrongWorkchain) => {
                log::warn!(target: "executor", "Incorrect destination workchain id {}", int_header.dst);
                return check_skip_invalid(RESULT_CODE_INCORRECT_DST_ADDRESS);
            }
            Err(IncorrectCheckRewrite::HandWriteCheck) => {
                log::warn!(target: "executor", "Incorrect destination address according to handwrite check {}", int_header.dst);
                return check_skip_invalid(RESULT_CODE_INCORRECT_DST_ADDRESS);
            }
            Err(IncorrectCheckRewrite::Other) => {
                log::warn!(target: "executor", "Incorrect destination address {}", int_header.dst);
                return check_skip_invalid(RESULT_CODE_INCORRECT_DST_ADDRESS);
            }
        }

        if config.block_version() >= 8 {
            int_header.fwd_fee = Coins::zero();
        }
        if config.block_version() >= 11 {
            int_header.ihr_disabled = true;
        }
        int_header.bounced = false;
        // Before v12 this field is the IHR fee, cleared when IHR is disabled.
        if config.block_version() < 12 && int_header.ihr_disabled {
            int_header.extra_flags = VarUInteger16::default();
        }

        let max_extras = config.size_limits_config().max_msg_extra_currencies as usize;
        let extras_count = int_header.value.other.count(max_extras + 1).map_err(|err| {
            log::warn!(target: "executor", "cannot count extra currencies: {err}");
            RESULT_CODE_TOO_MANY_EXTRA // replicate CPP behavior
        })?;
        if extras_count > max_extras {
            log::debug!(target: "executor",
                "too many extra currencies in outbound message");
            return check_skip_invalid(RESULT_CODE_TOO_MANY_EXTRA);
        }
        int_header.value.remove_zero_currencies().map_err(|err| {
            log::warn!(target: "executor", "cannot remove zero extra currencies: {err}");
            RESULT_CODE_TOO_MANY_EXTRA // replicate CPP behavior
        })?;
    }

    // Called only from the SendMsg arm. tot_actions counts the original
    // list, including any invalid or ignored actions. Mode is still intact.
    if let Some(outcome) = plain_send::apply(
        phase,
        mode,
        msg,
        acc_balance,
        config,
        is_special,
        fail_action_fine,
        had_extra,
    ) {
        return outcome;
    }
    let fwd_prices = config.get_fwd_prices(msg.is_masterchain());
    let limits = config.size_limits_config();
    // calc max cells according to funds
    let mut max_cells = limits.max_msg_cells as u64;
    let mut fine_per_cell = 0;
    if !is_special && config.block_version() >= 4 {
        fine_per_cell = (fwd_prices.cell_price >> 16) / 4;
        let mut funds = acc_balance.coins.as_u128();
        if let Some(int_header) = msg.int_header() {
            if mode.non(SENDMSG_ALL_BALANCE) && mode.non(SENDMSG_PAY_FEE_SEPARATELY) {
                let mut new_funds = int_header.value.coins;
                if mode.bit(SENDMSG_REMAINING_MSG_BALANCE) {
                    new_funds += msg_balance.coins;
                    if !new_funds.sub_checked(compute_phase_fees) {
                        log::warn!(
                            target: "executor",
                            "not enough value {} to transfer with the message: \
                            all of the inbound message value has been consumed {}",
                            new_funds, compute_phase_fees
                        );
                        return check_skip_invalid(RESULT_CODE_NOT_ENOUGH_COINS);
                    }
                    if !new_funds.sub_checked(&phase.action_fine) {
                        log::warn!(
                            target: "executor",
                            "not enough value to transfer with the message: \
                            all of the inbound message value has been consumed"
                        );
                        return check_skip_invalid(RESULT_CODE_NOT_ENOUGH_COINS);
                    }
                }
                funds = funds.min(new_funds.as_u128());
            }
        }
        if funds < max_cells as u128 * fine_per_cell as u128 {
            max_cells = (funds / fine_per_cell as u128) as u64;
        }
        log::trace!(target: "executor", "max_cells {}, fine_per_cell {}, max_bits {}",
            max_cells, fine_per_cell, limits.max_msg_bits);
    }

    // copy for repack
    let int_header_copy = msg.int_header().cloned();
    let mut msg_copy = msg.copy_without_extra_currencies().unwrap_or_else(|| msg.clone());
    let mut fine = Coins::zero();

    let body = msg.body().map(|body| body.clone().into_cell().unwrap_or_default());
    let init = msg.state_init().map(|init| init.serialize().unwrap_or_default());
    for (attempt, (body_to_ref, init_to_ref)) in
        message_layouts(&msg_copy, init.as_ref()).into_iter().enumerate()
    {
        let mut sstat = ActionMessageStorage::new(max_cells);
        if let Some(init) = &init {
            sstat.append_cell(init, init_to_ref).map_err(|err| {
                log::error!(target: "executor", "cannot calc msg storage used for state_init: {err}");
                RESULT_CODE_UNKNOWN_OR_INVALID_ACTION
            })?;
        }
        if let Some(body) = &body {
            sstat.append_cell(body, body_to_ref).map_err(|err| {
                log::error!(target: "executor", "cannot calc msg storage used for body: {err}");
                RESULT_CODE_UNKNOWN_OR_INVALID_ACTION
            })?;
        }

        log::debug!(target: "executor", "msg_storage cells: {}, bits: {}", sstat.cells(), sstat.bits());
        if !is_special {
            fine = Coins::from(fine_per_cell * max_cells.min(sstat.cells()));
        }
        let action_fine_before = phase.action_fine;
        let total_bits_before = phase.tot_msg_size.bits();
        let total_cells_before = phase.tot_msg_size.cells();
        let mut acc_balance_copy = acc_balance.clone();
        let mut collect_fine = || {
            if !is_special {
                if acc_balance.coins.sub_checked(&fine) {
                    log::debug!(target: "executor", "collect fine {}", fine);
                } else {
                    log::debug!(target: "executor", "not enough funds to pay fine for cells, \
                        using all remaining balance {}", acc_balance.coins);
                    fine = acc_balance.coins;
                    acc_balance.coins.clear();
                }
                phase.action_fine += fine;
            }
        };
        if sstat.cells() > max_cells && max_cells < limits.max_msg_cells as u64 {
            log::debug!(target: "executor", "not enough funds to process a message (max_cells={})", max_cells);
            collect_fine();
            return check_skip_invalid(RESULT_CODE_INVALID_BALANCE);
        }
        if sstat.bits() > limits.max_msg_bits as u64 || sstat.cells() > max_cells {
            log::debug!(target: "executor", "message too large, invalid");
            collect_fine();
            return check_skip_invalid(RESULT_CODE_INVALID_BALANCE);
        }
        if sstat.max_merkle_depth() > MAX_MSG_MERKLE_DEPTH {
            log::debug!(target: "executor", "message has too big merkle depth, invalid");
            collect_fine();
            return check_skip_invalid(RESULT_CODE_INVALID_BALANCE);
        }
        let compute_fwd_fee = if !is_special {
            Coins::try_from(fwd_prices.calc_fwd_fee(sstat.bits(), sstat.cells()))
                .map_err(|err| {
                    log::error!(target: "executor", "cannot calc fwd fee message in action phase : {}", err);
                    RESULT_CODE_INVALID_BALANCE
                })?
        } else {
            Coins::zero()
        };
        log::debug!(target: "executor", "msg fwd fee {}", compute_fwd_fee);

        let (fwd_mine_fee, total_fwd_fees);
        let mut result_value; // to sub from acc_balance
        if let Some(int_header) = msg_copy.int_header_mut() {
            if let Some(h) = &int_header_copy {
                *int_header = h.clone()
            }
            result_value = int_header.value.clone();
            let fwd_fee = if !is_special {
                int_header.fwd_fee.max(compute_fwd_fee)
            } else {
                Default::default()
            };
            fwd_mine_fee =
                fwd_prices.mine_fee_checked(&fwd_fee).map_err(|_| RESULT_CODE_UNSUPPORTED)?;
            total_fwd_fees = if !is_special { fwd_fee } else { Default::default() };

            let fwd_remain_fee = fwd_fee - fwd_mine_fee;
            if mode.bit(SENDMSG_ALL_BALANCE) {
                //send all remaining account balance
                result_value.coins = acc_balance_copy.coins;
                int_header.value = result_value.clone();

                mode &= !SENDMSG_PAY_FEE_SEPARATELY;
            } else if mode.bit(SENDMSG_REMAINING_MSG_BALANCE) {
                //send all remainig balance of inbound message
                result_value.coins.add(&msg_balance.coins).ok();
                if mode.non(SENDMSG_PAY_FEE_SEPARATELY) {
                    let consumed = *compute_phase_fees + action_fine_before;
                    if !result_value.coins.sub_checked(&consumed) {
                        collect_fine();
                        return check_skip_invalid(RESULT_CODE_NOT_ENOUGH_COINS);
                    }
                }
                int_header.value = result_value.clone();
            }
            if mode.bit(SENDMSG_PAY_FEE_SEPARATELY) {
                //we must pay the fees, sum them with msg value
                result_value.coins += total_fwd_fees;
            } else if int_header.value.coins < total_fwd_fees {
                //msg value is too small, reciever cannot pay the fees
                log::warn!(
                    target: "executor",
                    "msg balance {} is too small, cannot pay fwd+ihr fees: {}",
                    int_header.value.coins, total_fwd_fees
                );
                collect_fine();
                return check_skip_invalid(RESULT_CODE_NOT_ENOUGH_COINS);
            } else {
                //reciever will pay the fees
                int_header.value.coins -= total_fwd_fees;
            }

            //set evaluated fees and value back to msg
            int_header.fwd_fee = fwd_remain_fee;
            if let Some(h) = msg.int_header_mut() {
                *h = int_header.clone();
            }
        } else if msg.ext_out_header().is_some() {
            fwd_mine_fee = compute_fwd_fee;
            total_fwd_fees = compute_fwd_fee;
            result_value = CurrencyCollection::from_coins(compute_fwd_fee);
        } else {
            return Err(-1);
        }

        if acc_balance_copy.coins < result_value.coins {
            log::warn!(
                target: "executor",
                "account balance {} is too small, cannot send {}", acc_balance_copy.coins, result_value.coins
            );
            collect_fine();
            return check_skip_invalid(RESULT_CODE_NOT_ENOUGH_COINS);
        }
        if matches!(acc_balance_copy.sub(&result_value), Ok(false) | Err(_)) {
            log::warn!(
                target: "executor",
                "account balance {} is too small, cannot send {}", acc_balance_copy.coins, result_value.coins
            );
            collect_fine();
            return check_skip_invalid(RESULT_CODE_NOT_ENOUGH_EXTRA);
        }
        // check if we need to repack message
        let result = msg.serialize_with_params(Some(body_to_ref), Some(init_to_ref));
        let root = match result {
            Ok((root, _, _)) => root,
            Err(err) => {
                log::debug!(target: "executor", "outbound message does not fit into a cell after rewriting {body_to_ref:?}, {init_to_ref:?}: {err}");
                continue;
            }
        };
        let add_bits = root.length_in_bits() as u64;
        if config.block_version() >= 15
            && (total_bits_before + sstat.bits() + add_bits > limits.max_total_msg_bits as u64
                || total_cells_before + sstat.cells() + 1 > limits.max_total_msg_cells as u64)
        {
            collect_fine();
            return check_skip_invalid(RESULT_CODE_TOTAL_MESSAGE_LIMIT);
        }
        if attempt > 0 {
            match root.into_cell().and_then(Deserializable::construct_from_cell) {
                Ok(msg_repacked) => {
                    *msg = msg_repacked;
                }
                Err(err) => {
                    // it is impossible case
                    log::debug!(target: "executor", "cannot construct repacked message: {err}");
                    collect_fine();
                    return Err(-2);
                }
            }
        }
        let limit = limits.max_msg_extra_currencies as usize;
        match acc_balance_copy.other.filter_all_values(VarUInteger32::is_zero, Some(limit)) {
            Ok(HashmapFilterResult::Cancel) => {
                log::debug!(target: "executor", "invalid value:ExtraCurrencies in a proposed outbound message: too many currencies (max {limit})");
                return check_skip_invalid(RESULT_CODE_TOO_MANY_EXTRA);
            }
            Err(err) => {
                log::warn!(target: "executor", "invalid value:ExtraCurrencies in a proposed outbound message : {err}");
                return check_skip_invalid(RESULT_CODE_NOT_ENOUGH_COINS);
            }
            _ => (),
        }
        *acc_balance = acc_balance_copy;

        if mode.bit(SENDMSG_DELETE_IF_EMPTY)
            && mode.bit(SENDMSG_ALL_BALANCE)
            && acc_balance.coins.is_zero()
            && reserved_value.is_zero()
        {
            *account_deleted = true;
        }

        // total fwd fees is sum of messages full fwd and ihr fees
        log::debug!(target: "executor", "action add forward fee {}", total_fwd_fees);
        phase.add_fwd_fees(&total_fwd_fees);

        // total action fees is sum of messages fwd mine fees
        log::debug!(target: "executor", "action add action fee {}", fwd_mine_fee);
        phase.add_action_fees(&fwd_mine_fee);

        phase.tot_msg_size.add_bits_and_cells(sstat.bits() + add_bits, sstat.cells() + 1);
        if config.block_version() >= 15 {
            *fail_action_fine += fine;
        }

        if mode.any(SENDMSG_ALL_BALANCE | SENDMSG_REMAINING_MSG_BALANCE) {
            msg_balance.coins.clear();
        }

        // The message fields are rendered to strings, so build them only for
        // a record the logger keeps.
        if log::log_enabled!(target: "executor", log::Level::Debug) {
            log::debug!(
                target: "executor",
                "Message details:\n\tFlag: {mode}\n\tValue: {}\n\tSource: {}\n\tDestination: {}\n\tBody: {}\n\tStateInit: {}",
                balance_display(Some(&result_value)),
                msg.src().map_or("None".to_string(), |addr| addr.to_string()),
                msg.dst().map_or("None".to_string(), |addr| addr.to_string()),
                msg.body().map_or("None".to_string(), |data| data.to_string()),
                msg.state_init().map_or("None".to_string(), |_| "Present".to_string())
            );
        }
        return Ok(result_value);
    }
    if !is_special {
        if acc_balance.coins.sub_checked(&fine) {
            log::debug!(target: "executor", "collect fine {}", fine);
        } else {
            log::debug!(target: "executor", "not enough funds to pay fine for cells, \
                using all remaining balance {}", acc_balance.coins);
            fine = acc_balance.coins;
            acc_balance.coins.clear();
        }
        phase.action_fine += fine;
    }
    check_skip_invalid(RESULT_CODE_CANNOT_PACK)
}

/// Reserves some coins from accout balance.
/// Returns calculated reserved value. its calculation depends on mode.
/// Reduces balance by the amount of the reserved value.
fn reserve_action_handler(
    mode: u8,
    val: &CurrencyCollection,
    original_acc_balance: &CurrencyCollection,
    acc_remaining_balance: &mut CurrencyCollection,
) -> std::result::Result<Coins, i32> {
    if mode & !RESERVE_VALID_MODES != 0 {
        return Err(RESULT_CODE_UNKNOWN_OR_INVALID_ACTION);
    }
    log::debug!(target: "executor", "Reserve with mode = {} value = {}", mode, balance_display(Some(val)));

    // The reserve currency is validated with minimal positive extra
    // currencies first; any extra currency is refused after that.
    if !val.other.values_are_valid(ExtraCurrencyEncoding::Strict, CURRENCY_VALIDATION_BUDGET) {
        return Err(RESULT_CODE_UNSUPPORTED);
    }
    if !val.other.is_empty() {
        return Err(RESULT_CODE_UNSUPPORTED);
    }
    let mut reserved;
    if mode & RESERVE_PLUS_ORIG != 0 {
        // Append all currencies
        if mode & RESERVE_REVERSE != 0 {
            reserved = original_acc_balance.coins;
            if !reserved.sub_checked(&val.coins) {
                return Err(RESULT_CODE_UNSUPPORTED);
            }
        } else {
            reserved = val.coins;
            reserved.add(&original_acc_balance.coins).or(Err(RESULT_CODE_INVALID_BALANCE))?;
        }
    } else {
        if mode & RESERVE_REVERSE != 0 {
            // flag 8 without flag 4 unacceptable
            return Err(RESULT_CODE_UNKNOWN_OR_INVALID_ACTION);
        }
        reserved = val.coins;
    }
    if let Ok(true) = acc_remaining_balance.coins.sub(&reserved) {
    } else if mode & RESERVE_IGNORE_ERROR != 0 {
        reserved = acc_remaining_balance.coins;
        acc_remaining_balance.coins.clear();
    } else {
        return Err(RESULT_CODE_NOT_ENOUGH_COINS);
    }

    if mode & RESERVE_ALL_BUT != 0 {
        // swap all currencies
        std::mem::swap(&mut reserved, &mut acc_remaining_balance.coins);
    }

    Ok(reserved)
}

fn setcode_action_handler(acc: &mut Account, code: Cell) -> Option<i32> {
    log::debug!(target: "executor", "OutAction::SetCode\nPrevious code hash: {:x}\nNew code hash:      {:x}",
        acc.get_code().unwrap_or_default().repr_hash(),
        code.repr_hash(),
    );
    if code.level() > 0 {
        return Some(RESULT_CODE_NON_ZERO_CELL_LEVEL);
    }
    match acc.set_code(code) {
        true => None,
        false => Some(RESULT_CODE_BAD_ACCOUNT_STATE),
    }
}

fn change_library_action_handler(
    limits: &SizeLimitsConfig,
    acc: &mut Account,
    mode: u8,
    mut code: Option<Cell>,
    hash: Option<UInt256>,
    version: i32,
    is_special: bool,
) -> Result<i32> {
    let mode = mode & !CHANGE_SET_LIB_BOUNCE_IF_FAIL;
    if mode > 2 {
        return Ok(RESULT_CODE_UNSUPPORTED);
    }
    if version >= 15 && (mode == 1 || !is_special) {
        return Ok(RESULT_CODE_LIB_FORBIDDEN);
    }
    let hash = code.as_ref().map(Cell::repr_hash).cloned().or(hash);
    let Some(hash) = hash else { return Ok(RESULT_CODE_LIB_BAD_CELL) };
    let Some(library) = acc.library_mut() else { return Ok(RESULT_CODE_LIB_BAD_ACCOUNT_STATE) };
    if mode == 0 {
        library.remove(&hash)?;
        return Ok(0);
    }
    let is_public = mode == SET_LIB_CODE_ADD_PUBLIC;
    if let Some(existing) = library.get(&hash)? {
        if existing.root.repr_hash() == &hash {
            if existing.is_public_library() == is_public {
                return Ok(0);
            }
            code = Some(existing.root);
        }
    }
    let Some(code) = code else { return Ok(RESULT_CODE_LIB_BAD_CELL) };
    if code.level() > 0 {
        return Ok(RESULT_CODE_LIB_BAD_CELL);
    }
    let mut sstat = StorageUsageCalc::with_limits(0, 0);
    let max_merkle_depth = sstat.append_cell(&code, true, &mut 0)?;
    if sstat.cells() > limits.max_library_cells as u64
        || max_merkle_depth > u32::from(MAX_MERKLE_DEPTH)
    {
        return Ok(RESULT_CODE_LIB_EXCEEDED_LIMITS);
    }
    let key = hash.write_to_bitstring()?;
    library.set_raw(key, &SimpleLib::new(code, is_public).write_to_new_cell()?)?;
    Ok(0)
}

fn override_gas(acc: &Account, now: u32) -> Option<u64> {
    let addr = acc.get_addr()?;
    let (until, gas_limit) = *SPECIAL_LIMIT_ACCOUNTS.get(addr)?;
    if now < until {
        log::debug!(target: "executor", "overriding gas limit for account {addr} to {gas_limit} until {until}");
        Some(gas_limit)
    } else {
        None
    }
}

fn init_gas(
    acc: &Account,
    now: u32,
    acc_balance: u128,
    msg_balance: u128,
    is_external: bool,
    is_special: bool,
    is_ordinary: bool,
    version: i32,
    gas_info: &GasLimitsPrices,
) -> Result<Gas> {
    let (gas_limit, max_gas_threshold) = if let Some(gas_limit) = override_gas(acc, now) {
        (gas_limit, gas_info.calc_max_gas_threshold(gas_limit))
    } else {
        (gas_info.gas_limit, gas_info.max_gas_threshold)
    };
    let gas_max = if is_special {
        gas_info.special_gas_limit
    } else {
        gas_bought_for(gas_info, acc_balance, gas_limit, max_gas_threshold)?
    };
    let gas_limit = if !is_ordinary || (is_special && version >= 5) {
        gas_max
    } else {
        gas_max.min(gas_bought_for(gas_info, msg_balance, gas_limit, max_gas_threshold)?)
    };
    // Not clamped: a credit wider than its serialized field (VarUInteger 3)
    // leaves the transaction unserializable, as in the reference.
    let gas_credit = if is_external { gas_info.gas_credit.min(gas_max) } else { 0 };
    log::debug!(
        target: "executor",
        "gas before: gm: {}, gl: {}, gc: {}, price: {}",
        gas_max, gas_limit, gas_credit, gas_info.get_real_gas_price()
    );
    Ok(Gas::new(
        gas_limit as i64,
        gas_credit as i64,
        gas_max as i64,
        gas_info.get_real_gas_price() as i64,
    ))
}

/// The gas `value` nanocoins buy under `gas_limit` and its threshold: the
/// whole limit at or above the threshold, nothing below the flat price, else
/// `floor(((value - flat_gas_price) << 16) / gas_price) + flat_gas_limit`.
/// The result is not clamped to any serialized width; the compute phase
/// fields are checked when they are stored. As in the reference, the flat
/// price is compared and subtracted as a signed 64-bit integer, the quotient
/// is narrowed to a signed 64-bit integer (the minimum when it does not fit)
/// and the flat gas limit is added modulo 2^64; below the threshold this
/// differs from exact arithmetic only for a flat price of 2^63 or more, where
/// a limit not above the flat limit leaves the unsigned flat price as the
/// threshold.
fn gas_bought_for(
    gas_info: &GasLimitsPrices,
    value: u128,
    gas_limit: u64,
    max_gas_threshold: u128,
) -> Result<u64> {
    gas_info.gas_bought_for(value, gas_limit, max_gas_threshold)
}

fn check_deploy_state_init(
    init: &StateInit,
    config: &BlockchainConfig,
    is_masterchain: bool,
    text: &str,
    msg_hash: &UInt256,
) -> bool {
    if !check_state_init(init, config.block_version() >= 15, text, msg_hash) {
        return false;
    }
    // A newly deployed masterchain account cannot publish libraries.
    !is_masterchain || init.libraries().iterate(|lib| Ok(!lib.is_public_library())).unwrap_or(false)
}

fn check_state_init(
    init: &StateInit,
    disable_set_lib: bool,
    text: &str,
    msg_hash: &UInt256,
) -> bool {
    if let Some(cell) = init.libraries().root() {
        if cell.level() > 0 {
            log::debug!(target: "executor", "non-zero level in stateinit libs");
            return false;
        }
    }
    match init.libraries().len() {
        Ok(len) => {
            if !disable_set_lib || len == 0 {
                true
            } else {
                log::debug!(
                    target: "executor",
                    "{} {:x} because libraries are disabled",
                        text, msg_hash
                );
                false
            }
        }
        Err(err) => {
            log::debug!(
                target: "executor",
                "{} {:x} because libraries are broken {}",
                    text, msg_hash, err
            );
            false
        }
    }
}

/// The coins of a balance in debug logs. Formatting is deferred to the
/// logger, so a filtered-out record costs nothing.
struct BalanceDisplay<'a>(Option<&'a CurrencyCollection>);

impl std::fmt::Display for BalanceDisplay<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = self.0.map_or(0, |cc| cc.coins.as_u128());
        if value == 0 {
            return f.write_str("0");
        }
        write!(
            f,
            "{}.{:03} {:03} {:03}      ({})",
            value / 1e9 as u128,
            (value % 1e9 as u128) / 1e6 as u128,
            (value % 1e6 as u128) / 1e3 as u128,
            value % 1e3 as u128,
            value,
        )
    }
}

fn balance_display(balance: Option<&CurrencyCollection>) -> BalanceDisplay<'_> {
    BalanceDisplay(balance)
}

fn finish_action_phase_with_fine(
    tr: &mut Transaction,
    mut phase: TrActionPhase,
    msg_remaining_balance: Option<&mut CurrencyCollection>,
    acc_balance: &mut CurrencyCollection,
    bounce: bool,
    version: i32,
) -> Result<ActionPhaseResult> {
    // Before action fines were enabled, failed actions retained their attempted
    // forwarding-fee statistics without charging those fees to the account.
    if version < 4 {
        return Ok(ActionPhaseResult::new(phase, vec![], bounce));
    }
    phase.action_fine = phase.action_fine.min(acc_balance.coins);
    if let Some(msg_remaining_balance) = msg_remaining_balance {
        if !msg_remaining_balance.coins.sub_checked(&phase.action_fine) {
            // A negative inbound remainder cannot fund a bounce.
            msg_remaining_balance.coins.clear();
        }
    }
    acc_balance.coins.sub_checked(&phase.action_fine);
    phase.del_action_fees();
    phase.add_action_fine();
    let fee = phase.total_action_fees();
    log::debug!(target: "executor", "Total action fine: {}", fee);
    tr.add_fee_coins(&fee)?;
    Ok(ActionPhaseResult::new(phase, vec![], bounce))
}

#[cfg(debug_assertions)]
fn check_vm_init_params(ctrls: &SaveList, stack: &Stack) {
    // account balance is duplicated in stack and in c7 - so check
    let balance_in_smc = ctrls
        .get(7)
        .unwrap()
        .tuple_item_ref(0)
        .unwrap()
        .tuple_item_ref(7)
        .unwrap()
        .tuple_item_ref(0)
        .unwrap()
        .as_integer()
        .unwrap();
    let stack_depth = stack.depth();
    debug_assert_ne!(stack_depth, 0, "stack is empty");
    let balance_in_stack = stack.get(stack_depth - 1).unwrap().as_integer().unwrap();
    debug_assert_eq!(balance_in_smc, balance_in_stack);
}

/// Whether a state brought by a message keeps the limits. As in the reference it is
/// counted from nothing: the account may still hold the count of the state it had
/// before in this block, and the proof of the block lacks what only this count
/// would look up there.
fn message_state_fits(
    cfg: &SizeLimitsConfig,
    acc: &Account,
    original: &Account,
    version: i32,
) -> Result<bool> {
    let mut counted = acc.clone();
    counted.forget_storage_stat();
    check_changed_state_limits(cfg, &mut counted, original, version)
}

fn check_changed_state_limits(
    cfg: &SizeLimitsConfig,
    acc: &mut Account,
    original: &Account,
    version: i32,
) -> Result<bool> {
    // Root roles matter: moving a library root into data still changes the state.
    if acc.code() == original.code()
        && acc.data() == original.data()
        && acc.libraries().root() == original.libraries().root()
    {
        return Ok(true);
    }
    if !check_account_size_limits(cfg, acc, version)? {
        return Ok(false);
    }
    if acc.get_addr().is_some_and(|addr| addr.is_masterchain())
        && acc.libraries().root() != original.libraries().root()
    {
        let mut count = 0u64;
        return acc.libraries().iterate(|library| {
            count += u64::from(library.is_public_library());
            Ok(count <= cfg.max_acc_public_libraries as u64)
        });
    }
    Ok(true)
}

pub(super) fn check_account_size_limits(
    cfg: &SizeLimitsConfig,
    acc: &mut Account,
    version: i32,
) -> Result<bool> {
    let max_acc_state_cells =
        if version >= 12 && acc.get_addr().is_some_and(|addr| addr.is_masterchain()) {
            cfg.max_mc_acc_state_cells as u64
        } else {
            cfg.max_acc_state_cells as u64
        };
    let acc_id = acc.get_id().cloned().unwrap_or_default();
    let _tc = time_checker!(|| format!("account {:x} precalc_storage_stat", acc_id), 100);
    // State-size limits exclude currency dictionaries even before version10.
    acc.configure_storage_stat_version(10);
    let Some(cells) = acc.storage_cells_within(MAX_MERKLE_DEPTH)? else {
        log::debug!(target: "executor", "account has too big merkle depth");
        return Ok(false);
    };
    if cells > max_acc_state_cells {
        log::debug!(target: "executor", "account has too many cells {cells} (max cells = {max_acc_state_cells})");
        return Ok(false);
    }
    Ok(true)
}
