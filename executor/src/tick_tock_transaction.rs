/*
 * RTOS project modifications (2026-10-10): naming, historical address
 * normalization, failed-execution address commitment, and transaction-based message times.
 * Copyright (C) 2019-2023 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    blockchain_config::BlockchainConfig,
    error::ExecutorError,
    transaction_executor::{delete_on_request, deleted_for_debt, settle_end_status},
    ActionPhaseResult, ExecuteParams, TransactionExecutor,
};
use rtos_block::{
    error, fail, Account, Cell, Coins, CurrencyCollection, Message, Result, Serializable,
    SliceData, TrComputePhase, Transaction, TransactionDescr, TransactionDescrTickTock,
    TransactionTickTock,
};
use rtos_vm::{
    boolean, int,
    stack::{integer::IntegerData, Stack, StackItem},
    SmartContractInfo,
};

pub struct TickTockTransactionExecutor {
    config: BlockchainConfig,
    tt: TransactionTickTock,
}

impl TickTockTransactionExecutor {
    pub fn new(config: BlockchainConfig, tt: TransactionTickTock) -> Self {
        Self { config, tt }
    }
}

impl TransactionExecutor for TickTockTransactionExecutor {
    ///
    /// Create end execute tick or tock transaction for special account
    fn execute_with_params(
        &self,
        in_msg_cell: Option<Cell>,
        account: &mut Account,
        params: ExecuteParams,
    ) -> Result<Transaction> {
        if in_msg_cell.is_some() {
            fail!("Tick Tock transaction must not have input message")
        }
        crate::check_account_extra_currencies(account)?;
        account.prepare_storage_stat_for_transaction()?;
        let stored_address = account
            .get_addr()
            .cloned()
            .ok_or_else(|| error!("Tick Tock account has no address"))?;
        let (workchain, account_id) = stored_address.extract_std_address(true)?;
        let account_address = if self.config.block_version() >= 10 {
            rtos_block::MsgAddressInt::with_params(workchain, account_id.clone())?
        } else {
            stored_address
        };
        log::debug!(target: "executor", "tick tock transation account {:x}", account_id);
        let mut acc_balance = account.balance().cloned().unwrap_or_default();

        let is_masterchain = account_address.is_masterchain();
        let is_special =
            !params.new_in_block && self.config.is_special_account(is_masterchain, &account_id)?;
        let lt = std::cmp::max(account.last_tr_time().unwrap_or_default(), params.last_tr_lt);
        let mut tr = self.create_transaction(account_id.clone());
        tr.orig_status = account.status();
        tr.set_logical_time(lt);
        tr.set_now(params.block_unixtime);
        let storage = self
            .storage_phase(account, &mut acc_balance, &mut tr, is_masterchain, is_special)
            .map_err(|e| {
                error!(ExecutorError::TrExecutorError(format!(
                    "cannot create storage phase of a new transaction for \
                smart contract for reason {}",
                    e
                )))
            })?;
        account.set_last_paid(if is_special { 0 } else { params.block_unixtime });
        let storage_fees_collected = storage.storage_fees_collected.as_u128();
        let mut description = TransactionDescrTickTock {
            tt: self.tt.clone(),
            storage,
            ..TransactionDescrTickTock::default()
        };

        description.destroyed = deleted_for_debt(self.config.block_version(), &description.storage);

        let old_account = account.clone();
        let original_acc_balance = acc_balance.clone();

        let config_params = self.config().raw_config().clone();
        let mut smc_info = SmartContractInfo {
            myself: SliceData::load_builder(
                account_address.write_to_new_cell().unwrap_or_default(),
            )?,
            block_lt: params.block_lt,
            trans_lt: lt,
            unix_time: params.block_unixtime,
            balance: acc_balance.clone(),
            config_params,
            storage_fees_collected,
            due_payment: account.due_payment().map_or(0, Coins::as_u128),
            prev_blocks_info: params.prev_blocks_info.clone(),
            unpacked_config: params.unpacked_config.clone(),
            ..Default::default()
        };
        smc_info.calc_rand_seed(params.seed_block.clone(), &account_id.get_bytestring(0));
        let mut stack = Stack::new();
        stack
            .push(int!(acc_balance.coins.as_u128()))
            .push(StackItem::integer(IntegerData::from_unsigned_bytes_be(
                account_id.get_bytestring(0),
            )))
            .push(boolean!(self.tt.is_tock()))
            .push(int!(-2));
        log::debug!(target: "executor", "compute_phase {}", lt);
        let (compute_ph, actions, new_data) = match self.compute_phase(
            None,
            account,
            &mut acc_balance,
            &CurrencyCollection::default(),
            smc_info,
            stack,
            is_masterchain,
            is_special,
            false,
            &params,
        ) {
            Ok((compute_ph, actions, new_data)) => (compute_ph, actions, new_data),
            Err(e) => {
                log::debug!(target: "executor", "compute_phase error: {}", e);
                match e.downcast_ref::<ExecutorError>() {
                    Some(ExecutorError::NoAcceptError(_, _)) => return Err(e),
                    _ => fail!(ExecutorError::TrExecutorError(e.to_string())),
                }
            }
        };
        // Address normalization is committed independently of VM/action success.
        let committed_address = account.get_addr().cloned();
        let mut out_msgs = vec![];
        description.compute_ph = compute_ph;
        description.action = match description.compute_ph {
            TrComputePhase::Vm(ref phase) => {
                tr.add_fee_coins(&phase.gas_fees)?;
                if phase.success {
                    log::debug!(target: "executor", "compute_phase: TrComputePhase::Vm success");
                    log::debug!(target: "executor", "action_phase {}", lt);
                    match self.action_phase(
                        &mut tr,
                        account,
                        &original_acc_balance,
                        &mut acc_balance,
                        &mut CurrencyCollection::default(),
                        &phase.gas_fees,
                        actions.unwrap_or_default(),
                        new_data,
                        &account_address,
                        is_special,
                        true,
                    ) {
                        Ok(ActionPhaseResult { phase, messages, .. }) => {
                            out_msgs = messages;
                            Some(phase)
                        }
                        Err(e) => fail!(ExecutorError::TrExecutorError(format!(
                            "cannot create action phase of a new transaction \
                                     for smart contract for reason {}",
                            e
                        ))),
                    }
                } else {
                    log::debug!(target: "executor", "compute_phase: TrComputePhase::Vm failed");
                    None
                }
            }
            TrComputePhase::Skipped(ref skipped) => {
                log::debug!(target: "executor", 
                    "compute_phase: skipped: reason {:?}", skipped.reason);
                None
            }
        };

        description.aborted = match &description.action {
            Some(phase) => {
                log::debug!(target: "executor", 
                    "action_phase: present: success={}, err_code={}", phase.success, phase.result_code);
                if delete_on_request(account, &acc_balance, phase)? {
                    description.destroyed = true;
                }
                !phase.success
            }
            None => {
                log::debug!(target: "executor", "action_phase: none");
                true
            }
        };

        log::debug!(target: "executor", "Description.aborted {}", description.aborted);
        if description.aborted {
            *account = old_account;
            if let Some(address) = committed_address {
                account.set_addr(address);
            }
        }
        if account.is_uninit() && acc_balance.is_zero()? {
            account.delete();
        }
        tr.set_end_status(settle_end_status(self.config.block_version(), account, &account_id));
        account.set_balance(acc_balance);
        crate::transaction_executor::normalize_account_state_options(account);
        let lt = self.add_messages(&mut tr, out_msgs, lt)?;
        account.set_last_tr_time(lt);
        tr.write_description(&TransactionDescr::TickTock(description))?;
        Ok(tr)
    }
    fn ordinary_transaction(&self) -> bool {
        false
    }
    fn config(&self) -> &BlockchainConfig {
        &self.config
    }
    fn build_stack(&self, _in_msg: Option<&Message>, account: &Account) -> Result<Stack> {
        let account_balance =
            account.balance().ok_or_else(|| error!("Can't get account balance."))?.coins.as_u128();
        let (_, account_id) = account
            .get_addr()
            .ok_or_else(|| error!("Can't get account address."))?
            .extract_std_address(true)?;
        let mut stack = Stack::new();
        stack
            .push(int!(account_balance))
            .push(StackItem::integer(IntegerData::from_unsigned_bytes_be(
                account_id.get_bytestring(0),
            )))
            .push(boolean!(self.tt.is_tock()))
            .push(int!(-2));
        Ok(stack)
    }
}

#[cfg(test)]
#[path = "tests/test_tick_tock_transaction.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/test_ticktock_context.rs"]
mod test_ticktock_context;
