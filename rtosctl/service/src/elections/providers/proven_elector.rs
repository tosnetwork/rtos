// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Elector reads for the elections runner, executed locally over proven state.
//!
//! The runner decides when to stake and when to recover a stake from the
//! elector's get-methods (`active_election_id`, `participant_list_extended`,
//! `past_elections`, `compute_returned_stake`). Each read fetches, from the
//! operator's configured nodes over the control port, the elector account and
//! the masterchain state with proofs bound to one masterchain block, and runs
//! the method in this process over exactly that state.
//!
//! There is no unproven path: when no node gives an answer whose proofs check,
//! or the proven state lacks something the method reads (history or a library
//! the node pruned from its proof), the read fails. It never asks a JSON-RPC
//! endpoint to execute the method instead.

use adnl::client::AdnlClientConfig;
use anyhow::Context;
use common::tvm_stack_parser::TvmStackParser;
use contracts::ContractProvider;
use control_client::{
    client_adnl::{ControlClientAdnl, GetMethodState},
    client_api::{Account as ControlAccount, ClientAPI},
};
use rtos_api::ton::tvm::StackEntry;
use rtos_block::{Cell, CellType, MsgAddressInt, UInt256};
use rtos_vm::stack::StackItem;
use std::collections::HashSet;
use tokio::sync::Mutex;

/// The result of a get-method this process ran over proven state.
#[derive(Debug)]
pub struct LocalGetMethod {
    pub exit_code: i32,
    pub gas_used: i64,
    /// The result stack, bottom first, as the VM left it.
    pub items: Vec<StackItem>,
    /// The same stack in the entry form the contract wrappers parse.
    pub entries: Vec<StackEntry>,
}

/// Runs the get-method `method` with the arguments `stack` over `state`, the
/// account and masterchain state proven to one block.
///
/// The method's context (configuration, previous-block history, libraries)
/// is read from the proven masterchain state. A part the proof pruned cannot
/// be read, and the run fails rather than proceeding without it. A non-zero
/// exit code is an error, and so is a result that holds a pruned cell, whose
/// content the proof does not give.
pub fn run_get_method_locally(
    state: &GetMethodState,
    method: &str,
    stack: Vec<StackEntry>,
) -> anyhow::Result<LocalGetMethod> {
    anyhow::ensure!(!method.is_empty(), "the get-method name is empty");
    let method_id = i64::from(rtos_block::ton_method_id(method));
    let run = rtos_vm::run_smc_method_with_block_id(
        &state.account,
        state.mc_state.clone(),
        &state.reference,
        method_id,
        stack,
        state.gen_utime,
        state.gen_lt,
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "get-method {method} cannot run over the state proven to {}: {e}; a proof that \
             leaves out what the method's context reads is refused",
            state.reference
        )
    })?;
    if run.exit_code != 0 {
        anyhow::bail!(
            "get-method {method} over the state proven to {} exited with code {}; the result \
             is refused (a pruned history or library the method reads also ends this way)",
            state.reference,
            run.exit_code
        );
    }
    let mut visited = HashSet::new();
    for item in &run.stack {
        ensure_fully_proven(item, &mut visited).with_context(|| {
            format!("get-method {method} over the state proven to {}", state.reference)
        })?;
    }
    let entries = rtos_vm::smart_contract_info::convert_stack(&run.stack)
        .map_err(|e| anyhow::anyhow!("get-method {method}: cannot convert the result: {e}"))?;
    Ok(LocalGetMethod {
        exit_code: run.exit_code,
        gas_used: run.gas_used,
        items: run.stack,
        entries,
    })
}

/// Fails when `item` holds a pruned cell anywhere below it.
fn ensure_fully_proven(item: &StackItem, visited: &mut HashSet<UInt256>) -> anyhow::Result<()> {
    match item {
        StackItem::Cell(cell) => ensure_cell_proven(cell, visited),
        StackItem::Slice(slice) => {
            let cell = slice
                .cell()
                .map_err(|e| anyhow::anyhow!("cannot read a slice of the result: {e}"))?;
            ensure_cell_proven(&cell, visited)
        }
        StackItem::Tuple(items) => {
            items.iter().try_for_each(|item| ensure_fully_proven(item, visited))
        }
        StackItem::Builder(builder) => {
            builder.references().iter().try_for_each(|cell| ensure_cell_proven(cell, visited))
        }
        StackItem::None
        | StackItem::Integer(_)
        | StackItem::AbsentCell
        | StackItem::Continuation(_) => Ok(()),
    }
}

fn ensure_cell_proven(root: &Cell, visited: &mut HashSet<UInt256>) -> anyhow::Result<()> {
    let mut pending = vec![root.clone()];
    while let Some(cell) = pending.pop() {
        if !visited.insert(cell.repr_hash().clone()) {
            continue;
        }
        anyhow::ensure!(
            cell.cell_type() != CellType::PrunedBranch,
            "the result holds a pruned cell {:X}, whose content the proof does not give",
            cell.repr_hash()
        );
        for index in 0..cell.references_count() {
            let child = cell
                .reference(index)
                .map_err(|e| anyhow::anyhow!("cannot read a cell of the result: {e}"))?;
            pending.push(child);
        }
    }
    Ok(())
}

/// The result stack written as the reference lite client prints it
/// (`result: [ ... ]`): lists in parentheses, tuples in brackets, integers in
/// decimal and cells by their hash. Only for comparing answers; a slice,
/// builder or continuation is written by kind alone.
pub fn reference_stack_text(items: &[StackItem]) -> String {
    let mut out = String::from(" [ ");
    for item in items {
        print_list(item, &mut out);
        out.push(' ');
    }
    out.push_str("] ");
    out
}

fn is_list(mut item: &StackItem) -> bool {
    loop {
        match item {
            StackItem::None => return true,
            StackItem::Tuple(pair) if pair.len() == 2 => item = &pair[1],
            _ => return false,
        }
    }
}

fn print_list(item: &StackItem, out: &mut String) {
    match item {
        StackItem::None => out.push_str("()"),
        StackItem::Tuple(items) if is_list(item) => {
            out.push('(');
            print_list(&items[0], out);
            let mut tail = &items[1];
            while let StackItem::Tuple(pair) = tail {
                out.push(' ');
                print_list(&pair[0], out);
                tail = &pair[1];
            }
            out.push(')');
        }
        StackItem::Tuple(items) => {
            out.push('[');
            for (index, entry) in items.iter().enumerate() {
                if index > 0 {
                    out.push(' ');
                }
                print_list(entry, out);
            }
            out.push(']');
        }
        StackItem::Integer(value) => out.push_str(&value.to_str()),
        StackItem::Cell(cell) => out.push_str(&format!("C{{{:X}}}", cell.repr_hash())),
        StackItem::Slice(_) => out.push_str("CS{...}"),
        StackItem::Builder(_) => out.push_str("BC{...}"),
        StackItem::AbsentCell => out.push_str("C{null}"),
        StackItem::Continuation(_) => out.push_str("Cont{...}"),
    }
}

/// A contract provider for the elections runner that reads only proven
/// state from the operator's configured nodes, trying them in order, and
/// executes get-methods locally.
pub struct ProvenContractProvider {
    nodes: Mutex<Vec<(String, ControlClientAdnl)>>,
}

impl ProvenContractProvider {
    /// A provider over the nodes `configs`, tried in the given order.
    pub fn new(configs: Vec<(String, AdnlClientConfig)>) -> anyhow::Result<Self> {
        anyhow::ensure!(!configs.is_empty(), "no node is configured to read the elector from");
        let nodes = configs
            .into_iter()
            .map(|(name, config)| (name, ControlClientAdnl::new(config, 4)))
            .collect();
        Ok(Self { nodes: Mutex::new(nodes) })
    }
}

async fn proven_get_method(
    client: &mut ControlClientAdnl,
    address: &str,
    method: &str,
    stack: Vec<StackEntry>,
) -> anyhow::Result<TvmStackParser> {
    let state = client.get_method_state(address).await?.require_proof()?;
    let run = run_get_method_locally(&state, method, stack)?;
    Ok(TvmStackParser::new(run.entries))
}

fn run_get_methods_locally(
    state: &GetMethodState,
    calls: &[(&'static str, Vec<StackEntry>)],
) -> anyhow::Result<Vec<TvmStackParser>> {
    calls
        .iter()
        .map(|(method, stack)| {
            let run = run_get_method_locally(state, method, stack.clone())?;
            Ok(TvmStackParser::new(run.entries))
        })
        .collect()
}

/// A contract provider over the one proven state it holds: every get-method
/// describes the block of that state.
pub struct FixedStateProvider {
    address: String,
    state: GetMethodState,
}

impl FixedStateProvider {
    /// A provider for the contract at `address`, whose proven state is `state`.
    pub fn new(address: String, state: GetMethodState) -> Self {
        Self { address, state }
    }

    fn check_address(&self, address: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            address == self.address,
            "the held state is of {}, not of {address}",
            self.address
        );
        Ok(())
    }
}

#[async_trait::async_trait]
impl ContractProvider for FixedStateProvider {
    async fn get_method(
        &self,
        address: String,
        method: &str,
        stack: Vec<StackEntry>,
    ) -> anyhow::Result<TvmStackParser> {
        self.check_address(&address)?;
        Ok(TvmStackParser::new(run_get_method_locally(&self.state, method, stack)?.entries))
    }

    async fn get_methods(
        &self,
        address: String,
        calls: Vec<(&'static str, Vec<StackEntry>)>,
    ) -> anyhow::Result<Vec<TvmStackParser>> {
        self.check_address(&address)?;
        run_get_methods_locally(&self.state, &calls)
    }

    async fn balance(&self, address: &MsgAddressInt) -> anyhow::Result<u64> {
        self.check_address(&address.to_string())?;
        let balance = self.state.account.balance().map_or(0, |balance| balance.coins.as_u128());
        u64::try_from(balance)
            .map_err(|_| anyhow::anyhow!("the balance of {address} does not fit into u64"))
    }
}

async fn proven_balance(client: &mut ControlClientAdnl, address: &str) -> anyhow::Result<u64> {
    let account = client.get_account_state(address).await?.require_proof()?;
    match account {
        ControlAccount::ShardAccountState(state) => u64::try_from(state.balance)
            .map_err(|_| anyhow::anyhow!("the balance of {address} does not fit into u64")),
        ControlAccount::Nonexist => Ok(0),
    }
}

#[async_trait::async_trait]
impl ContractProvider for ProvenContractProvider {
    async fn get_method(
        &self,
        address: String,
        method: &str,
        stack: Vec<StackEntry>,
    ) -> anyhow::Result<TvmStackParser> {
        let mut nodes = self.nodes.lock().await;
        let mut failures = Vec::new();
        for (name, client) in nodes.iter_mut() {
            match proven_get_method(client, &address, method, stack.clone()).await {
                Ok(result) => return Ok(result),
                Err(e) => {
                    tracing::warn!("node [{name}] proven get-method {method} failed: {e:#}");
                    failures.push(format!("[{name}] {e:#}"));
                }
            }
        }
        anyhow::bail!(
            "get-method {method} of {address}: no node gave a proven answer: {}",
            failures.join("; ")
        )
    }

    /// All results come from one state of one node; a node that fails any
    /// method is skipped as a whole.
    async fn get_methods(
        &self,
        address: String,
        calls: Vec<(&'static str, Vec<StackEntry>)>,
    ) -> anyhow::Result<Vec<TvmStackParser>> {
        let mut nodes = self.nodes.lock().await;
        let mut failures = Vec::new();
        for (name, client) in nodes.iter_mut() {
            let result = async {
                let state = client.get_method_state(&address).await?.require_proof()?;
                run_get_methods_locally(&state, &calls)
            }
            .await;
            match result {
                Ok(results) => return Ok(results),
                Err(e) => {
                    tracing::warn!("node [{name}] proven snapshot of {address} failed: {e:#}");
                    failures.push(format!("[{name}] {e:#}"));
                }
            }
        }
        anyhow::bail!(
            "snapshot of {address}: no node gave a proven answer: {}",
            failures.join("; ")
        )
    }

    async fn balance(&self, address: &MsgAddressInt) -> anyhow::Result<u64> {
        let address = address.to_string();
        let mut nodes = self.nodes.lock().await;
        let mut failures = Vec::new();
        for (name, client) in nodes.iter_mut() {
            match proven_balance(client, &address).await {
                Ok(balance) => return Ok(balance),
                Err(e) => failures.push(format!("[{name}] {e:#}")),
            }
        }
        anyhow::bail!("balance of {address}: no node gave a proven answer: {}", failures.join("; "))
    }
}

#[cfg(test)]
#[path = "proven_elector_tests.rs"]
pub(super) mod tests;
