// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Context-only transaction target for the shared conformance runner.
use anyhow::{anyhow, bail, ensure, Result};
use rtos_block::{
    base64_decode, read_single_root_boc, Cell, ConfigParams, Deserializable, HashUpdate, HashmapE,
    Serializable, ShardAccount, SliceData, TransactionTickTock, UInt256, LT_ALIGN,
};
use rtos_executor::{
    BlockchainConfig, ExecuteParams, ExecutorError, OrdinaryTransactionExecutor,
    TickTockTransactionExecutor, TransactionExecutor,
};
use rtos_vm::{
    smart_contract_info::PrevBlocksInfo,
    stack::{integer::IntegerData, StackItem},
};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

fn boc(v: &Value) -> Result<Cell> {
    read_single_root_boc(base64_decode(v.as_str().ok_or_else(|| anyhow!("expected BOC string"))?)?)
}
// The serialized value uses VmStackValue/VmTuple, not the JSON VM-stack format.
fn stack_value(cell: Cell, depth: usize, budget: &mut usize) -> Result<StackItem> {
    ensure!(depth <= 512, "previous-block value too deep");
    *budget = budget.checked_sub(1).ok_or_else(|| anyhow!("previous-block value too large"))?;
    let mut cs = SliceData::load_cell(cell)?;
    let value = match cs.get_next_byte()? {
        0 => StackItem::None,
        1 => StackItem::int(cs.get_next_i64()?),
        2 => match cs.get_next_byte()? {
            0 => {
                StackItem::integer(IntegerData::from_bytes(cs.get_next_u256()?, 256, false, true)?)
            }
            1 => {
                let mut bytes = vec![255];
                bytes.extend_from_slice(&cs.get_next_u256()?);
                StackItem::integer(IntegerData::from_bytes(bytes, 264, true, true)?)
            }
            255 => StackItem::nan(),
            _ => bail!("invalid integer tag"),
        },
        3 => StackItem::cell(cs.checked_drain_reference()?),
        4 => {
            let start = cs.get_next_int(10)? as usize;
            let end = cs.get_next_int(10)? as usize;
            let first = cs.get_next_int(3)? as usize;
            let last = cs.get_next_int(3)? as usize;
            let cell = cs.checked_drain_reference()?;
            ensure!(start <= end && first <= last && last <= 4, "invalid slice window");
            StackItem::slice(SliceData::load_cell_with_window(cell, start..end, first..last)?)
        }
        5 => {
            let slice = SliceData::load_cell(cs.checked_drain_reference()?)?;
            StackItem::builder(slice.as_builder()?)
        }
        7 => {
            let n = cs.get_next_u16()? as usize;
            ensure!(n <= *budget, "previous-block tuple too large");
            let mut items = Vec::with_capacity(n);
            if n == 1 {
                items.push(stack_value(cs.checked_drain_reference()?, depth + 1, budget)?);
            } else if n > 1 {
                let mut head = cs.checked_drain_reference()?;
                let tail = cs.checked_drain_reference()?;
                for _ in 1..n - 1 {
                    let mut link = SliceData::load_cell(head)?;
                    head = link.checked_drain_reference()?;
                    let item = link.checked_drain_reference()?;
                    ensure!(link.is_empty_cell(), "trailing tuple link data");
                    items.push(stack_value(item, depth + 1, budget)?);
                }
                items.push(stack_value(head, depth + 1, budget)?);
                items.reverse();
                items.push(stack_value(tail, depth + 1, budget)?);
            }
            StackItem::tuple(items)
        }
        tag => bail!("unsupported previous-block value tag {tag}"),
    };
    ensure!(cs.is_empty_cell(), "trailing previous-block value data");
    Ok(value)
}
pub(crate) enum Outcome {
    Accepted { transaction: Cell, shard_account: Cell, account_hash: UInt256 },
    Rejected(i32),
    Error(Failure),
}

/// Why there is no transaction and no exit code. The conformance protocol calls
/// both an error; a replay that takes refusals as evidence must not.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The external message is not taken into a block: it is outside the limits
    /// or the account cannot pay for its import.
    NotImported,
    Other(String),
}

pub(crate) fn execute_context(ctx: &Value) -> Result<Outcome> {
    execute_with_history(ctx, None)
}

// Block replay already has a checked native history tuple; it need not round-trip
// through the external BOC protocol to pass that value to the same executor.
pub(crate) fn execute_with_history(ctx: &Value, history: Option<StackItem>) -> Result<Outcome> {
    let config = ConfigParams::with_root(boc(&ctx["config"])?)?;
    let shard = boc(&ctx["shard_account"])?;
    let now = ctx["now"]
        .as_u64()
        .filter(|n| (1..=u32::MAX as u64).contains(n))
        .ok_or_else(|| anyhow!("now must be positive uint32"))? as u32;
    let lt =
        ctx["lt"].as_i64().filter(|n| *n > 0).ok_or_else(|| anyhow!("lt must be positive int64"))?
            as u64;
    let seed = ctx["rand_seed"].as_str().ok_or_else(|| anyhow!("missing rand_seed"))?;
    ensure!(
        seed.len() == 64 && seed.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "rand_seed must be 64 lowercase hex digits"
    );
    let seed = seed.parse::<UInt256>()?;
    let msg = ctx.get("message").map(boc).transpose()?;
    let tick = ctx.get("tick_tock");
    ensure!(msg.is_some() != tick.is_some(), "exactly one of message and tick_tock required");
    let tock = match tick {
        Some(v) if v == "tick" => false,
        Some(v) if v == "tock" => true,
        Some(_) => bail!("tick_tock must be tick or tock"),
        None => false,
    };
    let libs = ctx.get("libraries").map(boc).transpose()?;
    let prev_blocks = ctx
        .get("prev_blocks")
        .map(|v| -> Result<StackItem> {
            let mut budget = 1 << 20;
            let value = stack_value(boc(v)?, 0, &mut budget)?;
            ensure!(
                value.is_tuple() || matches!(value, StackItem::None),
                "prev_blocks must be tuple or null"
            );
            Ok(value)
        })
        .transpose()?
        .unwrap_or(StackItem::None);
    let prev_blocks = history.unwrap_or(prev_blocks);
    // Validate the complete protocol context before classifying a chain
    // configuration failure as a transaction setup error.
    let config = match BlockchainConfig::with_config(config) {
        Ok(config) => config,
        Err(err) => return Ok(Outcome::Error(Failure::Other(err.to_string()))),
    };
    let threshold = config.size_limits_config().acc_state_cells_for_storage_dict;
    let version = config.block_version();
    let exec: Box<dyn TransactionExecutor> = if msg.is_some() {
        Box::new(OrdinaryTransactionExecutor::new(config))
    } else {
        Box::new(TickTockTransactionExecutor::new(config, TransactionTickTock::new(tock)))
    };
    let params = ExecuteParams {
        block_unixtime: now,
        block_lt: lt - lt % LT_ALIGN,
        last_tr_lt: lt,
        seed_block: seed,
        prev_blocks_info: PrevBlocksInfo::Tuple(prev_blocks),
        state_libs: HashmapE::with_hashmap(256, libs),
        ..Default::default()
    };
    // Valid BOCs which the emulator cannot execute produce an error effect.
    let execute = || -> Result<Outcome> {
        let mut shard = ShardAccount::construct_from_cell(shard)?;
        let old_hash = shard.account_hash();
        let mut account = shard.read_account()?;
        // an empty account is a new one to the reference emulator
        let params = ExecuteParams { new_in_block: account.is_none(), ..params };
        let result = exec.execute_with_params(msg, &mut account, params);
        let mut tx = match result {
            Ok(tx) => tx,
            Err(err) => {
                let known = err.downcast_ref::<ExecutorError>();
                return Ok(match known.and_then(ExecutorError::external_rejection_code) {
                    Some(code) => Outcome::Rejected(code),
                    None if matches!(
                        known,
                        Some(ExecutorError::NoFundsToImportMsg | ExecutorError::InvalidExtMessage)
                    ) =>
                    {
                        Outcome::Error(Failure::NotImported)
                    }
                    None => Outcome::Error(Failure::Other(err.to_string())),
                });
            }
        };
        account.finalize_storage_stat(version, threshold)?;
        tx.set_prev_trans_hash(shard.last_trans_hash().clone());
        tx.set_prev_trans_lt(shard.last_trans_lt());
        shard.write_account(&account)?;
        tx.write_state_update(&HashUpdate::with_hashes(old_hash, shard.account_hash()))?;
        let tx_lt = tx.logical_time();
        let tx = tx.serialize()?;
        shard.set_last_trans_hash(tx.repr_hash().clone());
        shard.set_last_trans_lt(tx_lt);
        let account_hash = shard.account_hash().clone();
        Ok(Outcome::Accepted { transaction: tx, shard_account: shard.serialize()?, account_hash })
    };
    Ok(execute().unwrap_or_else(|err| Outcome::Error(Failure::Other(err.to_string()))))
}

fn run_txn(ctx: &Value) -> Result<Value> {
    Ok(match execute_context(ctx)? {
        Outcome::Accepted { transaction, shard_account, account_hash } => json!({
            "outcome":"accepted", "transaction_hash":format!("{:X}",transaction.repr_hash()),
            "account_hash":format!("{:X}",account_hash),
            "shard_account_hash":format!("{:X}",shard_account.repr_hash()),
        }),
        Outcome::Rejected(code) => json!({"outcome":"rejected", "vm_exit_code":code}),
        Outcome::Error(_) => json!({"outcome":"error"}),
    })
}

fn main() -> Result<()> {
    // Inputs are untrusted or generated and may drive the deepest dictionary
    // recursion, so every case runs on a thread with the contract execution stack.
    rtos_vm::run_with_execution_stack("txn-conformance", serve)?
}
fn serve() -> Result<()> {
    let harness = std::env::args().nth(1).unwrap_or_default();
    if harness == "--info" {
        println!("{}", json!({"harnesses":["txn"],"protocol_version":1}));
        return Ok(());
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut line = String::new();
        let size = input.by_ref().take((16 << 20) + 2).read_line(&mut line)?;
        if size == 0 {
            break;
        }
        let effect = (|| -> Result<Value> {
            ensure!(size <= 16 << 20, "context too large");
            let ctx = serde_json::from_str(&line)?;
            match harness.as_str() {
                "txn" => run_txn(&ctx),
                _ => bail!("unsupported harness {harness}"),
            }
        })()
        .unwrap_or_else(|e| json!({"harness_error":e.to_string()}));
        serde_json::to_writer(&mut output, &effect)?;
        writeln!(output)?;
        output.flush()?;
        ensure!(size <= 16 << 20, "context too large");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_version_native_block_transactions_match_reference() {
        for line in include_str!(
            "../src/tests/data/conformance/txn/fixtures/signed-config-version-tick-tock.jsonl"
        )
        .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&row["context"]).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }

    fn resolve(value: Value, blobs: &Value) -> Value {
        match value {
            Value::Object(map) if map.len() == 1 && map.contains_key("blob") => {
                blobs[map["blob"].as_str().unwrap()].clone()
            }
            Value::Object(map) => {
                Value::Object(map.into_iter().map(|(k, v)| (k, resolve(v, blobs))).collect())
            }
            Value::Array(items) => {
                Value::Array(items.into_iter().map(|v| resolve(v, blobs)).collect())
            }
            v => v,
        }
    }

    #[test]
    fn bounce_destination_policy_matches_reference() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/bounce-destination-policy.blobs.json"
        ))
        .unwrap();
        for line in include_str!(
            "../src/tests/data/conformance/txn/fixtures/bounce-destination-policy.jsonl"
        )
        .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&resolve(row["context"].clone(), &blobs)).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }

    #[test]
    fn local_network_block_transactions_match_blocks_and_reference() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/local-network-blocks.blobs.json"
        ))
        .unwrap();
        let mut kinds = std::collections::BTreeMap::new();
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/local-network-blocks.jsonl")
                .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            let context = resolve(row["context"].clone(), &blobs);
            let kind = match context.get("tick_tock") {
                Some(kind) => kind.as_str().unwrap().to_string(),
                None => "ordinary".to_string(),
            };
            *kinds.entry(kind).or_insert(0) += 1;
            assert_eq!(
                run_txn(&context).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
        // Real elections traffic and the system tick-tocks of key blocks.
        assert!(kinds["ordinary"] >= 200, "{kinds:?}");
        assert!(kinds["tick"] >= 10 && kinds["tock"] >= 10, "{kinds:?}");
    }

    #[test]
    fn contract_corpus_transactions_match_blocks_and_reference() {
        // Real transactions of the target contracts deployed and driven on a
        // same-Genesis mixed run (ci/interop/contract_corpus_fixture.py).
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/contract-corpus.blobs.json"
        ))
        .unwrap();
        let mut codes = std::collections::BTreeMap::new();
        let mut ordinary = 0;
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/contract-corpus.jsonl").lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            let context = resolve(row["context"].clone(), &blobs);
            if context.get("message").is_some() {
                ordinary += 1;
            }
            let shard =
                ShardAccount::construct_from_cell(boc(&context["shard_account"]).unwrap()).unwrap();
            if let Some(code) = shard.read_account().unwrap().get_code() {
                *codes.entry(format!("{:x}", code.repr_hash())).or_insert(0) += 1;
            }
            assert_eq!(
                run_txn(&context).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
        assert!(ordinary >= 250, "{ordinary}");
        // Every target code executes from a deployed state: simple wallet,
        // wallet v3, single-nominator pool, Agent Account and Task Escrow.
        for (code, minimum) in [
            ("babebe93ee699d0f43a5719e5cb5bb379151d7e8bccdca654838a83cabed01ca", 10),
            ("5829bd66ea5884eef70788d0609acad76af5c418aed2fc17709def2224cf9164", 50),
            ("b5d248787a09c019271f6c475f67a1a96def5eb0187cbf4461c3ab2bdd531755", 15),
            ("53600f89a4849412001f3c075b8f02fe2845ff6de60866fb65dc2b6b98fa1dd1", 10),
            ("0b39a86f1d2974981b4669981b17f9aff285e10d19c007292cac7dae920d2be5", 25),
        ] {
            assert!(codes.get(code).copied().unwrap_or(0) >= minimum, "{code}: {codes:?}");
        }
    }

    #[test]
    fn local_network_variants_match_reference_across_phases() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/local-network-variants.blobs.json"
        ))
        .unwrap();
        let mut outcomes = std::collections::BTreeMap::new();
        let mut notes = String::new();
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/local-network-variants.jsonl")
                .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            let effects = run_txn(&resolve(row["context"].clone(), &blobs)).unwrap();
            assert_eq!(effects, row["effects"], "{}", row["metadata"]["fixture_id"]);
            *outcomes.entry(effects["outcome"].as_str().unwrap().to_string()).or_insert(0) += 1;
            notes.push_str(row["metadata"]["note"].as_str().unwrap());
        }
        assert!(outcomes["accepted"] >= 40 && outcomes["rejected"] >= 6, "{outcomes:?}");
        // The phases the real window never reaches.
        for phase in [
            "bounce=nofunds",
            "bounce=ok",
            "compute=skipped:BadState",
            "compute=skipped:NoState",
            "compute=vm:fail:exit9",
            "action=fail:37:nofunds",
            "action=fail:34:invalid",
            "storage=fees:due:Frozen",
            "storage=fees:due:Deleted",
            "destroyed=true",
        ] {
            assert!(notes.contains(phase), "{phase}");
        }
    }

    #[test]
    fn seeded_storage_matches_reference_for_existing_and_new_accounts() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/seeded-storage-usage.blobs.json"
        ))
        .unwrap();
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/seeded-storage-usage.jsonl")
                .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            let context = resolve(row["context"].clone(), &blobs);
            if row["metadata"]["fixture_id"] == "existing-unchanged-usage" {
                let shard =
                    ShardAccount::construct_from_cell(boc(&context["shard_account"]).unwrap())
                        .unwrap();
                let mut account = shard.read_account().unwrap();
                assert!(account.calc_and_check_storage_stat_dict(u32::MAX).is_err());
                let mut preview = shard.read_account().unwrap();
                let used = preview.storage_info().unwrap().used().clone();
                let original_data = preview.state_init().unwrap().data.clone();
                let changed = rtos_block::BuilderData::with_raw(vec![0xa5, 0x5a], 16)
                    .unwrap()
                    .into_cell()
                    .unwrap();
                preview.state_init_mut().unwrap().data = Some(changed.clone());
                preview.precalc_storage_stat().unwrap();
                preview.state_init_mut().unwrap().data = original_data.clone();
                preview.precalc_storage_stat().unwrap();
                assert_eq!(preview.storage_info().unwrap().used(), &used);
                preview.state_init_mut().unwrap().data = Some(changed);
                preview.calc_storage_stat_dict(u32::MAX).unwrap();
                preview.state_init_mut().unwrap().data = original_data;
                preview.precalc_storage_stat().unwrap();
                assert!(preview.storage_info().unwrap().used().cells() > 0);
            }
            assert_eq!(
                run_txn(&context).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn external_rejection_precedes_gas_field_serialization() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/external-rejection-order.blobs.json"
        ))
        .unwrap();
        for line in include_str!(
            "../src/tests/data/conformance/txn/fixtures/external-rejection-order.jsonl"
        )
        .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&resolve(row["context"].clone(), &blobs)).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn external_precompiled_admission_uses_purchasable_gas() {
        for line in include_str!(
            "../src/tests/data/conformance/txn/fixtures/precompiled-external-admission.jsonl"
        )
        .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&row["context"]).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn config43_requires_complete_queue_fields() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/config43-queue-wire.blobs.json"
        ))
        .unwrap();
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/config43-queue-wire.jsonl")
                .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&resolve(row["context"].clone(), &blobs)).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn malformed_fields_refuse_before_configuration_setup() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/config43-queue-wire.blobs.json"
        ))
        .unwrap();
        let row: Value =
            include_str!("../src/tests/data/conformance/txn/fixtures/config43-queue-wire.jsonl")
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .find(|r| r["metadata"]["fixture_id"] == "trailing-bit")
                .unwrap();
        let context = resolve(row["context"].clone(), &blobs);
        assert_eq!(run_txn(&context).unwrap(), json!({"outcome":"error"}));
        for (field, value) in [
            ("message", json!("AA==")),
            ("shard_account", json!("AA==")),
            ("now", json!(0)),
            ("lt", json!(0)),
            ("rand_seed", json!("wrong")),
            ("libraries", json!("AA==")),
            ("prev_blocks", json!("AA==")),
            ("tick_tock", json!("invalid")),
        ] {
            let mut invalid = context.clone();
            invalid[field] = value;
            assert!(run_txn(&invalid).is_err(), "did not refuse invalid {field}");
        }
    }
    #[test]
    fn compute_finalization_matches_reference() {
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/compute-finalization.jsonl")
                .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&row["context"]).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn storage_option_finalization_matches_reference() {
        for line in include_str!(
            "../src/tests/data/conformance/txn/fixtures/storage-option-finalization.jsonl"
        )
        .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&row["context"]).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn tick_tock_ignores_precompiled_cost_overrides() {
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/tick-precompiled-scope.jsonl")
                .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&row["context"]).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn signed_flat_gas_fees_match_reference() {
        for line in
            include_str!("../src/tests/data/conformance/txn/fixtures/signed-flat-gas-fee.jsonl")
                .lines()
        {
            let row: Value = serde_json::from_str(line).unwrap();
            assert_eq!(
                run_txn(&row["context"]).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn storage_finalization_rules_match_reference() {
        for line in include_str!(
            "../src/tests/data/conformance/txn/fixtures/storage-finalization-rules.jsonl"
        )
        .lines()
        .chain(
            include_str!(
                "../src/tests/data/conformance/txn/fixtures/storage-hash-version-boundary.jsonl"
            )
            .lines(),
        ) {
            let row: Value = serde_json::from_str(line).unwrap();
            // Finalization is shared by several consumers and must be idempotent.
            let context = &row["context"];
            let config = BlockchainConfig::with_config(
                ConfigParams::with_root(boc(&context["config"]).unwrap()).unwrap(),
            )
            .unwrap();
            let mut account =
                ShardAccount::construct_from_cell(boc(&context["shard_account"]).unwrap())
                    .unwrap()
                    .read_account()
                    .unwrap();
            account.prepare_storage_stat_for_transaction().unwrap();
            let version = config.block_version();
            let threshold = config.size_limits_config().acc_state_cells_for_storage_dict;
            let first_dict = account.finalize_storage_stat(version, threshold).unwrap();
            let first = account.serialize().unwrap();
            assert_eq!(first_dict, account.finalize_storage_stat(version, threshold).unwrap());
            assert_eq!(
                first,
                account.serialize().unwrap(),
                "non-idempotent {}",
                row["metadata"]["fixture_id"]
            );
            assert_eq!(
                run_txn(&row["context"]).unwrap(),
                row["effects"],
                "{}",
                row["metadata"]["fixture_id"]
            );
        }
    }
    #[test]
    fn storage_recount_uses_input_usage_after_a_rolled_back_preview() {
        let blobs: Value = serde_json::from_str(include_str!(
            "../src/tests/data/conformance/txn/fixtures/seeded-storage-usage.blobs.json"
        ))
        .unwrap();
        let row: Value =
            include_str!("../src/tests/data/conformance/txn/fixtures/seeded-storage-usage.jsonl")
                .lines()
                .map(|l| serde_json::from_str::<Value>(l).unwrap())
                .find(|r| r["metadata"]["fixture_id"] == "existing-unchanged-usage")
                .unwrap();
        let context = resolve(row["context"].clone(), &blobs);
        let mut account =
            ShardAccount::construct_from_cell(boc(&context["shard_account"]).unwrap())
                .unwrap()
                .read_account()
                .unwrap();
        let id = account.get_id().unwrap().clone();
        account.set_addr(rtos_block::MsgAddressInt::with_params(0, id).unwrap());
        assert!(!account.get_addr().unwrap().is_masterchain());
        assert!(account.dict_hash().is_none());
        let used = account.storage_info().unwrap().used().clone();
        assert!(used.cells() <= 25);
        let before = account.serialize().unwrap();
        let data = account.state_init().unwrap().data.clone();
        account.prepare_storage_stat_for_transaction().unwrap();
        let mut chain = Cell::default();
        for _ in 0..30 {
            let mut builder = rtos_block::BuilderData::new();
            builder.checked_append_reference(chain).unwrap();
            chain = builder.into_cell().unwrap();
        }
        account.state_init_mut().unwrap().data = Some(chain);
        account.precalc_storage_stat().unwrap();
        assert!(account.storage_info().unwrap().used().cells() > 25);
        account.state_init_mut().unwrap().data = data;
        account.finalize_storage_stat(16, 26).unwrap();
        assert_eq!(account.storage_info().unwrap().used(), &used);
        assert_eq!(account.serialize().unwrap(), before);
    }
    #[test]
    fn storage_recount_uses_input_usage_after_a_smaller_preview() {
        let row: Value = include_str!(
            "../src/tests/data/conformance/txn/fixtures/storage-finalization-rules.jsonl"
        )
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|r| r["metadata"]["fixture_id"] == "transaction-rejections-00064")
        .unwrap();
        let mut account =
            ShardAccount::construct_from_cell(boc(&row["context"]["shard_account"]).unwrap())
                .unwrap()
                .read_account()
                .unwrap();
        assert!(!account.get_addr().unwrap().is_masterchain());
        assert!(account.dict_hash().is_none());
        assert!(account.storage_info().unwrap().used().cells() > 25);
        account.prepare_storage_stat_for_transaction().unwrap();
        let mut control = account.clone();
        control.finalize_storage_stat(16, 26).unwrap();
        let data = account.state_init().unwrap().data.clone();
        account.state_init_mut().unwrap().data =
            Some(rtos_block::BuilderData::with_raw(vec![0xa5], 8).unwrap().into_cell().unwrap());
        account.precalc_storage_stat().unwrap();
        assert!(account.storage_info().unwrap().used().cells() <= 25);
        account.state_init_mut().unwrap().data = data;
        account.finalize_storage_stat(16, 26).unwrap();
        assert_eq!(account.serialize().unwrap(), control.serialize().unwrap());
    }
}
