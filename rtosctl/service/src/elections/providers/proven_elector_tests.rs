// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The fixture is one masterchain block of the local TOS network run by the
//! C++ reference node, with an election open: the exact lite answers for the
//! elector account and the masterchain state (get-method mode and mode 0), and
//! the results the C++ lite-client computed and the C++ node returned for
//! every elector read the elections runner makes at that block.

use super::*;
use common::auth_level::{AnchorTrust, AuthFailure};
use contracts::{ElectorWrapper, ElectorWrapperImpl};
use control_client::client_adnl::get_method_state_from_raw;
use rtos_api::ton::tvm::{Number, numberdecimal::NumberDecimal, stackentry::StackEntryNumber};
use rtos_block::{BlockIdExt, Serializable, ShardIdent};
use std::{str::FromStr, sync::Arc};

const ACCOUNT: &[u8] = include_bytes!("test_data/proven_elector/elector.account.bin");
const CONFIG: &[u8] = include_bytes!("test_data/proven_elector/elector.config.bin");
const CONFIG_MODE0: &[u8] = include_bytes!("test_data/proven_elector/elector-mode0.config.bin");
const EXPECTED: &str = include_str!("test_data/proven_elector/expected.json");
const ELECTOR: &str = "-1:3333333333333333333333333333333333333333333333333333333333333333";

fn expected() -> serde_json::Value {
    serde_json::from_str(EXPECTED).unwrap()
}

/// The block id in the lite-client form `(wc,shard,seqno):root:file`.
fn block_id(text: &str) -> BlockIdExt {
    let (coords, hashes) = text.trim_start_matches('(').split_once(')').unwrap();
    let parts: Vec<&str> = coords.split(',').collect();
    let (root, file) = hashes.trim_start_matches(':').split_once(':').unwrap();
    let shard = ShardIdent::with_tagged_prefix(
        parts[0].parse().unwrap(),
        u64::from_str_radix(parts[1], 16).unwrap(),
    )
    .unwrap();
    BlockIdExt::with_params(
        shard,
        parts[2].parse().unwrap(),
        UInt256::from_str(root).unwrap(),
        UInt256::from_str(file).unwrap(),
    )
}

fn reference() -> BlockIdExt {
    block_id(expected()["block"].as_str().unwrap())
}

fn proven_state(config: &[u8]) -> anyhow::Result<GetMethodState> {
    Ok(get_method_state_from_raw(
        &reference(),
        ELECTOR,
        ACCOUNT,
        config,
        AnchorTrust::CallerTrusted,
    )?
    .require_proof()?)
}

/// The proven elector and masterchain state of the fixture block.
pub(crate) fn fixture_state() -> GetMethodState {
    proven_state(CONFIG).unwrap()
}

fn number(text: &str) -> StackEntry {
    StackEntry::Tvm_StackEntryNumber(StackEntryNumber {
        number: Number::Tvm_NumberDecimal(NumberDecimal { number: text.to_string().into() }),
    })
}

/// A provider that serves the fixture state, as the proven provider does for
/// one node, so the elector wrapper parses locally computed results.
struct FixtureProvider(GetMethodState);

#[async_trait::async_trait]
impl ContractProvider for FixtureProvider {
    async fn get_method(
        &self,
        address: String,
        method: &str,
        stack: Vec<StackEntry>,
    ) -> anyhow::Result<TvmStackParser> {
        assert_eq!(address, ELECTOR);
        Ok(TvmStackParser::new(run_get_method_locally(&self.0, method, stack)?.entries))
    }
    async fn balance(&self, _: &MsgAddressInt) -> anyhow::Result<u64> {
        anyhow::bail!("not used")
    }
}

#[test]
fn proven_elector_reads_equal_the_reference_answers() {
    let state = proven_state(CONFIG).unwrap();
    let calls = expected()["calls"].as_array().unwrap().clone();
    assert!(calls.len() >= 4);
    let mut methods = HashSet::new();
    for call in calls {
        let method = call["method"].as_str().unwrap();
        let args: Vec<StackEntry> =
            call["args"].as_array().unwrap().iter().map(|a| number(a.as_str().unwrap())).collect();
        let run = run_get_method_locally(&state, method, args).unwrap();
        let ours = reference_stack_text(&run.items);
        assert_eq!(ours.trim(), call["cpp_local"].as_str().unwrap(), "{method}");
        assert_eq!(ours.trim(), call["cpp_node"].as_str().unwrap(), "{method}");
        methods.insert(method.to_string());
    }
    for method in [
        "active_election_id",
        "participant_list_extended",
        "past_elections",
        "compute_returned_stake",
    ] {
        assert!(methods.contains(method), "{method} is not covered");
    }
}

#[tokio::test]
async fn the_elector_wrapper_parses_the_proven_local_results() {
    let state = proven_state(CONFIG).unwrap();
    let elector = ElectorWrapperImpl::new(Arc::new(FixtureProvider(state)));
    let active = elector.get_active_election_id().await.unwrap();
    let info = elector.elections_info().await.unwrap();
    assert_ne!(active, 0, "the fixture has an open election");
    assert_eq!(info.election_id, active);
    assert!(!info.participants.is_empty(), "the fixture election has participants");
    assert!(info.participants.iter().all(|p| p.stake > 0 && p.pub_key.len() == 32));
    let past = elector.past_elections().await.unwrap();
    assert!(!past.is_empty());
    assert!(past.iter().all(|e| !e.frozen_map.is_empty()));
}

/// Red control: a configuration proof without the previous-block history
/// (mode 0) is a valid proof of the state, but the method's context cannot be
/// built from it. The run is refused, not completed without the history.
#[test]
fn a_state_without_previous_blocks_is_refused() {
    let state = proven_state(CONFIG_MODE0).unwrap();
    let error = run_get_method_locally(&state, "active_election_id", vec![]).unwrap_err();
    let text = format!("{error:#}");
    assert!(text.contains("cannot run over the state proven to"), "{text}");
    // The same answers with the history give a result.
    let full = proven_state(CONFIG).unwrap();
    assert!(run_get_method_locally(&full, "active_election_id", vec![]).is_ok());
}

/// Red control: an account answer whose state bytes differ from the proven
/// account cell is rejected before anything runs.
#[test]
fn a_tampered_account_answer_is_rejected() {
    use rtos_api::{IntoBoxed, WireProfile, ton};
    let state = proven_state(CONFIG).unwrap();
    let mut account = state.account.clone();
    let balance = account.balance().unwrap().coins.as_u128();
    account.set_balance(rtos_block::CurrencyCollection::with_coins(
        u64::try_from(balance).unwrap().checked_add(1).unwrap(),
    ));
    let object = WireProfile::T0.deserialize(ACCOUNT).unwrap();
    let Ok(answer) = object.downcast::<ton::lite_server::AccountState>() else {
        panic!("the fixture is not an account state answer");
    };
    let mut answer = answer.only();
    answer.state = rtos_block::write_boc(&account.serialize().unwrap()).unwrap();
    let tampered = WireProfile::T0.serialize(&answer.into_boxed()).unwrap();
    let error = get_method_state_from_raw(
        &reference(),
        ELECTOR,
        &tampered,
        CONFIG,
        AnchorTrust::CallerTrusted,
    )
    .unwrap_err();
    assert!(matches!(AuthFailure::of(&error), Some(AuthFailure::Rejected { .. })), "{error:#}");
}

/// Red control: answers checked against another block are rejected.
#[test]
fn answers_for_another_block_are_rejected() {
    let real = reference();
    let other = BlockIdExt::with_params(
        real.shard().clone(),
        real.seq_no(),
        UInt256::from([7u8; 32]),
        real.file_hash().clone(),
    );
    let error =
        get_method_state_from_raw(&other, ELECTOR, ACCOUNT, CONFIG, AnchorTrust::CallerTrusted)
            .unwrap_err();
    assert!(AuthFailure::of(&error).is_some(), "{error:#}");
    let wrong_account = "-1:5555555555555555555555555555555555555555555555555555555555555555";
    assert!(
        get_method_state_from_raw(
            &real,
            wrong_account,
            ACCOUNT,
            CONFIG,
            AnchorTrust::CallerTrusted
        )
        .is_err()
    );
}

/// Red control: a result that holds a pruned cell is refused. The mode-0
/// proof prunes the previous-block history, so its state root holds one.
#[test]
fn a_pruned_cell_in_a_result_is_refused() {
    let state = proven_state(CONFIG_MODE0).unwrap();
    let mut visited = HashSet::new();
    let error =
        ensure_fully_proven(&StackItem::Cell(state.mc_state.clone()), &mut visited).unwrap_err();
    assert!(format!("{error}").contains("pruned cell"), "{error}");
    let full_account = StackItem::Cell(state.account.serialize().unwrap());
    assert!(ensure_fully_proven(&full_account, &mut HashSet::new()).is_ok());
}

#[test]
fn reference_text_matches_the_lite_client_forms() {
    let int = |v: i64| StackItem::int(v);
    let list = StackItem::tuple(vec![int(1), StackItem::tuple(vec![int(2), StackItem::None])]);
    let pair = StackItem::tuple(vec![int(3), int(-4)]);
    let single = StackItem::tuple(vec![int(5)]);
    let text =
        reference_stack_text(&[list, pair, single, StackItem::None, StackItem::tuple(vec![])]);
    assert_eq!(text, " [ (1 2) [3 -4] [5] () [] ] ");
}

#[test]
fn a_provider_needs_a_node() {
    assert!(ProvenContractProvider::new(Vec::new()).is_err());
}

/// The one-block snapshot holds what the separate reads give at that block.
#[tokio::test]
async fn an_elector_snapshot_equals_the_separate_reads() {
    let provider = || FixedStateProvider::new(ELECTOR.to_string(), proven_state(CONFIG).unwrap());
    let elector = ElectorWrapperImpl::new(Arc::new(provider()));
    let info = elector.elections_info().await.unwrap();
    let mut accounts = info
        .participants
        .iter()
        .map(|p| <[u8; 32]>::try_from(p.pub_key.as_slice()).unwrap())
        .collect::<Vec<_>>();
    accounts.push([7; 32]);
    let snapshot = elector.snapshot(&accounts).await.unwrap();
    assert_eq!(snapshot.elections.election_id, info.election_id);
    assert_eq!(snapshot.elections.participants.len(), info.participants.len());
    let past = elector.past_elections().await.unwrap();
    assert_eq!(snapshot.past_elections.len(), past.len());
    for (ours, theirs) in snapshot.past_elections.iter().zip(&past) {
        assert_eq!(ours.election_id, theirs.election_id);
        assert_eq!(ours.frozen_map.len(), theirs.frozen_map.len());
        // The accounts that take part now are the ones frozen by account.
        assert!(info.participants.iter().any(|p| ours.frozen_map.contains_key(&p.pub_key[..])));
    }
    let ids = snapshot.returned.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    assert_eq!(ids, accounts);
    for (id, credit) in &snapshot.returned {
        assert_eq!(*credit, elector.compute_returned_stake(id).await.unwrap());
    }
    assert!(elector.snapshot(&[]).await.unwrap().returned.is_empty());

    // The held state answers only for its own contract.
    let other = "-1:5555555555555555555555555555555555555555555555555555555555555555";
    let provider = provider();
    assert!(provider.get_methods(other.to_string(), vec![]).await.is_err());
    assert!(provider.get_method(other.to_string(), "past_elections", vec![]).await.is_err());
    assert!(provider.balance(&MsgAddressInt::from_str(other).unwrap()).await.is_err());
    assert!(provider.balance(&MsgAddressInt::from_str(ELECTOR).unwrap()).await.unwrap() > 0);
}

/// A provider that cannot fix the block refuses the snapshot, and one failed
/// method fails all of it.
#[tokio::test]
async fn an_elector_snapshot_is_all_or_nothing() {
    let elector = ElectorWrapperImpl::new(Arc::new(FixtureProvider(proven_state(CONFIG).unwrap())));
    let error = elector.snapshot(&[[7; 32]]).await.err().unwrap();
    assert!(format!("{error:#}").contains("at one block"), "{error:#}");
    let provider = FixedStateProvider::new(ELECTOR.to_string(), proven_state(CONFIG).unwrap());
    let calls = vec![("past_elections", vec![]), ("no_such_method", vec![])];
    assert!(provider.get_methods(ELECTOR.to_string(), calls).await.is_err());
}
