// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The checks run over a real block of a local network whose validators have
//! post-quantum keys, with an election open.

use super::*;
use crate::{
    elections::{
        providers::{ValidatorConfig, fixture_state},
        runner::runner_tests::{
            MockElectionsProviderImpl, PUB_KEY, ed25519_vset, pq_vset, vset_validator_config,
        },
    },
    runtime_config::RuntimeConfigStore,
};
use rtos_block::{
    Serializable,
    config_params::{ConfigParam34, ConfigParam36},
};

/// An account the network of the fixture does not know.
const ACCOUNT: [u8; 32] = [7; 32];
const OTHER_ACCOUNT: [u8; 32] = [8; 32];

/// A node with one election key, whose public key is `PUB_KEY`.
fn node() -> MockElectionsProviderImpl {
    let mut api = MockElectionsProviderImpl::new();
    api.expect_validator_config().returning(|| Ok(vset_validator_config()));
    api.expect_export_public_key().returning(|_| Ok(PUB_KEY.to_vec()));
    api
}

/// The fixture block with other validator sets. The elector is unchanged, so
/// it holds nothing for `ACCOUNT`.
fn state_with(current: ValidatorSet, next: Option<ValidatorSet>) -> GetMethodState {
    let mut state = fixture_state();
    let mut mc_state = ShardStateUnsplit::construct_from_cell(state.mc_state.clone()).unwrap();
    let mut custom = mc_state.read_custom().unwrap().unwrap();
    let current = ConfigParam34 { cur_validators: current };
    custom.config.set_config(ConfigParamEnum::ConfigParam34(current)).unwrap();
    if let Some(next_validators) = next {
        let next = ConfigParam36 { next_validators };
        custom.config.set_config(ConfigParamEnum::ConfigParam36(next)).unwrap();
    }
    mc_state.write_custom(Some(&custom)).unwrap();
    state.mc_state = mc_state.serialize().unwrap();
    state
}

async fn check(state: GetMethodState, account: [u8; 32]) -> anyhow::Result<BindingUse> {
    let now = u64::from(state.gen_utime);
    binding_use_at(&mut node(), &[account], state, now).await
}

/// The validators of the block, by the accounts their descriptors name.
#[tokio::test]
async fn a_validator_of_the_block_holds_stake_and_an_unknown_account_does_not() {
    let (current, next) = validator_sets(&fixture_state()).unwrap();
    assert!(!current.list().is_empty() && next.is_none());
    for member in current.list() {
        assert!(member.pq_key().is_some(), "the fixture network is post-quantum");
        let account = member.validator_id().unwrap().inner();
        assert_eq!(check(fixture_state(), account).await.unwrap(), BindingUse::Stake);
        // The validator set alone names the same accounts.
        let mut api = MockElectionsProviderImpl::new();
        let config = ValidatorConfig::new();
        let (entry, _) =
            find_validator_entries(&mut api, &config, &[account], Some(&current), None)
                .await
                .unwrap();
        assert!(entry.is_some());
    }
    assert_eq!(check(fixture_state(), ACCOUNT).await.unwrap(), BindingUse::Clear);
}

#[tokio::test]
async fn a_member_of_either_set_is_in_use_without_stake() {
    let ours = || pq_vset(ACCOUNT, 1);
    let other = || pq_vset(OTHER_ACCOUNT, 1);
    for (name, current, next, expected) in [
        ("current", ours(), None, BindingUse::Validator),
        ("next", other(), Some(ours()), BindingUse::Validator),
        ("neither", other(), Some(other()), BindingUse::Clear),
        ("election key in current", ed25519_vset(), None, BindingUse::Validator),
        ("election key in next", other(), Some(ed25519_vset()), BindingUse::Validator),
    ] {
        assert_eq!(check(state_with(current, next), ACCOUNT).await.unwrap(), expected, "{name}");
    }
}

#[tokio::test]
async fn only_a_recent_block_is_accepted() {
    let created = u64::from(fixture_state().gen_utime);
    for (now, accepted) in [
        (created, true),
        (created + MAX_CHECKPOINT_AGE, true),
        (created - MAX_CHECKPOINT_AGE, true),
        (created + MAX_CHECKPOINT_AGE + 1, false),
        (created - MAX_CHECKPOINT_AGE - 1, false),
    ] {
        let result = binding_use_at(&mut node(), &[ACCOUNT], fixture_state(), now).await;
        match result {
            Ok(answer) => assert!(accepted && answer == BindingUse::Clear, "{now}"),
            Err(e) => assert!(!accepted && format!("{e:#}").contains("not recent"), "{e:#}"),
        }
    }
}

/// Each part that cannot be read makes the check fail instead of answering.
#[tokio::test]
async fn an_unavailable_part_is_an_error() {
    let now = u64::from(fixture_state().gen_utime);
    let mut offline = MockElectionsProviderImpl::new();
    offline.expect_validator_config().returning(|| Err(anyhow::anyhow!("node offline")));
    assert!(binding_use_at(&mut offline, &[ACCOUNT], fixture_state(), now).await.is_err());

    let mut no_export = MockElectionsProviderImpl::new();
    no_export.expect_validator_config().returning(|| Ok(vset_validator_config()));
    no_export.expect_export_public_key().returning(|_| Err(anyhow::anyhow!("node offline")));
    let state = state_with(ed25519_vset(), None);
    assert!(binding_use_at(&mut no_export, &[ACCOUNT], state, now).await.is_err());

    assert!(binding_use_at(&mut node(), &[], fixture_state(), now).await.is_err());

    let mut no_elector = fixture_state();
    no_elector.account = Default::default();
    assert!(check(no_elector, ACCOUNT).await.is_err());

    let mut no_state = fixture_state();
    no_state.mc_state = Default::default();
    assert!(check(no_state, ACCOUNT).await.is_err());
}

/// The check over a node that cannot be reached, and over a config that does
/// not hold what the binding names, is an error.
#[tokio::test]
async fn the_chain_check_fails_without_a_node_or_a_definition() {
    let key = |type_id: i32, field: &str| {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD.encode([5u8; 32]);
        serde_json::json!({"type_id": type_id, field: bytes})
    };
    let config: AppConfig = serde_json::from_value(serde_json::json!({
        "nodes": {"n": {
            "server_address": "127.0.0.1:1",
            "server_key": key(1209251014, "pub_key"),
            "client_key": key(1209251014, "pvt_key"),
            "timeouts": 1,
        }},
        "wallets": {"w": {"key": key(1209251014, "pvt_key"), "version": "V3R2", "subwallet_id": 1, "workchain": -1}},
        "bindings": {"n": {"wallet": "w", "enable": false}},
        "http": {}, "ton_http_api": {"urls": ["http://127.0.0.1:1/"]},
    }))
    .unwrap();
    let store = Arc::new(RuntimeConfigStore::from_app_config(Arc::new(config.clone())));
    let check = ChainBindingCheck::new(store);
    assert_eq!(check.accounts(&config, "n").await.unwrap().len(), 1);
    let error = check.binding_use(&config, "n").await.unwrap_err();
    assert!(format!("{error:#}").contains("Control Server"), "{error:#}");
    let edits: [(&str, fn(&mut AppConfig)); 4] = [
        ("binding not found", |cfg| cfg.bindings.clear()),
        ("wallet 'w' not found", |cfg| cfg.wallets.clear()),
        ("node 'n' not found", |cfg| cfg.nodes.clear()),
        ("pool 'p' not found", |cfg| {
            cfg.bindings.get_mut("n").unwrap().pool = Some("p".to_string());
        }),
    ];
    for (message, edit) in edits {
        let mut broken = config.clone();
        edit(&mut broken);
        let error = check.binding_use(&broken, "n").await.unwrap_err();
        assert!(format!("{error:#}").contains(message), "{error:#}");
    }
}
