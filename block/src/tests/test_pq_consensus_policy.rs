// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only

use super::*;
use crate::{
    config_param_schema::config_param_is_valid, derive_consensus_key_id, AccountId, ConfigParam0,
    ConfigParam1, GlobalVersion, PqConsensusKey, SigPubKey, StateInit, UInt256, ValidatorDescr,
    MLDSA44_PUBLIC_KEY_BYTES, MLDSA65_PUBLIC_KEY_BYTES, MLDSA87_PUBLIC_KEY_BYTES,
};
use std::sync::atomic::{AtomicUsize, Ordering};

fn config(version: u32, suites: Option<u8>, retirement: Option<(u64, u8, bool)>) -> ConfigParams {
    let mut config = ConfigParams::default();
    config
        .set_config(ConfigParamEnum::ConfigParam0(ConfigParam0 { config_addr: AccountId::ZERO_ID }))
        .unwrap();
    config
        .set_config(ConfigParamEnum::ConfigParam1(ConfigParam1 {
            elector_addr: AccountId::from([21; 32]),
        }))
        .unwrap();
    config
        .set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 {
            global_version: GlobalVersion { version, capabilities: 0 },
        }))
        .unwrap();
    if let Some(suites) = suites {
        config.set_config(ConfigParamEnum::ConfigParam49(PqConsensusPolicy { suites })).unwrap();
    }
    if let Some((sequence, suites, acknowledged)) = retirement {
        config
            .set_config(ConfigParamEnum::ConfigParam50(PqConsensusRetirement {
                sequence,
                suites,
                acknowledged,
            }))
            .unwrap();
    }
    config
}

fn with_validators(mut config: ConfigParams, index: u32, algorithms: &[u16]) -> ConfigParams {
    let validators = algorithms
        .iter()
        .enumerate()
        .map(|(index, &algorithm_id)| {
            let Some(key_bytes) = (match algorithm_id {
                MLDSA44_ALGORITHM_ID => Some(MLDSA44_PUBLIC_KEY_BYTES),
                MLDSA65_ALGORITHM_ID => Some(MLDSA65_PUBLIC_KEY_BYTES),
                MLDSA87_ALGORITHM_ID => Some(MLDSA87_PUBLIC_KEY_BYTES),
                _ => None,
            }) else {
                return ValidatorDescr::with_params(
                    SigPubKey::from_bytes(&[17; 32]).unwrap(),
                    1,
                    None,
                );
            };
            let public_key = vec![8 + index as u8; key_bytes];
            let key_id = derive_consensus_key_id(algorithm_id, &public_key);
            ValidatorDescr::with_pq_params(
                UInt256::from([21 + index as u8; 32]),
                PqConsensusKey { algorithm_id, key_id, public_key },
                1,
                UInt256::from([31 + index as u8; 32]),
            )
        })
        .collect();
    let set = ValidatorSet::new(1, 2, 1, validators).unwrap().serialize().unwrap();
    config.set_config(ConfigParamEnum::ConfigParamAny(index, set)).unwrap();
    config
}

fn elector_accounts(candidate: Option<(u16, bool)>) -> ShardAccounts {
    let mut data = BuilderData::new();
    data.append_bit_bool(candidate.is_some()).unwrap();
    if let Some((algorithm, valid_shape)) = candidate {
        let mut member = BuilderData::new();
        member.append_bits(0, 4).unwrap().append_raw(&[0; 72], 576).unwrap();
        member.append_u16(algorithm).unwrap();
        if valid_shape {
            member.checked_append_reference(Cell::default()).unwrap();
        }
        let mut candidates = HashmapE::with_bit_len(256);
        candidates.set_builder(AccountId::ZERO_ID, &member).unwrap();
        let mut election = BuilderData::new();
        election.append_u64(0).unwrap().append_u8(0).unwrap().append_bit_one().unwrap();
        election.checked_append_reference(candidates.data().unwrap().clone()).unwrap();
        election.append_bits(0, 2).unwrap();
        data.checked_append_reference(election.into_cell().unwrap()).unwrap();
    }
    let mut state = StateInit::default();
    state.set_data(data.into_cell().unwrap());
    let account = Account::active_standard([21; 32], 0, 1, 0, state);
    let mut accounts = ShardAccounts::default();
    accounts.insert(0, &account, UInt256::default(), 0).unwrap();
    accounts
}

#[test]
fn v17_policy_requires_version_committed_in_a_preceding_state() {
    let v16 = config(16, None, None);
    let v17 = config(17, None, None);
    let mixed = config(17, Some(7), None);
    assert_eq!(v16.consensus_signature_policy_mask().unwrap(), 1);
    assert!(v16.validate_consensus_signature_transition(&v17, None).is_ok());
    assert!(v17.validate_consensus_signature_transition(&mixed, None).is_ok());
    assert!(v16.validate_consensus_signature_transition(&mixed, None).is_err());
    assert!(mixed.validate_consensus_signature_transition(&v17, None).is_err());
    assert!(config(16, Some(7), None).consensus_signature_policy_mask().is_err());
    for mask in 0..=u8::MAX {
        assert_eq!(
            config(17, Some(mask), None).consensus_signature_policy_mask().ok(),
            if (1..=7).contains(&mask) { Some(mask) } else { None },
        );
    }
}

#[test]
fn cp49_and_cp50_serialization_requires_exact_schema() {
    let mut config = config(17, Some(7), Some((1, 4, true)));
    for (index, tag, width) in [(49, POLICY_TAG, 16), (50, RETIREMENT_TAG, 81)] {
        let cell = config.config_param_reference(index).unwrap().unwrap();
        assert!(config_param_is_valid(index, cell.clone()));
        assert_eq!(cell.bit_length(), width);
        assert_eq!(SliceData::load_cell_ref(&cell).unwrap().get_next_byte().unwrap(), tag);

        let mut trailing_bit = SliceData::load_cell_ref(&cell).unwrap().into_builder().unwrap();
        trailing_bit.append_bit_zero().unwrap();
        let trailing_bit = trailing_bit.into_cell().unwrap();
        assert!(!config_param_is_valid(index, trailing_bit.clone()));
        config.set_config(ConfigParamEnum::ConfigParamAny(index, trailing_bit)).unwrap();
        assert!(config.config(index).is_err());

        let mut trailing_ref = SliceData::load_cell_ref(&cell).unwrap().into_builder().unwrap();
        trailing_ref.checked_append_reference(Cell::default()).unwrap();
        let trailing_ref = trailing_ref.into_cell().unwrap();
        assert!(!config_param_is_valid(index, trailing_ref.clone()));
        config.set_config(ConfigParamEnum::ConfigParamAny(index, trailing_ref)).unwrap();
        assert!(config.config(index).is_err());
    }
}

#[test]
fn admitted_suite_applies_to_every_active_set_and_is_rechecked_after_cache_hits() {
    let implicit = config(17, None, None);
    let full = config(17, Some(7), None);
    let mixed = with_validators(full.clone(), 34, &[1, 5, 6]);
    assert!(implicit.validate_consensus_signature_transition(&mixed, None).is_ok());
    for index in [34, 35, 36, 37] {
        assert!(with_validators(implicit.clone(), index, &[1])
            .validate_consensus_signature_config()
            .is_ok());
        assert!(with_validators(implicit.clone(), index, &[5])
            .validate_consensus_signature_config()
            .is_err());
        assert!(with_validators(implicit.clone(), index, &[6])
            .validate_consensus_signature_config()
            .is_err());
        let mut cached = with_validators(full.clone(), index, &[1, 5, 6]);
        assert!(cached.validate_consensus_signature_config().is_ok());
        cached.set_config(ConfigParamEnum::ConfigParam49(PqConsensusPolicy { suites: 3 })).unwrap();
        assert!(cached.validate_consensus_signature_config().is_err());
    }
    for index in [32, 33] {
        assert!(with_validators(implicit.clone(), index, &[5])
            .validate_consensus_signature_config()
            .is_ok());
    }
    assert!(with_validators(implicit, 34, &[0]).validate_consensus_signature_config().is_ok());
    assert!(with_validators(full, 34, &[0]).validate_consensus_signature_config().is_err());
}

#[test]
fn retirement_uses_new_elector_state_and_preceding_acknowledgement() {
    for (retiring, mask, allowed) in [(1, 1, 6), (5, 4, 6), (6, 2, 5)] {
        let mixed = config(17, Some(7), None);
        let freeze = config(17, Some(7), Some((1, mask, false)));
        let acknowledge = config(17, Some(7), Some((1, mask, true)));
        let retired = config(17, Some(7 ^ mask), Some((1, mask, true)));
        let pending_allowed = elector_accounts(Some((allowed, true)));
        let pending_retiring = elector_accounts(Some((retiring, true)));
        let no_election = elector_accounts(None);
        let absent = ShardAccounts::default();
        let malformed = elector_accounts(Some((allowed, false)));
        let unknown = elector_accounts(Some((8, true)));

        assert!(mixed.validate_consensus_signature_transition(&freeze, None).is_ok());
        assert!(mixed
            .validate_consensus_signature_transition(&acknowledge, Some(&pending_allowed))
            .is_err());
        assert!(freeze
            .validate_consensus_signature_transition(&retired, Some(&pending_allowed))
            .is_err());
        for (before, after) in [(&freeze, &acknowledge), (&acknowledge, &retired)] {
            assert!(before
                .validate_consensus_signature_transition(after, Some(&pending_allowed))
                .is_ok());
            assert!(before
                .validate_consensus_signature_transition(after, Some(&no_election))
                .is_ok());
            assert!(before.validate_consensus_signature_transition(after, None).is_err());
            for accounts in [&absent, &pending_retiring, &malformed, &unknown] {
                assert!(before
                    .validate_consensus_signature_transition(after, Some(accounts))
                    .is_err());
            }
        }
    }
}

#[test]
fn retirement_requires_ordered_sequences_admitted_suites_and_stable_addresses() {
    let mixed = config(17, Some(7), None);
    let freeze = config(17, Some(7), Some((1, 4, false)));
    let acknowledge = config(17, Some(7), Some((1, 4, true)));
    assert!(config(17, None, Some((1, 4, false))).validate_consensus_signature_config().is_err());
    for retirement in [(0, 4, false), (1, 8, false), (1, 0, true)] {
        assert!(config(17, Some(7), Some(retirement))
            .validate_consensus_signature_config()
            .is_err());
    }
    assert!(freeze.validate_consensus_signature_transition(&mixed, None).is_err());
    assert!(acknowledge.validate_consensus_signature_transition(&freeze, None).is_err());
    assert!(freeze
        .validate_consensus_signature_transition(&config(17, Some(7), Some((1, 2, false))), None)
        .is_err());
    assert!(mixed
        .validate_consensus_signature_transition(&config(17, Some(7), Some((1, 7, false))), None)
        .is_err());
    assert!(config(17, Some(3), None)
        .validate_consensus_signature_transition(&freeze, None)
        .is_err());
    assert!(freeze
        .validate_consensus_signature_transition(&config(17, Some(7), Some((2, 0, false))), None)
        .is_ok());
    for address in [
        ConfigParamEnum::ConfigParam0(ConfigParam0 { config_addr: AccountId::from([22; 32]) }),
        ConfigParamEnum::ConfigParam1(ConfigParam1 { elector_addr: AccountId::from([22; 32]) }),
    ] {
        let mut changed = freeze.clone();
        changed.set_config(address).unwrap();
        assert!(mixed.validate_consensus_signature_transition(&changed, None).is_err());
    }
}

#[test]
fn bounded_policy_read_charges_each_conditional_lookup() {
    struct Budget(AtomicUsize);
    impl ConfigReadBudget for Budget {
        fn step(&self) -> Result<()> {
            self.0
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                .map(|_| ())
                .map_err(|_| error!("budget exhausted"))
        }
        fn workspace(&self, _: usize) -> Result<()> {
            Ok(())
        }
    }
    let budget = |steps| Budget(AtomicUsize::new(steps));
    let implicit = config(16, None, None);
    let explicit = config(17, Some(7), None);
    assert!(implicit.consensus_signature_policy_mask_bounded(&budget(32)).is_err());
    assert_eq!(implicit.consensus_signature_policy_mask_bounded(&budget(33)).unwrap(), 1);
    assert!(explicit.consensus_signature_policy_mask_bounded(&budget(65)).is_err());
    assert_eq!(explicit.consensus_signature_policy_mask_bounded(&budget(66)).unwrap(), 7);
}
