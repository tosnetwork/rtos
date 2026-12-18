// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::{
    consensus_public_key_bytes, ConfigParam34, ConfigParamEnum, ConfigParams, PqBlockSignaturePair,
    PqConsensusKey, ValidatorDescr, ValidatorSet,
};

const UNKNOWN: [u16; 7] = [0, 2, 3, 4, 7, 0x00ff, u16::MAX];

fn key(algorithm_id: u16, width: usize) -> PqConsensusKey {
    let public_key = vec![0x5a; width];
    PqConsensusKey {
        algorithm_id,
        key_id: derive_consensus_key_id(algorithm_id, &public_key),
        public_key,
    }
}

fn descriptor(key: PqConsensusKey) -> ValidatorDescr {
    ValidatorDescr::with_pq_params(UInt256::from([7; 32]), key, 1, UInt256::from([9; 32]))
}

fn class(result: Result<()>) -> Option<ConsensusRefusal> {
    consensus_refusal(&result.expect_err("the input must be refused"))
}

/// Each consumer at this layer: the suite admission, the key check, the
/// descriptor validation, the signature width check and the carrier pair.
fn every_consumer(key: &PqConsensusKey, signature_width: usize) -> Vec<(&'static str, Result<()>)> {
    vec![
        ("admission", admit_consensus_algorithm(key.algorithm_id, 0x07)),
        ("public key", check_consensus_public_key(key.algorithm_id, &key.public_key, &key.key_id)),
        ("descriptor", descriptor(key.clone()).validate_consensus()),
        (
            "signature width",
            check_consensus_signature_width(key.algorithm_id, signature_width, "a", "b"),
        ),
        (
            "carrier pair",
            PqBlockSignaturePair {
                validator_id: UInt256::from([7; 32]),
                algorithm_id: key.algorithm_id,
                signature: vec![0; signature_width],
            }
            .validate(),
        ),
    ]
}

#[test]
fn the_whitelist_is_the_implemented_suites() {
    for algorithm in 0..=u16::MAX {
        assert_eq!(
            consensus_algorithm_implemented(algorithm),
            consensus_public_key_bytes(algorithm).is_some()
                && consensus_signature_bytes(algorithm).is_some()
                && consensus_suite_bit(algorithm) != 0,
            "algorithm {algorithm}"
        );
    }
    assert_eq!(CONSENSUS_ALGORITHM_WHITELIST, [1, 5, 6]);
}

#[test]
fn unknown_algorithms_are_unaccepted_by_every_consumer() {
    for algorithm in UNKNOWN {
        for (consumer, result) in every_consumer(&key(algorithm, 1312), 2420) {
            assert_eq!(
                class(result),
                Some(ConsensusRefusal::UnacceptedAlgorithm),
                "{consumer} algorithm {algorithm}"
            );
        }
    }
}

#[test]
fn accepted_algorithms_pass_every_consumer_and_wrong_parameters_are_classified() {
    for algorithm in CONSENSUS_ALGORITHM_WHITELIST {
        let width = consensus_public_key_bytes(algorithm).unwrap();
        let signature = consensus_signature_bytes(algorithm).unwrap();
        for (consumer, result) in every_consumer(&key(algorithm, width), signature) {
            assert!(result.is_ok(), "{consumer} algorithm {algorithm}: {result:?}");
        }
        // A key width off by one, a key identity of another key, and a
        // signature width off by one in either direction.
        let mut cases =
            vec![("short key", key(algorithm, width - 1)), ("long key", key(algorithm, width + 1))];
        let mut foreign = key(algorithm, width);
        foreign.key_id = UInt256::from([1; 32]);
        cases.push(("foreign key identity", foreign));
        for (name, key) in cases {
            for result in [
                check_consensus_public_key(key.algorithm_id, &key.public_key, &key.key_id),
                descriptor(key.clone()).validate_consensus(),
            ] {
                assert_eq!(class(result), Some(ConsensusRefusal::WrongParameters), "{name}");
            }
        }
        for width in [signature - 1, signature + 1] {
            assert_eq!(
                class(check_consensus_signature_width(algorithm, width, "a", "b")),
                Some(ConsensusRefusal::WrongParameters)
            );
            let pair = PqBlockSignaturePair {
                validator_id: UInt256::from([7; 32]),
                algorithm_id: algorithm,
                signature: vec![0; width],
            };
            assert_eq!(class(pair.validate()), Some(ConsensusRefusal::WrongParameters));
        }
    }
}

#[test]
fn suites_outside_the_governing_policy_are_unaccepted() {
    // Without ConfigParam 49 only the genesis suite is admitted.
    for algorithm in [crate::MLDSA65_ALGORITHM_ID, crate::MLDSA87_ALGORITHM_ID] {
        assert_eq!(
            class(admit_consensus_algorithm(algorithm, consensus_suite_bit(1))),
            Some(ConsensusRefusal::UnacceptedAlgorithm)
        );
        let width = consensus_public_key_bytes(algorithm).unwrap();
        let set = ValidatorSet::new(0, 100, 1, vec![descriptor(key(algorithm, width))]).unwrap();
        let mut config = ConfigParams::default();
        config
            .set_config(ConfigParamEnum::ConfigParam34(ConfigParam34 { cur_validators: set }))
            .unwrap();
        let error = config.validate_consensus_signature_config().unwrap_err();
        assert_eq!(consensus_refusal(&error), Some(ConsensusRefusal::UnacceptedAlgorithm));
        assert!(error.to_string().contains("disallowed consensus signature suite"));
    }
    admit_consensus_algorithm(1, consensus_suite_bit(1)).unwrap();
}

#[test]
fn structural_carrier_rejections_have_no_algorithm_class() {
    use PqBlockSignatureReasonCode::*;
    assert_eq!(UnsupportedAlgorithm.refusal(), Some(ConsensusRefusal::UnacceptedAlgorithm));
    for code in [SignatureLength, ValidatorAlgorithmMismatch] {
        assert_eq!(code.refusal(), Some(ConsensusRefusal::WrongParameters));
    }
    for code in [DuplicateValidatorId, NoncanonicalPqbytes, SignerCount, UnsupportedCarrier] {
        assert_eq!(code.refusal(), None);
    }
}
