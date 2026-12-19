// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
// Role x signature algorithm x protocol profile admission matrix of the
// authenticated session entry (`from_authenticated_admission`, and the
// bounded decoder with the same local identity).
//
// Dimensions:
// - protocol profile: Simplex protocol versions 0 (private), 1 (block sync),
//   2 (private observers) and the unsupported 3;
// - ConfigParam 49: absent (genesis ML-DSA-44 only), every suite mask 1..7,
//   the invalid masks 0 and 8, and a valid mask under global version 16;
// - committee: every ordered triple of ML-DSA-44, ML-DSA-65 and ML-DSA-87
//   descriptors, so the local validator's own algorithm and its peers'
//   algorithms each take every value;
// - role: the committee member at index 0 as validator, and an authorized
//   observer (a next-set descriptor outside the committee) of each algorithm.
//
// The expected verdict is written out independently of the code under test:
// a case is admitted exactly when the protocol is supported, the policy is
// valid, every committee algorithm is in the policy mask, and the role is a
// validator or, under the private-observer protocol only, an observer. An
// observer signs nothing, so its own descriptor's algorithm does not enter
// the session decision; the configuration check that refuses a governing
// configuration whose active sets carry a disallowed suite is the block
// crate's `validate_consensus_signature_config`, which is compared with the
// reference byte for byte in `test_pq_consensus_policy.rs`.

const MATRIX_SUITES: [u16; 3] = [MLDSA44_ALGORITHM_ID, MLDSA65_ALGORITHM_ID, MLDSA87_ALGORITHM_ID];

#[derive(Clone, Copy, Debug)]
enum MatrixPolicy {
    Absent,
    Explicit { version: u32, suites: u8 },
}

#[derive(Clone, Copy, Debug)]
enum MatrixRole {
    Validator,
    Observer(u16),
}

fn matrix_policies() -> Vec<MatrixPolicy> {
    let mut policies = vec![MatrixPolicy::Absent];
    for suites in [1u8, 2, 3, 4, 5, 6, 7, 0, 8] {
        policies.push(MatrixPolicy::Explicit { version: 17, suites });
    }
    policies.push(MatrixPolicy::Explicit { version: 16, suites: 7 });
    policies
}

fn matrix_descriptor(tag: u8, algorithm_id: u16) -> ValidatorDescr {
    let width = match algorithm_id {
        MLDSA65_ALGORITHM_ID => MLDSA65_PUBLIC_KEY_BYTES,
        MLDSA87_ALGORITHM_ID => MLDSA87_PUBLIC_KEY_BYTES,
        _ => MLDSA44_PUBLIC_KEY_BYTES,
    };
    let public_key = vec![tag; width];
    ValidatorDescr::with_pq_params(
        UInt256::from([tag; 32]),
        PqConsensusKey {
            algorithm_id,
            key_id: derive_consensus_key_id(algorithm_id, &public_key),
            public_key,
        },
        1,
        UInt256::from([tag.wrapping_add(10); 32]),
    )
}

/// The verdict the matrix expects, from the stated rules alone.
fn matrix_expected(
    protocol: u8,
    policy: MatrixPolicy,
    committee: &[u16],
    role: MatrixRole,
) -> bool {
    let mask = match policy {
        MatrixPolicy::Absent => 1u8,
        MatrixPolicy::Explicit { version, suites } => {
            if version < 17 || suites == 0 || suites > 7 {
                return false;
            }
            suites
        }
    };
    let bit = |algorithm: u16| match algorithm {
        MLDSA44_ALGORITHM_ID => 1u8,
        MLDSA87_ALGORITHM_ID => 2,
        MLDSA65_ALGORITHM_ID => 4,
        _ => 0,
    };
    protocol <= 2
        && committee.iter().all(|&algorithm| mask & bit(algorithm) != 0)
        && match role {
            MatrixRole::Validator => true,
            MatrixRole::Observer(_) => protocol == 2,
        }
}

#[test]
fn admission_matrix_covers_every_role_algorithm_and_protocol_profile() {
    let shard = ShardIdent::masterchain();
    let mut counts = std::collections::BTreeMap::<(String, bool), usize>::new();
    for protocol in [0u8, 1, 2, 3] {
        let (pin, base, _) = fixture_for(protocol);
        for policy in matrix_policies() {
            for a in MATRIX_SUITES {
                for b in MATRIX_SUITES {
                    for c in MATRIX_SUITES {
                        let algorithms = [a, b, c];
                        let committee: Vec<_> = algorithms
                            .iter()
                            .enumerate()
                            .map(|(i, &algorithm)| matrix_descriptor(1 + i as u8, algorithm))
                            .collect();
                        let mut roles = vec![MatrixRole::Validator];
                        roles.extend(MATRIX_SUITES.map(MatrixRole::Observer));
                        for role in roles {
                            let mut config = base.clone();
                            config
                                .set_config(ConfigParamEnum::ConfigParam34(ConfigParam34 {
                                    cur_validators: ValidatorSet::new(1, 100, 3, committee.clone())
                                        .unwrap(),
                                }))
                                .unwrap();
                            if let MatrixPolicy::Explicit { version, suites } = policy {
                                config
                                    .set_config(ConfigParamEnum::ConfigParam8(ConfigParam8 {
                                        global_version: GlobalVersion { version, capabilities: 0 },
                                    }))
                                    .unwrap();
                                config
                                    .set_config(ConfigParamEnum::ConfigParam49(
                                        PqConsensusPolicy { suites },
                                    ))
                                    .unwrap();
                            }
                            let (admission, local) = match role {
                                MatrixRole::Validator => (
                                    LocalAdmission::Validator {
                                        validator_id: committee[0].validator_id().unwrap(),
                                        index: 0,
                                    },
                                    committee[0].adnl_addr().unwrap(),
                                ),
                                MatrixRole::Observer(algorithm) => {
                                    let observer = matrix_descriptor(40, algorithm);
                                    config
                                        .set_config(ConfigParamEnum::ConfigParam36(ConfigParam36 {
                                            next_validators: ValidatorSet::new(
                                                100,
                                                200,
                                                1,
                                                vec![observer.clone()],
                                            )
                                            .unwrap(),
                                        }))
                                        .unwrap();
                                    let adnl = observer.adnl_addr().unwrap();
                                    let selected =
                                        AuthorizedObserver::select(&config, &committee, |d| {
                                            d.adnl_addr().is_ok_and(|a| a == adnl)
                                        })
                                        .unwrap();
                                    assert_eq!(selected.len(), 1, "observer selection");
                                    (LocalAdmission::Observer(selected[0].clone()), adnl)
                                }
                            };
                            let case = format!(
                                "protocol {protocol} {policy:?} committee {algorithms:?} {role:?}"
                            );
                            let ordinary = AuthenticatedSessionRuntime::from_authenticated_admission(
                                pin.clone(),
                                &config,
                                coords(&shard),
                                committee.clone(),
                                admission,
                            );
                            let budget = ConfigBudget::new(1_000_000, 32 << 20);
                            let bounded = config
                                .runtime_session_config_bounded(true, &budget)
                                .and_then(|decoded| {
                                    AuthenticatedSessionRuntime::from_decoded_config_bounded(
                                        pin.clone(),
                                        &decoded,
                                        coords(&shard),
                                        committee.clone(),
                                        local,
                                        &budget,
                                    )
                                });
                            let expected = matrix_expected(protocol, policy, &algorithms, role);
                            assert_eq!(
                                ordinary.is_ok(),
                                expected,
                                "{case}: {:?}",
                                ordinary.as_ref().err().map(|e| e.to_string())
                            );
                            assert_eq!(
                                bounded.is_ok(),
                                expected,
                                "{case}: bounded entry {:?}",
                                bounded.as_ref().err().map(|e| e.to_string())
                            );
                            if let (Ok(ordinary), Ok(bounded)) = (&ordinary, &bounded) {
                                assert!(ordinary.same_admission(bounded), "{case}");
                                let want = match role {
                                    MatrixRole::Validator => LocalRole::Validator(0),
                                    MatrixRole::Observer(_) => LocalRole::Observer,
                                };
                                assert_eq!(ordinary.local_role(), want, "{case}");
                                assert!(ordinary.pq_context().is_some(), "{case}");
                            }
                            let role_name = match role {
                                MatrixRole::Validator => "validator",
                                MatrixRole::Observer(_) => "observer",
                            };
                            *counts
                                .entry((format!("protocol {protocol} {role_name}"), expected))
                                .or_default() += 1;
                        }
                    }
                }
            }
        }
    }
    // Every protocol and role has admitted and refused cases, except the
    // roles a protocol never admits.
    for protocol in 0..=3u8 {
        for role in ["validator", "observer"] {
            let admitted = counts.get(&(format!("protocol {protocol} {role}"), true)).copied();
            let refused = counts.get(&(format!("protocol {protocol} {role}"), false)).copied();
            let never = protocol == 3 || (role == "observer" && protocol != 2);
            assert_eq!(admitted.is_none(), never, "protocol {protocol} {role} admitted {admitted:?}");
            assert!(refused.unwrap_or(0) > 0, "protocol {protocol} {role} has no refusal");
        }
    }
    let total: usize = counts.values().sum();
    assert_eq!(total, 4 * matrix_policies().len() * 27 * 4);
}
