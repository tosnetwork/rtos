// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use rtos_block::ShardIdent;

fn block() -> BlockIdExt {
    BlockIdExt::with_params(
        ShardIdent::masterchain(),
        7,
        UInt256::from([1; 32]),
        UInt256::from([2; 32]),
    )
}

fn all_levels() -> Vec<AuthLevel> {
    vec![
        AuthLevel::Parsed,
        AuthLevel::Downloaded,
        AuthLevel::Executed { by: Executor::Endpoint },
        AuthLevel::Executed { by: Executor::Local },
        AuthLevel::Proven { anchor: Anchor::Block(block()), trust: AnchorTrust::CallerTrusted },
        AuthLevel::Proven {
            anchor: Anchor::Transaction { lt: 5, hash: UInt256::from([3; 32]) },
            trust: AnchorTrust::CallerTrusted,
        },
        AuthLevel::Proven { anchor: Anchor::Block(block()), trust: AnchorTrust::EndpointReported },
        AuthLevel::FinalAuthenticated,
    ]
}

#[test]
fn every_level_has_a_distinct_name() {
    let names: std::collections::BTreeSet<_> = all_levels().iter().map(AuthLevel::name).collect();
    // The two proven-to-caller levels differ only in their anchor kind.
    assert_eq!(names.len(), all_levels().len() - 1);
    for name in ["parsed", "downloaded", "executed-by-endpoint", "final-authenticated"] {
        assert!(names.contains(name), "{name}");
    }
}

#[test]
fn require_proof_accepts_only_proven_levels() {
    for level in all_levels() {
        let result = Leveled::new(1u8, level.clone()).require_proof();
        match level {
            AuthLevel::Proven { .. } | AuthLevel::FinalAuthenticated => assert_eq!(result, Ok(1)),
            _ => assert!(
                matches!(result, Err(AuthFailure::Unauthenticatable { .. })),
                "{level}: {result:?}"
            ),
        }
    }
}

#[test]
fn require_final_separates_unproven_from_weaker_anchors() {
    for level in all_levels() {
        let result = Leveled::new(1u8, level.clone()).require_final();
        match &level {
            AuthLevel::FinalAuthenticated => assert_eq!(result, Ok(1)),
            AuthLevel::Proven { .. } => {
                assert_eq!(result, Err(AuthFailure::InsufficientLevel { have: level.clone() }))
            }
            _ => assert!(matches!(result, Err(AuthFailure::Unauthenticatable { .. }))),
        }
    }
}

#[test]
fn failures_survive_anyhow_context_and_transport_errors_do_not_classify() {
    let error: anyhow::Error = AuthFailure::unauthenticatable("account state proof").into();
    let error = error.context("getAccountState");
    assert!(AuthFailure::is_unauthenticatable(&error));
    assert!(error.to_string().contains("getAccountState"));
    let rejected: anyhow::Error = AuthFailure::rejected("foreign block").into();
    assert!(!AuthFailure::is_unauthenticatable(&rejected));
    assert_eq!(AuthFailure::of(&rejected), Some(&AuthFailure::rejected("foreign block")));
    let transport = anyhow::anyhow!("lite query error: timeout");
    assert_eq!(AuthFailure::of(&transport), None);
}

#[test]
fn map_keeps_the_level_and_accept_unproven_is_explicit() {
    let value = Leveled::downloaded(2u32).map(|v| v * 3);
    assert_eq!(value.level(), &AuthLevel::Downloaded);
    assert_eq!(*value.value(), 6);
    let value: Result<Leveled<u32>, &str> = value.try_map(|v| Ok(v + 1));
    assert_eq!(value.map(Leveled::accept_unproven), Ok(7));
    let proven = Leveled::proven(1u8, Anchor::Block(block()), AnchorTrust::EndpointReported);
    assert!(proven.level().to_string().contains("proven-to-endpoint-reported-anchor"));
    assert!(proven.level().to_string().contains(&block().to_string()));
}
