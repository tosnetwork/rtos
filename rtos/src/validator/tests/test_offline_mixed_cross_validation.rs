// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Candidates of a two native / two Rust committee, genuine and corrupted.
//!
//! The fixtures are the `mixed-v17-cross-validation` validate family: two
//! masterchain and two workchain candidates produced by each implementation of
//! a mixed version 17 network, and every defect of the reference exporter's
//! table that applies to them. Every accepted row must stay accepted with the
//! native `ok_from_utime`, and every corrupted row must fail the way the clean
//! reference validator fails it.
//!
//! The served states are Merkle proofs of what the reference read before it
//! refused. A validator that reads the message queue difference before it
//! finishes the account prechecks meets a pruned cell there; the account rows
//! below pin the native order.
use super::{run, tests::family_contexts, Outcome};
use crate::error::NodeError;

const FAMILY: &str = "mixed-v17-cross-validation";

/// The check each of these classes must fail on in this validator.
fn pinned_text(reason: &str) -> Option<&'static str> {
    match reason {
        "account_update_invalid" => Some("but the block contains no AccountBlock for this account"),
        "transaction_invalid" => Some("invalid AccountBlock for account"),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mixed_candidates_match_the_reference_outcomes() {
    let rows = family_contexts(FAMILY);
    let (mut accepted, mut pinned) = (0, 0);
    let mut leaders = std::collections::BTreeSet::new();
    for (fixture, expected, request) in rows {
        let leader = fixture.split('/').next().unwrap_or_default().to_string();
        let outcome = expected["outcome"].as_str().unwrap();
        match run(request).await.unwrap() {
            Outcome::Accepted(v) => {
                assert_eq!(outcome, "accepted", "{fixture} accepted, reference: {expected}");
                assert_eq!(
                    Some(v.ok_from_utime_ms),
                    expected["ok_from_utime_ms"].as_u64(),
                    "{fixture}"
                );
                accepted += 1;
                leaders.insert(leader);
            }
            Outcome::Failed(e) => {
                let rejected = matches!(
                    e.downcast_ref::<NodeError>(),
                    Some(NodeError::ValidatorReject(_) | NodeError::ValidatorSoftReject(_))
                );
                let actual = if rejected { "rejected" } else { "error" };
                assert_eq!(actual, outcome, "{fixture}: {e:?}, reference: {expected}");
                let reason = expected["reason"].as_str().unwrap();
                if let Some(text) = pinned_text(reason) {
                    let message = e.to_string();
                    assert!(message.contains(text), "{fixture} ({reason}): {message}");
                    assert!(!message.contains("OutMsgQueue"), "{fixture} ({reason}): {message}");
                    pinned += 1;
                }
            }
        }
    }
    assert_eq!(accepted, 8, "accepted rows");
    assert_eq!(pinned, 24, "account rows pinned to the native order");
    let expected: std::collections::BTreeSet<_> =
        ["cpp-leader", "rust-leader"].iter().map(|s| s.to_string()).collect();
    assert_eq!(leaders, expected, "both implementations' candidates are accepted");
}
