// Copyright 2026 TOS Blockchain Teams. SPDX-License-Identifier: GPL-3.0-only
//! Non-empty candidates of a native network running global version 17.
//!
//! The fixtures are the `native-v17-nonempty-candidates` validate family: four
//! native C++ validators at version 17 with ConfigParam 49 produced masterchain
//! and basechain blocks carrying wallet deployments and transfers in both
//! directions. Every accepted row must stay accepted with the native
//! `ok_from_utime`, and every derived candidate must fail the way the clean
//! reference validator fails it. The rows that change the new state root, the
//! previous state root or the candidate file hash must also fail on the same
//! check, so the comparisons of both roots are covered by this suite.
use super::{run, tests::family_contexts, Outcome};
use crate::error::NodeError;
use rtos_block::{Cell, ConfigParams, Deserializable, ShardStateUnsplit, SliceData};

const FAMILY: &str = "native-v17-nonempty-candidates";

/// The check each of these classes must fail on in this validator.
fn pinned_text(reason: &str) -> Option<&'static str> {
    match reason {
        "new_state_mismatch" => Some("new state contains generation"),
        "prev_state_mismatch" => Some("previous state hash mismatch"),
        "candidate_id_mismatch" => Some("wrong file_hash"),
        _ => None,
    }
}

/// The configuration of a served masterchain state, read without the parts of
/// its extra that the validation never loaded and the proof therefore prunes.
fn served_config(root: Cell) -> Option<ConfigParams> {
    let custom = ShardStateUnsplit::construct_from_cell(root).ok()?.custom_cell()?;
    let mut slice = SliceData::load_cell(custom).ok()?;
    assert_eq!(slice.get_next_int(16).ok()?, 0xcc26);
    if slice.get_next_bit().ok()? {
        slice.checked_drain_reference().ok()?;
    }
    ConfigParams::construct_from(&mut slice).ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn v17_nonempty_candidates_match_the_reference_outcomes() {
    let rows = family_contexts(FAMILY);
    let mut accepted = 0;
    let mut pinned = 0;
    for (fixture, expected, request) in rows {
        // A served proof keeps ConfigParam 8 only where the validation read it.
        let versions: Vec<u32> = request
            .states
            .iter()
            .filter(|(id, _)| id.shard().is_masterchain())
            .filter_map(|(_, root)| served_config(root.clone()))
            .filter_map(|config| config.get_global_version().ok())
            .map(|version| version.version)
            .collect();
        assert!(versions.iter().all(|v| *v == 17), "{fixture}: {versions:?}");
        // Only the row that withholds the masterchain state serves none.
        assert_eq!(versions.is_empty(), fixture.ends_with(":mc_state_missing"), "{fixture}");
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
                    assert!(e.to_string().contains(text), "{fixture} ({reason}): {e}");
                    pinned += 1;
                }
            }
        }
    }
    assert!(accepted >= 6, "accepted rows: {accepted}");
    assert!(pinned >= 12, "root-pinned rows: {pinned}");
}
