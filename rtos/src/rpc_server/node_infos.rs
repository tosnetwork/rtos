// SPDX-License-Identifier: GPL-3.0-only

//! `getValidatorNodeInfos`: the builds the validators say they run, as this
//! node has heard them.

use super::{envelope, ApiError, Ctx};
use crate::network::node_build_record::{
    reading::{LoadedSets, NotReady, Reading},
    summarize, Commit, Seat, StoredRecord, Tally,
};
use rtos_api::ton::lite_server::nodebuildrecords::NodeBuildRecords;
use rtos_block::{base64_encode, Result, PQ_LAUNCH_MAX_TOTAL_VALIDATORS};
use serde::Serialize;
use serde_json::Value;

/// The most seats one set of an answer lists. A larger set is refused, not cut.
const MAX_MEMBERS: usize = PQ_LAUNCH_MAX_TOTAL_VALIDATORS as usize;

const EVIDENCE_INVALID: envelope::ErrorKind =
    envelope::ErrorKind { reason: "EVIDENCE_INVALID", code: -32603, retryable: false };
const RESOURCE_LIMIT: envelope::ErrorKind =
    envelope::ErrorKind { reason: "RESOURCE_LIMIT", code: -32603, retryable: false };

fn refusal(kind: envelope::ErrorKind, message: impl std::fmt::Display) -> rtos_block::Error {
    ApiError::Operator(kind, format!("getValidatorNodeInfos: {message}")).into()
}

/// The method has no parameters; like the other methods without any, it ignores
/// what it is given. In particular there is no block to ask for: the records
/// are what the node holds now.
pub(super) async fn get(_params: Value, ctx: Ctx) -> Result<String> {
    // The read is a copy out of memory, so the call has nothing to wait for and
    // needs no bound on how many run at a time.
    let answer = ctx.engine.node_build_records().map_err(|error| {
        if error.is::<NotReady>() {
            return refusal(envelope::UPSTREAM_UNAVAILABLE, error);
        }
        log::debug!("Reading the node build records failed: {error:#}");
        ApiError::InternalError.into()
    })?;
    result_of(&answer)
}

/// The whole result or a refusal, never a part of a result.
fn result_of(answer: &NodeBuildRecords) -> Result<String> {
    let reading = Reading::from_answer(answer).map_err(|error| refusal(EVIDENCE_INVALID, error))?;
    render(&reading)
}

#[derive(Serialize)]
struct NodeInfos {
    zero_state_file_hash: String,
    now: i64,
    key_block_seqno: Option<u32>,
    cache_warm: bool,
    incomplete: bool,
    left_out: u32,
    unlisted: u32,
    current: Option<SetInfo>,
    next: Option<SetInfo>,
}

#[derive(Serialize)]
struct SetInfo {
    validators: Vec<SeatInfo>,
    summary: SummaryInfo,
}

#[derive(Serialize)]
struct SeatInfo {
    validator_id: String,
    weight: String,
    state: &'static str,
    record: Option<RecordInfo>,
}

#[derive(Serialize)]
struct RecordInfo {
    client: i32,
    commit: Option<String>,
    supported_version: i32,
    issued_at: i32,
    received_at: i64,
}

#[derive(Serialize)]
struct TallyInfo {
    seats: u32,
    weight: String,
}

#[derive(Serialize)]
struct VersionInfo {
    supported_version: i32,
    #[serde(flatten)]
    tally: TallyInfo,
}

#[derive(Serialize)]
struct BuildInfo {
    client: i32,
    commit: Option<String>,
    #[serde(flatten)]
    tally: TallyInfo,
}

#[derive(Serialize)]
struct SummaryInfo {
    total: TallyInfo,
    none: TallyInfo,
    stale: TallyInfo,
    by_supported_version: Vec<VersionInfo>,
    by_build: Vec<BuildInfo>,
}

impl From<Tally> for TallyInfo {
    fn from(tally: Tally) -> Self {
        Self { seats: tally.seats, weight: tally.weight.to_string() }
    }
}

/// An unknown build is never written as a commit.
fn commit_text(commit: &Commit) -> Option<String> {
    commit.iter().any(|byte| *byte != 0).then(|| hex::encode(commit))
}

fn record_info(stored: &StoredRecord) -> RecordInfo {
    RecordInfo {
        client: stored.record.client,
        commit: commit_text(&stored.record.commit),
        supported_version: stored.record.supported_version,
        issued_at: stored.record.issued_at,
        received_at: stored.received_at,
    }
}

/// One set: its seats in the set's order and the summary of exactly those.
fn set_info(seats: &[Seat], now: i64) -> Result<SetInfo> {
    if seats.len() > MAX_MEMBERS {
        return Err(refusal(
            RESOURCE_LIMIT,
            format_args!("a set of {} seats exceeds the limit of {MAX_MEMBERS}", seats.len()),
        ));
    }
    // A figure that does not fit is not capped, and no other figure is given.
    let summary = summarize(seats, now).map_err(|error| refusal(RESOURCE_LIMIT, error))?;
    Ok(SetInfo {
        validators: seats
            .iter()
            .map(|seat| SeatInfo {
                validator_id: hex::encode(seat.member.pair.validator_id),
                weight: seat.member.weight.to_string(),
                state: seat.state(now).name(),
                record: seat.record.as_ref().map(record_info),
            })
            .collect(),
        summary: SummaryInfo {
            total: summary.total.into(),
            none: summary.missing.into(),
            stale: summary.stale.into(),
            by_supported_version: summary
                .by_supported_version
                .into_iter()
                .map(|(supported_version, tally)| VersionInfo {
                    supported_version,
                    tally: tally.into(),
                })
                .collect(),
            by_build: summary
                .by_build
                .into_iter()
                .map(|((client, commit), tally)| BuildInfo {
                    client,
                    commit: commit_text(&commit),
                    tally: tally.into(),
                })
                .collect(),
        },
    })
}

fn render(reading: &Reading) -> Result<String> {
    let sets = reading.sets.as_ref();
    let set =
        |seats: Option<&Vec<Seat>>| seats.map(|seats| set_info(seats, reading.now)).transpose();
    Ok(serde_json::to_string(&NodeInfos {
        zero_state_file_hash: base64_encode(reading.zero_state_file_hash),
        now: reading.now,
        key_block_seqno: sets.map(|sets| sets.key_block_seqno),
        cache_warm: reading.warm,
        incomplete: sets.is_some_and(LoadedSets::incomplete),
        left_out: sets.map_or(0, |sets| sets.left_out),
        unlisted: sets.map_or(0, |sets| sets.unlisted),
        current: set(sets.map(|sets| &sets.current))?,
        next: set(sets.and_then(|sets| sets.next.as_ref()))?,
    })?)
}

#[cfg(test)]
#[path = "tests/test_node_infos.rs"]
mod tests;
