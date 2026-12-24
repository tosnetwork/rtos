// SPDX-License-Identifier: GPL-3.0-only

use super::{envelope, ApiError, Ctx};
use crate::{engine_traits::EngineOperations, shard_states_keeper::PinnedStateRoot};
use rtos_block::{
    base64_encode, BlockCreateStats, BlockError, BlockIdExt, Cell, ConfigParams, Counters,
    CreatorStats, CurrencyCollection, Deserializable, ExtBlkRef, HashmapAugType, HashmapE,
    OldMcBlocksInfo, Result, Serializable, ShardHashes, ShardStateUnsplit, SliceData, UInt256,
    ValidatorInfo, ValidatorSet, PQ_LAUNCH_MAX_TOTAL_VALIDATORS,
};
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;
use storage::{bounded_cell::InvalidBoundedState, error::StorageError};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::Instant,
};

const MAX_MEMBERS: u32 = PQ_LAUNCH_MAX_TOTAL_VALIDATORS;
const DEADLINE: Duration = Duration::from_secs(20);
static READERS: Semaphore = Semaphore::const_new(4);

const BLOCK_UNAVAILABLE: envelope::ErrorKind = failure("BLOCK_UNAVAILABLE", -32004, false);
const STATS_NOT_RECORDED: envelope::ErrorKind =
    failure("CREATOR_STATS_NOT_RECORDED", -32004, false);
const STATS_FORMAT_UNSUPPORTED: envelope::ErrorKind =
    failure("CREATOR_STATS_FORMAT_UNSUPPORTED", -32006, false);
const STATE_INVALID: envelope::ErrorKind = failure("STATE_INVALID", -32603, false);
const EVIDENCE_INVALID: envelope::ErrorKind = failure("EVIDENCE_INVALID", -32603, false);
const RESOURCE_LIMIT: envelope::ErrorKind = failure("RESOURCE_LIMIT", -32603, false);
const BLOCK_ID_MISMATCH: envelope::ErrorKind = failure("BLOCK_ID_MISMATCH", -32009, false);
const RATE_LIMITED: envelope::ErrorKind = failure("RATE_LIMITED", -32005, true);

const fn failure(reason: &'static str, code: i64, retryable: bool) -> envelope::ErrorKind {
    envelope::ErrorKind { reason, code, retryable }
}

fn refusal(kind: envelope::ErrorKind, message: &str) -> rtos_block::Error {
    ApiError::Operator(kind, message.to_owned()).into()
}

fn deadline_error() -> rtos_block::Error {
    refusal(envelope::UPSTREAM_UNAVAILABLE, "getBlockProduction: the call's deadline passed")
}

fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(deadline_error());
    }
    Ok(())
}

fn parse_seqno(params: &Value) -> Result<Option<u32>> {
    let Some(value) = params.get("seqno") else { return Ok(None) };
    value
        .as_i64()
        .and_then(|seqno| i32::try_from(seqno).ok())
        .and_then(|seqno| u32::try_from(seqno).ok())
        .map(Some)
        .ok_or_else(|| {
            ApiError::bad_request("Invalid 'seqno': must be a JSON integer in [0, 2147483647]")
                .into()
        })
}

pub(super) async fn get(params: Value, ctx: Ctx) -> Result<String> {
    let seqno = parse_seqno(&params)?;
    if seqno == Some(0) {
        return Err(refusal(
            BLOCK_UNAVAILABLE,
            "getBlockProduction: the zero state is not served by this method",
        ));
    }
    let deadline = Instant::now() + DEADLINE;
    let slot = reader_slot(&READERS)?;
    if let Some(seqno) = seqno {
        return run_read(slot, deadline, move |deadline| {
            read_height(ctx.engine.as_ref(), seqno, deadline)
        })
        .await;
    }
    // The block that getMasterchainInfo reports, which can be behind the applied head.
    let served = crate::block::get_last_liteserver_state(&ctx.engine);
    let served = tokio::time::timeout_at(deadline, served)
        .await
        .map_err(|_| deadline_error())?
        .map_err(|error| {
            log::debug!("No served masterchain state: {error:#}");
            refusal(envelope::UPSTREAM_UNAVAILABLE, "No served masterchain block")
        })?;
    run_read(slot, deadline, move |deadline| {
        // The worker holds the served state until its own read ends.
        read_served(ctx.engine.as_ref(), served.state().block_id(), deadline)
    })
    .await
}

fn reader_slot(readers: &'static Semaphore) -> Result<SemaphorePermit<'static>> {
    readers
        .try_acquire()
        .map_err(|_| refusal(RATE_LIMITED, "Server busy: block-production capacity exhausted"))
}

async fn run_read<T: Send + 'static>(
    slot: SemaphorePermit<'static>,
    deadline: Instant,
    read: impl FnOnce(Instant) -> Result<T> + Send + 'static,
) -> Result<T> {
    let worker = tokio::task::spawn_blocking(move || {
        // The worker retains the slot even if its caller times out or disconnects.
        let _slot = slot;
        check_deadline(deadline)?;
        read(deadline)
    });
    let result = tokio::time::timeout_at(deadline, worker).await.map_err(|_| deadline_error())?;
    check_deadline(deadline)?;
    result.map_err(|_| ApiError::InternalError)?
}

fn check_block_id(id: &BlockIdExt, seqno: u32) -> Result<()> {
    if !id.shard().is_masterchain_ext()
        || id.seq_no() != seqno
        || i32::try_from(id.seq_no()).is_err()
        || id.root_hash() == &UInt256::default()
        || id.file_hash() == &UInt256::default()
    {
        return Err(refusal(
            EVIDENCE_INVALID,
            "getBlockProduction: the block answer is not a complete masterchain block id",
        ));
    }
    if seqno == 0 {
        return Err(refusal(
            BLOCK_UNAVAILABLE,
            "getBlockProduction: the zero state is not served by this method",
        ));
    }
    Ok(())
}

fn read_state(
    engine: &dyn EngineOperations,
    id: &BlockIdExt,
    head: bool,
) -> Result<PinnedStateRoot> {
    let state = engine.pin_operator_state(id).map_err(|error| {
        match error.downcast_ref::<StorageError>() {
            Some(StorageError::StateIsAllowedToGc(_)) => {
                refusal(BLOCK_UNAVAILABLE, "The block state has been garbage-collected")
            }
            Some(StorageError::KeyNotFound(..)) if !head => {
                refusal(BLOCK_UNAVAILABLE, "The block state is outside the retained history")
            }
            Some(StorageError::KeyNotFound(..)) => {
                refusal(envelope::UPSTREAM_UNAVAILABLE, "The masterchain head state is not ready")
            }
            _ => match error.downcast_ref::<InvalidBoundedState>() {
                Some(InvalidBoundedState("index identity" | "archive index identity")) => {
                    refusal(BLOCK_ID_MISMATCH, "The state index names another block")
                }
                Some(_) => refusal(STATE_INVALID, "The state index is malformed"),
                None => {
                    log::debug!("Operator state read failed: {error:#}");
                    ApiError::InternalError.into()
                }
            },
        }
    })?;
    if state.id() != id {
        return Err(refusal(BLOCK_ID_MISMATCH, "The returned state names another block"));
    }
    Ok(state)
}

fn read_served(
    engine: &dyn EngineOperations,
    id: &BlockIdExt,
    deadline: Instant,
) -> Result<String> {
    check_block_id(id, id.seq_no())?;
    let snapshot = read_state(engine, id, true)?;
    check_deadline(deadline)?;
    StateFields::read(snapshot.root(), id)
        .and_then(StateFields::production)
        .map_err(state_error)?
        .render(id, deadline)
}

fn read_height(engine: &dyn EngineOperations, seqno: u32, deadline: Instant) -> Result<String> {
    let head = engine
        .load_last_applied_mc_block_id()
        .map_err(|_| ApiError::InternalError)?
        .ok_or_else(|| refusal(envelope::UPSTREAM_UNAVAILABLE, "No applied masterchain head"))?;
    if seqno > head.seq_no() {
        return Err(refusal(envelope::UPSTREAM_UNAVAILABLE, "The requested block is not applied"));
    }
    check_block_id(&head, head.seq_no())?;
    let snapshot = read_state(engine, &head, true)?;
    check_deadline(deadline)?;
    let fields = StateFields::read(snapshot.root(), &head).map_err(state_error)?;
    if seqno == head.seq_no() {
        return fields.production().map_err(state_error)?.render(&head, deadline);
    }

    // The head is used only as an index for historical heights. Once fixed,
    // the target ID and its own state supply every result field.
    let (_, id, _) = fields
        .previous
        .get(&seqno)
        .map_err(state_error)?
        .ok_or_else(|| refusal(BLOCK_UNAVAILABLE, "No retained masterchain block at this height"))?
        .master_block_id();
    check_block_id(&id, seqno)?;
    drop(fields);
    drop(snapshot);
    check_deadline(deadline)?;
    let snapshot = read_state(engine, &id, false)?;
    check_deadline(deadline)?;
    StateFields::read(snapshot.root(), &id)
        .and_then(StateFields::production)
        .map_err(state_error)?
        .render(&id, deadline)
}

enum Stats {
    Absent,
    Ordinary(BlockCreateStats),
    Augmented,
}

struct StateFields {
    time: u32,
    config: ConfigParams,
    previous: OldMcBlocksInfo,
    auxiliary: SliceData,
    has_stats: bool,
}

struct StateView {
    time: u32,
    config: ConfigParams,
    stats: Stats,
}

fn require_end(slice: &SliceData) -> Result<()> {
    if slice.remaining_bits() != 0 || slice.remaining_references() != 0 {
        return Err(refusal(STATE_INVALID, "Unexpected trailing state data"));
    }
    Ok(())
}

fn state_error(error: rtos_block::Error) -> rtos_block::Error {
    if error.is::<ApiError>() {
        return error;
    }
    if matches!(error.downcast_ref::<BlockError>(), Some(BlockError::PrunedCellAccess(_))) {
        return refusal(EVIDENCE_INVALID, "A required state cell is pruned");
    }
    log::debug!("Operator state decode failed: {error:#}");
    refusal(STATE_INVALID, "The masterchain state cannot be decoded")
}

impl StateFields {
    fn read(root: &Cell, id: &BlockIdExt) -> Result<Self> {
        let state = ShardStateUnsplit::construct_from_full_cell(root.clone())?;
        if state.shard() != id.shard() || state.seq_no() != id.seq_no() {
            return Err(refusal(STATE_INVALID, "The state header differs from the fixed block"));
        }
        let custom = state
            .custom_cell()
            .ok_or_else(|| refusal(STATE_INVALID, "The state has no masterchain extension"))?;
        let mut extra = SliceData::load_cell(custom)?;
        if extra.get_next_u16()? != 0xcc26 {
            return Err(refusal(STATE_INVALID, "Unknown masterchain extension"));
        }
        ShardHashes::construct_from(&mut extra)?;
        let config = ConfigParams::construct_from(&mut extra)?;
        let mut aux = SliceData::load_cell(extra.checked_drain_reference()?)?;
        CurrencyCollection::construct_from(&mut extra)?;
        require_end(&extra)?;

        let flags = aux.get_next_u16()?;
        if flags > 1 {
            return Err(refusal(STATE_INVALID, "Unknown masterchain extension flags"));
        }
        ValidatorInfo::construct_from(&mut aux)?;
        let previous = OldMcBlocksInfo::construct_from(&mut aux)?;
        Ok(Self { time: state.gen_time(), config, previous, auxiliary: aux, has_stats: flags == 1 })
    }

    fn production(self) -> Result<StateView> {
        let mut aux = self.auxiliary;
        aux.get_next_bit()?; // after_key_block
        Option::<ExtBlkRef>::construct_from(&mut aux)?;
        let stats = if !self.has_stats {
            Stats::Absent
        } else if aux.get_byte(0)? == 0x34 {
            // HashmapAugE has an optional root and a uint32 augmentation.
            aux.get_next_byte()?;
            if aux.get_next_bit()? {
                aux.checked_drain_reference()?;
            }
            aux.get_next_u32()?;
            Stats::Augmented
        } else {
            Stats::Ordinary(BlockCreateStats::construct_from(&mut aux)?)
        };
        require_end(&aux)?;
        Ok(StateView { time: self.time, config: self.config, stats })
    }
}

impl StateView {
    #[cfg(test)]
    fn read(root: &Cell, id: &BlockIdExt) -> Result<Self> {
        StateFields::read(root, id)?.production()
    }

    fn render(&self, id: &BlockIdExt, deadline: Instant) -> Result<String> {
        check_deadline(deadline)?;
        let stats = match &self.stats {
            Stats::Absent => {
                return Err(refusal(STATS_NOT_RECORDED, "getBlockProduction: the state of this block records no creator statistics"))
            }
            Stats::Augmented => {
                return Err(refusal(
                    STATS_FORMAT_UNSUPPORTED,
                    "getBlockProduction: the creator statistics of this block use an encoding that is not served",
                ))
            }
            Stats::Ordinary(stats) => stats,
        };
        let members = read_members(&self.config).map_err(state_error)?;
        render(id, self.time, members, deadline, |id| lookup(stats, id))
    }
}

fn read_members(config: &ConfigParams) -> Result<Vec<(UInt256, u64)>> {
    let dictionary = HashmapE::with_hashmap(32, config.root().cloned());
    let value =
        dictionary.get(34u32.write_to_bitstring()?)?.ok_or(ApiError::ConfigParamAbsent(34))?;
    if value.remaining_bits() != 0 || value.remaining_references() != 1 {
        return Err(refusal(STATE_INVALID, "Invalid ConfigParam 34 dictionary value"));
    }
    let root = value.reference(0)?;
    let mut header = SliceData::load_cell(root.clone())?;
    let tag = header.get_next_byte()?;
    if !matches!(tag, 0x11 | 0x12) {
        return Err(refusal(STATE_INVALID, "Unknown ConfigParam 34 header"));
    }
    header.get_next_u32()?;
    header.get_next_u32()?;
    let declared = u32::from(header.get_next_u16()?);
    header.get_next_u16()?; // main
    if tag == 0x12 {
        header.get_next_u64()?; // total_weight
        HashmapE::skip(&mut header)?;
    } else {
        // The plain set stores the dictionary root inline.
        HashmapE::with_bit_len(16).read_hashmap_root(&mut header)?;
    }
    require_end(&header)?;
    if declared > MAX_MEMBERS {
        return Err(refusal(RESOURCE_LIMIT, "ConfigParam 34 exceeds the validator-set limit"));
    }
    let set = ValidatorSet::construct_from_full_cell(root)?;
    if set.list().is_empty() {
        return Err(refusal(STATE_INVALID, "ConfigParam 34 lists no validators"));
    }
    if u32::try_from(set.list().len()).map_or(true, |count| count > MAX_MEMBERS) {
        return Err(refusal(RESOURCE_LIMIT, "ConfigParam 34 exceeds the validator-set limit"));
    }
    let mut members = set
        .list()
        .iter()
        .map(|member| Ok((member.validator_id()?, member.weight)))
        .collect::<Result<Vec<_>>>()?;
    members.sort_unstable_by(|left, right| left.0.as_slice().cmp(right.0.as_slice()));
    if members.iter().any(|(id, weight)| id == &UInt256::default() || *weight == 0)
        || members.windows(2).any(|pair| pair[0].0 == pair[1].0)
    {
        return Err(refusal(STATE_INVALID, "ConfigParam 34 contains an invalid validator"));
    }
    Ok(members)
}

fn lookup(stats: &BlockCreateStats, id: &UInt256) -> Result<Option<CreatorStats>> {
    let Some(mut value) = HashmapE::with_hashmap(256, stats.counters.root().cloned())
        .get(id.write_to_bitstring()?)
        .map_err(state_error)?
    else {
        return Ok(None);
    };
    let row = CreatorStats::construct_from(&mut value).map_err(state_error)?;
    require_end(&value)?;
    Ok(Some(row))
}

#[derive(Serialize)]
struct WireBlock {
    #[serde(rename = "@type")]
    kind: &'static str,
    workchain: i32,
    shard: String,
    seqno: u32,
    root_hash: String,
    file_hash: String,
}

#[derive(Serialize)]
struct Output {
    block: WireBlock,
    block_utime: u32,
    validators: Vec<Row>,
}

#[derive(Serialize)]
struct Row {
    validator_id: String,
    weight: String,
    stats: Option<WireStats>,
}

#[derive(Serialize)]
struct WireStats {
    mc_blocks: Counter,
    shard_blocks: Counter,
}

#[derive(Serialize)]
struct Counter {
    total: String,
    last_updated: u32,
}

impl From<&Counters> for Counter {
    fn from(value: &Counters) -> Self {
        Self { total: value.total().to_string(), last_updated: value.last_updated() }
    }
}

fn render(
    id: &BlockIdExt,
    time: u32,
    members: Vec<(UInt256, u64)>,
    deadline: Instant,
    mut read: impl FnMut(&UInt256) -> Result<Option<CreatorStats>>,
) -> Result<String> {
    let validators = members
        .into_iter()
        .map(|(id, weight)| {
            check_deadline(deadline)?;
            let stats = read(&id)?.map(|row| WireStats {
                mc_blocks: row.mc_blocks().into(),
                shard_blocks: row.shard_blocks().into(),
            });
            Ok(Row { validator_id: hex::encode(id.as_slice()), weight: weight.to_string(), stats })
        })
        .collect::<Result<Vec<_>>>()?;
    check_deadline(deadline)?;
    Ok(serde_json::to_string(&Output {
        block: WireBlock {
            kind: "tos.blockIdExt",
            workchain: id.shard().workchain_id(),
            shard: (id.shard().shard_prefix_with_tag() as i64).to_string(),
            seqno: id.seq_no(),
            root_hash: base64_encode(id.root_hash().as_slice()),
            file_hash: base64_encode(id.file_hash().as_slice()),
        },
        block_utime: time,
        validators,
    })?)
}

#[cfg(test)]
#[path = "tests/test_production.rs"]
mod tests;
