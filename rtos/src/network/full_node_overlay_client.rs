/*
 * RTOS project modifications (2026-10-10): project and crate naming; explicit target wire profile integration; owned consumer readiness and authenticated finality recovery.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    archive_workspace::{ArchiveDownload, ArchiveWorkspace},
    block::{construct_and_check_prev_stuff, BlockStuff},
    block_proof::BlockProofStuff,
    engine_traits::EngineOperations,
    history_read_budget::{HistoryReadBudget, NetworkGraphReservation},
    network::{
        check_block_candidate_data, decompress_and_check_candidate_data,
        decompress_block_broadcast, decompress_block_broadcast_v2,
        neighbours::{Neighbour, NextBlocksReply},
        overlay_client::OverlayClient,
        MAX_COMPRESSED_SIZE,
    },
    shard_state::ShardStateStuff,
    types::owned_tasks::OwnedTasks,
};
use adnl::{
    common::{TaggedByteSlice, TaggedObject},
    node::AdnlSendMethod,
};
#[cfg(feature = "telemetry")]
use rtos_api::Constructor;
use rtos_api::{
    ton::{
        rpc::ton_node::{
            DownloadBlockFull, DownloadBlockProof, DownloadBlockProofLink, DownloadKeyBlockProof,
            DownloadKeyBlockProofLink, DownloadNextBlockFull, DownloadNextBlocksFull,
            DownloadPersistentStateSliceV2, DownloadZeroState, GetArchiveInfo, GetArchiveSlice,
            GetNextBlockDescription, GetNextKeyBlockIds, GetPersistentStateSizeV2,
            GetShardArchiveInfo, PrepareBlock, PrepareBlockProof, PrepareKeyBlockProof,
            PreparePersistentState, PrepareZeroState,
        },
        ton_node::{
            datafull::{DataFull as PlainDataFull, DataFullCompressedV2},
            persistentstateidv2::PersistentStateIdV2,
            shardid::ShardId,
            ArchiveInfo, BlockDescription, Broadcast, DataFull, KeyBlocks, NextBlocksFull,
            PersistentStateSize, Prepared, PreparedProof, PreparedState,
        },
    },
    AnyBoxedSerialize, BoxedSerialize,
};
use rtos_block::{
    boc_compression::{
        boc_decompress_bounded, boc_decompression_needs_state, boc_decompression_precheck,
        BocDecompressionLimits,
    },
    error, fail, lz4_decompress, read_boc, sha256_digest, write_boc, BlockIdExt, BlockProof,
    BocFlags, BocWriter, Cell, Deserializable, KeyId, KeyOption, Lz4DecompressMode, MerkleProof,
    Result, ShardIdent,
};
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

struct HistoryNetworkDecode {
    budget: Arc<HistoryReadBudget>,
    graph: Option<NetworkGraphReservation>,
}
impl HistoryNetworkDecode {
    fn parse(&mut self, inputs: &[&[u8]]) -> Result<Vec<rtos_block::BocReaderResult>> {
        self.graph
            .take()
            .ok_or_else(|| error!("Network graph already consumed"))?
            .parse_many(inputs)
    }
}

use storage::types::PersistentStatePartId;

mod archive;

/// Terminal rejection by the scoped BOC decoder (including malformed input and
/// depth limits). The original decoder error remains in the error chain; this
/// context deliberately does not invent an actual size or match error strings.
#[derive(Debug)]
pub struct BoundedBocDecodeRejected {
    pub phase: &'static str,
}
impl std::fmt::Display for BoundedBocDecodeRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bounded network BOC {} rejected", self.phase)
    }
}
impl std::error::Error for BoundedBocDecodeRejected {}

/// The key blocks of a getNextKeyBlockIds answer. An answer with the error
/// flag is "not ready" as a whole and its block list is discarded; the
/// incomplete flag only says that the list is short.
pub(crate) fn next_key_block_ids(answer: KeyBlocks) -> Result<Vec<BlockIdExt>> {
    let answer = answer.only();
    if answer.error.into() {
        fail!("the answer carries the error flag");
    }
    Ok(answer.blocks)
}

/// IDs of a native key peek reply to a request for at most `max_size` IDs.
/// The native requester queues whatever arrives, but honest providers never
/// exceed the requested limit, so a longer reply is refused before any proof
/// is fetched for it.
pub(crate) fn native_key_peek_reply_ids(
    answer: KeyBlocks,
    max_size: usize,
) -> Result<Vec<BlockIdExt>> {
    let ids = next_key_block_ids(answer)?;
    if ids.len() > max_size {
        fail!("the reply carries {} key IDs for a limit of {max_size}", ids.len());
    }
    Ok(ids)
}

/// Check a peer's advertised persistent-state size before reserving slices.
pub(crate) fn checked_state_size(size: i64, profile: rtos_api::WireProfile) -> Result<usize> {
    // Default native DownloadState single-file budget, in bytes.
    const NATIVE_FILE_LIMIT: u64 = 16 << 30;
    if size <= 0 {
        fail!("Advertised persistent state size {size} is not positive");
    }
    let size = usize::try_from(size)?;
    if profile == rtos_api::WireProfile::T0 {
        let limit = usize::try_from(NATIVE_FILE_LIMIT).unwrap_or(usize::MAX);
        NetworkDownloadLimits::check_bytes(size, limit)?;
    }
    Ok(size)
}

fn checked_pss_slice(
    offset: usize,
    max_size: usize,
    limits: adnl::QueryResponseLimits,
) -> Result<(i64, i64)> {
    limits.validate()?;
    if max_size == 0
        || max_size > (1 << 21)
        || limits.wire_bytes > adnl::QueryResponseLimits::from_payload_limit(max_size).wire_bytes
        || limits.decoded_bytes > max_size
    {
        fail!("Invalid bounded PSS slice size");
    }
    let end =
        offset.checked_add(max_size).ok_or_else(|| rtos_block::error!("PSS range overflow"))?;
    let offset = i64::try_from(offset)?;
    let size = i64::try_from(max_size)?;
    i64::try_from(end)?;
    Ok((offset, size))
}

fn v2_predecessors(
    response: &DataFullCompressedV2,
    limits: NetworkDownloadLimits,
) -> Result<Vec<BlockIdExt>> {
    let root = limits.parse_boc(&response.proof, limits.proof_bytes)?.withdraw_single_root()?;
    v2_predecessors_from_root(&response.id, root)
}

fn v2_predecessors_from_root(id: &BlockIdExt, root: Cell) -> Result<Vec<BlockIdExt>> {
    let proof = BlockProof::construct_from_cell(root)?;
    if &proof.proof_for != id {
        fail!("Compressed V2 proof is for another block");
    }
    let virtual_block = MerkleProof::construct_from_cell(proof.root)?.proof.virtualize(1);
    Ok(construct_and_check_prev_stuff(&virtual_block, id, false)?.1.prev)
}

/// Charges a history read for expanding a compressed V2 payload.
fn charge_v2_expansion(
    encoded: &[u8],
    limits: NetworkDownloadLimits,
    budget: &HistoryReadBudget,
) -> Result<()> {
    let length: [u8; 4] = encoded
        .get(1..5)
        .ok_or_else(|| error!("Compressed V2 reply is missing the expanded length"))?
        .try_into()?;
    let expanded = u32::from_be_bytes(length) as usize;
    NetworkDownloadLimits::check_bytes(expanded, limits.expanded_bytes)?;
    rtos_block::config_read_budget::steps(
        &crate::bounded_session_derivation::ConfigBudget(budget),
        encoded.len().div_ceil(64).saturating_add(expanded.div_ceil(64)),
    )
}

/// A history decode expands no more than its reserved network graph.
fn history_v2_limits(
    mut limits: NetworkDownloadLimits,
    history: &HistoryNetworkDecode,
) -> Result<NetworkDownloadLimits> {
    let graph =
        history.graph.as_ref().ok_or_else(|| error!("Missing V2 network graph reservation"))?;
    limits.boc_cells = limits.boc_cells.min(graph.cells);
    limits.expanded_bytes = limits.expanded_bytes.min(graph.bytes);
    Ok(limits)
}

fn v2_decompression_limits(limits: NetworkDownloadLimits) -> BocDecompressionLimits {
    BocDecompressionLimits {
        bytes: limits.expanded_bytes,
        cells: limits.boc_cells,
        depth: limits.boc_depth,
    }
}

fn expand_v2_block(
    response: DataFullCompressedV2,
    state: Option<&Cell>,
    limits: NetworkDownloadLimits,
    history: Option<&HistoryReadBudget>,
) -> Result<DataFull> {
    NetworkDownloadLimits::check_bytes(response.proof.len(), limits.proof_bytes)?;
    NetworkDownloadLimits::check_bytes(response.block_compressed.len(), limits.response_bytes)?;
    if let Some(budget) = history {
        charge_v2_expansion(&response.block_compressed, limits, budget)?;
    }
    let roots =
        boc_decompress_bounded(&response.block_compressed, v2_decompression_limits(limits), state)?;
    let [root]: [Cell; 1] =
        roots.try_into().map_err(|_| error!("Compressed V2 requires one block root"))?;
    if root.level() != 0 || root.repr_hash() != response.id.root_hash() {
        fail!("Compressed V2 block root differs from the announced ID");
    }
    let flags = BocFlags::all();
    let block = if let Some(budget) = history {
        encode_history_network_boc(&root, flags, limits.block_bytes, budget)?
    } else {
        let mut output = LimitedBocOutput { bytes: Vec::new(), limit: limits.block_bytes };
        BocWriter::with_flags([root], flags)?.write(&mut output)?;
        output.bytes
    };
    Ok(DataFull::TonNode_DataFull(PlainDataFull {
        id: response.id,
        proof: response.proof,
        block,
        is_link: response.is_link,
    }))
}

fn ordinary_full_block_limits() -> NetworkDownloadLimits {
    NetworkDownloadLimits {
        wire_bytes: FULL_BLOCK_RESPONSE_BYTES + adnl::QueryResponseLimits::ENVELOPE_ALLOWANCE,
        response_bytes: FULL_BLOCK_RESPONSE_BYTES,
        expanded_bytes: MAX_COMPRESSED_SIZE,
        block_bytes: FULL_BLOCK_ARTIFACT_BYTES,
        proof_bytes: FULL_BLOCK_ARTIFACT_BYTES,
        boc_cells: 1_000_000,
        boc_depth: 1024,
    }
}

// Keep one decoding path for both network wrappers and deterministic tests.
fn decode_bounded_pair(
    id: &BlockIdExt,
    data_full: DataFull,
    limits: NetworkDownloadLimits,
    mut history: Option<HistoryNetworkDecode>,
) -> Result<(BlockStuff, BlockProofStuff)> {
    let (block_data, proof_data, is_link, roots) = match data_full {
        DataFull::TonNode_DataFull(value) => {
            if id != &value.id {
                fail!("Block with another id was received");
            }
            (value.block, value.proof, value.is_link.into(), None)
        }
        DataFull::TonNode_DataFullCompressed(value) => {
            if id != &value.id {
                fail!("Block with another id was received");
            }
            let decompressed = decompress_pair_payload(
                &value.compressed,
                limits.expanded_bytes,
                history.as_ref().map(|h| h.budget.as_ref()),
            )?;
            NetworkDownloadLimits::check_bytes(decompressed.len(), limits.expanded_bytes)?;
            let mut roots = if let Some(history) = history.as_mut() {
                history.parse(&[&decompressed])?.remove(0).roots
            } else {
                limits.parse_boc(&decompressed, limits.expanded_bytes)?.roots
            };
            if roots.len() != 2 {
                fail!("DataFullCompressed contains {} roots instead of 2", roots.len());
            }
            let proof_root = roots.remove(0);
            let block_root = roots.remove(0);
            let (proof_data, block_data) = if let Some(history) = history.as_mut() {
                (
                    encode_history_network_boc(
                        &proof_root,
                        BocFlags::None,
                        limits.proof_bytes,
                        &history.budget,
                    )?,
                    encode_history_network_boc(
                        &block_root,
                        BocFlags::all(),
                        limits.block_bytes,
                        &history.budget,
                    )?,
                )
            } else {
                let mut proof_output =
                    LimitedBocOutput { bytes: Vec::new(), limit: limits.proof_bytes };
                BocWriter::with_root(&proof_root)?.write(&mut proof_output)?;
                let mut block_output =
                    LimitedBocOutput { bytes: Vec::new(), limit: limits.block_bytes };
                BocWriter::with_flags([block_root.clone()], BocFlags::all())?
                    .write(&mut block_output)?;
                (proof_output.bytes, block_output.bytes)
            };
            (block_data, proof_data, value.is_link.into(), Some((block_root, proof_root)))
        }
        DataFull::TonNode_DataFullCompressedV2(_) => fail!("Unexpanded compressed V2 block"),
        DataFull::TonNode_DataFullEmpty => fail!("DownloadBlockFull returned DataFullEmpty"),
    };
    if let Some(history) = history.as_mut() {
        let (block_root, proof_root) = match roots {
            Some(roots) => roots,
            None => {
                NetworkDownloadLimits::check_bytes(block_data.len(), limits.block_bytes)?;
                NetworkDownloadLimits::check_bytes(proof_data.len(), limits.proof_bytes)?;
                let mut parsed = history.parse(&[&block_data, &proof_data])?;
                let block = parsed.remove(0).withdraw_single_root()?;
                let proof = parsed.remove(0).withdraw_single_root()?;
                (block, proof)
            }
        };
        let proof = BlockProofStuff::from_parsed_history_root(
            id,
            proof_data,
            is_link,
            proof_root,
            &history.budget,
        )?;
        let block = BlockStuff::from_parsed_history_root(
            id.clone(),
            Arc::new(block_data),
            block_root,
            &history.budget,
        )?;
        Ok((block, proof))
    } else {
        limits.parse_boc(&block_data, limits.block_bytes)?;
        limits.parse_boc(&proof_data, limits.proof_bytes)?;
        Ok((
            BlockStuff::deserialize_block_checked(id.clone(), Arc::new(block_data))?,
            BlockProofStuff::deserialize(id, proof_data, is_link)?,
        ))
    }
}

// Native full-block queries use the block and proof limits plus 128 bytes
// for DataFull, with the QUIC envelope charged separately.
const FULL_BLOCK_ARTIFACT_BYTES: usize = 4 << 20;
const FULL_BLOCK_RESPONSE_BYTES: usize = 2 * FULL_BLOCK_ARTIFACT_BYTES + 128;
const NEXT_BLOCK_TIMEOUT_MS: u64 = 5_000;
const NEXT_BLOCK_BATCH_COUNT: i32 = 10;
const EXACT_BLOCK_TIMEOUT_MS: u64 = 15_000;
const PROOF_PREPARE_TIMEOUT_MS: u64 = 1_000;
const PROOF_DOWNLOAD_TIMEOUT_MS: u64 = 3_000;
// PreparedProof has three fieldless constructors.
const PROOF_PREPARE_RESPONSE_BYTES: usize = std::mem::size_of::<u32>();
pub(crate) const PROOF_DOWNLOAD_BYTES: usize = 4 << 20;

fn decode_next_blocks_batch(profile: rtos_api::WireProfile, raw: &[u8]) -> Result<Vec<DataFull>> {
    // A boxed NextBlocksFull starts with the constructor and bare vector count.
    // Cap that count before the general TL decoder can allocate its entries.
    let count = raw.get(4..8).ok_or_else(|| error!("Missing nextBlocksFull count"))?;
    let count = i32::from_le_bytes(count.try_into()?);
    if !(0..=NEXT_BLOCK_BATCH_COUNT).contains(&count) {
        fail!("Invalid nextBlocksFull count {count}");
    }
    let reply: NextBlocksFull =
        profile.deserialize_value_bounded(raw, FULL_BLOCK_RESPONSE_BYTES)?;
    Ok(reply.only().blocks)
}

pub(crate) fn verify_startup_successor(
    reply: DataFull,
    predecessor: &ShardStateStuff,
) -> Result<BlockIdExt> {
    let offered = match &reply {
        DataFull::TonNode_DataFull(value) => &value.id,
        DataFull::TonNode_DataFullCompressed(value) => &value.id,
        DataFull::TonNode_DataFullCompressedV2(value) => &value.id,
        DataFull::TonNode_DataFullEmpty => fail!("Startup successor reply has no block"),
    };
    let previous = predecessor.block_id();
    if !previous.shard().is_masterchain_ext()
        || !offered.shard().is_masterchain_ext()
        || Some(offered.seq_no()) != previous.seq_no().checked_add(1)
    {
        fail!("Startup successor has invalid masterchain coordinates");
    }
    let budget = HistoryReadBudget::new(Default::default());
    let limits = NetworkDownloadLimits {
        wire_bytes: FULL_BLOCK_RESPONSE_BYTES + adnl::QueryResponseLimits::ENVELOPE_ALLOWANCE,
        response_bytes: FULL_BLOCK_RESPONSE_BYTES,
        expanded_bytes: MAX_COMPRESSED_SIZE,
        block_bytes: FULL_BLOCK_ARTIFACT_BYTES,
        proof_bytes: FULL_BLOCK_ARTIFACT_BYTES,
        boc_cells: budget.limits().cells,
        boc_depth: budget.limits().depth,
    };
    let graph = budget.reserve_network_graph()?;
    let offered = offered.clone();
    let reply = match reply {
        DataFull::TonNode_DataFullCompressedV2(value) => {
            let needs_state = boc_decompression_needs_state(&value.block_compressed)?;
            if needs_state
                && v2_predecessors(&value, limits)?.as_slice() != std::slice::from_ref(previous)
            {
                fail!("Compressed V2 startup predecessor differs from the requested block");
            }
            expand_v2_block(value, Some(predecessor.root_cell()), limits, Some(&budget))?
        }
        reply => reply,
    };
    let (block, proof) = decode_bounded_pair(
        &offered,
        reply,
        limits,
        Some(HistoryNetworkDecode { graph: Some(graph), budget: budget.clone() }),
    )?;
    if block.construct_prev_id()?.0 != *previous || proof.is_link() {
        fail!("Startup successor does not carry a full proof of the requested extension");
    }
    proof.check_with_master_state_bounded(predecessor, &budget)?;
    Ok(offered)
}

fn encode_history_network_boc(
    root: &rtos_block::Cell,
    flags: BocFlags,
    limit: usize,
    budget: &HistoryReadBudget,
) -> Result<Vec<u8>> {
    let config_budget = crate::bounded_session_derivation::ConfigBudget(budget);
    let writer = BocWriter::with_flags_bounded([root.clone()], flags, &config_budget)?;
    let length = writer.calc_boc_size();
    NetworkDownloadLimits::check_bytes(length, limit)?;
    let output = writer.write_to_vec()?;
    if output.len() != length {
        fail!("Bounded network BOC length mismatch");
    }
    Ok(output)
}

/// Per-request bounds. These limit encoded buffers and BOC cardinality, not total heap usage.
#[derive(Clone, Copy, Debug)]
pub struct NetworkDownloadLimits {
    pub wire_bytes: usize,
    pub response_bytes: usize,
    pub expanded_bytes: usize,
    pub block_bytes: usize,
    pub proof_bytes: usize,
    pub boc_cells: usize,
    pub boc_depth: u16,
}
impl NetworkDownloadLimits {
    pub fn proof(bytes: usize, cells: usize, depth: u16) -> Self {
        Self {
            wire_bytes: adnl::QueryResponseLimits::from_payload_limit(bytes).wire_bytes,
            response_bytes: bytes,
            expanded_bytes: bytes,
            block_bytes: 0,
            proof_bytes: bytes,
            boc_cells: cells,
            boc_depth: depth,
        }
    }
    fn transport(self) -> Result<adnl::QueryResponseLimits> {
        let limits = adnl::QueryResponseLimits {
            wire_bytes: self.wire_bytes,
            decoded_bytes: self.response_bytes,
        };
        limits.validate()?;
        if self.expanded_bytes > MAX_COMPRESSED_SIZE || self.boc_cells == 0 || self.boc_depth == 0 {
            fail!("Invalid bounded download limits");
        }
        Ok(limits)
    }
    fn check_bytes(actual: usize, limit: usize) -> Result<()> {
        if actual > limit {
            return Err(adnl::ResponseLimitExceeded { limit, actual }.into());
        }
        Ok(())
    }
    fn parse_boc(self, data: &[u8], max_bytes: usize) -> Result<rtos_block::BocReaderResult> {
        Self::check_bytes(data.len(), max_bytes)?;
        let mut reader = rtos_block::BocReader::new().set_max_cell_depth(self.boc_depth);
        let (header, _) = reader
            .read_header(&mut std::io::Cursor::new(data))
            .map_err(|error| error.context(BoundedBocDecodeRejected { phase: "header" }))?;
        Self::check_bytes(header.cells_count, self.boc_cells)?;
        Self::check_bytes(header.tot_cells_size, max_bytes)?;
        reader
            .read(data)
            .map_err(|error| error.context(BoundedBocDecodeRejected { phase: "graph" }))
    }
}

// Admission precedes the preflight scan, then the decoder's input/output
// work. A work unit covers at most 64 bytes, matching bounded BOC bulk work.
fn decompress_pair_payload(
    input: &[u8],
    limit: usize,
    budget: Option<&HistoryReadBudget>,
) -> Result<Vec<u8>> {
    let admit = |bytes: usize| -> Result<()> {
        if let Some(budget) = budget {
            rtos_block::config_read_budget::steps(
                &crate::bounded_session_derivation::ConfigBudget(budget),
                bytes.div_ceil(64).max(1),
            )?;
        }
        Ok(())
    };
    admit(input.len())?;
    let expanded = check_lz4_expansion(input, limit)?;
    admit(input.len())?;
    admit(expanded)?;
    lz4_decompress(input, Lz4DecompressMode::WithMaxSize(i32::try_from(limit)?))
}

// Preflight the raw LZ4 block without allocating its advertised output.
fn check_lz4_expansion(input: &[u8], limit: usize) -> Result<usize> {
    fn length(input: &[u8], pos: &mut usize, initial: usize) -> Result<usize> {
        let mut value = initial;
        if initial == 15 {
            loop {
                let next = *input.get(*pos).ok_or_else(|| error!("Truncated LZ4 length"))? as usize;
                *pos += 1;
                value = value.checked_add(next).ok_or_else(|| error!("LZ4 length overflow"))?;
                if next != 255 {
                    break;
                }
            }
        }
        Ok(value)
    }
    let mut pos = 0;
    let mut output = 0usize;
    while pos < input.len() {
        let token = input[pos];
        pos += 1;
        let literals = length(input, &mut pos, (token >> 4) as usize)?;
        output = output.checked_add(literals).ok_or_else(|| error!("LZ4 length overflow"))?;
        NetworkDownloadLimits::check_bytes(output, limit)?;
        pos = pos.checked_add(literals).ok_or_else(|| error!("LZ4 length overflow"))?;
        if pos > input.len() {
            fail!("Truncated LZ4 literals");
        }
        if pos == input.len() {
            break;
        }
        let offset = input.get(pos..pos + 2).ok_or_else(|| error!("Truncated LZ4 offset"))?;
        let offset = u16::from_le_bytes([offset[0], offset[1]]) as usize;
        if offset == 0 || offset > output {
            fail!("Invalid LZ4 offset");
        }
        pos += 2;
        let matched = length(input, &mut pos, (token & 15) as usize)?;
        output = output
            .checked_add(matched)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| error!("LZ4 length overflow"))?;
        NetworkDownloadLimits::check_bytes(output, limit)?;
    }
    Ok(output)
}

struct LimitedBocOutput {
    bytes: Vec<u8>,
    limit: usize,
}
impl std::io::Write for LimitedBocOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let actual = self.bytes.len().saturating_add(bytes.len());
        if actual > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                adnl::ResponseLimitExceeded { limit: self.limit, actual },
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Wrapper for OverlayClient that provides methods for performing fullnode network requests
/// Processed and sent external-message hashes are bulk-cleared this often.
pub const EXT_MESSAGE_HASHES_LIFETIME: Duration = Duration::from_secs(60);

struct ExtMessageHashes {
    processed: HashSet<[u8; 32]>,
    mine: HashSet<[u8; 32]>,
    cleared: Instant,
}

/// External-message state of one public shard overlay, kept across overlay
/// recreation: payload hashes processed or sent by this node, and the
/// node-wide switch that stops rebroadcasting external messages.
pub struct ShardExtMessages {
    engine: Arc<dyn EngineOperations>,
    disabled: Arc<AtomicBool>,
    hashes: Mutex<ExtMessageHashes>,
}

impl ShardExtMessages {
    pub fn new(engine: Arc<dyn EngineOperations>, disabled: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            engine,
            disabled,
            hashes: Mutex::new(ExtMessageHashes {
                processed: HashSet::new(),
                mine: HashSet::new(),
                cleared: Instant::now(),
            }),
        })
    }

    fn hashes(&self) -> Result<std::sync::MutexGuard<'_, ExtMessageHashes>> {
        let mut hashes =
            self.hashes.lock().map_err(|_| error!("External message hashes lock poisoned"))?;
        if hashes.cleared.elapsed() >= EXT_MESSAGE_HASHES_LIFETIME {
            hashes.processed.clear();
            hashes.mine.clear();
            hashes.cleared = Instant::now();
        }
        Ok(hashes)
    }

    pub fn broadcast_disabled(&self) -> bool {
        self.disabled.load(Ordering::Acquire)
    }

    /// Send side: whether this node may broadcast `data`; a sent message is
    /// recorded so its echo is not processed again.
    pub fn admit_send(&self, data: &[u8]) -> Result<bool> {
        if self.broadcast_disabled() {
            return Ok(false);
        }
        let hash = sha256_digest(data);
        let mut hashes = self.hashes()?;
        if hashes.processed.contains(&hash) {
            return Ok(false);
        }
        hashes.mine.insert(hash);
        Ok(true)
    }

    /// Receive side of an external message broadcast. The hash is recorded
    /// before admission, so a refused payload is not processed again within
    /// the window; this node's own messages are approved unprocessed.
    pub async fn process(
        &self,
        active: bool,
        src: &Arc<KeyId>,
        message: rtos_api::ton::ton_node::broadcast::ExternalMessageBroadcast,
    ) -> Result<()> {
        if !active {
            fail!("cannot process broadcast: shard is not active");
        }
        let hash = sha256_digest(&message.message.data);
        {
            let mut hashes = self.hashes()?;
            if !hashes.processed.insert(hash) {
                fail!("duplicate external message broadcast");
            }
            if hashes.mine.contains(&hash) {
                return Ok(());
            }
        }
        if !self.engine.check_sync().await? {
            fail!("node not synced");
        }
        let limits = self.engine.ext_msg_limits().await?;
        crate::ext_messages::check_external_message(&message.message.data, limits)?;
        self.engine.process_ext_msg_broadcast(message, src.clone()).await;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn age_hashes_for_test(&self, by: Duration) {
        let mut hashes = self.hashes.lock().unwrap();
        hashes.cleared = hashes.cleared.checked_sub(by).unwrap();
    }
}

/// Application check of a public shard overlay: only external message
/// broadcasts can be approved. With rebroadcasting disabled the message is
/// still processed locally but the relay is refused.
pub struct ShardExtMessageCheck {
    messages: Arc<ShardExtMessages>,
    active: Box<dyn Fn() -> bool + Send + Sync>,
    wire_profile: rtos_api::WireProfile,
}

impl ShardExtMessageCheck {
    pub fn new(
        messages: Arc<ShardExtMessages>,
        active: Box<dyn Fn() -> bool + Send + Sync>,
        wire_profile: rtos_api::WireProfile,
    ) -> Self {
        Self { messages, active, wire_profile }
    }
}

#[async_trait::async_trait]
impl adnl::PublicBroadcastCheck for ShardExtMessageCheck {
    async fn check_broadcast(&self, source: &Arc<KeyId>, data: &[u8]) -> Result<()> {
        let Ok(Broadcast::TonNode_ExternalMessageBroadcast(message)) =
            self.wire_profile.deserialize_typed::<Broadcast>(data)
        else {
            fail!("only external message broadcasts can be checked");
        };
        let disabled = self.messages.broadcast_disabled();
        let processed = self.messages.process((self.active)(), source, message).await;
        if disabled {
            fail!("rebroadcasting external messages is disabled");
        }
        processed
    }
}

pub struct FullNodeOverlayClient {
    #[cfg(test)]
    test_consumer_gate: std::sync::Mutex<Option<Arc<super::test_broadcast_faults::ConsumerGate>>>,
    #[cfg(test)]
    test_single_next_block: std::sync::atomic::AtomicBool,
    active_peers: lockfree::set::Set<Arc<KeyId>>,
    engine: Arc<dyn EngineOperations>,
    client: Arc<OverlayClient>,
    ext_messages: OnceLock<Arc<ShardExtMessages>>,
    shard: ShardIdent,
    tasks: Arc<OwnedTasks>,
    #[cfg(test)]
    exit_gate: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

/// An ordinary masterchain response, decoded one block at a time by its owner.
pub struct NativeNextBlocks {
    client: Arc<FullNodeOverlayClient>,
    peer: Arc<Neighbour>,
    pub(crate) entries: Vec<DataFull>,
}

impl NativeNextBlocks {
    pub(crate) async fn decode(
        &self,
        engine: &Arc<dyn EngineOperations>,
        entry: DataFull,
        previous: &BlockIdExt,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        let result = FullNodeOverlayClient::expand_v2_response(
            engine,
            entry,
            None,
            Some(previous),
            ordinary_full_block_limits(),
            None,
        )
        .await
        .and_then(|entry| FullNodeOverlayClient::decode_next_block(entry, self.peer.id(), true));
        if result.is_ok() {
            self.client.active_peers.insert(self.peer.id().clone()).ok();
        } else {
            self.client.active_peers.remove(self.peer.id());
        }
        result
    }
}

impl FullNodeOverlayClient {
    const TIMEOUT_PREPARE: u64 = 6000; // Milliseconds

    const STATE_SIZE_ANSWER_BYTES: usize = 1024;
    const STATE_PREPARE_ANSWER_BYTES: usize = 8 << 10;
    const TIMEOUT_STATE_PREPARE: u64 = 1_000;
    const TIMEOUT_WHOLE_STATE_SIZE: u64 = 3_000;
    const TIMEOUT_STATE_SLICE: u64 = 20_000;
    const FAN_OUT_PEERS: usize = 5;

    pub(crate) fn new(
        engine: Arc<dyn EngineOperations>,
        client: Arc<OverlayClient>,
        shard: ShardIdent,
        owner: Arc<OwnedTasks>,
    ) -> Result<Arc<Self>> {
        let subscription = match client.subscribe_broadcast() {
            Ok(subscription) => subscription,
            Err(error) => {
                let _ = client.delete();
                return Err(error);
            }
        };
        let fnc = Arc::new(Self {
            #[cfg(test)]
            test_consumer_gate: std::sync::Mutex::new(None),
            #[cfg(test)]
            test_single_next_block: std::sync::atomic::AtomicBool::new(false),
            active_peers: lockfree::set::Set::new(),
            engine,
            client,
            ext_messages: OnceLock::new(),
            shard,
            #[cfg(test)]
            exit_gate: std::sync::Mutex::new(None),
            tasks: Arc::new(OwnedTasks::child(owner.clone(), owner.cancellation().child_token())),
        });
        if let Err(error) = fnc.clone().listen_broadcasts(subscription) {
            fnc.stop();
            return Err(error);
        }
        Ok(fnc)
    }

    #[cfg(test)]
    pub(crate) fn pause_test_consumer(&self) -> Arc<super::test_broadcast_faults::ConsumerGate> {
        let gate = super::test_broadcast_faults::ConsumerGate::new();
        *self.test_consumer_gate.lock().unwrap() = Some(gate.clone());
        gate
    }

    /// Fixture blocks signed in an encoding other than the collator's lose
    /// their file hash in compressed batch entries, as they would with a native
    /// sender. Such fixtures request one successor at a time.
    #[cfg(test)]
    pub(crate) fn request_single_next_blocks(&self) {
        self.test_single_next_block.store(true, std::sync::atomic::Ordering::Release);
    }

    pub(crate) async fn query_next_block_full_over_quic(
        &self,
        predecessor: &BlockIdExt,
        peer: &Arc<KeyId>,
        timeout_ms: u64,
    ) -> Result<DataFull> {
        let request = DownloadNextBlockFull { prev_block: predecessor.clone() }.into_tl_object();
        self.query_block_over_native_quic(request, peer, timeout_ms).await
    }

    async fn query_block_over_native_quic(
        &self,
        request: rtos_api::TLObject,
        peer: &Arc<KeyId>,
        timeout_ms: u64,
    ) -> Result<DataFull> {
        let raw = self.query_block_response_over_native_quic(request, peer, timeout_ms).await?;
        self.client.network_context().stack.overlay.wire_profile().deserialize_value(&raw)
    }

    async fn query_block_response_over_native_quic(
        &self,
        request: rtos_api::TLObject,
        peer: &Arc<KeyId>,
        timeout_ms: u64,
    ) -> Result<Vec<u8>> {
        let overlay = &self.client.network_context().stack.overlay;
        let raw = tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            overlay.query_via_quic_bounded(
                peer,
                &request.into(),
                &KeyId::from_data(*self.client.id().data()),
                Some(timeout_ms),
                FULL_BLOCK_RESPONSE_BYTES + adnl::QueryResponseLimits::ENVELOPE_ALLOWANCE,
            ),
        )
        .await??
        .ok_or_else(|| error!("No full block reply from {peer}"))?;
        NetworkDownloadLimits::check_bytes(raw.len(), FULL_BLOCK_RESPONSE_BYTES)?;
        Ok(raw)
    }

    async fn query_block_bytes_over_native_quic(
        &self,
        request: rtos_api::TLObject,
        peer: &Arc<KeyId>,
        timeout_ms: u64,
        limits: adnl::QueryResponseLimits,
    ) -> Result<Vec<u8>> {
        let overlay = &self.client.network_context().stack.overlay;
        tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            overlay.query_via_quic_bounded_once(
                peer,
                &request.into(),
                &KeyId::from_data(*self.client.id().data()),
                Some(timeout_ms),
                adnl::QueryResponseLimits {
                    wire_bytes: limits.wire_bytes.min(rtos_api::MAX_QUIC_ENVELOPE_BYTES),
                    decoded_bytes: limits.decoded_bytes,
                },
            ),
        )
        .await??
        .ok_or_else(|| error!("No full block reply from {peer}"))
    }

    pub fn overlay_client(&self) -> &Arc<OverlayClient> {
        &self.client
    }

    #[cfg(test)]
    pub(crate) fn test_active_peers(&self) -> Vec<Arc<KeyId>> {
        self.active_peers.iter().map(|peer| peer.clone()).collect()
    }

    #[cfg(test)]
    pub(crate) fn test_mark_active(&self, peer: &Arc<KeyId>) {
        self.active_peers.insert(peer.clone()).ok();
    }

    pub fn shard(&self) -> &ShardIdent {
        &self.shard
    }

    /// Route received external messages through the shard's state.
    pub(crate) fn set_ext_messages(&self, messages: Arc<ShardExtMessages>) -> Result<()> {
        self.ext_messages
            .set(messages)
            .map_err(|_| error!("External message state is already installed"))
    }

    pub(crate) fn ext_messages(&self) -> Option<&Arc<ShardExtMessages>> {
        self.ext_messages.get()
    }

    #[cfg(test)]
    pub(crate) fn hold_listener_exit(&self) -> tokio::sync::oneshot::Sender<()> {
        let (release, gate) = tokio::sync::oneshot::channel();
        *self.exit_gate.lock().unwrap() = Some(gate);
        release
    }

    pub fn stop(&self) {
        self.tasks.stop();
        let _ = self.client.delete();
    }

    pub async fn stop_and_wait(&self) -> Result<()> {
        self.stop();
        let (listener, client) = tokio::join!(self.tasks.wait(), self.client.stop_and_wait());
        if listener.is_err() || client.is_err() {
            fail!("Public overlay shutdown: listener={listener:?}; client={client:?}");
        }
        Ok(())
    }

    fn listen_broadcasts(
        self: Arc<Self>,
        mut subscription: adnl::BroadcastSubscription,
    ) -> Result<()> {
        let tasks = self.tasks.clone();
        tasks.spawn("public overlay broadcast listener", async move {
            log::debug!("Started listening broadcasts for shard {}", self.shard());
            loop {
                if self.engine.check_stop() || self.tasks.cancellation().is_cancelled() {
                    break;
                }
                if !self.overlay_client().is_active() {
                    tokio::select! {
                        _ = self.tasks.cancellation().cancelled() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                    }
                    continue;
                }
                if self.overlay_client().is_died() {
                    log::warn!("Overlay client {} is dead", self.shard());
                    return;
                }
                // The reference shard overlay processes every broadcast while
                // the shard is active, synced or not: pausing would leave the
                // bounded broadcast queue full and drop Plumtree deliveries.
                #[cfg(test)]
                {
                    let gate = self.test_consumer_gate.lock().unwrap().clone();
                    if let Some(gate) = gate {
                        if !gate.hold(&self.client.cancellation_token()).await {
                            break;
                        }
                    }
                }
                let broadcast = tokio::select! {
                    biased;
                    _ = self.tasks.cancellation().cancelled() => break,
                    result = self.overlay_client().wait_broadcast(&mut subscription) => result,
                };
                match broadcast {
                    Err(e) => {
                        log::error!("Error while wait_broadcast for shard {}: {e}", self.shard());
                        // Wait for the graceful loop exit
                        tokio::select! {
                            _ = self.tasks.cancellation().cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                        }
                    }
                    Ok(None) => {
                        log::warn!("wait_broadcast finished.");
                        break;
                    }
                    Ok(Some((broadcast, src, received_bytes))) => {
                        log::trace!(
                            "Received broadcast {:08x} in public overlay {} shard {} from {src}",
                            broadcast.bare_object().constructor(),
                            self.client.id(),
                            self.shard
                        );
                        if let Err(e) =
                            self.process_broadcast(&src, broadcast, received_bytes).await
                        {
                            log::warn!(
                                "Error while processing broadcast from {src} \
                                in public overlay {} for shard {}: {e}",
                                self.client.id(),
                                self.shard()
                            );
                        }
                    }
                }
            }
            #[cfg(test)]
            {
                let gate = self.exit_gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    let _ = gate.await;
                }
            }
        })?;
        Ok(())
    }

    async fn process_broadcast(
        &self,
        src: &Arc<KeyId>,
        broadcast: Broadcast,
        received_bytes: usize,
    ) -> Result<()> {
        match broadcast {
            Broadcast::TonNode_BlockFinalityBroadcast(broadcast) => {
                self.engine.clone().process_block_finality_broadcast(
                    broadcast, src.clone(), received_bytes,
                ).await?;
            }
            Broadcast::TonNode_BlockBroadcast(broadcast) => {
                self.engine.clone().process_block_broadcast(broadcast, src.clone())
            }
            Broadcast::TonNode_ExternalMessageBroadcast(broadcast) => {
                match self.ext_messages.get() {
                    // Delivery takes the same path as the application check,
                    // whose own hash makes an already checked copy a duplicate.
                    Some(messages) => {
                        if let Err(error) =
                            messages.process(self.client.is_active(), src, broadcast).await
                        {
                            log::debug!("External message broadcast from {src}: {error}");
                        }
                    }
                    None => self.engine.process_ext_msg_broadcast(broadcast, src.clone()).await,
                }
            }
            Broadcast::TonNode_IhrMessageBroadcast(broadcast) => {
                log::debug!("Skipped TonNode_IhrMessageBroadcast from {src}: {broadcast:?}")
            }
            Broadcast::TonNode_NewShardBlockBroadcast(broadcast) => {
                self.engine.clone().process_new_shard_block_broadcast(broadcast, src.clone())
            }
            Broadcast::TonNode_BlockBroadcastCompressed(broadcast) => {
                match decompress_block_broadcast(broadcast, self.client.network_context().stack.overlay.wire_profile()) {
                    Err(e) => log::error!("Error decompressing block broadcast: {e}"),
                    Ok(b) => self.engine.clone().process_block_broadcast(b, src.clone()),
                }
            }
            Broadcast::TonNode_BlockBroadcastCompressedV2(broadcast) => {
                match decompress_block_broadcast_v2(broadcast) {
                    Err(e) => log::error!("Error decompressing block broadcast V2: {e}"),
                    Ok(b) => self.engine.clone().process_block_broadcast_v2(b, src.clone()),
                }
            }
            Broadcast::TonNode_NewBlockCandidateBroadcast(broadcast) => {
                log::debug!(
                    "NewBlockCandidateBroadcast {} (overlay {}) received from {src}",
                    broadcast.id,
                    self.client.id()
                );
                check_block_candidate_data(&broadcast)?;
                self.engine.cache_block_candidate(
                    &broadcast.id,
                    broadcast.catchain_seqno as u32,
                    broadcast.validator_set_hash as u32,
                    broadcast.collator_signature.try_into().unwrap_or_default(),
                    broadcast.data,
                )?;
            }
            Broadcast::TonNode_NewBlockCandidateBroadcastCompressed(broadcast) => {
                log::debug!(
                    "NewBlockCandidateBroadcastCompressed {} (overlay {}) received from {src}",
                    broadcast.id,
                    self.client.id()
                );
                let data = decompress_and_check_candidate_data(&broadcast)?;
                self.engine.cache_block_candidate(
                    &broadcast.id,
                    broadcast.catchain_seqno as u32,
                    broadcast.validator_set_hash as u32,
                    broadcast.collator_signature.try_into().unwrap_or_default(),
                    data,
                )?;
            }
            Broadcast::TonNode_NewBlockCandidateBroadcastCompressedV2(_broadcast) => log::warn!(
                "NewBlockCandidateBroadcastCompressedV2 from {src} is not supported in public overlay {}",
                self.client.id()
            ),
            Broadcast::TonNode_OutMsgQueueProofBroadcast(_) => log::debug!(
                "OutMsgQueueProofBroadcast from {src} is not supported in public overlay {}",
                self.client.id()
            ),
        }
        Ok(())
    }

    // tonNode.prepareBlockProof block:tonNode.blockIdExt allow_partial:Bool = tonNode.PreparedProof;
    // tonNode.preparedProofEmpty = tonNode.PreparedProof;
    // tonNode.preparedProof = tonNode.PreparedProof;
    // tonNode.preparedProofLink = tonNode.PreparedProof;
    //
    // tonNode.downloadBlockProof block:tonNode.blockIdExt = tonNode.Data;
    // tonNode.downloadBlockProofLink block:tonNode.blockIdExt = tonNode.Data;
    pub async fn download_block_proof(
        &self,
        block_id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
    ) -> Result<BlockProofStuff> {
        let (proof, is_link) =
            self.download_proof_bytes(block_id, is_link, key_block, None, None).await?;
        BlockProofStuff::deserialize(block_id, proof, is_link)
    }

    async fn query_proof_bytes_over_native_quic(
        &self,
        request: rtos_api::TLObject,
        peer: &Arc<KeyId>,
        timeout_ms: u64,
        limits: adnl::QueryResponseLimits,
    ) -> Result<Vec<u8>> {
        let overlay = &self.client.network_context().stack.overlay;
        tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            overlay.query_via_quic_bounded_once(
                peer,
                &request.into(),
                &KeyId::from_data(*self.client.id().data()),
                Some(timeout_ms),
                limits,
            ),
        )
        .await??
        .ok_or_else(|| error!("No proof reply from {peer}"))
    }

    async fn download_proof_bytes(
        &self,
        block_id: &BlockIdExt,
        allow_partial: bool,
        key_block: bool,
        transport: Option<adnl::QueryResponseLimits>,
        native_peer: Option<&Arc<Neighbour>>,
    ) -> Result<(Vec<u8>, bool)> {
        let profile = self.client.network_context().stack.overlay.wire_profile();
        let native_quic = profile == rtos_api::WireProfile::T0;
        if native_peer.is_some() && !native_quic {
            fail!("Explicit T0 key-proof peer requires the T0 wire profile");
        }
        let prepare = if key_block {
            PrepareKeyBlockProof { block: block_id.clone(), allow_partial: allow_partial.into() }
                .into_tl_object()
        } else {
            PrepareBlockProof { block: block_id.clone(), allow_partial: allow_partial.into() }
                .into_tl_object()
        };
        let (prepared, peer): (PreparedProof, _) = if native_quic {
            let peer = match native_peer {
                Some(peer) => peer.clone(),
                None => self.client.choose_peer(None).await?.0,
            };
            let response = self
                .query_proof_bytes_over_native_quic(
                    prepare,
                    peer.id(),
                    PROOF_PREPARE_TIMEOUT_MS,
                    adnl::QueryResponseLimits::from_payload_limit(PROOF_PREPARE_RESPONSE_BYTES),
                )
                .await?;
            (profile.deserialize_value(&response)?, peer)
        } else {
            self.client
                .send_adnl_query(&prepare.into(), None, Some(Self::TIMEOUT_PREPARE), None)
                .await?
        };
        let is_link = match prepared {
            PreparedProof::TonNode_PreparedProofEmpty => {
                fail!("Got `TonNode_PreparedProofEmpty` from {}", peer.id())
            }
            PreparedProof::TonNode_PreparedProof => false,
            PreparedProof::TonNode_PreparedProofLink => {
                if native_quic && !allow_partial {
                    fail!(
                        "{} replied with a proof link when a full proof was requested",
                        peer.id()
                    );
                }
                true
            }
        };
        let request = match (key_block, is_link) {
            (false, false) => DownloadBlockProof { block: block_id.clone() }.into_tl_object(),
            (false, true) => DownloadBlockProofLink { block: block_id.clone() }.into_tl_object(),
            (true, false) => DownloadKeyBlockProof { block: block_id.clone() }.into_tl_object(),
            (true, true) => DownloadKeyBlockProofLink { block: block_id.clone() }.into_tl_object(),
        };
        let proof = if native_quic {
            let native = adnl::QueryResponseLimits::from_payload_limit(PROOF_DOWNLOAD_BYTES);
            let limits = match transport {
                Some(limits) => adnl::QueryResponseLimits {
                    wire_bytes: limits.wire_bytes.min(native.wire_bytes),
                    decoded_bytes: limits.decoded_bytes.min(native.decoded_bytes),
                },
                None => native,
            };
            self.query_proof_bytes_over_native_quic(
                request,
                peer.id(),
                PROOF_DOWNLOAD_TIMEOUT_MS,
                limits,
            )
            .await?
        } else if let Some(limits) = transport {
            self.client.send_rldp_query_raw_bounded(&request.into(), &peer, 0, true, limits).await?
        } else {
            self.client.send_rldp_query_raw(&request.into(), &peer, 0, true).await?
        };
        Ok((proof, is_link))
    }

    pub async fn download_block_proof_bounded(
        &self,
        block_id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
        limits: NetworkDownloadLimits,
    ) -> Result<BlockProofStuff> {
        self.download_block_proof_bounded_inner(block_id, is_link, key_block, limits, None).await
    }
    pub(crate) async fn download_block_proof_history(
        &self,
        block_id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
        limits: NetworkDownloadLimits,
        budget: Arc<HistoryReadBudget>,
        graph: NetworkGraphReservation,
    ) -> Result<BlockProofStuff> {
        self.download_block_proof_bounded_inner(
            block_id,
            is_link,
            key_block,
            limits,
            Some(HistoryNetworkDecode { budget, graph: Some(graph) }),
        )
        .await
    }
    async fn download_block_proof_bounded_inner(
        &self,
        block_id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
        limits: NetworkDownloadLimits,
        mut history: Option<HistoryNetworkDecode>,
    ) -> Result<BlockProofStuff> {
        let transport = limits.transport()?;
        let (proof, is_link) =
            self.download_proof_bytes(block_id, is_link, key_block, Some(transport), None).await?;
        NetworkDownloadLimits::check_bytes(proof.len(), limits.proof_bytes)?;
        if let Some(history) = history.as_mut() {
            let root = history.parse(&[&proof])?.remove(0).withdraw_single_root()?;
            BlockProofStuff::from_parsed_history_root(
                block_id,
                proof,
                is_link,
                root,
                &history.budget,
            )
        } else {
            limits.parse_boc(&proof, limits.proof_bytes)?;
            BlockProofStuff::deserialize(block_id, proof, is_link)
        }
    }

    // tonNode.prepareBlock block:tonNode.blockIdExt = tonNode.Prepared;
    // tonNode.downloadBlockFull block:tonNode.blockIdExt = tonNode.DataFull;
    // tonNode.dataFull id:tonNode.blockIdExt proof:bytes block:bytes is_link:Bool = tonNode.DataFull;
    // tonNode.dataFullEmpty = tonNode.DataFull;
    //
    // tonNode.downloadBlock block:tonNode.blockIdExt = tonNode.Data; DEPRECATED?
    async fn expand_v2_response(
        engine: &Arc<dyn EngineOperations>,
        response: DataFull,
        expected: Option<&BlockIdExt>,
        previous: Option<&BlockIdExt>,
        limits: NetworkDownloadLimits,
        history: Option<&mut HistoryNetworkDecode>,
    ) -> Result<DataFull> {
        let DataFull::TonNode_DataFullCompressedV2(response) = response else {
            return Ok(response);
        };
        if expected.is_some_and(|expected| expected != &response.id) {
            fail!("Compressed V2 reply has another block ID");
        }
        if let Some(previous) = previous {
            if !response.id.shard().is_masterchain_ext()
                || previous.seq_no().checked_add(1) != Some(response.id.seq_no())
                || matches!(response.is_link, rtos_api::ton::Bool::BoolTrue)
            {
                fail!("Compressed V2 reply is not a full proof of the requested successor");
            }
        }
        // Everything checkable without state is checked before any state is
        // read: the sizes, the compressed header and the proof's predecessors.
        let precheck_limits = match history.as_deref() {
            Some(history) => history_v2_limits(limits, history)?,
            None => limits,
        };
        let header = tokio::task::block_in_place(|| {
            NetworkDownloadLimits::check_bytes(response.proof.len(), limits.proof_bytes)?;
            NetworkDownloadLimits::check_bytes(
                response.block_compressed.len(),
                limits.response_bytes,
            )?;
            if let Some(history) = history.as_deref() {
                // The header check expands the payload once more; charge it
                // like the decode that follows.
                if matches!(response.block_compressed.first(), Some(1 | 2)) {
                    charge_v2_expansion(
                        &response.block_compressed,
                        precheck_limits,
                        &history.budget,
                    )?;
                }
            }
            boc_decompression_precheck(
                &response.block_compressed,
                v2_decompression_limits(precheck_limits),
            )
        })?;
        if header.roots.is_some_and(|roots| roots != 1) {
            fail!("Compressed V2 requires one block root");
        }
        // Neither the native nor this node's provider sends a state-assisted
        // reply to an exact-block request; only successor replies carry one.
        // Refusing it here, before any state is read, fails over to another
        // peer instead of waiting for a predecessor state nothing produces.
        if header.needs_state && previous.is_none() {
            fail!("Compressed V2 reply for an exact block needs a predecessor state");
        }
        if let Some(history) = history {
            return tokio::task::block_in_place(|| {
                expand_v2_block(response, None, precheck_limits, Some(&history.budget))
            });
        }
        if !header.needs_state {
            return tokio::task::block_in_place(|| expand_v2_block(response, None, limits, None));
        }
        // Only a successor reply reaches here: its predecessor is the block the
        // caller has just applied.
        let previous =
            previous.ok_or_else(|| error!("Compressed V2 reply needs a predecessor state"))?;
        let predecessors = tokio::task::block_in_place(|| v2_predecessors(&response, limits))?;
        if predecessors.as_slice() != std::slice::from_ref(previous) {
            fail!("Compressed V2 reply has a different predecessor");
        }
        // As the native wait_state_by_prev_blocks, the wait is bounded. It
        // only waits for local state: a spawned predecessor download would
        // outlive that bound, and every retry would start another.
        let timeout_ms = 5_000;
        let pinned = tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            Self::load_v2_predecessor(engine, previous, timeout_ms),
        )
        .await??;
        tokio::task::block_in_place(|| {
            expand_v2_block(response, Some(pinned.state().root_cell()), limits, None)
        })
    }

    async fn load_v2_predecessor(
        engine: &Arc<dyn EngineOperations>,
        id: &BlockIdExt,
        timeout_ms: u64,
    ) -> Result<crate::shard_states_keeper::PinnedShardStateGuard> {
        match engine.load_and_pin_state(id).await {
            Ok(state) => Ok(state),
            Err(_) => {
                engine.clone().wait_state(id, Some(timeout_ms), false).await?;
                engine.load_and_pin_state(id).await
            }
        }
    }

    pub async fn download_block_full(
        &self,
        id: &BlockIdExt,
        fan_out_prepare: bool,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        let native_quic =
            self.client.network_context().stack.overlay.wire_profile() == rtos_api::WireProfile::T0;
        let (peer, was_active) = if fan_out_prepare && !native_quic {
            // Probe FAN_OUT_PEERS in parallel with PrepareBlock; pick the
            // first peer that says it has the block, then RLDP from it.
            // The fan-out helper deliberately does not insert the winner into
            // active_peers — promotion happens below on full success.
            let request = PrepareBlock { block: id.clone() }.into_tl_object().into();
            let (_prepare, peer): (Prepared, _) = self
                .client
                .send_adnl_query_fan_out(
                    &request,
                    Self::FAN_OUT_PEERS,
                    Some(Self::TIMEOUT_PREPARE),
                    |p: &Prepared| matches!(p, &Prepared::TonNode_Prepared),
                    &self.active_peers,
                )
                .await?;
            (peer, false)
        } else {
            self.client.choose_peer(Some(&self.active_peers)).await?
        };
        log::debug!("download_block_full: querying peer {}, id: {}", peer.id(), id);
        let request = DownloadBlockFull { block: id.clone() };
        let result = if native_quic {
            self.query_block_over_native_quic(
                request.into_tl_object(),
                peer.id(),
                EXACT_BLOCK_TIMEOUT_MS,
            )
            .await
        } else {
            let request = TaggedObject {
                object: request,
                #[cfg(feature = "telemetry")]
                tag: DownloadBlockFull::constructor_const(),
            };
            self.client.send_rldp_query_typed(&request, &peer, 0, true).await
        };
        if native_quic {
            self.client.neighbours().record_quic_query(&peer, result.is_ok());
        }
        log::debug!(
            "download_block_full: got {}, peer {}, id: {}",
            if result.is_ok() { "OK" } else { "ERR" },
            peer.id(),
            id
        );
        let data_full: DataFull = result.inspect_err(|_| {
            self.active_peers.remove(peer.id());
        })?;
        let data_full = Self::expand_v2_response(
            &self.engine,
            data_full,
            Some(id),
            None,
            ordinary_full_block_limits(),
            None,
        )
        .await
        .inspect_err(|_| {
            self.active_peers.remove(peer.id());
        })?;
        let block_id = id.clone();
        let deserialized: Result<Option<(BlockStuff, BlockProofStuff)>> =
            tokio::task::block_in_place(|| {
                let id = block_id;
                let (block_data, proof_data, is_link) = match data_full {
                    DataFull::TonNode_DataFull(data_full) => {
                        if id != data_full.id {
                            fail!("Block with another id was received");
                        }
                        (data_full.block, data_full.proof, data_full.is_link.into())
                    }
                    DataFull::TonNode_DataFullCompressed(data_full) => {
                        if id != data_full.id {
                            fail!("Block with another id was received");
                        }
                        let decompressed = lz4_decompress(
                            &data_full.compressed,
                            Lz4DecompressMode::WithMaxSize(MAX_COMPRESSED_SIZE as i32),
                        )?;
                        let mut roots = read_boc(&decompressed)?.roots;
                        if roots.len() != 2 {
                            fail!("DataFullCompressed contains {} roots instead of 2", roots.len());
                        }
                        let proof_data = write_boc(&roots.remove(0))?;
                        // Block's boc here must be serialized absolutely
                        // the same way as in collator, because of file hash concept.
                        let mut block_data = Vec::new();
                        BocWriter::with_flags(roots, BocFlags::all())?.write(&mut block_data)?;
                        (block_data, proof_data, data_full.is_link.into())
                    }
                    DataFull::TonNode_DataFullCompressedV2(_) => {
                        fail!("Unexpanded compressed V2 block")
                    }
                    DataFull::TonNode_DataFullEmpty => {
                        return Ok(None);
                    }
                };
                if native_quic && id.shard().is_masterchain() && is_link {
                    fail!("{} does not have a full proof for masterchain block {}", peer.id(), id);
                }
                let proof =
                    BlockProofStuff::deserialize(&id, proof_data, is_link).map_err(|e| {
                        error!("Error deserializing block proof from {}: {}", peer.id(), e)
                    })?;
                let block = BlockStuff::deserialize_block_checked(id, Arc::new(block_data))
                    .map_err(|e| error!("Error deserializing block from {}: {}", peer.id(), e))?;
                Ok(Some((block, proof)))
            });
        match deserialized {
            Ok(Some(pair)) => {
                if !was_active {
                    self.active_peers.insert(peer.id().clone()).ok();
                }
                Ok(pair)
            }
            // An empty answer is "not ready", not a fault of the peer.
            Ok(None) => fail!("{} does not have block {} yet", peer.id(), id),
            Err(e) => {
                self.active_peers.remove(peer.id());
                Err(e)
            }
        }
    }

    pub async fn download_block_full_bounded(
        &self,
        id: &BlockIdExt,
        fan_out_prepare: bool,
        limits: NetworkDownloadLimits,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        self.download_block_full_bounded_inner(id, fan_out_prepare, limits, None).await
    }
    pub(crate) async fn download_block_full_history(
        &self,
        id: &BlockIdExt,
        fan_out_prepare: bool,
        limits: NetworkDownloadLimits,
        budget: Arc<HistoryReadBudget>,
        graph: NetworkGraphReservation,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        self.download_block_full_bounded_inner(
            id,
            fan_out_prepare,
            limits,
            Some(HistoryNetworkDecode { budget, graph: Some(graph) }),
        )
        .await
    }
    async fn download_block_full_bounded_inner(
        &self,
        id: &BlockIdExt,
        fan_out_prepare: bool,
        limits: NetworkDownloadLimits,
        mut history: Option<HistoryNetworkDecode>,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        let transport = limits.transport()?;
        let profile = self.client.network_context().stack.overlay.wire_profile();
        let native_quic = profile == rtos_api::WireProfile::T0;
        let (peer, was_active) = if fan_out_prepare && !native_quic {
            // Probe FAN_OUT_PEERS in parallel with PrepareBlock; pick the
            // first peer that says it has the block, then RLDP from it.
            // The fan-out helper deliberately does not insert the winner into
            // active_peers — promotion happens below on full success.
            let request = PrepareBlock { block: id.clone() }.into_tl_object().into();
            let (_prepare, peer): (Prepared, _) = self
                .client
                .send_adnl_query_fan_out(
                    &request,
                    Self::FAN_OUT_PEERS,
                    Some(Self::TIMEOUT_PREPARE),
                    |p: &Prepared| matches!(p, &Prepared::TonNode_Prepared),
                    &self.active_peers,
                )
                .await?;
            (peer, false)
        } else {
            self.client.choose_peer(Some(&self.active_peers)).await?
        };
        let request = DownloadBlockFull { block: id.clone() };
        let result = if native_quic {
            self.query_block_bytes_over_native_quic(
                request.into_tl_object(),
                peer.id(),
                EXACT_BLOCK_TIMEOUT_MS,
                transport,
            )
            .await
        } else {
            let request = TaggedObject {
                object: request,
                #[cfg(feature = "telemetry")]
                tag: DownloadBlockFull::constructor_const(),
            };
            self.client
                .send_rldp_query_raw_bounded(&request, &peer, 0, true, transport)
                .await
                .inspect_err(|_| {
                    self.active_peers.remove(peer.id());
                })
        };
        let result: Result<DataFull> = result.and_then(|response| {
            profile.deserialize_value_bounded(&response, limits.response_bytes)
        });
        if native_quic {
            match &result {
                Ok(_) => self.client.neighbours().record_quic_query(&peer, true),
                // The caller's response budget can reject a valid peer response.
                Err(error) if error.downcast_ref::<adnl::ResponseLimitExceeded>().is_some() => {}
                Err(_) => {
                    self.client.neighbours().record_quic_query(&peer, false);
                    self.active_peers.remove(peer.id());
                }
            }
        }
        log::debug!(
            "download_block_full: got {}, peer {}, id: {}",
            if result.is_ok() { "OK" } else { "ERR" },
            peer.id(),
            id
        );
        let data_full = result?;
        let data_full = Self::expand_v2_response(
            &self.engine,
            data_full,
            Some(id),
            None,
            limits,
            history.as_mut(),
        )
        .await
        .inspect_err(|_| {
            self.active_peers.remove(peer.id());
        })?;
        if native_quic {
            let is_link = match &data_full {
                DataFull::TonNode_DataFull(value) => &value.is_link,
                DataFull::TonNode_DataFullCompressed(value) => &value.is_link,
                DataFull::TonNode_DataFullCompressedV2(_) => {
                    fail!("Unexpanded compressed V2 block")
                }
                DataFull::TonNode_DataFullEmpty => {
                    fail!("{} does not have block {} yet", peer.id(), id);
                }
            };
            if matches!(is_link, rtos_api::ton::Bool::BoolTrue) && id.shard().is_masterchain() {
                self.active_peers.remove(peer.id());
                fail!("{} does not have a full proof for masterchain block {}", peer.id(), id);
            }
        }
        let id = id.clone();
        let deserialized =
            tokio::task::block_in_place(|| decode_bounded_pair(&id, data_full, limits, history));
        match deserialized {
            Ok(pair) => {
                if !was_active {
                    self.active_peers.insert(peer.id().clone()).ok();
                }
                Ok(pair)
            }
            Err(e) => {
                self.active_peers.remove(peer.id());
                Err(e)
            }
        }
    }

    /// Ask one neighbour for the size, after a separate preparation request
    /// for whole states. The returned peer must also serve the slices.
    pub async fn check_persistent_state(
        &self,
        id: &PersistentStatePartId,
        masterchain_block_id: &BlockIdExt,
    ) -> Result<Option<(Arc<Neighbour>, usize)>> {
        let (peer, _) = self.client.choose_peer(None).await?;
        let whole = if let PersistentStatePartId::WholeState(block) = id {
            if !self.prepare_persistent_state(&peer, block, masterchain_block_id).await? {
                return Ok(None);
            }
            true
        } else {
            false
        };
        let request = GetPersistentStateSizeV2 {
            state: PersistentStateIdV2 {
                block: id.block_id().clone(),
                masterchain_block: masterchain_block_id.clone(),
                effective_shard: id.part_prefix() as i64,
            },
        };
        let profile = self.client.network_context().stack.overlay.wire_profile();
        let answer: Option<PersistentStateSize> = if profile == rtos_api::WireProfile::T0 {
            let (timeout_ms, bytes) = if whole {
                (Self::TIMEOUT_WHOLE_STATE_SIZE, Self::STATE_SIZE_ANSWER_BYTES)
            } else {
                (Self::TIMEOUT_STATE_PREPARE, Self::STATE_PREPARE_ANSWER_BYTES)
            };
            let raw = self
                .query_native_persistent_state(
                    &peer,
                    &request.into_tl_object().into(),
                    timeout_ms,
                    adnl::QueryResponseLimits { wire_bytes: bytes, decoded_bytes: bytes },
                )
                .await?;
            Some(profile.deserialize_value_bounded(&raw, bytes)?)
        } else if whole {
            let request = TaggedObject {
                object: request,
                #[cfg(feature = "telemetry")]
                tag: GetPersistentStateSizeV2::constructor_const(),
            };
            let bytes = self
                .client
                .send_rldp_query_raw_bounded(
                    &request,
                    &peer,
                    0,
                    true,
                    adnl::QueryResponseLimits {
                        wire_bytes: Self::STATE_SIZE_ANSWER_BYTES,
                        decoded_bytes: Self::STATE_SIZE_ANSWER_BYTES,
                    },
                )
                .await?;
            Some(profile.deserialize_value(&bytes)?)
        } else {
            self.client
                .send_adnl_query_to_peer(
                    &peer,
                    &request.into_tl_object().into(),
                    Some(Self::TIMEOUT_STATE_PREPARE),
                )
                .await?
        };
        match answer {
            Some(PersistentStateSize::TonNode_PersistentStateSize(size)) => {
                Ok(Some((peer, checked_state_size(size.size, profile)?)))
            }
            Some(PersistentStateSize::TonNode_PersistentStateSizeNotFound) if !whole => Ok(None),
            Some(PersistentStateSize::TonNode_PersistentStateSizeNotFound) => {
                fail!("{} prepared persistent state {} but has no size for it", peer.id(), id)
            }
            None => fail!("No persistent state size for {} from {}", id, peer.id()),
        }
    }

    async fn query_native_persistent_state(
        &self,
        peer: &Arc<Neighbour>,
        request: &adnl::common::TaggedTlObject,
        timeout_ms: u64,
        limits: adnl::QueryResponseLimits,
    ) -> Result<Vec<u8>> {
        // One absolute deadline covers the connection wait and the stream, and
        // the error tells the two apart, as the native downloader needs.
        let overlay = &self.client.network_context().stack.overlay;
        overlay
            .query_via_quic_bounded_once(
                peer.id(),
                request,
                &KeyId::from_data(*self.client.id().data()),
                Some(timeout_ms),
                limits,
            )
            .await?
            .ok_or_else(|| error!("No persistent-state reply from {}", peer.id()))
    }

    async fn prepare_persistent_state(
        &self,
        peer: &Arc<Neighbour>,
        block: &BlockIdExt,
        masterchain_block_id: &BlockIdExt,
    ) -> Result<bool> {
        let request = PreparePersistentState {
            block: block.clone(),
            masterchain_block: masterchain_block_id.clone(),
        }
        .into_tl_object()
        .into();
        let profile = self.client.network_context().stack.overlay.wire_profile();
        let answer: Option<PreparedState> = if profile == rtos_api::WireProfile::T0 {
            let bytes = self
                .query_native_persistent_state(
                    peer,
                    &request,
                    Self::TIMEOUT_STATE_PREPARE,
                    adnl::QueryResponseLimits {
                        wire_bytes: Self::STATE_PREPARE_ANSWER_BYTES,
                        decoded_bytes: Self::STATE_PREPARE_ANSWER_BYTES,
                    },
                )
                .await?;
            Some(profile.deserialize_value_bounded(&bytes, Self::STATE_PREPARE_ANSWER_BYTES)?)
        } else {
            self.client
                .send_adnl_query_to_peer(peer, &request, Some(Self::TIMEOUT_STATE_PREPARE))
                .await?
        };
        match answer {
            None => fail!("No preparePersistentState answer for {} from {}", block, peer.id()),
            Some(PreparedState::TonNode_NotFoundState) => Ok(false),
            Some(PreparedState::TonNode_PreparedState) => Ok(true),
        }
    }

    /// Single-peer bounded size probe, including WholeState via the V2 query.
    /// Caller charges one attempt and 128 wire / 12 decoded bytes before entry.
    /// Peer-advertised size is only a hint, never state authentication.
    pub async fn check_persistent_state_bounded(
        &self,
        id: &PersistentStatePartId,
        masterchain_block_id: &BlockIdExt,
        max_bytes: usize,
    ) -> Result<Option<(Arc<Neighbour>, usize)>> {
        if max_bytes == 0 {
            fail!("Empty PSS budget");
        }
        let (peer, _) = self.client.choose_peer(None).await?;
        let request = GetPersistentStateSizeV2 {
            state: PersistentStateIdV2 {
                block: id.block_id().clone(),
                masterchain_block: masterchain_block_id.clone(),
                effective_shard: id.part_prefix() as i64,
            },
        };
        let limits = adnl::QueryResponseLimits { wire_bytes: 128, decoded_bytes: 12 };
        let profile = self.client.network_context().stack.overlay.wire_profile();
        let bytes = if profile == rtos_api::WireProfile::T0 {
            self.query_native_persistent_state(
                &peer,
                &request.into_tl_object().into(),
                Self::TIMEOUT_STATE_PREPARE,
                limits,
            )
            .await?
        } else {
            let request = TaggedObject {
                object: request,
                #[cfg(feature = "telemetry")]
                tag: GetPersistentStateSizeV2::constructor_const(),
            };
            self.client.send_rldp_query_raw_bounded(&request, &peer, 0, true, limits).await?
        };
        let size: PersistentStateSize = profile.deserialize_value_bounded(&bytes, 12)?;
        if profile.serialize(&size)? != bytes {
            fail!("Noncanonical PSS size response");
        }
        match size {
            PersistentStateSize::TonNode_PersistentStateSizeNotFound => Ok(None),
            PersistentStateSize::TonNode_PersistentStateSize(size) => {
                let advertised = size.size;
                if usize::try_from(advertised)? == 0 {
                    fail!("Empty advertised PSS");
                }
                // A caller budget never admits more than one native state file.
                let size = checked_state_size(advertised, profile)?;
                if size > max_bytes {
                    return Err(
                        adnl::ResponseLimitExceeded { limit: max_bytes, actual: size }.into()
                    );
                }
                Ok(Some((peer, size)))
            }
        }
    }

    /// One bounded PSS slice attempt. The owned caller reserves cumulative
    /// wire/decoded bytes, part count and attempts before calling this method.
    /// No retry, state publication or BOC parsing occurs here. A short/empty
    /// response is returned verbatim for the caller to validate against EOF.
    #[allow(clippy::too_many_arguments)]
    pub async fn download_persistent_state_part_bounded(
        &self,
        block_id: &PersistentStatePartId,
        masterchain_block_id: &BlockIdExt,
        offset: usize,
        max_size: usize,
        peer: &Arc<Neighbour>,
        attempt: u32,
        limits: adnl::QueryResponseLimits,
    ) -> Result<Vec<u8>> {
        let (offset, max_size) = checked_pss_slice(offset, max_size, limits)?;
        let request = DownloadPersistentStateSliceV2 {
            state: PersistentStateIdV2 {
                block: block_id.block_id().clone(),
                masterchain_block: masterchain_block_id.clone(),
                // The protocol encodes a shard-prefix bit pattern in `long`.
                effective_shard: block_id.part_prefix() as i64,
            },
            offset,
            max_size,
        };
        if self.client.network_context().stack.overlay.wire_profile() == rtos_api::WireProfile::T0 {
            // Within the reference per-source heavy allowance, so the serving
            // node never drops a slice unanswered.
            crate::network::heavy_request_pacer::heavy_request_pacer().pace(peer.id()).await;
            self.query_native_persistent_state(
                peer,
                &request.into_tl_object().into(),
                Self::TIMEOUT_STATE_SLICE,
                limits,
            )
            .await
        } else {
            let request = TaggedObject {
                object: request,
                #[cfg(feature = "telemetry")]
                tag: DownloadPersistentStateSliceV2::constructor_const(),
            };
            self.client.send_rldp_query_raw_bounded(&request, peer, attempt, true, limits).await
        }
    }

    // tonNode.prepareZeroState block:tonNode.blockIdExt = tonNode.PreparedState;
    // tonNode.downloadZeroState block:tonNode.blockIdExt = tonNode.Data;
    pub async fn download_zero_state(
        &self,
        id: &BlockIdExt,
    ) -> Result<(Arc<ShardStateStuff>, Vec<u8>)> {
        let state_bytes = if self.client.network_context().stack.overlay.wire_profile()
            == rtos_api::WireProfile::T0
        {
            tokio::time::timeout(Duration::from_secs(10), self.download_native_zerostate_bytes(id))
                .await??
        } else {
            let (prepare, good_peer): (PreparedState, _) = self
                .client
                .send_adnl_query(
                    &PrepareZeroState { block: id.clone() }.into_tl_object().into(),
                    None,
                    Some(Self::TIMEOUT_PREPARE),
                    None,
                )
                .await?;
            match prepare {
                PreparedState::TonNode_NotFoundState => {
                    fail!("Got `TonNode_NotFoundState` from {}", good_peer.id())
                }
                PreparedState::TonNode_PreparedState => {
                    self.client
                        .send_rldp_query_raw(
                            &TaggedObject {
                                object: DownloadZeroState { block: id.clone() },
                                #[cfg(feature = "telemetry")]
                                tag: DownloadZeroState::constructor_const(),
                            },
                            &good_peer,
                            0,
                            true,
                        )
                        .await?
                }
            }
        };
        let state = ShardStateStuff::deserialize_zerostate(
            id.clone(),
            state_bytes.as_slice(),
            #[cfg(feature = "telemetry")]
            &self.client.network_context().engine_telemetry,
            &self.client.network_context().engine_allocated,
        )?;
        Ok((state, state_bytes))
    }

    async fn download_native_zerostate_bytes(&self, id: &BlockIdExt) -> Result<Vec<u8>> {
        // Native DownloadState keeps the peer that prepared the zerostate,
        // allows 1s for preparation, and 3s for the raw BOC response.
        const PREPARE_MAX_BYTES: usize = 8 << 10;
        const ZEROSTATE_MAX_BYTES: usize = 16 << 20;

        let (peer, _) = self.client.choose_peer(None).await?;
        let overlay = &self.client.network_context().stack.overlay;
        let overlay_id = KeyId::from_data(*self.client.id().data());
        let query = async |request: adnl::common::TaggedTlObject,
                           timeout_ms: u64,
                           payload_limit: usize|
               -> Result<Vec<u8>> {
            let raw = tokio::time::timeout(
                Duration::from_millis(timeout_ms),
                overlay.query_via_quic_bounded(
                    peer.id(),
                    &request,
                    &overlay_id,
                    Some(timeout_ms),
                    payload_limit + adnl::QueryResponseLimits::ENVELOPE_ALLOWANCE,
                ),
            )
            .await??
            .ok_or_else(|| error!("No zerostate reply for {id} from {}", peer.id()))?;
            NetworkDownloadLimits::check_bytes(raw.len(), payload_limit)?;
            Ok(raw)
        };

        let prepared = query(
            PrepareZeroState { block: id.clone() }.into_tl_object().into(),
            Self::TIMEOUT_STATE_PREPARE,
            PREPARE_MAX_BYTES,
        )
        .await?;
        match overlay.wire_profile().deserialize_value::<PreparedState>(&prepared)? {
            PreparedState::TonNode_NotFoundState => {
                fail!("Got `TonNode_NotFoundState` from {}", peer.id())
            }
            PreparedState::TonNode_PreparedState => {
                query(
                    DownloadZeroState { block: id.clone() }.into_tl_object().into(),
                    3_000,
                    ZEROSTATE_MAX_BYTES,
                )
                .await
            }
        }
    }

    // tonNode.keyBlocks blocks:(vector tonNode.blockIdExt) incomplete:Bool error:Bool
    //     = tonNode.KeyBlocks;
    // tonNode.getNextKeyBlockIds block:tonNode.blockIdExt max_size:int
    //     = tonNode.KeyBlocks;
    pub async fn download_next_key_blocks_ids(
        &self,
        block_id: &BlockIdExt,
        max_size: i32,
    ) -> Result<Vec<BlockIdExt>> {
        let request =
            GetNextKeyBlockIds { block: block_id.clone(), max_size }.into_tl_object().into();
        let (ids, peer) = if self.client.network_context().stack.overlay.wire_profile()
            == rtos_api::WireProfile::T0
        {
            let (peer, _) = self.client.choose_peer(None).await?;
            (self.native_next_key_blocks_ids(&request, &peer).await?, peer)
        } else {
            self.client.send_adnl_query(&request, None, None, None).await?
        };
        next_key_block_ids(ids)
            .map_err(|e| error!("getNextKeyBlockIds for {block_id} from {}: {e}", peer.id()))
    }

    async fn native_next_key_blocks_ids(
        &self,
        request: &TaggedObject<rtos_api::TLObject>,
        peer: &Neighbour,
    ) -> Result<KeyBlocks> {
        const TIMEOUT_MS: u64 = 1_000;
        const RESPONSE_BYTES: usize = 8 << 10;
        let overlay = &self.client.network_context().stack.overlay;
        let raw = tokio::time::timeout(
            Duration::from_millis(TIMEOUT_MS),
            overlay.query_via_quic_bounded(
                peer.id(),
                request,
                &KeyId::from_data(*self.client.id().data()),
                Some(TIMEOUT_MS),
                RESPONSE_BYTES + adnl::QueryResponseLimits::ENVELOPE_ALLOWANCE,
            ),
        )
        .await??
        .ok_or_else(|| error!("No getNextKeyBlockIds reply from {}", peer.id()))?;
        overlay.wire_profile().deserialize_value_bounded(&raw, RESPONSE_BYTES)
    }

    pub(crate) async fn native_key_peek_ids(
        &self,
        anchor: &BlockIdExt,
    ) -> Result<(Vec<BlockIdExt>, Arc<Neighbour>)> {
        if self.client.network_context().stack.overlay.wire_profile() != rtos_api::WireProfile::T0 {
            fail!("Native key discovery requires T0");
        }
        let selection_started = Instant::now();
        let neighbours = self.client.neighbours();
        // Native aborts this attempt when no peer is available. The peek
        // scheduler supplies the only retry delay in that case.
        let peer = neighbours
            .choose_neighbour()?
            .ok_or_else(|| error!("Neighbour is not found ({} in list)", neighbours.count()))?;
        let query_started = Instant::now();
        const MAX_SIZE: usize = 16;
        let request = GetNextKeyBlockIds { block: anchor.clone(), max_size: MAX_SIZE as i32 }
            .into_tl_object()
            .into();
        let answer = self.native_next_key_blocks_ids(&request, &peer).await;
        log::debug!(
            target: "native_key_peek",
            "Peek query for {anchor}: peer_selection_us={} query_us={}",
            query_started.duration_since(selection_started).as_micros(),
            query_started.elapsed().as_micros(),
        );
        let ids = native_key_peek_reply_ids(answer?, MAX_SIZE).map_err(|error| {
            error!("getNextKeyBlockIds for {anchor} from {}: {error}", peer.id())
        })?;
        Ok((ids, peer))
    }

    pub(crate) async fn native_key_peek_proof(
        &self,
        id: &BlockIdExt,
        peer: &Arc<Neighbour>,
    ) -> Result<BlockProofStuff> {
        let (proof, is_link) = self.download_proof_bytes(id, false, true, None, Some(peer)).await?;
        BlockProofStuff::deserialize(id, proof, is_link)
    }

    // tonNode.downloadNextBlockFull prev_block:tonNode.blockIdExt = tonNode.DataFull;
    pub(crate) async fn download_native_next_masterchain(
        self: &Arc<Self>,
        prev_id: &BlockIdExt,
    ) -> Result<Option<NativeNextBlocks>> {
        let profile = self.client.network_context().stack.overlay.wire_profile();
        if profile != rtos_api::WireProfile::T0 {
            return Ok(None);
        }
        let (peer, _) = self.client.choose_peer(Some(&self.active_peers)).await?;
        let batch = peer.requests_next_blocks_batch();
        #[cfg(test)]
        let batch =
            batch && !self.test_single_next_block.load(std::sync::atomic::Ordering::Acquire);
        log::debug!(
            "Requesting native masterchain successors from {}, batch={batch}, prev={prev_id}",
            peer.id(),
        );
        let request = if batch {
            DownloadNextBlocksFull {
                prev_block: prev_id.clone(),
                max_blocks: NEXT_BLOCK_BATCH_COUNT,
            }
            .into_tl_object()
        } else {
            DownloadNextBlockFull { prev_block: prev_id.clone() }.into_tl_object()
        };
        let wire = self
            .query_block_response_over_native_quic(request, peer.id(), NEXT_BLOCK_TIMEOUT_MS)
            .await;
        let (result, reply) = match wire {
            Err(error) => (Err(error), NextBlocksReply::None),
            Ok(raw) => {
                let result = if batch {
                    decode_next_blocks_batch(profile, &raw)
                } else {
                    profile.deserialize_value::<DataFull>(&raw).map(|entry| match entry {
                        DataFull::TonNode_DataFullEmpty => Vec::new(),
                        entry => vec![entry],
                    })
                };
                let reply = if result.is_ok() {
                    NextBlocksReply::Answered
                } else {
                    NextBlocksReply::Malformed
                };
                (result, reply)
            }
        };
        peer.note_next_blocks_reply(batch, reply);
        self.client.neighbours().record_quic_query(&peer, result.is_ok());
        let entries = result.inspect_err(|_| {
            self.active_peers.remove(peer.id());
        })?;
        if entries.iter().any(|entry| matches!(entry, DataFull::TonNode_DataFullEmpty)) {
            self.active_peers.remove(peer.id());
            fail!("Unexpected empty entry in nextBlocksFull from {}", peer.id());
        }
        if entries.is_empty() {
            fail!("No next masterchain blocks from {} after {}", peer.id(), prev_id);
        }
        log::debug!(
            "Received native masterchain successors from {}, batch={batch}, prev={prev_id}, count={}",
            peer.id(),
            entries.len(),
        );
        Ok(Some(NativeNextBlocks { client: self.clone(), peer, entries }))
    }

    pub async fn download_next_block_full(
        &self,
        prev_id: &BlockIdExt,
        fan_out_prepare: bool,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        let native_quic =
            self.client.network_context().stack.overlay.wire_profile() == rtos_api::WireProfile::T0;
        let (peer, was_active) = if fan_out_prepare && !native_quic {
            // Fan-out a cheap GetNextBlockDescription probe to find a peer that
            // already knows the next block, then RLDP-download from that peer.
            // The fan-out helper does not promote the winner — that happens
            // below on full success.
            let probe =
                GetNextBlockDescription { prev_block: prev_id.clone() }.into_tl_object().into();
            let (_description, peer): (BlockDescription, _) = self
                .client
                .send_adnl_query_fan_out(
                    &probe,
                    Self::FAN_OUT_PEERS,
                    Some(Self::TIMEOUT_PREPARE),
                    |d: &BlockDescription| {
                        matches!(d, BlockDescription::TonNode_BlockDescription(_))
                    },
                    &self.active_peers,
                )
                .await?;
            (peer, false)
        } else {
            self.client.choose_peer(Some(&self.active_peers)).await?
        };
        log::debug!("download_next_block_full: querying peer {}, prev: {}", peer.id(), prev_id);
        let result = if native_quic {
            self.query_next_block_full_over_quic(prev_id, peer.id(), NEXT_BLOCK_TIMEOUT_MS).await
        } else {
            let request = TaggedObject {
                object: DownloadNextBlockFull { prev_block: prev_id.clone() },
                #[cfg(feature = "telemetry")]
                tag: DownloadNextBlockFull::constructor_const(),
            };
            self.client.send_rldp_query_typed(&request, &peer, 0, true).await
        };
        if native_quic {
            self.client.neighbours().record_quic_query(&peer, result.is_ok());
        }
        log::debug!(
            "download_next_block_full: got {}, peer {}, prev: {}",
            if result.is_ok() { "OK" } else { "ERR" },
            peer.id(),
            prev_id
        );
        let data_full: DataFull = result.inspect_err(|_| {
            self.active_peers.remove(peer.id());
        })?;
        // An empty answer is "not ready": the next block may not exist yet,
        // or the peer refused the query for capacity. The peer keeps its place.
        if matches!(data_full, DataFull::TonNode_DataFullEmpty) {
            return Err(error!("Got DataFullEmpty from {}", peer.id()));
        }
        let deserialized = Self::expand_v2_response(
            &self.engine,
            data_full,
            None,
            Some(prev_id),
            ordinary_full_block_limits(),
            None,
        )
        .await
        .and_then(|entry| Self::decode_next_block(entry, peer.id(), native_quic));
        match deserialized {
            Ok(pair) => {
                if !was_active {
                    self.active_peers.insert(peer.id().clone()).ok();
                }
                Ok(pair)
            }
            Err(e) => {
                self.active_peers.remove(peer.id());
                Err(e)
            }
        }
    }

    fn decode_next_block(
        data_full: DataFull,
        peer: &KeyId,
        native_quic: bool,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        tokio::task::block_in_place(|| {
            let (block_data, proof_data, id, is_link) = match data_full {
                DataFull::TonNode_DataFull(data_full) => {
                    (data_full.block, data_full.proof, data_full.id, data_full.is_link.into())
                }
                DataFull::TonNode_DataFullCompressed(data_full) => {
                    let decompressed = lz4_decompress(
                        &data_full.compressed,
                        Lz4DecompressMode::WithMaxSize(MAX_COMPRESSED_SIZE as i32),
                    )?;
                    let mut roots = read_boc(&decompressed)?.roots;
                    if roots.len() != 2 {
                        fail!("DataFullCompressed contains {} roots instead of 2", roots.len());
                    }
                    let proof_data = write_boc(&roots.remove(0))?;
                    // Block's boc here must be serialized absolutely
                    // the same way as in collator, because of file hash concept.
                    let mut block_data = Vec::new();
                    BocWriter::with_flags(roots, BocFlags::all())?.write(&mut block_data)?;
                    (block_data, proof_data, data_full.id, data_full.is_link.into())
                }
                DataFull::TonNode_DataFullCompressedV2(_) => {
                    fail!("Unexpanded compressed V2 block")
                }
                DataFull::TonNode_DataFullEmpty => unreachable!(),
            };
            if native_quic && is_link {
                fail!("{} does not have a full proof for next masterchain block {}", peer, id);
            }
            let proof = BlockProofStuff::deserialize(&id, proof_data, is_link).map_err(|e| {
                error!("Failed to deserialize block proof from peer {}: {:?}", peer, e)
            })?;
            let block = BlockStuff::deserialize_block_checked(id, Arc::new(block_data))
                .map_err(|e| error!("Failed to deserialize block from peer {}: {:?}", peer, e))?;
            Ok((block, proof))
        })
    }

    pub async fn download_archive(
        &self,
        mc_seq_no: u32,
        shard: &ShardIdent,
    ) -> Result<Option<Vec<u8>>> {
        self.download_scheduled_archive(mc_seq_no, shard, 0, false, None, None)
            .await?
            .map(ArchiveDownload::into_memory)
            .transpose()
    }

    pub(crate) async fn download_scheduled_archive(
        &self,
        mc_seq_no: u32,
        shard: &ShardIdent,
        window: usize,
        speculative: bool,
        workspace: Option<&Arc<ArchiveWorkspace>>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<ArchiveDownload>> {
        use archive::CHUNK_SIZE;

        const MAX_ATTEMPTS: usize = 10;
        // tonNode.getArchiveInfo masterchain_seqno:int
        //     = tonNode.ArchiveInfo;
        // OR
        // tonNode.getShardArchiveInfo masterchain_seqno:int shard_prefix:tonNode.shardId
        //     = tonNode.ArchiveInfo;
        if !self.shard.intersect_with(shard) {
            fail!("Cannot download archive for shard {} in overlay {}", shard, self.shard);
        }
        let object = if self.shard.is_masterchain() {
            GetArchiveInfo { masterchain_seqno: mc_seq_no as i32 }.into_tl_object()
        } else {
            GetShardArchiveInfo {
                masterchain_seqno: mc_seq_no as i32,
                shard_prefix: ShardId {
                    workchain: shard.workchain_id(),
                    shard: shard.shard_prefix_with_tag() as i64,
                },
            }
            .into_tl_object()
        }
        .into();
        if deadline.is_some() {
            return self
                .download_demand_archive(&object, (shard, mc_seq_no), workspace, deadline)
                .await;
        }
        let masterchain = shard.is_masterchain();
        if window > 1
            && (masterchain
                || (shard.workchain_id() == rtos_block::BASE_WORKCHAIN_ID && shard.is_full()))
        {
            return self
                .download_planned_archive(&object, window, speculative, masterchain, workspace)
                .await;
        }
        if workspace.is_some() || self.uses_native_archive_transport() {
            return self
                .download_demand_archive(&object, (shard, mc_seq_no), workspace, None)
                .await;
        }
        let (archive_info, peer) = self
            .client
            .send_adnl_query(&object, None, Some(Self::TIMEOUT_PREPARE), Some(&self.active_peers))
            .await?;
        let info = match archive_info {
            // Not found is "not ready", not a fault of the peer.
            ArchiveInfo::TonNode_ArchiveNotFound => return Ok(None),
            ArchiveInfo::TonNode_ArchiveInfo(info) => info,
        };
        let mut result = ArchiveDownload::memory(Vec::new());
        let mut slice = TaggedObject {
            object: GetArchiveSlice { archive_id: info.id, offset: 0, max_size: CHUNK_SIZE },
            #[cfg(feature = "telemetry")]
            tag: GetArchiveSlice::constructor_const(),
        };
        let mut part_attempt = 0;
        let mut peer_attempt = 0;
        loop {
            if self.engine.check_stop() {
                log::info!("Engine is stopping, quit download archive");
                break Ok(None);
            }
            match self.client.send_rldp_query_raw(&slice, &peer, peer_attempt, true).await {
                Ok(block_bytes) => {
                    let actual_size = block_bytes.len() as i32;
                    result = result.append(block_bytes, None).await?;
                    if actual_size < CHUNK_SIZE {
                        self.active_peers.remove(peer.id());
                        break Ok(Some(result));
                    }
                    slice.object.offset += actual_size as i64;
                    part_attempt = 0;
                }
                Err(e) => {
                    peer_attempt += 1;
                    part_attempt += 1;
                    log::error!(
                        "download_archive {}: {e}, offset: {}, attempt: {part_attempt}",
                        info.id,
                        slice.object.offset
                    );
                    if part_attempt > MAX_ATTEMPTS {
                        self.active_peers.remove(peer.id());
                        fail!("Error download_archive after {part_attempt} attempts : {e}")
                    }
                }
            }
        }
    }

    /// Send as `source` (the node key when `None`) with exactly `flags`.
    pub async fn send_broadcast(
        &self,
        data: &TaggedByteSlice<'_>,
        source: Option<&Arc<dyn KeyOption>>,
        flags: u32,
        method: AdnlSendMethod,
    ) -> Result<()> {
        match self.client.broadcast(data, source, flags, method).await {
            Ok(info) => {
                #[cfg(feature = "telemetry")]
                log::debug!(
                    "sent broadcast {:08x} in {} to {} nodes",
                    data.tag,
                    self.client.id(),
                    info.send_to
                );
                #[cfg(not(feature = "telemetry"))]
                log::debug!("sent broadcast in {} to {} nodes", self.client.id(), info.send_to);

                Ok(())
            }
            Err(e) => {
                log::warn!("Error sending broadcast: {}", e);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod bounded_download_tests {
    use super::*;
    mod pq_fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../tl/rtos_api/tests/common/pq_finality.rs"
        ));
    }
    // Real typed block and PQ carrier; this tests transport decoding, not authority.
    fn history_pair_fixture() -> (BlockIdExt, Vec<u8>, Vec<u8>) {
        use rtos_block::Serializable;
        let root = pq_fixture::target_block().serialize().unwrap();
        let mut body = Vec::new();
        BocWriter::with_flags([root.clone()], BocFlags::all()).unwrap().write(&mut body).unwrap();
        let id = BlockIdExt::with_params(
            ShardIdent::masterchain(),
            42,
            root.repr_hash().clone(),
            rtos_block::UInt256::calc_file_hash(&body),
        );
        let carrier = pq_fixture::signed(&[0, 1], "finalize", "TOS-CONSENSUS-SIMPLEX-v1");
        let proof = rtos_block::BlockProof::with_params(
            id.clone(),
            rtos_block::Cell::default(),
            Some(rtos_block::BlockSignaturesVariant::SimplexPq(carrier)),
        );
        (id, body, write_boc(&proof.serialize().unwrap()).unwrap())
    }
    fn history_pair_response(
        id: &BlockIdExt,
        body: &[u8],
        proof: &[u8],
        compressed: bool,
    ) -> DataFull {
        use rtos_api::IntoBoxed;
        if compressed {
            let roots = [
                rtos_block::read_single_root_boc(proof).unwrap(),
                rtos_block::read_single_root_boc(body).unwrap(),
            ];
            let mut bytes = Vec::new();
            BocWriter::with_roots(roots).unwrap().write(&mut bytes).unwrap();
            rtos_api::ton::ton_node::datafull::DataFullCompressed {
                id: id.clone(),
                compressed: rtos_block::lz4_compress(&bytes, false).unwrap(),
                is_link: false.into(),
            }
            .into_boxed()
        } else {
            rtos_api::ton::ton_node::datafull::DataFull {
                id: id.clone(),
                block: body.to_vec(),
                proof: proof.to_vec(),
                is_link: false.into(),
            }
            .into_boxed()
        }
    }
    #[test]
    fn bounded_history_network_pair_preserves_flags_and_shared_budget() {
        let (id, body, proof) = history_pair_fixture();
        let limits = NetworkDownloadLimits {
            wire_bytes: 1 << 20,
            response_bytes: 1 << 20,
            expanded_bytes: 1 << 20,
            block_bytes: 1 << 20,
            proof_bytes: 1 << 20,
            boc_cells: 10000,
            boc_depth: 1024,
        };
        for compressed in [false, true] {
            let budget = HistoryReadBudget::new(Default::default());
            let graph = budget.reserve_network_graph().unwrap();
            let (block, parsed) = decode_bounded_pair(
                &id,
                history_pair_response(&id, &body, &proof, compressed),
                limits,
                Some(HistoryNetworkDecode { budget: budget.clone(), graph: Some(graph) }),
            )
            .unwrap();
            assert_eq!(block.data(), body);
            assert_eq!(parsed.data(), proof);
            let budget = HistoryReadBudget::new(crate::history_read_budget::HistoryReadLimits {
                steps: 0,
                ..Default::default()
            });
            let graph = budget.reserve_network_graph().unwrap();
            let error = decode_bounded_pair(
                &id,
                history_pair_response(&id, &body, &proof, compressed),
                limits,
                Some(HistoryNetworkDecode { budget: budget.clone(), graph: Some(graph) }),
            )
            .err()
            .expect("shared work budget denies parse");
            assert!(crate::history_read_budget::stops_fallback(&error));
            assert!(budget.step().is_err());
        }
    }
    #[test]
    fn bounded_history_network_pair_rejects_wrong_header_identity() {
        let (mut id, body, proof) = history_pair_fixture();
        id.seq_no += 1;
        // Both wire and proof claim this id; the actual block header still says 42.
        use rtos_block::{Deserializable, Serializable};
        let mut parsed = rtos_block::BlockProof::construct_from_bytes(&proof).unwrap();
        parsed.proof_for = id.clone();
        let proof = parsed.write_to_bytes().unwrap();
        let limits = NetworkDownloadLimits {
            wire_bytes: 1 << 20,
            response_bytes: 1 << 20,
            expanded_bytes: 1 << 20,
            block_bytes: 1 << 20,
            proof_bytes: 1 << 20,
            boc_cells: 10000,
            boc_depth: 1024,
        };
        let budget = HistoryReadBudget::new(Default::default());
        let graph = budget.reserve_network_graph().unwrap();
        assert!(decode_bounded_pair(
            &id,
            history_pair_response(&id, &body, &proof, false),
            limits,
            Some(HistoryNetworkDecode { budget, graph: Some(graph) })
        )
        .is_err());
    }
    #[test]
    fn bounded_download_boc_and_serialization_limits() {
        let mut builder = rtos_block::BuilderData::new();
        builder.checked_append_reference(rtos_block::Cell::default()).unwrap();
        let cell = builder.into_cell().unwrap();
        let encoded = write_boc(&cell).unwrap();
        let limits = NetworkDownloadLimits::proof(encoded.len(), 1, 16);
        assert!(limits
            .parse_boc(&encoded, encoded.len())
            .err()
            .expect("cell budget must reject")
            .downcast_ref::<adnl::ResponseLimitExceeded>()
            .is_some());
        let limits = NetworkDownloadLimits::proof(encoded.len(), 2, 16);
        assert_eq!(limits.parse_boc(&encoded, encoded.len()).unwrap().roots[0], cell);
        let mut output = LimitedBocOutput { bytes: Vec::new(), limit: encoded.len() - 1 };
        assert!(BocWriter::with_root(&cell).unwrap().write(&mut output).is_err());
        assert!(output.bytes.len() < encoded.len());
    }
    #[test]
    fn bounded_history_lz4_admits_scan_and_decode_before_work() {
        use crate::history_read_budget::{stops_fallback, HistoryReadLimits};
        let denied = HistoryReadBudget::new(HistoryReadLimits { steps: 0, ..Default::default() });
        let error = decompress_pair_payload(&[0xf0], 4096, Some(&denied)).unwrap_err();
        assert!(stops_fallback(&error), "zero budget rejects before malformed-token inspection");
        assert!(!stops_fallback(&decompress_pair_payload(&[0xf0], 4096, None).unwrap_err()));
        let plain = vec![7; 4096];
        let compressed = rtos_block::lz4_compress(&plain, false).unwrap();
        let one_decode = 2 * compressed.len().div_ceil(64).max(1) + plain.len().div_ceil(64);
        let budget = HistoryReadBudget::new(HistoryReadLimits {
            steps: 2 * one_decode,
            ..Default::default()
        });
        assert_eq!(decompress_pair_payload(&compressed, 4096, Some(&budget)).unwrap(), plain);
        assert_eq!(decompress_pair_payload(&compressed, 4096, Some(&budget)).unwrap(), plain);
        assert!(stops_fallback(
            &decompress_pair_payload(&compressed, 4096, Some(&budget)).unwrap_err()
        ));
        let short = HistoryReadBudget::new(HistoryReadLimits {
            steps: one_decode - 1,
            ..Default::default()
        });
        assert!(stops_fallback(
            &decompress_pair_payload(&compressed, 4096, Some(&short)).unwrap_err()
        ));
        let budget = HistoryReadBudget::new(Default::default());
        assert!(decompress_pair_payload(&compressed, 1024, Some(&budget))
            .unwrap_err()
            .downcast_ref::<adnl::ResponseLimitExceeded>()
            .is_some());
    }
    #[test]
    fn bounded_download_lz4_preflight_rejects_before_expansion() {
        let compressed = rtos_block::lz4_compress(&vec![7; 4096], false).unwrap();
        check_lz4_expansion(&compressed, 4096).unwrap();
        assert!(check_lz4_expansion(&compressed, 1024)
            .unwrap_err()
            .downcast_ref::<adnl::ResponseLimitExceeded>()
            .is_some());
        assert!(check_lz4_expansion(&[0xf0, 255], 4096).is_err());
    }

    /// Records every predecessor state access; no local state exists.
    #[derive(Default)]
    struct StateProbe {
        pins: std::sync::Mutex<Vec<BlockIdExt>>,
        waits: std::sync::Mutex<Vec<(BlockIdExt, bool)>>,
        bounded: std::sync::Mutex<Vec<BlockIdExt>>,
    }

    impl StateProbe {
        fn touched(&self) -> bool {
            !self.pins.lock().unwrap().is_empty()
                || !self.waits.lock().unwrap().is_empty()
                || !self.bounded.lock().unwrap().is_empty()
        }
    }

    #[async_trait::async_trait]
    impl EngineOperations for StateProbe {
        async fn load_and_pin_state(
            &self,
            id: &BlockIdExt,
        ) -> Result<crate::shard_states_keeper::PinnedShardStateGuard> {
            self.pins.lock().unwrap().push(id.clone());
            fail!("No local state for {id}")
        }

        async fn wait_state(
            self: Arc<Self>,
            id: &BlockIdExt,
            _: Option<u64>,
            allow_block_downloading: bool,
        ) -> Result<Arc<ShardStateStuff>> {
            self.waits.lock().unwrap().push((id.clone(), allow_block_downloading));
            fail!("No local state for {id}")
        }

        async fn load_state_bounded(
            &self,
            id: &BlockIdExt,
            _: Arc<HistoryReadBudget>,
        ) -> Result<Arc<ShardStateStuff>> {
            self.bounded.lock().unwrap().push(id.clone());
            fail!("No local state for {id}")
        }
    }

    /// mc1 with the zerostate as its predecessor, its proof, and state-assisted
    /// payloads: one well-formed and several truncated.
    struct V2Fixture {
        predecessor: BlockIdExt,
        id: BlockIdExt,
        proof: Vec<u8>,
        well_formed: Vec<u8>,
        truncated: Vec<Vec<u8>>,
    }

    impl V2Fixture {
        fn new() -> Self {
            let zero = include_bytes!("../startup_sync/testdata/zerostate.boc");
            let block = include_bytes!("../startup_sync/testdata/mc1-block.boc");
            let proof = include_bytes!("../startup_sync/testdata/mc1-proof.boc");
            let block_id = |seqno, boc: &[u8]| {
                BlockIdExt::with_params(
                    ShardIdent::masterchain(),
                    seqno,
                    rtos_block::read_single_root_boc(boc).unwrap().repr_hash().clone(),
                    rtos_block::UInt256::calc_file_hash(boc),
                )
            };
            let root = rtos_block::read_single_root_boc(block).unwrap();
            let mut well_formed = rtos_block::boc_compression::boc_compress(
                vec![root],
                rtos_block::boc_compression::CompressionAlgorithm::ImprovedStructureLZ4,
            )
            .unwrap();
            well_formed[0] = 2;
            let mut truncated_payload = well_formed.clone();
            truncated_payload.truncate(well_formed.len() / 2);
            Self {
                predecessor: block_id(0, zero),
                id: block_id(1, block),
                proof: proof.to_vec(),
                well_formed,
                truncated: vec![
                    vec![2],
                    vec![2, 0, 0, 0],
                    vec![2, 0, 0, 0, 64, 0xf0],
                    truncated_payload,
                ],
            }
        }

        fn reply(&self, block_compressed: Vec<u8>) -> DataFull {
            DataFull::TonNode_DataFullCompressedV2(DataFullCompressedV2 {
                id: self.id.clone(),
                proof: self.proof.clone(),
                block_compressed,
                ..Default::default()
            })
        }
    }

    /// A state-assisted V2 reply with a valid proof and a truncated compressed
    /// header fails before any predecessor state is touched, so it can start no
    /// predecessor download.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn truncated_v2_header_starts_no_predecessor_download() {
        let fixture = V2Fixture::new();
        let probe = Arc::new(StateProbe::default());
        let engine: Arc<dyn EngineOperations> = probe.clone();
        for truncated in fixture.truncated.clone() {
            let len = truncated.len();
            let result = FullNodeOverlayClient::expand_v2_response(
                &engine,
                fixture.reply(truncated),
                Some(&fixture.id),
                None,
                ordinary_full_block_limits(),
                None,
            )
            .await;
            assert!(result.is_err(), "a {len}-byte truncated header was accepted");
            assert!(!probe.touched(), "{len} bytes: state touched");
        }
    }

    /// The historical exact-block path checks the compressed header before it
    /// reads any predecessor state too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn truncated_historical_v2_reply_touches_no_state() {
        let fixture = V2Fixture::new();
        let probe = Arc::new(StateProbe::default());
        let engine: Arc<dyn EngineOperations> = probe.clone();
        for truncated in fixture.truncated.clone() {
            let len = truncated.len();
            let budget = HistoryReadBudget::new(Default::default());
            let graph = budget.reserve_network_graph().unwrap();
            let mut history = HistoryNetworkDecode { budget, graph: Some(graph) };
            let result = FullNodeOverlayClient::expand_v2_response(
                &engine,
                fixture.reply(truncated),
                Some(&fixture.id),
                None,
                ordinary_full_block_limits(),
                Some(&mut history),
            )
            .await;
            assert!(result.is_err(), "a {len}-byte truncated historical reply was accepted");
            assert!(!probe.touched(), "{len} bytes: state touched");
        }
    }

    /// No provider answers an exact-block request with a state-assisted reply,
    /// and nothing would produce the missing predecessor state for it. Such a
    /// reply is refused at once, without any state access, so the download
    /// fails over to another peer instead of timing out and retrying the
    /// same wait. A successor reply still reads the just-applied state, and
    /// only from local storage.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exact_block_state_assisted_v2_fails_over_without_waiting() {
        let fixture = V2Fixture::new();
        let probe = Arc::new(StateProbe::default());
        let engine: Arc<dyn EngineOperations> = probe.clone();
        for history in [false, true] {
            let budget = HistoryReadBudget::new(Default::default());
            let graph = budget.reserve_network_graph().unwrap();
            let mut decode = HistoryNetworkDecode { budget, graph: Some(graph) };
            let started = Instant::now();
            let result = FullNodeOverlayClient::expand_v2_response(
                &engine,
                fixture.reply(fixture.well_formed.clone()),
                Some(&fixture.id),
                None,
                ordinary_full_block_limits(),
                history.then_some(&mut decode),
            )
            .await;
            assert!(result.is_err(), "history={history}: accepted without a state");
            assert!(started.elapsed() < Duration::from_secs(1), "history={history}: waited");
            assert!(!probe.touched(), "history={history}: state touched");
        }

        let result = FullNodeOverlayClient::expand_v2_response(
            &engine,
            fixture.reply(fixture.well_formed.clone()),
            None,
            Some(&fixture.predecessor),
            ordinary_full_block_limits(),
            None,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(*probe.pins.lock().unwrap(), [fixture.predecessor.clone()]);
        let waits = probe.waits.lock().unwrap().clone();
        assert!(
            waits.iter().all(|(id, download)| id == &fixture.predecessor && !download),
            "the predecessor wait may start a download: {waits:?}"
        );
    }
}

#[cfg(test)]
#[path = "tests/test_shard_ext_messages.rs"]
mod shard_ext_messages_tests;
