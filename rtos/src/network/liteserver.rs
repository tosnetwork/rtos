/*
 * RTOS project modifications (2026-10-10): project and crate naming; explicit target wire profile integration.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    block::{
        create_prev_block_lookup_proof, create_shard_proof, get_block_proof,
        get_last_liteserver_state_block, get_shard_block_proof, header_proof, lite_header_proof,
        proof_mc_to_shard_top, proof_shard_prev_link, visit_prev_blocks_info, BlockIdExtExtention,
        BlockStuff, HeaderProofKind,
    },
    engine_traits::{EngineOperations, Stoppable},
    error::NodeError,
    network::{lite_frame, node_build_record::reading::NotReady},
    shard_states_keeper::PinnedShardStateGuard,
    types::awaiters_pool::AwaitersPool,
    validating_utils::UNREGISTERED_CHAIN_MAX_LEN,
};
use adnl::{
    common::{AdnlPeers, Answer, QueryAnswer, QueryResult, Subscriber, TaggedObject, TimedAnswer},
    server::{AdnlServer, AdnlServerConfig, AdnlServerConfigJson},
};
use rtos_api::{
    ton::{
        lite_server::{
            accountdispatchqueueinfo::AccountDispatchQueueInfo,
            accountid::AccountId as AccountIdTl, accountstate::AccountState,
            allshardsinfo::AllShardsInfo, blockdata::BlockData, blockheader::BlockHeader,
            blockoutmsgqueuesize::BlockOutMsgQueueSize, blockstate::BlockState,
            blocktransactions::BlockTransactions, blocktransactionsext::BlockTransactionsExt,
            configinfo::ConfigInfo, currenttime::CurrentTime, dispatchqueueinfo::DispatchQueueInfo,
            dispatchqueuemessage::DispatchQueueMessage,
            dispatchqueuemessages::DispatchQueueMessages, error::Error as LSError,
            libraryentry::LibraryEntry, libraryresult::LibraryResult,
            libraryresultwithproof::LibraryResultWithProof, lookupblockresult::LookupBlockResult,
            masterchaininfo::MasterchainInfo, masterchaininfoext::MasterchainInfoExt,
            nodebuildrecords::NodeBuildRecords, outmsgqueuesize::OutMsgQueueSize,
            outmsgqueuesizes::OutMsgQueueSizes, partialblockproof::PartialBlockProof,
            runmethodresult::RunMethodResult, sendmsgstatus::SendMsgStatus,
            shardblocklink::ShardBlockLink, shardblockproof::ShardBlockProof, shardinfo::ShardInfo,
            transactionid::TransactionId, transactionid3::TransactionId3,
            transactioninfo::TransactionInfo, transactionlist::TransactionList,
            transactionmetadata::TransactionMetadata, validatorstats::ValidatorStats,
            version::Version, BlockTransactions as BlockTxEnum,
            BlockTransactionsExt as BlockTxExtEnum, Error as ErrorEnum,
        },
        rpc::lite_server::{
            GetAccountState, GetAccountStatePrunned, GetAllShardsInfo, GetBlock, GetBlockHeader,
            GetBlockOutMsgQueueSize, GetBlockProof, GetConfigAll, GetConfigParams,
            GetDispatchQueueInfo, GetDispatchQueueMessages, GetLibraries, GetLibrariesWithProof,
            GetMasterchainInfo, GetMasterchainInfoExt, GetNodeBuildRecords, GetOneTransaction,
            GetOutMsgQueueSizes, GetShardBlockProof, GetShardInfo, GetState, GetTime,
            GetTransactions, GetValidatorStats, GetVersion, ListBlockTransactions,
            ListBlockTransactionsExt, LookupBlock, LookupBlockWithProof, Query, QueryPrefix,
            RunSmcMethod, SendMessage, WaitMasterchainSeqno,
        },
        ton_node::{blockid::BlockId, zerostateidext::ZeroStateIdExt},
    },
    AnyBoxedSerialize, BareSerialize, BoxedSerialize, Constructor, IntoBoxed, Serializer, TLObject,
};
use rtos_block::{
    error, fail, find_leaf, read_single_root_boc, write_boc, write_boc_multi, Account,
    AccountBlock, AccountId, AccountIdPrefixFull, Block, BlockError, BlockIdExt, BlockInfo,
    BocFlags, BocWriter, BuilderData, Cell, CurrencyCollection, Deserializable, HashmapAugType,
    HashmapType, IBitstring, InMsg, InMsgDescr, MerkleProof, MsgAddrStd, MsgAddressInt,
    MsgEnvelope, Result, Serializable, ShardAccountBlocks, ShardIdent, ShardStateUnsplit,
    SliceData, Transaction, Transactions, UInt256, UsageTree, INVALID_WORKCHAIN_ID, MASTERCHAIN_ID,
};
use rtos_vm::{smart_contract_info::convert_stack, stack::StackItem};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::{Display, Formatter},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
    vec,
};

const SEQNO_ANY: u32 = u32::MAX;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct RunSmcMethodMode: i32 {
        const PROOFS = 0x01;
        const STATE_PROOF = 0x02;
        const RESULT = 0x04;
        const INIT_C7 = 0x08;
        const LIB_EXTRAS = 0x10;
        const FULL_C7 = 0x20;
    }
}
const RUN_SMC_METHOD_ERROR_CODE: i32 = -0x100;

pub type LookupMode = i32;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LookupBlockMode: i32 {
        const BY_SEQNO = 0x01;
        const BY_LT = 0x02;
        const BY_UTIME = 0x04;
        const INCLUDE_PREV = 0x08;
    }
}

const LOOKUP_BLOCK_SELECTOR_MASK: LookupBlockMode =
    LookupBlockMode::BY_SEQNO.union(LookupBlockMode::BY_LT).union(LookupBlockMode::BY_UTIME);

#[inline]
fn lkp_check(mode: LookupBlockMode) -> Result<()> {
    let by = mode & LOOKUP_BLOCK_SELECTOR_MASK;
    if by.bits().count_ones() != 1 {
        fail!("exactly one of LookupBySeqno, LookupByLt, LookupByUtime must be set");
    }
    Ok(())
}

pub const MAX_TRANSACTION_COUNT: usize = 16;
const MAX_BLOCK_TRANSACTION_PAGE: usize = 256;

const LS_VERSION: i32 = 0x101;
const LS_CAPABILITIES: i64 = 15;
const SKIP_EXTERNALS_QUEUE_SIZE: i32 = 1000;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct OutMsgQueueSizesMode: i32 {
        const FILTER_BY_SHARD = 0x01;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct ListBlockTransactionsMode: i32 {
        const WANT_PROOF = 0x20;
        const REVERSE_ORDER = 0x40;
        const AFTER_PRESENT = 0x80;
        const WITH_METADATA = 0x100;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct MasterchainInfoExtMode: i32 {
        const SHARD_CLIENT_STATE = 0x01;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct ConfigMode: i32 {
        const NEED_PREV_BLOCKS = 0x80;
        const FROM_PREV_KEY_BLOCK = 0x8000;
        const VISIT_PARAMS = 0x10000;
        const VISIT_ROOT = 0x20000;
    }
}
const CONFIG_MODE_RETURN_MASK: i32 = 0xFFFF;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct TransactionIdMode: i32 {
        const ACCOUNT = 1 << 0;
        const LT = 1 << 1;
        const HASH = 1 << 2;
        const METADATA = 1 << 8;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LibrariesMode: i32 {
        const WITH_PUBLISHERS = 1;
        const SKIP_DATA = 1 << 1;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct DispatchQueueMessagesMode: i32 {
        const WANT_PROOF = 0x01;
        const ONE_ACCOUNT = 0x02;
        const MESSAGES_BOC = 0x04;
    }
}

// Explicit protocol statuses for transaction query validation. Other query
// families retain their existing error mapping.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
struct TransactionQueryError {
    code: i32,
    message: String,
}

fn transaction_query_error(code: i32, message: impl Into<String>) -> anyhow::Error {
    TransactionQueryError { code, message: message.into() }.into()
}

/// The reference's answer to a query whose reference block must be a
/// masterchain block (`LiteQuery::request_mc_block_data`).
fn reference_block_not_masterchain() -> anyhow::Error {
    transaction_query_error(-400, "reference block must belong to the masterchain")
}

/// The reference's checks of an account query's reference block
/// (`LiteQuery::perform_getAccountState`, which runSmcMethod also runs),
/// with its messages and code: the block must be in the masterchain or in
/// the account's workchain, valid, and, in the account's workchain, its
/// shard must contain the account. Answers the account's address.
fn check_account_reference(block_id: &BlockIdExt, account: &AccountIdTl) -> Result<MsgAddressInt> {
    let workchain = block_id.shard().workchain_id();
    if workchain != MASTERCHAIN_ID && workchain != account.workchain {
        return Err(transaction_query_error(
            -400,
            "reference block for a getAccountState() must belong to the masterchain",
        ));
    }
    if workchain == INVALID_WORKCHAIN_ID {
        return Err(transaction_query_error(
            -400,
            "reference block id for a getAccountState() is invalid",
        ));
    }
    let workchain_id = i8::try_from(account.workchain).map_err(|_| {
        transaction_query_error(
            -400,
            "requested account id is not contained in the shard of the reference block",
        )
    })?;
    let address = MsgAddressInt::AddrStd(MsgAddrStd {
        anycast: None,
        workchain_id,
        address: account.id.clone().into(),
    });
    if workchain == account.workchain && !block_id.shard().contains_address(&address)? {
        return Err(transaction_query_error(
            -400,
            "requested account id is not contained in the shard of the reference block",
        ));
    }
    Ok(address)
}

/// A block id as the reference prints it (`BlockIdExt::to_str`).
fn native_block_str(id: &BlockIdExt) -> String {
    format!(
        "({},{:016x},{}):{}:{}",
        id.shard().workchain_id(),
        id.shard().shard_prefix_with_tag(),
        id.seq_no(),
        hex::encode_upper(id.root_hash.as_slice()),
        hex::encode_upper(id.file_hash.as_slice())
    )
}

fn make_liteserver_error(code: i32, message: String) -> TLObject {
    ErrorEnum::LiteServer_Error(LSError { code, message: message.into() }).into_tl_object()
}

/// The reference prints a lookup's shard as its tagged 64-bit prefix
/// (`ShardIdFull::to_str`), for example `(-1,8000000000000000)`.
fn format_block_for_error(id: &BlockId) -> String {
    format!("({},{:016x})", id.workchain, id.shard as u64)
}

/// The reference's ErrorCode::notready, returned for a lookup beyond the
/// server's last known masterchain block.
const LOOKUP_NOT_READY: i32 = 651;

pub(crate) fn map_liteserver_error(err: &anyhow::Error) -> (i32, String) {
    if let Some(status) = err.downcast_ref::<TransactionQueryError>() {
        return (status.code, status.message.clone());
    }
    const CODE: i32 = 500;
    const PREFIX: &str = "LITE_SERVER_";

    let msg = err.to_string();
    if msg.starts_with(PREFIX) {
        return (CODE, msg);
    }

    if let Some(block_err) = err.downcast_ref::<BlockError>() {
        let mapped = match block_err {
            BlockError::InvalidArg(text) => format!("LITE_SERVER_INVALID_PARAMS: {text}"),
            BlockError::InvalidData(text) => format!("LITE_SERVER_INVALID_DATA: {text}"),
            BlockError::NotFound(text) => format!("LITE_SERVER_NOTFOUND: {text}"),
            _ => format!("LITE_SERVER_UNKNOWN: {msg}"),
        };
        return (CODE, mapped);
    }

    if let Some(node_err) = err.downcast_ref::<NodeError>() {
        let mapped = match node_err {
            NodeError::Timeout(_) => "LITE_SERVER_TIMEOUT".to_string(),
            NodeError::InvalidArg(text) => format!("LITE_SERVER_INVALID_PARAMS: {text}"),
            NodeError::InvalidData(text) => format!("LITE_SERVER_INVALID_DATA: {text}"),
            NodeError::InvalidOperation(text) => format!("LITE_SERVER_INVALID_OPERATION: {text}"),
            NodeError::ValidatorReject(text) => format!("LITE_SERVER_REJECTED: {text}"),
            NodeError::ValidatorSoftReject(text) => format!("LITE_SERVER_SOFT_REJECTED: {text}"),
        };
        return (CODE, mapped);
    }

    (CODE, format!("LITE_SERVER_UNKNOWN: {msg}"))
}

fn make_liteserver_error_from(err: &anyhow::Error) -> TLObject {
    let (code, message) = map_liteserver_error(err);
    make_liteserver_error(code, message)
}

fn make_notready_block_msg(
    id: &BlockId,
    kind: &str,
    value: impl std::fmt::Display,
    last_mc_seqno: u32,
) -> anyhow::Error {
    transaction_query_error(
        LOOKUP_NOT_READY,
        format!(
            "cannot find block {} {}={}: ltdb: block not found (last known masterchain block: {})",
            format_block_for_error(id),
            kind,
            value,
            last_mc_seqno,
        ),
    )
}

async fn load_block_by_id(
    engine: &Arc<dyn EngineOperations>,
    id: &BlockIdExt,
) -> Result<BlockStuff> {
    let handle = engine.load_block_handle(id)?.ok_or_else(|| error!("no handle for {}", id))?;
    engine.load_block(&handle).await
}

/// The reference's shard lookup in a masterchain state
/// (`ShardConfig::get_shard_hash_raw_from` after `extract_shard_hashes_dict`),
/// reading through `usage` exactly the cells the reference loads, so the
/// Merkle proof built from it holds the same cells: the state root, its
/// extra, and for a valid workchain shard the dictionary path and the
/// binary-tree path down to the leaf. Returns the leaf's tagged shard
/// prefix, its descriptor and the leaf cell, or `None` when no shard matches.
fn native_shard_lookup(
    usage: &UsageTree,
    workchain: i32,
    shard: u64,
    exact: bool,
) -> Result<Option<(u64, rtos_block::ShardDescr, Cell)>> {
    let state = ShardStateUnsplit::construct_from_cell(usage.root_cell())?;
    let custom = state
        .read_custom()?
        .ok_or_else(|| error!("cannot extract ShardHashes from last mc state"))?;
    if workchain == MASTERCHAIN_ID || shard == 0 {
        return Ok(None);
    }
    let Some(value) = custom.shards().get_as_slice(&workchain)? else {
        return Ok(None);
    };
    let mut cell = value.reference(0)?;
    let mut z = shard;
    let mut len = 63 - shard.trailing_zeros();
    let mut m = u64::MAX;
    loop {
        let mut cs = SliceData::load_cell(cell.clone())?;
        if cs.remaining_bits() == 0 {
            return Ok(None);
        }
        if !cs.get_next_bit()? {
            if len != 0 && exact {
                return Ok(None);
            }
            let true_shard = (shard | m).wrapping_sub(m >> 1);
            let descr = rtos_block::ShardDescr::construct_from(&mut cs)?;
            return Ok(Some((true_shard, descr, cell)));
        }
        if len == 0 || cs.remaining_bits() != 0 || cs.remaining_references() != 2 {
            return Ok(None);
        }
        cell = cs.reference(usize::from(z >> 63 == 1))?;
        z <<= 1;
        len -= 1;
        m >>= 1;
    }
}

/// liteServer.shardInfo as the reference writes it. When no shard matches,
/// the reference sends the cleared invalid id (workchain `i32::MIN`, shard
/// 0, seqno 0, zero hashes) as `shardblk`, which no `BlockIdExt` can hold.
#[derive(Debug, Clone)]
struct ShardInfoAnswer {
    id: BlockIdExt,
    shardblk: Option<BlockIdExt>,
    shard_proof: Vec<u8>,
    shard_descr: Vec<u8>,
}

impl BareSerialize for ShardInfoAnswer {
    fn constructor(&self) -> u32 {
        ShardInfo::constructor_const()
    }
    fn serialize_bare(&self, se: &mut Serializer) -> Result<()> {
        se.write_bare::<BlockIdExt>(&self.id)?;
        match &self.shardblk {
            Some(id) => se.write_bare::<BlockIdExt>(id)?,
            None => {
                se.write_bare::<rtos_api::ton::int>(&i32::MIN)?;
                se.write_bare::<rtos_api::ton::long>(&0)?;
                se.write_bare::<rtos_api::ton::int>(&0)?;
                se.write_bare::<UInt256>(&UInt256::default())?;
                se.write_bare::<UInt256>(&UInt256::default())?;
            }
        }
        se.write_bare::<rtos_api::ton::bytes>(&self.shard_proof)?;
        se.write_bare::<rtos_api::ton::bytes>(&self.shard_descr)?;
        Ok(())
    }
}

impl BoxedSerialize for ShardInfoAnswer {
    fn bare_object(&self) -> &dyn BareSerialize {
        self
    }
}

impl IntoBoxed for ShardInfoAnswer {
    type Boxed = Self;
    fn into_boxed(self) -> Self {
        self
    }
}

fn create_block_shards_proof(block_root: &Cell) -> Result<Vec<u8>> {
    let usage = UsageTree::with_root(block_root.clone());

    let block = Block::construct_from_cell(usage.root_cell())
        .map_err(|e| error!("Block::construct_from_cell failed: {e}"))?;

    let extra = block.read_extra().map_err(|e| error!("read_extra failed: {e}"))?;
    let mc_extra = extra
        .read_custom()
        .map_err(|e| error!("read_custom failed: {e}"))?
        .ok_or_else(|| error!("no mc_extra in block.extra.custom"))?;

    let _shards = mc_extra.shards();

    let proof = MerkleProof::create_by_usage_tree_keeping_leaves(block_root, &usage)
        .map_err(|e| error!("create_by_usage_tree(block_root) failed: {e}"))?;

    proof.write_to_bytes().map_err(|e| error!("write_to_bytes failed: {e}"))
}

#[inline]
async fn state_header_proof(engine: &Arc<dyn EngineOperations>, id: &BlockIdExt) -> Result<Cell> {
    let handle = engine.load_block_handle(&id)?.ok_or_else(|| error!("no handle for {}", id))?;
    let is_link = !id.is_masterchain();
    let block_root = if handle.has_data() {
        // The native lite server always builds the state proof from the block
        // body. A proof's virtualized block would re-prune its already pruned
        // Merkle-update branches one level higher.
        let block = engine.load_block(&handle).await?;
        block.verify_expected_id(id)?;
        block.root_cell().clone()
    } else {
        engine.load_block_proof(&handle, is_link).await?.virtualize_block()?.1
    };
    let proof = create_state_proof(&block_root)?;
    Ok(proof.serialize()?)
}

struct ResolvedAccount {
    /// The reference block of the answer: the requested block itself when it
    /// is a shard block, as in the reference lite server.
    id: BlockIdExt,
    /// The masterchain block whose state supplies the configuration.
    mc_id: BlockIdExt,
    shardblk: BlockIdExt,
    /// Loaded when the reference is a masterchain block. For a shard block
    /// the reference reads no masterchain state to answer getAccountState.
    mc_state: Option<PinnedShardStateGuard>,
    _shard_state: PinnedShardStateGuard,
    shard_proof: Option<Vec<u8>>,
    proof: Option<Vec<u8>>,
    account_cell: Option<Cell>,
    gen_utime: u32,
    gen_lt: u64,
}

async fn resolve_account_state(
    engine: &Arc<dyn EngineOperations>,
    block_id: BlockIdExt,
    account_address: &MsgAddressInt,
    workchain: i32,
    need_proofs: bool,
) -> Result<ResolvedAccount> {
    let id;
    let mc_id;
    let shardblk;
    let shard_state_guard: PinnedShardStateGuard;
    let mc_state_guard: Option<PinnedShardStateGuard>;
    let mut shard_proof = None;

    if !block_id.shard_id.is_masterchain() {
        // Reference block is not from masterchain — it must be fully specified
        // and exactly this block must contain the account state
        shardblk = block_id.clone();
        shard_state_guard = engine.load_and_pin_state(&block_id).await?;
        let master_ref = shard_state_guard
            .state()
            .state()?
            .master_ref()
            .ok_or_else(|| error!("shard state has no master_ref"))?;
        mc_id = BlockIdExt::from_ext_blk(master_ref.master.clone());
        id = block_id;
        mc_state_guard = None;
    } else {
        id = if block_id.seq_no != SEQNO_ANY {
            // Reference block is specified
            block_id.clone()
        } else {
            // Reference block is not specified, use last known mc state
            (*get_last_liteserver_state_block(engine).await?).clone()
        };
        let mc_state = engine.load_and_pin_state(&id).await?;
        mc_id = id.clone();

        if workchain == MASTERCHAIN_ID {
            // Account is in masterchain — read directly from the reference block state
            shard_state_guard = mc_state.clone();
            shardblk = id.clone();
        } else {
            // Find the shard containing the account
            let mut sb_id = None;
            for top_id in mc_state.state().top_blocks(account_address.workchain_id())? {
                if top_id.shard().contains_address(account_address)? {
                    sb_id = Some(top_id);
                    break;
                }
            }
            shardblk =
                sb_id.ok_or_else(|| error!("No shard found for address {account_address}"))?;
            shard_state_guard = engine.load_and_pin_state(&shardblk).await?;

            // Build shard proofs (mc block→state + mc state→shard)
            if need_proofs {
                let mc_state_proof_cell = state_header_proof(engine, &id).await?;
                let shard_id = shardblk.shard_id.clone();
                let mc_state_root = mc_state.state().root_cell().clone();
                shard_proof = Some(
                    tokio::task::spawn_blocking(move || {
                        let shard_header = create_shard_proof(&mc_state_root, &shard_id)?;
                        BocWriter::with_roots([mc_state_proof_cell, shard_header.serialize()?])?
                            .write_to_vec()
                    })
                    .await??,
                );
            }
        }
        mc_state_guard = Some(mc_state);
    }

    let state_proof_cell =
        if need_proofs { Some(state_header_proof(engine, &shardblk).await?) } else { None };

    // Lookup account in the shard state and build its proof
    let shard_root = shard_state_guard.state().root_cell().clone();
    let addr = account_address.clone();
    tokio::task::spawn_blocking(move || {
        let usage_tree = UsageTree::with_root(shard_root.clone());
        let state = ShardStateUnsplit::construct_from_cell(usage_tree.root_cell())?;
        let shard_account = state.read_accounts()?.account(&addr.address())?;
        let account_cell = shard_account.map(|acc| acc.account_cell());

        // proof: BOC with 2 roots (shard block→state proof + state→account proof)
        let proof = state_proof_cell
            .map(|spc| {
                let acc_proof =
                    MerkleProof::create_by_usage_tree_keeping_leaves(&shard_root, &usage_tree)?;
                BocWriter::with_roots([spc, acc_proof.serialize()?])?.write_to_vec()
            })
            .transpose()?;

        let gen_utime = state.gen_time();
        let gen_lt = state.gen_lt();

        Ok(ResolvedAccount {
            id,
            mc_id,
            shardblk,
            mc_state: mc_state_guard,
            _shard_state: shard_state_guard,
            shard_proof,
            proof,
            account_cell,
            gen_utime,
            gen_lt,
        })
    })
    .await?
}

/// Reads what the reference's `unpack_block_prev_blk_try` reads: the block
/// info with its masterchain and previous-block references, not the state
/// update or a vertical previous reference.
fn visit_block_prev_refs(block: &Block) -> Result<BlockInfo> {
    let info = block.read_info()?;
    let _mc_ref = info.read_master_ref()?;
    let _prev = info.read_prev_ref()?;
    Ok(info)
}

fn visit_block_info(block: &Block) -> Result<BlockInfo> {
    let info = block.read_info()?;
    let _prev = info.read_prev_ref()?;
    let _vprev = info.read_prev_vert_ref()?;
    let _mc_ref = info.read_master_ref()?;
    let _su = block.read_state_update()?;
    Ok(info)
}

/// Find nearest transaction cell using directed dict traversal (no full deserialization).
/// Returns (lt, transaction_cell) or None if no matching entry found.
/// The libraries of the served masterchain state among `library_list`, in
/// the reference's order: the hashes sorted and without duplicates, each
/// library that is present as its cell's bag of cells.
pub(crate) async fn library_entries(
    engine: &Arc<dyn EngineOperations>,
    mut library_list: Vec<UInt256>,
) -> Result<Vec<LibraryEntry>> {
    library_list.sort();
    library_list.dedup();
    let mc_block_id = get_last_liteserver_state_block(engine).await?;
    let mc_state = engine.load_state(&mc_block_id).await?;
    let state = mc_state.state()?;
    let libraries = state.libraries();
    let mut results = Vec::new();
    for lib_hash in library_list {
        if let Ok(Some(lib_cell)) = libraries.get(&lib_hash) {
            results.push(LibraryEntry { hash: lib_hash, data: write_boc(lib_cell.lib())? })
        }
    }
    Ok(results)
}

/// The nearest account block of a block, read without loading any of its
/// transaction cells (the reference walks the dictionary the same way).
fn find_account_block(
    acc_blocks: &ShardAccountBlocks,
    addr: &AccountId,
    forward: bool,
    allow_same: bool,
) -> Result<Option<(AccountId, AccountBlock)>> {
    let Some(root) = acc_blocks.data() else {
        return Ok(None);
    };
    let key = addr.write_to_bitstring()?;
    let mut path = BuilderData::new();
    let next_index = if forward { 0 } else { 1 };
    let found = find_leaf::<ShardAccountBlocks>(
        root.clone(),
        &mut path,
        256,
        key,
        next_index,
        allow_same,
        false,
        &mut 0usize,
    )?;
    let Some(mut slice) = found else {
        return Ok(None);
    };
    let account = AccountId::construct_from_cell(path.into_cell()?)?;
    CurrencyCollection::skip(&mut slice)?;
    Ok(Some((account, AccountBlock::construct_without_transactions(&mut slice)?)))
}

fn find_nearest_tx_cell(
    transactions: &Transactions,
    lt: u64,
    forward: bool,
) -> Result<Option<(u64, Cell)>> {
    let root = match transactions.data() {
        Some(r) => r.clone(),
        None => return Ok(None),
    };
    let key = lt.write_to_bitstring()?;
    let mut path = BuilderData::new();
    let next_index = if forward { 0 } else { 1 };
    let result =
        find_leaf::<Transactions>(root, &mut path, 64, key, next_index, false, false, &mut 0usize)?;
    match result {
        Some(mut slice) => {
            let found_lt = u64::construct_from_cell(path.into_cell()?)?;
            CurrencyCollection::skip(&mut slice)?;
            let tx_cell = slice.reference(0)?;
            Ok(Some((found_lt, tx_cell)))
        }
        None => Ok(None),
    }
}

fn list_transaction_metadata(
    inbound: &InMsgDescr,
    transaction: &Cell,
    proof_only: bool,
) -> Result<Option<TransactionMetadata>> {
    let transaction = Transaction::construct_from_cell(transaction.clone())?;
    let Some(message) = transaction.in_msg_cell() else {
        return Ok(None);
    };
    let message_hash = message.repr_hash();
    let descriptor = inbound
        .get(message_hash)?
        .ok_or_else(|| error!("no InMsg in InMsgDescr for message {message_hash:x}"))?;
    if !matches!(descriptor, InMsg::Immediate(_) | InMsg::Final(_) | InMsg::DeferredFinal(_)) {
        return Ok(None);
    }

    let envelope = descriptor
        .in_msg_envelope_cell()
        .ok_or_else(|| error!("missing inbound envelope for message {message_hash:x}"))?;
    if proof_only {
        // Reading the cell marks it for inclusion without expanding its message reference.
        let _ = envelope.data();
        return Ok(None);
    }
    let envelope = MsgEnvelope::construct_from_cell(envelope)?;
    let Some(metadata) = envelope.metadata() else {
        return Ok(None);
    };
    let MsgAddressInt::AddrStd(initiator) = metadata.initiator_addr() else {
        fail!("inbound metadata initiator is not a standard address");
    };
    if initiator.anycast.is_some() {
        fail!("inbound metadata initiator is an anycast address");
    }
    Ok(Some(TransactionMetadata {
        mode: 0,
        depth: metadata.depth() as i32,
        initiator: AccountIdTl {
            workchain: initiator.workchain_id as i32,
            id: initiator.address.clone().get_next_hash()?,
        },
        initiator_lt: metadata.initiator_lt() as i64,
    }))
}

fn create_state_proof(block_root: &Cell) -> Result<MerkleProof> {
    let usage_tree = UsageTree::with_root(block_root.clone());
    let block = Block::construct_from_cell(usage_tree.root_cell())?;
    let _info = visit_block_info(&block)?;
    MerkleProof::create_by_usage_tree_keeping_leaves(block_root, &usage_tree)
}

async fn spawn_and_read_boc(data: Vec<u8>) -> Result<Cell> {
    tokio::task::spawn_blocking(move || read_single_root_boc(&data)).await?
}

#[derive(serde::Deserialize, serde::Serialize)]
pub struct LiteServerConfigJson {
    #[serde(flatten)]
    adnl: AdnlServerConfigJson,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_parallel_fast_queries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_parallel_slow_queries: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_state_cache_size_mb: Option<u64>,
}

impl LiteServerConfigJson {
    pub fn from_server_config(server_config: AdnlServerConfigJson) -> Self {
        Self {
            adnl: server_config,
            max_parallel_fast_queries: None,
            max_parallel_slow_queries: None,
            account_state_cache_size_mb: None,
        }
    }
}

pub struct LiteServerConfig {
    adnl: AdnlServerConfig,
    max_parallel_fast_queries: u64,
    max_parallel_slow_queries: u64,
    account_state_cache_size_mb: u64,
}

impl LiteServerConfig {
    const DEFAULT_MAX_PARALLEL_FAST_QUERIES: u64 = 256;
    const DEFAULT_MAX_PARALLEL_SLOW_QUERIES: u64 = 16;
    const DEFAULT_ACCOUNT_STATE_CACHE_SIZE_MB: u64 = 256;

    pub fn from_json_config(json_config: &LiteServerConfigJson) -> Result<Self> {
        Ok(Self {
            adnl: AdnlServerConfig::from_json_config(&json_config.adnl)?,
            max_parallel_fast_queries: json_config
                .max_parallel_fast_queries
                .unwrap_or(Self::DEFAULT_MAX_PARALLEL_FAST_QUERIES),
            max_parallel_slow_queries: json_config
                .max_parallel_slow_queries
                .unwrap_or(Self::DEFAULT_MAX_PARALLEL_SLOW_QUERIES),
            account_state_cache_size_mb: json_config
                .account_state_cache_size_mb
                .unwrap_or(Self::DEFAULT_ACCOUNT_STATE_CACHE_SIZE_MB),
        })
    }
}

pub struct LiteServer {
    adnl: AdnlServer,
}

impl LiteServer {
    pub async fn with_params(
        config: LiteServerConfig,
        runtime: tokio::runtime::Handle,
        engine: Arc<dyn EngineOperations>,
    ) -> Result<Self> {
        let subscriber = LiteServerQuerySubscriber::new_with_profile(
            rtos_api::WireProfile::T0,
            runtime,
            engine,
            config.max_parallel_fast_queries,
            config.max_parallel_slow_queries,
            config.account_state_cache_size_mb,
        )?;
        let ret = Self {
            adnl: AdnlServer::listen(
                config.adnl,
                vec![Arc::new(subscriber)],
                #[cfg(feature = "telemetry")]
                "LiteServer",
            )
            .await?,
        };
        Ok(ret)
    }
    pub async fn shutdown(self) {
        self.adnl.shutdown().await
    }
}

#[async_trait::async_trait]
impl Stoppable for LiteServer {
    fn name(&self) -> &'static str {
        "liteserver"
    }
    async fn shutdown(self: Box<Self>) {
        (*self).shutdown().await;
    }
}

macro_rules! route {
    // q - TL-object that we are working with (the variable must be `mut`)
    // s - &LiteServerQueryImpl
    ($q:ident,
        $( $ty:ty => |$req:ident| $handler:expr ),* $(,)?
    ) => {{
        let start = Instant::now();
        log::trace!("Processing query {:?}", $q);
        let mut $q = $q;
        loop {
            $(
                match $q.downcast::<$ty>() {
                    // we have "caught" the desired type - we execute the handler
                    Ok($req) => {
                        let obj = match $handler.await {
                            Ok(reply) => {
                                log::trace!(
                                    "liteserver: {} done in {}ms",
                                    stringify!($ty),
                                    start.elapsed().as_millis()
                                );
                                reply.into_boxed().into_tl_object()
                            }
                            Err(e) => {
                                log::error!(
                                    "liteserver: {} failed in {}ms: {e:#}",
                                    stringify!($ty),
                                    start.elapsed().as_millis()
                                );
                                make_liteserver_error_from(&e)
                            }
                        };
                        break Some(Answer::Object(TaggedObject::from(obj)));
                    }
                    // if it doesn't fit, we're trying further
                    Err(rest) => $q = rest,
                }
            )*
            log::warn!("Unsupported LiteServerQuery: {:?}", $q);
            break None
        }
    }};
}

// Request coalescing key for GetAccountState.
// When multiple identical requests arrive in parallel, only one computes the result —
// the rest await via AwaitersPool.
#[derive(Clone, Hash, Eq, PartialEq, Ord, PartialOrd)]
struct AccountCacheKey {
    block_root_hash: UInt256,
    account_hash: UInt256,
    workchain: i32,
    prune: bool,
}

impl Display for AccountCacheKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "acct:{}@{}",
            self.account_hash.to_hex_string(),
            self.block_root_hash.to_hex_string()
        )
    }
}

pub(crate) fn account_state_byte_size(state: &AccountState) -> u64 {
    (state.shard_proof.len() + state.proof.len() + state.state.len()) as u64
}

// Shared wait registry for waitMasterchainSeqno queries.
//
// Problem: clients wrap queries with waitMasterchainSeqno(seqno, timeout).
// Many such tasks spawned in paraller are doing similar redundant work
// (load_block_handle,seqno comparison, scheduler pressure).
//
// Solution: a single watcher task monitors mc block progression via
// wait_next_applied_mc_block. Incoming wait-queries register in a BTreeMap
// keyed by target seqno. When a new block arrives, all queries with
// seqno <= new_block are drained and dispatched for processing in bulk.
// Per-query timeouts are tracked via deadlines and checked on each block.
//
// Combined with the early seqno check (satisfied waits are dropped before
// registration), this reduces spawns from N-per-query to 1 watcher + 1
// processing task per dispatched query.

/// A function read under a wait prefix. The reference engine reads the
/// function only once the wait is over, so a function its parser refuses is
/// answered then, and a wait that times out answers the timeout instead.
enum WaitedQuery {
    Run { query: TLObject, slow: bool },
    Refuse(TLObject),
}

struct PendingWaitQuery {
    query: WaitedQuery,
    deadline: Instant,
    tx: tokio::sync::oneshot::Sender<Result<TimedAnswer<Answer>>>,
}

/// The reference codes of the wait admission (`ErrorCode::notready`,
/// `ErrorCode::timeout`) and the furthest seqno it waits for.
const WAIT_NOT_READY: i32 = 651;
const WAIT_TIMEOUT: i32 = 652;
const WAIT_MAX_AHEAD: u32 = 100;
const WAIT_MAX_TIMEOUT_MS: i32 = 10_000;

fn answered(object: TLObject) -> TimedAnswer<Answer> {
    TimedAnswer {
        answer: Some(Answer::Object(TaggedObject::from(object))),
        #[cfg(feature = "telemetry")]
        actual_start_at: Some(Instant::now()),
    }
}

impl PendingWaitQuery {
    fn reject(self) {
        let timeout = make_liteserver_error(WAIT_TIMEOUT, "timeout".to_string());
        self.tx.send(Ok(answered(timeout))).ok();
    }
}

struct WaitRegistry {
    pending: Mutex<BTreeMap<u32, Vec<PendingWaitQuery>>>,
    watcher_active: AtomicBool,
    // Wakes the watcher when a new query is registered,
    // so it can recalculate the earliest deadline
    notify: tokio::sync::Notify,
}

// Byte-limited LRU. Evicts LRU entries when total_bytes exceeds max_bytes.
struct Lru {
    max_bytes: u64,
    total_bytes: u64,
    cache: lru::LruCache<AccountCacheKey, AccountState>,
}

struct SubscriberContext {
    account_state_awaiters: Arc<AwaitersPool<AccountCacheKey, AccountState>>,
    account_state_lru: Arc<Mutex<Lru>>,
    engine: Arc<dyn EngineOperations>,
    semaphore_fast: Arc<tokio::sync::Semaphore>,
    semaphore_slow: Arc<tokio::sync::Semaphore>,
    wait_registry: Arc<WaitRegistry>,
    client_shares: Arc<ClientShares>,
}

/// Queries that wait for a semaphore or for a masterchain block, per client
/// and in total. A client is the peer the ADNL server reports: the anonymous
/// identity of its address, or the key it authenticated with. All clients
/// together hold at most four times the parallel query capacity, so the
/// semaphores' wait queues and the wait registry are bounded; one client
/// holds at most an eighth of that, as the reference node divides its shared
/// budgets between sources. The reference queues these queries in its actors
/// and bounds them through the bytes its external server holds per source;
/// here every pending query is a task, so the bound is on the queries.
pub(crate) struct ClientShares {
    per_client: usize,
    total: usize,
    state: Mutex<(usize, HashMap<[u8; 32], usize>)>,
}

impl ClientShares {
    pub(crate) fn new(parallel_queries: usize) -> Arc<Self> {
        let total = parallel_queries.saturating_mul(4).max(1);
        Arc::new(Self {
            per_client: (total / 8).max(1),
            total,
            state: Mutex::new((0, HashMap::new())),
        })
    }

    /// Take one pending query for `client`, unless the client or all clients
    /// are at their limit.
    pub(crate) fn try_take(self: &Arc<Self>, client: &[u8; 32]) -> Option<ClientShare> {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let total = state.0.checked_add(1).filter(|total| *total <= self.total)?;
        let held = state.1.get(client).copied().unwrap_or(0);
        let held = held.checked_add(1).filter(|held| *held <= self.per_client)?;
        state.0 = total;
        state.1.insert(*client, held);
        Some(ClientShare { shares: self.clone(), client: *client })
    }

    /// Pending queries in total and the clients holding them.
    #[cfg(test)]
    pub(crate) fn usage(&self) -> (usize, usize) {
        let state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.0, state.1.len())
    }
}

/// One pending query's place in its client's share; returned on drop.
pub(crate) struct ClientShare {
    shares: Arc<ClientShares>,
    client: [u8; 32],
}

impl Drop for ClientShare {
    fn drop(&mut self) {
        let mut state = self.shares.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.0 = state.0.saturating_sub(1);
        let empty = match state.1.get_mut(&self.client) {
            Some(held) => {
                *held = held.saturating_sub(1);
                *held == 0
            }
            None => false,
        };
        if empty {
            state.1.remove(&self.client);
        }
    }
}

pub struct LiteServerQuerySubscriber {
    wire_profile: rtos_api::WireProfile,
    context: Arc<SubscriberContext>,
    runtime: tokio::runtime::Handle,
}

impl LiteServerQuerySubscriber {
    pub fn new(
        runtime: tokio::runtime::Handle,
        engine: Arc<dyn EngineOperations>,
        max_parallel_fast_queries: u64,
        max_parallel_slow_queries: u64,
        account_state_cache_size_mb: u64,
    ) -> Result<Self> {
        Self::new_with_profile(
            rtos_api::WireProfile::Legacy,
            runtime,
            engine,
            max_parallel_fast_queries,
            max_parallel_slow_queries,
            account_state_cache_size_mb,
        )
    }

    pub fn new_with_profile(
        wire_profile: rtos_api::WireProfile,
        runtime: tokio::runtime::Handle,
        engine: Arc<dyn EngineOperations>,
        max_parallel_fast_queries: u64,
        max_parallel_slow_queries: u64,
        account_state_cache_size_mb: u64,
    ) -> Result<Self> {
        let lru = Lru {
            cache: lru::LruCache::unbounded(),
            max_bytes: account_state_cache_size_mb.max(1) * 1024 * 1024,
            total_bytes: 0,
        };
        let context = Arc::new(SubscriberContext {
            account_state_awaiters: Arc::new(AwaitersPool::new(
                "account_state_coalesce",
                #[cfg(feature = "telemetry")]
                engine.engine_telemetry().clone(),
                engine.engine_allocated().clone(),
            )),
            account_state_lru: Arc::new(Mutex::new(lru)),
            engine,
            semaphore_fast: Arc::new(tokio::sync::Semaphore::new(
                max_parallel_fast_queries as usize,
            )),
            semaphore_slow: Arc::new(tokio::sync::Semaphore::new(
                max_parallel_slow_queries as usize,
            )),
            wait_registry: Arc::new(WaitRegistry {
                pending: Mutex::new(BTreeMap::new()),
                watcher_active: AtomicBool::new(false),
                notify: tokio::sync::Notify::new(),
            }),
            client_shares: ClientShares::new(
                usize::try_from(
                    max_parallel_fast_queries.saturating_add(max_parallel_slow_queries),
                )
                .unwrap_or(usize::MAX),
            ),
        });
        Ok(Self { context, runtime, wire_profile })
    }

    async fn get_account_state(
        engine: &Arc<dyn EngineOperations>,
        block_id: BlockIdExt,
        account_id: AccountIdTl,
        prune: bool,
        is_slow: Arc<AtomicBool>,
    ) -> Result<AccountState> {
        let account_address = check_account_reference(&block_id, &account_id)?;

        let resolved =
            resolve_account_state(engine, block_id, &account_address, account_id.workchain, true)
                .await?;
        let ResolvedAccount { id, shardblk, shard_proof, proof, account_cell, .. } = resolved;
        let proof = proof.ok_or_else(|| error!("account state proof was not built"))?;
        let shard_proof = shard_proof.unwrap_or_default();

        if !is_slow.load(Ordering::Relaxed) {
            if let Some(ref ac) = account_cell {
                let acc = Account::construct_from_cell(ac.clone())?;
                if let Some(si) = acc.storage_info() {
                    if si.used().bits() > 30 * 1024 * 8 || si.used().cells() > 300 {
                        log::info!(
                            "Account {} is big: storage stat: {} bits, {} cells, processing is postponed",
                            account_id.id,
                            si.used().bits(),
                            si.used().cells(),
                        );
                        is_slow.store(true, Ordering::Relaxed);
                        return Ok(AccountState::default());
                    }
                }
            }
        }

        let state = if let Some(account_cell) = account_cell {
            tokio::task::spawn_blocking(move || {
                if !prune {
                    write_boc(&account_cell)
                } else {
                    let usage_tree = UsageTree::with_root(account_cell.clone());
                    let acc = Account::construct_from_cell(usage_tree.root_cell())?;
                    let balance_root = acc
                        .balance()
                        .map(|cc| cc.other.root().map(|c| c.repr_hash().clone()))
                        .flatten()
                        .unwrap_or_default();
                    MerkleProof::create_with_subtrees_keeping_leaves(
                        &account_cell,
                        |hash| usage_tree.contains(hash),
                        |hash| hash == &balance_root,
                    )?
                    .write_to_bytes()
                }
            })
            .await??
        } else {
            Vec::new()
        };

        Ok(AccountState { id, shardblk, shard_proof, proof, state })
    }

    async fn run_smc_method(
        engine: &Arc<dyn EngineOperations>,
        raw_mode: i32,
        block_id: BlockIdExt,
        account_id: AccountIdTl,
        method_id: i64,
        params: Vec<u8>,
    ) -> Result<RunMethodResult> {
        if params.len() >= 65536 {
            return Err(transaction_query_error(-400, "more than 64k parameter bytes passed"));
        }
        let mode = RunSmcMethodMode::from_bits(raw_mode)
            .ok_or_else(|| transaction_query_error(-400, "unsupported mode in runSmcMethod"))?;
        let account_address = check_account_reference(&block_id, &account_id)?;

        let resolved = resolve_account_state(
            engine,
            block_id,
            &account_address,
            account_id.workchain,
            mode.contains(RunSmcMethodMode::PROOFS),
        )
        .await?;
        let mc_state_root = match &resolved.mc_state {
            Some(mc_state) => mc_state.state().root_cell().clone(),
            None => engine.load_and_pin_state(&resolved.mc_id).await?.state().root_cell().clone(),
        };
        let mc_block_id = resolved.mc_id.clone();

        let lib_extras =
            if mode.contains(RunSmcMethodMode::LIB_EXTRAS) { Some(Vec::new()) } else { None };

        // Mode bit 0 carries both proofs, even when one is empty: a reference
        // in the account's own shard block or in the masterchain has no shard proof.
        let with_proofs = mode.contains(RunSmcMethodMode::PROOFS);
        let shard_proof = with_proofs.then(|| resolved.shard_proof.unwrap_or_default());
        let account_proof = with_proofs.then(|| resolved.proof.unwrap_or_default());
        let make_result = move |exit_code, result, state_proof, init_c7| RunMethodResult {
            mode: raw_mode,
            id: resolved.id.into(),
            shardblk: resolved.shardblk.into(),
            shard_proof,
            proof: account_proof,
            state_proof,
            init_c7,
            lib_extras,
            exit_code,
            result,
        };

        let empty_result =
            if mode.contains(RunSmcMethodMode::RESULT) { Some(Vec::new()) } else { None };
        let empty_init_c7 =
            if mode.contains(RunSmcMethodMode::INIT_C7) { Some(Vec::new()) } else { None };

        let account_cell = match resolved.account_cell {
            Some(cell) => cell,
            None => {
                let empty_state_proof = if mode.contains(RunSmcMethodMode::STATE_PROOF) {
                    Some(Vec::new())
                } else {
                    None
                };
                return Ok(make_result(
                    RUN_SMC_METHOD_ERROR_CODE,
                    empty_result,
                    empty_state_proof,
                    empty_init_c7,
                ));
            }
        };

        tokio::task::spawn_blocking(move || -> Result<RunMethodResult> {
            let account_usage = if mode.contains(RunSmcMethodMode::STATE_PROOF) {
                Some(UsageTree::with_root(account_cell.clone()))
            } else {
                None
            };
            let account = if let Some(ref usage) = account_usage {
                Account::construct_from_cell(usage.root_cell())?
            } else {
                Account::construct_from_cell(account_cell.clone())?
            };

            if account.get_code().is_none() {
                let state_proof = account_usage
                    .map(|usage| {
                        MerkleProof::create_by_usage_tree_keeping_leaves(&account_cell, &usage)?
                            .write_to_bytes()
                    })
                    .transpose()?;
                return Ok(make_result(
                    RUN_SMC_METHOD_ERROR_CODE,
                    empty_result,
                    state_proof,
                    empty_init_c7,
                ));
            }

            let input_stack = deserialize_vm_stack_boc(&params)?;
            let input_entries = convert_stack(&input_stack)?;

            let run = rtos_vm::run_smc_method_with_block_id(
                &account,
                mc_state_root.clone(),
                &mc_block_id,
                method_id,
                input_entries,
                resolved.gen_utime,
                resolved.gen_lt,
            )?;

            // Always serialize stack when state_proof is requested — serialization
            // visits data cells referenced from the result, capturing them in the usage tree
            let result =
                if mode.intersects(RunSmcMethodMode::RESULT | RunSmcMethodMode::STATE_PROOF) {
                    let cell = serialize_vm_stack(&run.stack)?;
                    if mode.contains(RunSmcMethodMode::RESULT) {
                        Some(write_boc(&cell)?)
                    } else {
                        None
                    }
                } else {
                    None
                };

            let state_proof = account_usage
                .map(|usage| {
                    MerkleProof::create_by_usage_tree_keeping_leaves(&account_cell, &usage)?
                        .write_to_bytes()
                })
                .transpose()?;

            let init_c7 = if mode.contains(RunSmcMethodMode::INIT_C7) {
                Some(serialize_vm_stack_value_boc(
                    &run.initial_c7(mode.contains(RunSmcMethodMode::FULL_C7))?,
                )?)
            } else {
                None
            };

            Ok(make_result(run.exit_code, result, state_proof, init_c7))
        })
        .await?
    }

    async fn get_account_state_coalesced(
        context: &SubscriberContext,
        block_id: BlockIdExt,
        account_id: AccountIdTl,
        prune: bool,
        is_slow: Arc<AtomicBool>,
    ) -> Result<AccountState> {
        // Wraps get_account_state through LRU cache + AwaitersPool so that:
        // 1. Sequential duplicate requests hit the LRU cache instantly.
        // 2. Parallel duplicate requests share a single computation via coalescing.

        // Resolve "latest" block_id to actual id for a stable cache key.
        let resolved_root_hash = if block_id.seq_no == SEQNO_ANY {
            get_last_liteserver_state_block(&context.engine).await?.root_hash.clone()
        } else {
            block_id.root_hash.clone()
        };

        let key = AccountCacheKey {
            block_root_hash: resolved_root_hash,
            account_hash: account_id.id.clone(),
            workchain: account_id.workchain,
            prune,
        };

        // 1. Check LRU cache for a previously computed result.
        if let Some(state) = context.account_state_lru.lock().unwrap().cache.get(&key).cloned() {
            log::info!("liteserver: GetAccountState LRU hit for {}", key);
            // We may already have empty value in slot after previous slow query. So confirm it
            if state.proof.is_empty() && state.state.is_empty() && !is_slow.load(Ordering::Relaxed)
            {
                is_slow.store(true, Ordering::Relaxed);
            }
            return Ok(state);
        }

        // 2. Coalescing: first caller computes (runs closure), others wait.
        let computed = Arc::new(AtomicBool::new(false));
        let start = Instant::now();
        let result = context
            .account_state_awaiters
            .do_or_wait(&key, None, {
                let engine = context.engine.clone();
                let block_id = block_id.clone();
                let account_id = account_id.clone();
                let is_slow = is_slow.clone();
                let computed = computed.clone();
                async move {
                    computed.store(true, Ordering::Relaxed);
                    Self::get_account_state(&engine, block_id, account_id, prune, is_slow).await
                }
            })
            .await?;

        match result {
            Some(state) => {
                let is_empty = state.proof.is_empty() && state.state.is_empty();
                if computed.load(Ordering::Relaxed) && !is_empty {
                    // 3. Insert into LRU with byte tracking (only the computing task).
                    //    Skip empty results (big accounts that bailed out with is_slow).
                    let entry_size = account_state_byte_size(&state);
                    let mut lru = context.account_state_lru.lock().unwrap();
                    if lru.cache.push(key.clone(), state.clone()).is_none() {
                        lru.total_bytes += entry_size;
                    }
                    while lru.total_bytes > lru.max_bytes {
                        if let Some((_, evicted)) = lru.cache.pop_lru() {
                            lru.total_bytes -= account_state_byte_size(&evicted);
                        } else {
                            break;
                        }
                    }
                    context
                        .engine
                        .engine_allocated()
                        .account_state_cache_bytes
                        .store(lru.total_bytes, Ordering::Relaxed);
                } else {
                    log::info!(
                        "liteserver: GetAccountState coalesced for {key} in {}ms",
                        start.elapsed().as_millis()
                    );
                }
                // Propagate is_slow: if coalesced result is default (empty),
                // it means the first caller bailed out due to big account.
                if state.proof.is_empty()
                    && state.state.is_empty()
                    && !is_slow.load(Ordering::Relaxed)
                {
                    is_slow.store(true, Ordering::Relaxed);
                }
                Ok(state)
            }
            None => Err(error!("account state coalescing: unexpected None")),
        }
    }

    async fn get_all_shards_info(
        engine: &Arc<dyn EngineOperations>,
        block_id: BlockIdExt,
    ) -> Result<AllShardsInfo> {
        if !block_id.shard().is_masterchain() {
            return Err(reference_block_not_masterchain());
        }
        let handle = engine
            .load_block_handle(&block_id)?
            .ok_or_else(|| error!("no handle for {}", block_id))?;

        let raw = engine.load_block_raw(&handle).await?;
        tokio::task::spawn_blocking(move || {
            let raw_root = read_single_root_boc(&raw)?;
            let proof = create_block_shards_proof(&raw_root)?;
            let block = Block::construct_from_cell(raw_root)?;

            let mc_extra = block
                .read_extra()?
                .read_custom()?
                .ok_or_else(|| error!("no mc_extra in masterchain block"))?;

            let shards_cell = mc_extra
                .shards()
                .serialize()
                .map_err(|e| error!("shards.serialize() failed: {e}"))?;

            let data = write_boc(&shards_cell)
                .map_err(|e| error!("write_boc(shards_cell) failed: {e}"))?;
            Ok(AllShardsInfo { id: block_id, proof, data })
        })
        .await?
    }

    async fn get_block(engine: &Arc<dyn EngineOperations>, id: BlockIdExt) -> Result<BlockData> {
        if id.root_hash().is_zero() || id.file_hash().is_zero() {
            let prefix = id.shard().account_id_prefix();
            let (full_id, data) = engine
                .lookup_block_by_seqno(&prefix, id.seq_no())
                .await?
                .ok_or_else(|| error!("block with mc seqno {} not found in index", id.seq_no()))?;
            return Ok(BlockData { id: full_id, data });
        }
        let handle = engine
            .load_block_handle(&id)?
            .ok_or_else(|| error!("Cannot load handle for block {}", id))?;

        let data = engine.load_block_raw(&handle).await?;
        let id = handle.id().clone();
        Ok(BlockData { id, data })
    }

    async fn get_block_header(
        engine: &Arc<dyn EngineOperations>,
        block_id: BlockIdExt,
        mode: i32,
    ) -> Result<BlockHeader> {
        if block_id.seq_no == 0 || block_id.root_hash.is_zero() || block_id.file_hash.is_zero() {
            // The reference's fatal_error (ErrorCode::protoviolation).
            return Err(transaction_query_error(-400, "invalid BlockIdExt"));
        }
        let block = load_block_by_id(engine, &block_id).await?;
        let header_proof = Self::mode_header_proof(&block, mode).await?;
        Ok(BlockHeader { id: block_id, mode, header_proof })
    }

    /// The reference header proof of `block` for a getBlockHeader mode.
    async fn mode_header_proof(block: &BlockStuff, mode: i32) -> Result<Vec<u8>> {
        let root = block.root_cell().clone();
        let masterchain = block.id().is_masterchain();
        tokio::task::spawn_blocking(move || {
            lite_header_proof(&root, masterchain, mode)?.write_to_bytes()
        })
        .await?
    }

    async fn get_block_out_msg_queue_size(
        engine: &Arc<dyn EngineOperations>,
        mode: i32,
        id: BlockIdExt,
        _want_proof: bool,
    ) -> Result<BlockOutMsgQueueSize> {
        let with_proof = (mode & 1) != 0;
        let state = engine.load_state(&id).await?;
        let state_root = state.root_cell().clone();

        let (size, state_path_cell_opt) =
            tokio::task::spawn_blocking(move || -> Result<(usize, Option<Cell>)> {
                if with_proof {
                    let usage = UsageTree::with_root(state_root.clone());
                    let virt_root = usage.root_cell();

                    let sstate: ShardStateUnsplit =
                        ShardStateUnsplit::construct_from_cell(virt_root)?;
                    let info = sstate
                        .read_out_msg_queue_info()
                        .map_err(|e| error!("cannot read out_msg_queue_info: {e}"))?;

                    let size = info.extra().out_queue_size();
                    let state_path_proof =
                        MerkleProof::create_by_usage_tree_keeping_leaves(&state_root, &usage)?;
                    let state_path_cell = {
                        let mut b = BuilderData::new();
                        state_path_proof.write_to(&mut b)?;
                        b.into_cell()?
                    };
                    Ok((size, Some(state_path_cell)))
                } else {
                    let sstate: ShardStateUnsplit =
                        ShardStateUnsplit::construct_from_cell(state_root.clone())?;
                    let info = sstate.read_out_msg_queue_info()?;
                    let size = info.extra().out_queue_size();
                    Ok((size, None))
                }
            })
            .await??;

        let proof_bytes = match state_path_cell_opt {
            None => None,
            Some(state_path_cell) => {
                // The reference's block-to-state proof: the block header and
                // the state update, as for every state-backed answer.
                let state_root_cell = state_header_proof(engine, &id).await?;
                Some(
                    BocWriter::with_roots(vec![state_root_cell, state_path_cell])?
                        .write_to_vec()?,
                )
            }
        };
        Ok(BlockOutMsgQueueSize { mode, id, size: size as i64, proof: proof_bytes })
    }

    async fn get_block_proof(
        engine: &Arc<dyn EngineOperations>,
        mode_raw: i32,
        known_block: BlockIdExt,
        target_block_opt: Option<BlockIdExt>,
    ) -> Result<PartialBlockProof> {
        Self::check_block_proof_ends(engine, mode_raw, &known_block, target_block_opt.as_ref())
            .await?;
        get_block_proof(engine, mode_raw, known_block, target_block_opt).await
    }

    /// The reference's checks on a proof chain's ends before it builds one
    /// (`perform_getBlockProof`, `continue_getBlockProof`), with its errors:
    /// both ends full masterchain ids, neither newer than the reference
    /// block, and both known to the reference block's state.
    async fn check_block_proof_ends(
        engine: &Arc<dyn EngineOperations>,
        mode: i32,
        from: &BlockIdExt,
        to: Option<&BlockIdExt>,
    ) -> Result<()> {
        let full_mc = |id: &BlockIdExt| id.shard().is_masterchain() && id.shard().is_full();
        if !full_mc(from) {
            return Err(transaction_query_error(
                -400,
                format!(
                    "source block {} is not a valid masterchain block id",
                    native_block_str(from)
                ),
            ));
        }
        let to = if mode & 1 != 0 { to } else { None };
        if let Some(to) = to {
            if !full_mc(to) {
                return Err(transaction_query_error(
                    -400,
                    format!(
                        "destination block {} is not a valid masterchain block id",
                        native_block_str(to)
                    ),
                ));
            }
        }
        let (to, base) = match to {
            Some(to) if mode & 0x1000 != 0 => {
                let base = if from.seq_no > to.seq_no { from.clone() } else { to.clone() };
                (to.clone(), base)
            }
            Some(to) => {
                (to.clone(), get_last_liteserver_state_block(engine).await?.as_ref().clone())
            }
            None if mode & 2 != 0 => {
                let base = get_last_liteserver_state_block(engine).await?.as_ref().clone();
                (base.clone(), base)
            }
            None => {
                let to = engine
                    .load_shard_client_mc_block_id()?
                    .ok_or_else(|| error!("shard client mc block id is unknown"))?
                    .as_ref()
                    .clone();
                let base = if from.seq_no > to.seq_no { from.clone() } else { to.clone() };
                (to, base)
            }
        };
        for id in [from, &to] {
            if id.seq_no > base.seq_no {
                return Err(transaction_query_error(
                    -400,
                    format!(
                        "client knows block {} newer than the reference masterchain block {}",
                        native_block_str(id),
                        native_block_str(&base)
                    ),
                ));
            }
        }
        let state = engine.load_state(&base).await?;
        let prev_blocks = state.shard_state_extra()?.prev_blocks.clone();
        let known = |id: &BlockIdExt| -> Result<bool> {
            if id.seq_no == base.seq_no {
                return Ok(id == &base);
            }
            Ok(prev_blocks.get(&id.seq_no)?.is_some_and(|entry| entry.master_block_id().1 == *id))
        };
        for (id, end) in [(from, "source"), (&to, "destination")] {
            if !known(id)? {
                return Err(transaction_query_error(
                    -400,
                    format!(
                        "proof {end} masterchain block {} is unknown from the perspective of \
                         reference block {}",
                        native_block_str(id),
                        native_block_str(&base)
                    ),
                ));
            }
        }
        Ok(())
    }

    async fn get_config_params(
        engine: &Arc<dyn EngineOperations>,
        raw_mode: i32,
        id: BlockIdExt,
        mut param_list: Vec<i32>,
    ) -> Result<ConfigInfo> {
        let mode = ConfigMode::from_bits_truncate(raw_mode);
        if !id.is_masterchain() {
            fail!("id must be a full masterchain block");
        }
        if param_list.is_empty() && !mode.contains(ConfigMode::VISIT_ROOT) {
            fail!("empty param_list: pass ids or call GetConfigAll");
        }

        let from_key_block = mode.contains(ConfigMode::FROM_PREV_KEY_BLOCK);
        let mut subtrees = HashSet::new();

        let (id, state_proof, cfg, usage) = if from_key_block {
            let key_block_id = Self::get_prev_key_block(engine, &id).await?;
            let block_handle = engine
                .load_block_handle(&key_block_id)?
                .ok_or_else(|| error!("no handle for {}", key_block_id))?;
            let block_data = engine.load_block_raw(&block_handle).await?;
            let block_root = read_single_root_boc(&block_data)?;
            let usage = UsageTree::with_root(block_root.clone());
            let block = Block::construct_from_cell(usage.root_cell())?;
            let extra = block
                .read_extra()?
                .read_custom()?
                .ok_or_else(|| error!("no custom in key block {}", key_block_id))?;
            let cfg = extra
                .config()
                .cloned()
                .ok_or_else(|| error!("no config in key block {}", key_block_id))?;
            (key_block_id, Vec::new(), cfg, usage)
        } else {
            let state_proof = Self::state_proof_for_config(engine, &id).await?;
            let state = engine.load_state(&id).await?;
            let usage = UsageTree::with_root(state.root_cell().clone());
            let ss: ShardStateUnsplit = ShardStateUnsplit::construct_from_cell(usage.root_cell())?;
            let custom = ss
                .read_custom()
                .map_err(|e| error!("read_custom({id}) failed: {e}"))?
                .ok_or_else(|| error!("No custom in masterchain state {id}"))?;
            if mode.contains(ConfigMode::NEED_PREV_BLOCKS) {
                visit_prev_blocks_info(&custom, &ss)?;
                param_list.push(8);
            }
            (id, state_proof, custom.config, usage)
        };

        if mode.contains(ConfigMode::VISIT_ROOT) {
            subtrees.insert(
                cfg.root()
                    .ok_or_else(|| error!("No config root in state {id}"))?
                    .repr_hash()
                    .clone(),
            );
        } else {
            param_list.sort_unstable();
            param_list.dedup();
            for &pid in &param_list {
                let key_bits: SliceData = pid.write_to_bitstring()?;
                if let Some(leaf) = cfg.config_params.get(key_bits)? {
                    subtrees.insert(leaf.cell()?.repr_hash().clone());
                }
            }
        }

        let config_proof = tokio::task::spawn_blocking(move || {
            let proof = MerkleProof::create_with_subtrees_keeping_leaves(
                &usage.original_root(),
                |h| usage.contains(h),
                |h| subtrees.contains(h),
            )?;
            proof.write_to_bytes()
        })
        .await??;

        Ok(ConfigInfo { mode: raw_mode & CONFIG_MODE_RETURN_MASK, id, state_proof, config_proof })
    }

    /// The reference's getDispatchQueueInfo: up to min(max_accounts, 64)
    /// accounts of the dispatch queue in `OutMsgQueueExtra`, in key order from
    /// the first account (or after `after_addr` with mode bit 1), each with
    /// its message count and its least and greatest logical times. Mode bit 0
    /// adds the block-to-state proof and the proof of the cells read.
    async fn get_dispatch_queue_info(
        engine: &Arc<dyn EngineOperations>,
        mode: i32,
        id: BlockIdExt,
        after_addr: Option<UInt256>,
        max_accounts: i32,
        _want_proof: bool,
    ) -> Result<DispatchQueueInfo> {
        if id.root_hash.is_zero() || id.file_hash.is_zero() {
            return Err(transaction_query_error(-400, "invalid BlockIdExt"));
        }
        if max_accounts <= 0 {
            return Err(transaction_query_error(-400, "invalid max_accounts"));
        }
        let with_proof = mode & 1 != 0;
        let after_given = mode & 2 != 0;
        let state_root_proof =
            if with_proof { Some(state_header_proof(engine, &id).await?) } else { None };
        let shard_state = engine.load_state(&id).await?;
        let state_root = shard_state.root_cell().clone();
        tokio::task::spawn_blocking(move || {
            let usage = UsageTree::with_root(state_root.clone());
            let root = if with_proof { usage.root_cell() } else { state_root.clone() };
            let state = ShardStateUnsplit::construct_from_cell(root)?;
            let out_msg_queue_info = state
                .read_out_msg_queue_info()
                .map_err(|e| error!("cannot unpack shard state: {e}"))?;
            let dispatch_queue = out_msg_queue_info.extra().dispatch_queue();

            // `max_accounts` is positive here, so the cast cannot wrap.
            let mut remaining = max_accounts.min(64) as usize;
            let mut cursor =
                if after_given { after_addr.unwrap_or_default() } else { UInt256::default() };
            let mut allow_eq = !after_given;
            let mut complete = false;
            let mut accounts = Vec::new();
            loop {
                let key: AccountId = (&cursor).into();
                let Some((mut found, queue)) =
                    dispatch_queue.find_leaf(&key, true, allow_eq, false)?
                else {
                    complete = true;
                    break;
                };
                allow_eq = false;
                cursor = found.get_next_hash()?;
                if remaining == 0 {
                    break;
                }
                remaining -= 1;
                let size = queue.len();
                if size == 0 {
                    fail!("invalid account dispatch queue for account {cursor:x}");
                }
                let lt_bound = |min: bool| -> Result<i64> {
                    let lt: u64 =
                        queue.messages().find_min_max_key(min, false)?.ok_or_else(|| {
                            error!("empty account dispatch queue for account {cursor:x}")
                        })?;
                    i64::try_from(lt).map_err(|_| error!("dispatch queue lt {lt} out of range"))
                };
                accounts.push(AccountDispatchQueueInfo {
                    addr: cursor.clone(),
                    size: i64::try_from(size)
                        .map_err(|_| error!("dispatch queue size {size} out of range"))?,
                    min_lt: lt_bound(true)?,
                    max_lt: lt_bound(false)?,
                });
            }

            let proof = match state_root_proof {
                Some(block_to_state) => {
                    let state_proof =
                        MerkleProof::create_by_usage_tree_keeping_leaves(&state_root, &usage)?
                            .serialize()?;
                    Some(write_boc_multi(vec![block_to_state, state_proof])?)
                }
                None => None,
            };
            Ok(DispatchQueueInfo {
                mode,
                id,
                account_dispatch_queues: accounts,
                complete: complete.into(),
                proof,
            })
        })
        .await?
    }

    async fn get_dispatch_queue_messages(
        engine: &Arc<dyn EngineOperations>,
        raw_mode: i32,
        id: BlockIdExt,
        addr: UInt256,
        after_lt: i64,
        max_messages: i32,
    ) -> Result<DispatchQueueMessages> {
        let mode = DispatchQueueMessagesMode::from_bits_truncate(raw_mode);
        if id.root_hash.is_zero() || id.file_hash.is_zero() {
            fail!("invalid BlockIdExt");
        }
        if max_messages <= 0 {
            fail!("invalid max_messages");
        }

        let want_proof = mode.contains(DispatchQueueMessagesMode::WANT_PROOF);
        let one_account = mode.contains(DispatchQueueMessagesMode::ONE_ACCOUNT);
        let messages_boc_flag = mode.contains(DispatchQueueMessagesMode::MESSAGES_BOC);

        let after_lt = after_lt.max(0) as u64;
        let limit = if messages_boc_flag {
            max_messages.min(16) as usize
        } else {
            max_messages.min(64) as usize
        };

        // Get state_header_proof cell before spawn_blocking
        let state_header_proof_cell =
            if want_proof { Some(state_header_proof(engine, &id).await?) } else { None };

        let shard_state = engine.load_state(&id).await?;
        let state_root = shard_state.root_cell().clone();

        tokio::task::spawn_blocking(move || {
            let state_usage = UsageTree::with_root(state_root.clone());
            let ss = ShardStateUnsplit::construct_from_cell(state_usage.root_cell())?;
            let out_msg_queue_info = ss.read_out_msg_queue_info()?;
            let dispatch_queue = out_msg_queue_info.extra().dispatch_queue();

            let mut messages: Vec<DispatchQueueMessage> = Vec::with_capacity(limit);
            let mut message_roots: Vec<Cell> = Vec::new();
            let mut complete = true;

            let orig_addr = addr.clone();
            let mut current_addr = addr;
            let current_lt = after_lt;
            let mut first_account = true;

            loop {
                if messages.len() >= limit {
                    complete = false;
                    break;
                }

                // Find account >= current_addr (eq=true for first, eq=false after)
                let search_key: AccountId = (&current_addr).into();
                let Some((mut account_id, account_queue)) =
                    dispatch_queue.find_leaf(&search_key, true, first_account, false)?
                else {
                    break;
                };

                let account_addr = account_id.get_next_hash()?;
                if one_account && account_addr != orig_addr {
                    complete = true;
                    break;
                }

                // Process messages in this account
                let account_messages = account_queue.messages();
                let start_lt =
                    if account_addr == orig_addr && first_account { current_lt } else { 0 };

                // Find messages with lt > start_lt
                let mut msg_lt = start_lt;
                loop {
                    if messages.len() >= limit {
                        complete = false;
                        break;
                    }

                    // Find next message with lt > msg_lt
                    let Some((found_lt, enqueued_msg)) =
                        account_messages.find_leaf(&msg_lt, true, false, false)?
                    else {
                        break;
                    };

                    let envelope = enqueued_msg.read_envelope_msg()?;
                    let msg_cell = envelope.message_cell();
                    let msg_hash = msg_cell.repr_hash().clone();

                    // Build metadata with safe casts
                    let metadata = if let Some(meta) = envelope.metadata() {
                        let initiator_addr = meta.initiator_addr();
                        let initiator_id = match initiator_addr {
                            MsgAddressInt::AddrStd(std_addr) => {
                                UInt256::from_slice(&std_addr.address.get_bytestring(0))
                            }
                            MsgAddressInt::AddrVar(ref var_addr) => {
                                if var_addr.address.remaining_bits() != 256 {
                                    fail!("initiator address is not 256-bit");
                                }
                                UInt256::from_slice(&var_addr.address.get_bytestring(0))
                            }
                        };
                        let depth =
                            i32::try_from(meta.depth()).map_err(|_| error!("depth overflow"))?;
                        let initiator_lt = i64::try_from(meta.initiator_lt())
                            .map_err(|_| error!("initiator_lt overflow"))?;
                        TransactionMetadata {
                            mode: 0,
                            depth,
                            initiator: AccountIdTl {
                                workchain: initiator_addr.workchain_id(),
                                id: initiator_id,
                            },
                            initiator_lt,
                        }
                    } else {
                        TransactionMetadata {
                            mode: 0,
                            depth: -1,
                            initiator: AccountIdTl {
                                workchain: INVALID_WORKCHAIN_ID,
                                id: UInt256::default(),
                            },
                            initiator_lt: -1,
                        }
                    };

                    let lt = i64::try_from(found_lt).map_err(|_| error!("lt overflow"))?;

                    messages.push(DispatchQueueMessage {
                        addr: account_addr.clone(),
                        lt,
                        hash: msg_hash,
                        metadata,
                    });

                    if messages_boc_flag {
                        message_roots.push(msg_cell);
                    }

                    msg_lt = found_lt;
                }

                current_addr = account_addr;
                first_account = false;
            }

            let proof = if want_proof {
                let state_header_cell =
                    state_header_proof_cell.ok_or_else(|| error!("state_header_proof missing"))?;
                let usage_tree_cell =
                    MerkleProof::create_by_usage_tree_keeping_leaves(&state_root, &state_usage)?
                        .serialize()?;
                Some(write_boc_multi(vec![state_header_cell, usage_tree_cell])?)
            } else {
                None
            };

            let messages_boc_bytes =
                if messages_boc_flag { Some(write_boc_multi(message_roots)?) } else { None };

            Ok(DispatchQueueMessages {
                mode: raw_mode,
                id,
                messages: messages.into(),
                complete: complete.into(),
                proof,
                messages_boc: messages_boc_bytes,
            })
        })
        .await?
    }

    async fn get_libraries_with_proof(
        engine: &Arc<dyn EngineOperations>,
        id: BlockIdExt,
        raw_mode: i32,
        mut library_list: Vec<UInt256>,
    ) -> Result<LibraryResultWithProof> {
        let mode = LibrariesMode::from_bits_truncate(raw_mode);
        // The reference keeps the first 16 hashes, then sorts and dedups them.
        library_list.truncate(16);
        library_list.sort();
        library_list.dedup();

        let state_root_proof = state_header_proof(engine, &id).await?;
        let state_stuff = engine.load_state(&id).await?;
        let (result, data_proof) =
            tokio::task::spawn_blocking(move || -> Result<(Vec<LibraryEntry>, Vec<u8>)> {
                let state_root = state_stuff.root_cell();
                let usage = UsageTree::with_root(state_root.clone());
                let ss_u = ShardStateUnsplit::construct_from_cell(usage.root_cell())?;
                let libs_u = ss_u.libraries();
                let mut found = Vec::new();
                for hash in library_list {
                    if let Ok(Some(lib_descr)) = libs_u.get(&hash) {
                        if mode.contains(LibrariesMode::WITH_PUBLISHERS) {
                            // The reference walks the first 16 publishers,
                            // so the proof shows them.
                            let mut visited = 0usize;
                            lib_descr.publishers().iterate_keys(|_: UInt256| {
                                visited = visited.saturating_add(1);
                                Ok(visited < 16)
                            })?;
                        }
                        found.push((hash, lib_descr.lib().clone()));
                    }
                }
                let proof = MerkleProof::create_by_usage_tree_keeping_leaves(state_root, &usage)?
                    .write_to_bytes()?;
                let include_data = !mode.contains(LibrariesMode::SKIP_DATA);
                let mut result = Vec::with_capacity(found.len());
                for (hash, cell) in found {
                    if *cell.repr_hash() != hash {
                        continue;
                    }
                    let data = if include_data { write_boc(&cell)? } else { Vec::new() };
                    result.push(LibraryEntry { hash, data });
                }
                Ok((result, proof))
            })
            .await??;
        let state_proof = write_boc(&state_root_proof)?;
        Ok(LibraryResultWithProof { id, mode: raw_mode, result, state_proof, data_proof })
    }

    async fn get_masterchain_info(engine: &Arc<dyn EngineOperations>) -> Result<MasterchainInfo> {
        let served = crate::block::get_last_liteserver_state(engine).await?;
        let mc_state = served.state();
        let mc_block_id = mc_state.block_id();
        let state_root_hash = mc_state.root_cell().repr_hash().clone();

        let zerostate_block_id = engine.zerostate_id()?.clone();

        let init = ZeroStateIdExt {
            workchain: zerostate_block_id.shard().workchain_id(),
            root_hash: zerostate_block_id.root_hash,
            file_hash: zerostate_block_id.file_hash,
        };
        Ok(MasterchainInfo { last: (*mc_block_id).clone(), state_root_hash, init })
    }

    async fn get_masterchain_info_ext(
        engine: &Arc<dyn EngineOperations>,
        raw_mode: i32,
    ) -> Result<MasterchainInfoExt> {
        let Some(mode) = MasterchainInfoExtMode::from_bits(raw_mode) else {
            fail!(BlockError::InvalidArg(format!(
                "unsupported getMasterchainInfoExt mode: {raw_mode:#x}"
            )));
        };

        let mc_block_id = if mode.contains(MasterchainInfoExtMode::SHARD_CLIENT_STATE) {
            engine
                .load_shard_client_mc_block_id()?
                .ok_or_else(|| error!("shard client state is not ready"))?
        } else {
            get_last_liteserver_state_block(engine).await?
        };

        let mc_state = engine.load_state(&mc_block_id).await?;
        let state_root_hash = mc_state.root_cell().repr_hash().clone();
        let zerostate_block_id = engine.zerostate_id()?.clone();
        let init = ZeroStateIdExt {
            workchain: zerostate_block_id.shard().workchain_id(),
            root_hash: zerostate_block_id.root_hash,
            file_hash: zerostate_block_id.file_hash,
        };

        let last_utime = mc_state.state()?.gen_time() as i32;
        let now = engine.now() as i32;

        Ok(MasterchainInfoExt {
            mode: raw_mode,
            version: LS_VERSION,
            capabilities: LS_CAPABILITIES,
            last: (*mc_block_id).clone(),
            last_utime,
            now,
            state_root_hash,
            init,
        })
    }

    async fn get_one_transaction(
        engine: &Arc<dyn EngineOperations>,
        block_id: BlockIdExt,
        account_id: AccountIdTl,
        lt: i64,
    ) -> Result<TransactionInfo> {
        let id_bytes = account_id.id.as_slice();
        if id_bytes.len() < 8 {
            fail!(BlockError::InvalidArg("account id too short for prefix".into()));
        }
        let prefix64 = account_id.id.prefix64();
        if !block_id.shard().contains_prefix(account_id.workchain, prefix64) {
            return Err(transaction_query_error(
                -400,
                format!(
                    "block {block_id} cannot contain account {}:{:x}",
                    account_id.workchain, account_id.id,
                ),
            ));
        }

        let handle = engine
            .load_block_handle(&block_id)?
            .ok_or_else(|| error!("no handle for {}", block_id))?;
        let raw = engine.load_block_raw(&handle).await?;
        tokio::task::spawn_blocking(move || {
            let root = read_single_root_boc(&raw)?;
            let usage = UsageTree::with_root(root.clone());
            let blk = Block::construct_from_cell(usage.root_cell())?;

            let info = visit_block_prev_refs(&blk)?;
            let lt_u = lt as u64;
            // Absence is a successful proof-bearing answer, including LT outside
            // the block's open interval. Only malformed data is an error.
            let mut transaction = None;
            if info.start_lt() < lt_u && lt_u < info.end_lt() {
                let acc_key = SliceData::from_raw(account_id.id.as_slice().to_vec(), 256);
                let account_blocks = blk.read_extra()?.read_account_blocks()?;
                if let Some(acc_block) = account_blocks.get(&acc_key)? {
                    if let Some(slice) = acc_block.transactions().get_as_slice(&lt_u)? {
                        transaction = Some(slice.reference(0)?);
                    }
                }
            }

            // The proof holds only the cells read to find the transaction:
            // it is extracted before the transaction is serialized.
            let proof_bytes = MerkleProof::create_by_usage_tree_keeping_leaves(&root, &usage)?
                .write_to_bytes()?;
            let tx_boc = match transaction {
                Some(cell) => write_boc(&cell)?,
                None => Vec::new(),
            };

            Ok(TransactionInfo { id: block_id, proof: proof_bytes, transaction: tx_boc })
        })
        .await?
    }

    async fn get_out_msg_queue_sizes(
        engine: &Arc<dyn EngineOperations>,
        raw_mode: i32,
        wc: Option<i32>,
        shard: Option<i64>,
    ) -> Result<OutMsgQueueSizes> {
        let mode = OutMsgQueueSizesMode::from_bits_truncate(raw_mode);
        let mc_block_id = get_last_liteserver_state_block(engine).await?;
        let mc_state = engine.load_state(&mc_block_id).await?;
        let shard_hashes = mc_state.shard_state_extra()?.shards();

        let filter = if mode.contains(OutMsgQueueSizesMode::FILTER_BY_SHARD) {
            let wc =
                wc.ok_or_else(|| error!("wc is required for getOutMsgQueueSizes with mode bit0"))?;
            let shard = shard.ok_or_else(|| {
                error!("shard is required for getOutMsgQueueSizes with mode bit0")
            })?;
            Some(ShardIdent::with_tagged_prefix(wc, shard as u64)?)
        } else {
            None
        };

        let mut shard_ids = Vec::new();
        let mc_id = mc_state.block_id().clone();
        if filter.as_ref().map_or(true, |f| f.intersect_with(mc_id.shard())) {
            shard_ids.push(mc_id);
        }
        shard_hashes.iterate_shards(|ident, descr| {
            if filter.as_ref().map_or(true, |f| f.intersect_with(&ident)) {
                shard_ids.push(BlockIdExt::with_params(
                    ident,
                    descr.seq_no,
                    descr.root_hash,
                    descr.file_hash,
                ));
            }
            Ok(true)
        })?;

        let mut shards = Vec::with_capacity(shard_ids.len());
        for id in shard_ids {
            let state = engine.load_state(&id).await?;
            let info = state
                .state()?
                .read_out_msg_queue_info()
                .map_err(|e| error!("cannot read out_msg_queue_info: {e}"))?;

            // Use cached out_queue_size if available, otherwise count via len()
            let queue_size = info.extra().out_queue_size();
            let size_usize = if queue_size > 0 { queue_size } else { info.out_queue().len()? };
            let size = i32::try_from(size_usize)
                .map_err(|_| error!("out_msg_queue_size overflow: {size_usize}"))?;
            shards.push(OutMsgQueueSize { id, size });
        }

        let limit = SKIP_EXTERNALS_QUEUE_SIZE;

        Ok(OutMsgQueueSizes { shards: shards.into(), ext_msg_queue_size_limit: limit })
    }

    async fn get_libraries(
        engine: &Arc<dyn EngineOperations>,
        mut library_list: Vec<UInt256>,
    ) -> Result<LibraryResult> {
        if library_list.is_empty() {
            return Ok(LibraryResult { result: Vec::new() });
        }
        if library_list.len() > 16 {
            log::trace!(
                "get_libraries: too many libraries requested ({}), returning only first 16",
                library_list.len()
            );
            library_list.truncate(16);
        }
        Ok(LibraryResult { result: library_entries(engine, library_list).await? })
    }

    async fn get_shard_block_proof(
        engine: &Arc<dyn EngineOperations>,
        id: BlockIdExt,
    ) -> Result<ShardBlockProof> {
        get_shard_block_proof(engine, id).await
    }

    async fn get_shard_info(
        engine: &Arc<dyn EngineOperations>,
        block_id: BlockIdExt,
        workchain: i32,
        shard: i64,
        exact: bool,
    ) -> Result<ShardInfoAnswer> {
        // The reference (`perform_getShardInfo`) refuses only an invalid
        // workchain up front; any other shard, the untagged 0 and the
        // masterchain included, is looked up and answered with a proof.
        if workchain == i32::MIN {
            return Err(transaction_query_error(-400, "requested shard is invalid"));
        }
        if !block_id.shard().is_masterchain()
            || block_id.root_hash.is_zero()
            || block_id.file_hash.is_zero()
        {
            return Err(reference_block_not_masterchain());
        }
        let mc_state = engine.load_state(&block_id).await?;
        let state_proof = state_header_proof(engine, &block_id).await?;

        tokio::task::spawn_blocking(move || {
            let state_root = mc_state.root_cell().clone();
            let usage = UsageTree::with_root(state_root.clone());
            let found = native_shard_lookup(&usage, workchain, shard as u64, exact)?;
            let shard_proof =
                MerkleProof::create_by_usage_tree_keeping_leaves(&state_root, &usage)?
                    .serialize()?;
            let shard_proof = BocWriter::with_roots([state_proof, shard_proof])?.write_to_vec()?;
            let (shardblk, shard_descr) = match found {
                Some((true_shard, descr, leaf)) => {
                    let leaf = usage.original_cell(leaf.repr_hash()).unwrap_or(leaf);
                    let top = BlockIdExt {
                        shard_id: ShardIdent::with_tagged_prefix(workchain, true_shard)?,
                        seq_no: descr.seq_no,
                        root_hash: descr.root_hash,
                        file_hash: descr.file_hash,
                    };
                    (Some(top), write_boc(&leaf)?)
                }
                None => (None, Vec::new()),
            };
            Ok(ShardInfoAnswer { id: block_id, shardblk, shard_proof, shard_descr })
        })
        .await?
    }

    async fn get_state(
        engine: &Arc<dyn EngineOperations>,
        block_id: BlockIdExt,
    ) -> Result<BlockState> {
        // The reference's fatal_error answers (protoviolation).
        if block_id.root_hash.is_zero() || block_id.file_hash.is_zero() {
            return Err(transaction_query_error(-400, "invalid BlockIdExt"));
        }
        if block_id.seq_no > 1000 {
            return Err(transaction_query_error(
                -400,
                "cannot request total state: possibly too large",
            ));
        }

        let state = engine.load_state(&block_id).await?;
        // The reference serializes a state with all bag-of-cells options
        // (index, CRC32C, cell hashes and cache bits).
        let root = state.root_cell().clone();
        let data = tokio::task::spawn_blocking(move || {
            BocWriter::with_flags([root], BocFlags::all())?.write_to_vec()
        })
        .await??;

        let result = BlockState {
            id: block_id,
            root_hash: state.root_cell().repr_hash().clone(),
            file_hash: UInt256::calc_file_hash(&data),
            data,
        };
        Ok(result)
    }

    async fn get_transactions(
        engine: &Arc<dyn EngineOperations>,
        count_i32: i32,
        account_id: AccountIdTl,
        lt_i64: i64,
        mut hash: UInt256,
    ) -> Result<TransactionList> {
        if count_i32 < 0 {
            return Err(transaction_query_error(0, "Variable of type # can't be negative"));
        }
        if account_id.workchain == INVALID_WORKCHAIN_ID {
            return Err(transaction_query_error(-400, "invalid workchain specified"));
        }
        if count_i32 == 0 || lt_i64 == 0 {
            return Ok(TransactionList { ids: Vec::new(), transactions: Vec::new() });
        }
        let count = usize::try_from(count_i32)
            .map_err(|_| error!("count is too large for this platform"))?;
        // TL long carries the unsigned logical time's complete 64-bit pattern.
        let mut lt = lt_i64 as u64;
        let workchain_id = account_id.workchain;
        let mut remaining = count.min(MAX_TRANSACTION_COUNT);

        let mut roots = Vec::new();
        let mut block_ids = Vec::new();

        // prefix for index by lt
        let prefix = AccountIdPrefixFull { workchain_id, prefix: account_id.id.prefix64() };
        let account_id = account_id.id.write_to_bitstring()?;

        'main: while remaining != 0 && lt != 0 {
            // abort_getTransactions: if you haven't found anything yet,
            // it's an error; otherwise, we finish with a partial result
            let Some((block_id, data)) = engine.lookup_block_by_lt(&prefix, lt).await? else {
                break;
            };
            // sanity: the block must cover our address
            if !block_id.shard().contains_full_prefix(&prefix) {
                fail!(
                    "obtained a block {block_id} that cannot contain \
                    specified account {account_id:x}"
                );
            }

            // deserialize strictly with the correct id — otherwise there will be a `wrong root hash`
            let id = block_id.clone();
            let block_stuff = tokio::task::spawn_blocking(move || {
                BlockStuff::deserialize_block(id, Arc::new(data))
            })
            .await??;

            let block_info = block_stuff.block()?.read_info()?;
            if lt < block_info.start_lt() {
                break;
            }

            if lt > block_info.end_lt() {
                log::warn!(
                    "liteServer.getTransactions: lookup_block_by_lt returned block outside LT range: \
                    account_id={account_id:x}, target_lt={lt}, block={block_id}, \
                    block_start_lt={}, block_end_lt={}",
                    block_info.start_lt(),
                    block_info.end_lt(),
                );
                break;
            }

            let Some(acc_block) = block_stuff.get_account(&account_id)? else {
                log::warn!(
                    "liteServer.getTransactions: lookup_block_by_lt returned block without account: \
                    account_id={account_id:x}, target_lt={lt}, block={block_id}"
                );
                break;
            };
            let mut found_any_in_this_block = false;
            // search for a transaction with exactly the right lt
            while let Some(slice) = acc_block.transactions().get_as_slice(&lt)? {
                let cell = slice.reference(0)?;
                // The requested transaction hash is exact, including zero.
                if *cell.repr_hash() != hash {
                    return Err(transaction_query_error(-400, "transaction hash mismatch"));
                }

                // unpacking and monotony prev_trans_lt
                let tr = Transaction::construct_from_cell(cell.clone())?;
                if tr.prev_trans_lt() >= lt {
                    return Err(transaction_query_error(
                        -400,
                        "previous transaction time is not less than the current one",
                    ));
                }
                found_any_in_this_block = true;

                // saving the found transaction
                roots.push(cell);
                block_ids.push(block_id.clone());
                remaining -= 1;
                if remaining == 0 {
                    break 'main;
                }

                // Step back up the chain
                lt = tr.prev_trans_lt();
                if lt == 0 {
                    break 'main;
                }
                hash = tr.prev_trans_hash().clone();
            }
            // exact-behaivor: block by lt, by tx not
            if !found_any_in_this_block {
                break;
            }
            // continue cycle: new lt already set prev_trans_lt
        }

        if roots.is_empty() {
            return Err(transaction_query_error(
                -400,
                "cannot locate transaction in block with specified logical time",
            ));
        }
        let transactions =
            tokio::task::spawn_blocking(move || BocWriter::with_roots(roots)?.write_to_vec())
                .await??;
        Ok(TransactionList { ids: block_ids, transactions })
    }

    async fn get_time(engine: &Arc<dyn EngineOperations>) -> Result<CurrentTime> {
        let now = engine.now() as i32;
        Ok(CurrentTime { now })
    }

    /// The reference's `getValidatorStats`: up to `limit` (at most 1000)
    /// block-creation counters of the masterchain state after
    /// `start_after`, proven by the block-to-state proof and a Merkle proof
    /// of the counters dictionary the traversal read.
    async fn get_validator_stats(
        engine: &Arc<dyn EngineOperations>,
        mode: i32,
        id: BlockIdExt,
        limit: i32,
        start_after: Option<UInt256>,
        _modified_after: Option<i32>,
    ) -> Result<ValidatorStats> {
        if limit <= 0 {
            return Err(transaction_query_error(
                -400,
                "requested entry count limit must be positive",
            ));
        }
        if mode & !7 != 0 {
            return Err(transaction_query_error(-400, "unknown flags set in mode"));
        }
        if !id.shard().is_masterchain() || id.root_hash.is_zero() || id.file_hash.is_zero() {
            return Err(reference_block_not_masterchain());
        }
        let state_handle = engine.load_state(&id).await?;
        let state_proof_cell = state_header_proof(engine, &id).await?;
        tokio::task::spawn_blocking(move || {
            let state_root = state_handle.root_cell().clone();
            let usage = UsageTree::with_root(state_root.clone());
            let state = ShardStateUnsplit::construct_from_cell(usage.root_cell())?;
            let counters = state
                .read_custom()?
                .and_then(|extra| extra.block_create_stats)
                .map(|stats| stats.counters)
                .ok_or_else(|| {
                    transaction_query_error(-400, "cannot extract block create stats from mc state")
                })?;
            let limit = limit.min(1000);
            let mut key = start_after.unwrap_or_default();
            let mut allow_eq = (mode & 3) != 1;
            let mut count = 0;
            let mut complete = false;
            while count < limit {
                match counters.find_leaf(&key, true, allow_eq, false)? {
                    Some((found, _stats)) => key = found,
                    None => {
                        complete = true;
                        break;
                    }
                }
                allow_eq = false;
                count += 1;
            }
            let data_proof = MerkleProof::create_by_usage_tree_keeping_leaves(&state_root, &usage)?
                .serialize()?;
            Ok(ValidatorStats {
                mode: mode & 0xff,
                id,
                count,
                complete: complete.into(),
                state_proof: write_boc(&state_proof_cell)?,
                data_proof: write_boc(&data_proof)?,
            })
        })
        .await?
    }

    async fn get_version(engine: &Arc<dyn EngineOperations>) -> Result<Version> {
        let now = engine.now() as i32;
        Ok(Version { mode: 0, version: LS_VERSION, capabilities: LS_CAPABILITIES, now })
    }

    async fn get_node_build_records(
        engine: &Arc<dyn EngineOperations>,
    ) -> Result<NodeBuildRecords> {
        engine.node_build_records().map_err(|error| match error.downcast_ref::<NotReady>() {
            Some(NotReady(message)) => transaction_query_error(WAIT_NOT_READY, *message),
            None => error,
        })
    }

    async fn list_block_transactions_internal(
        engine: &Arc<dyn EngineOperations>,
        id: BlockIdExt,
        request_mode: i32,
        count: i32,
        after: Option<TransactionId3>,
        ext: bool,
    ) -> Result<TLObject> {
        let handle = engine.load_block_handle(&id)?.ok_or_else(|| error!("no handle for {id}"))?;
        let raw = engine.load_block_raw(&handle).await?;

        tokio::task::spawn_blocking(move || {
            let root = read_single_root_boc(&raw)?;
            let usage = UsageTree::with_root(root.clone());
            // The reference reads the block root and BlockExtra, not the header.
            let block = Block::construct_from_cell(usage.root_cell())?;
            let extra = block.read_extra()?;
            let acc_blocks = extra.read_account_blocks()?;

            let mode = ListBlockTransactionsMode::from_bits_truncate(request_mode);
            let with_metadata = mode.contains(ListBlockTransactionsMode::WITH_METADATA);
            let reverse = mode.contains(ListBlockTransactionsMode::REVERSE_ORDER);
            let forward = !reverse;
            let need = (count as usize).min(MAX_BLOCK_TRANSACTION_PAGE);
            let boundary_lt: u64 = if reverse { u64::MAX } else { 0 };

            // Determine starting point
            let (mut cur_addr, mut cur_lt): (AccountId, u64) =
                if mode.contains(ListBlockTransactionsMode::AFTER_PRESENT) {
                    let after_id = after
                        .ok_or_else(|| error!("AFTER_PRESENT flag is set but `after` is None"))?;
                    (AccountId::from(&after_id.account), after_id.lt as u64)
                } else if reverse {
                    (AccountId::from([0xFF; 32]), u64::MAX)
                } else {
                    (AccountId::from([0x00; 32]), 0u64)
                };

            let mut result_txs = Vec::new();
            let mut allow_same = true;
            let mut incomplete = true;

            while result_txs.len() < need {
                // Find nearest account block via directed traversal
                let (acc_id, acc_block) =
                    match find_account_block(&acc_blocks, &cur_addr, forward, allow_same)? {
                        Some(pair) => pair,
                        None => {
                            incomplete = false;
                            break;
                        }
                    };

                allow_same = false;

                // If moved to a different account, reset transaction lt to boundary
                if acc_id != cur_addr {
                    cur_lt = boundary_lt;
                }
                cur_addr = acc_id;

                let acc_uint = cur_addr.clone().get_next_hash()?;

                // Traverse transactions in this account using directed lookup
                let transactions = acc_block.transactions();
                loop {
                    if result_txs.len() >= need {
                        break;
                    }

                    match find_nearest_tx_cell(transactions, cur_lt, forward)? {
                        Some((lt, tx_cell)) => {
                            result_txs.push((acc_uint.clone(), lt, tx_cell, None));
                            cur_lt = lt;
                        }
                        None => {
                            cur_lt = boundary_lt;
                            break;
                        }
                    }
                }
            }

            if with_metadata && (ext || !result_txs.is_empty()) {
                let inbound = extra.read_in_msg_descr()?;
                for (_, _, cell, metadata) in &mut result_txs {
                    *metadata = list_transaction_metadata(&inbound, cell, ext)?;
                }
            }
            let proof_bytes = if mode.contains(ListBlockTransactionsMode::WANT_PROOF)
                || (ext && with_metadata)
            {
                MerkleProof::create_by_usage_tree_keeping_leaves(&root, &usage)?.write_to_bytes()?
            } else {
                Vec::new()
            };

            if ext {
                let tx_roots = result_txs.into_iter().map(|(_, _, cell, _)| cell).collect();
                let tx_boc = write_boc_multi(tx_roots)?;
                Ok(BlockTransactionsExt {
                    id,
                    req_count: count,
                    incomplete: incomplete.into(),
                    transactions: tx_boc,
                    proof: proof_bytes.into(),
                }
                .into_boxed()
                .into_tl_object())
            } else {
                // The response echoes the request mode and marks metadata per transaction.
                let flags = TransactionIdMode::from_bits_retain(
                    request_mode & !TransactionIdMode::METADATA.bits(),
                );
                let ids = result_txs
                    .into_iter()
                    .map(|(account, lt, cell, metadata)| TransactionId {
                        mode: if metadata.is_some() {
                            (flags | TransactionIdMode::METADATA).bits()
                        } else {
                            flags.bits()
                        },
                        account: flags.contains(TransactionIdMode::ACCOUNT).then_some(account),
                        lt: flags.contains(TransactionIdMode::LT).then_some(lt as i64),
                        hash: flags
                            .contains(TransactionIdMode::HASH)
                            .then(|| cell.repr_hash().clone()),
                        metadata,
                    })
                    .collect();
                Ok(BlockTransactions {
                    id,
                    req_count: count,
                    incomplete: incomplete.into(),
                    ids,
                    proof: proof_bytes.into(),
                }
                .into_boxed()
                .into_tl_object())
            }
        })
        .await?
    }

    pub async fn list_block_transactions(
        engine: &Arc<dyn EngineOperations>,
        id: BlockIdExt,
        mode: i32,
        count: i32,
        after: Option<TransactionId3>,
    ) -> Result<BlockTransactions> {
        let tl =
            Self::list_block_transactions_internal(engine, id, mode, count, after, false).await?;
        let enum_obj =
            tl.downcast::<BlockTxEnum>().map_err(|_| error!("unexpected TL-object type"))?;
        let payload = match enum_obj {
            BlockTxEnum::LiteServer_BlockTransactions(p) => p,
        };
        Ok(payload)
    }

    pub async fn list_block_transactions_ext(
        engine: &Arc<dyn EngineOperations>,
        id: BlockIdExt,
        mode: i32,
        count: i32,
        after: Option<TransactionId3>,
    ) -> Result<BlockTransactionsExt> {
        let tl =
            Self::list_block_transactions_internal(engine, id, mode, count, after, true).await?;
        let enum_obj =
            tl.downcast::<BlockTxExtEnum>().map_err(|_| error!("unexpected TL-object type"))?;
        let payload = match enum_obj {
            BlockTxExtEnum::LiteServer_BlockTransactionsExt(p) => p,
        };
        Ok(payload)
    }

    async fn lookup_block(
        engine: &Arc<dyn EngineOperations>,
        mode: i32,
        id: BlockId,
        lt: Option<i64>,
        utime: Option<i32>,
    ) -> Result<BlockHeader> {
        let block_stuff = Self::lookup_block_stuff(engine, mode, id, lt, utime).await?;
        // The reference answers with the header of getBlockHeader in the
        // mode given by the lookup's bits 4 and up.
        let header_mode = mode >> 4;
        let header_proof = Self::mode_header_proof(&block_stuff, header_mode).await?;
        Ok(BlockHeader { id: block_stuff.id().clone(), mode: header_mode, header_proof })
    }

    pub(crate) async fn lookup_block_stuff(
        engine: &Arc<dyn EngineOperations>,
        raw_mode: i32,
        id: BlockId,
        lt_opt: Option<i64>,
        utime_opt: Option<i32>,
    ) -> Result<BlockStuff> {
        let mode = LookupBlockMode::from_bits_truncate(raw_mode);
        let selector = mode & LOOKUP_BLOCK_SELECTOR_MASK;
        if selector.bits().count_ones() > 1 {
            fail!(BlockError::InvalidArg(
                "lookup_block: incompatible mode flags (seq/lt/utime)".into()
            ))
        }
        let by_seq = selector.contains(LookupBlockMode::BY_SEQNO);
        let by_lt = selector.contains(LookupBlockMode::BY_LT);
        let by_utime = selector.contains(LookupBlockMode::BY_UTIME);
        // The reference looks the block up by the account prefix the
        // shard's 64 bits spell, tag bit included, whatever the shard is:
        // a zero shard or one deeper than any real split still names the
        // block of the shard that holds that prefix.
        let prefix = AccountIdPrefixFull::workchain(id.workchain, id.shard as u64);
        // find by seqno
        if by_seq || (!by_lt && !by_utime) {
            if id.workchain == MASTERCHAIN_ID {
                if let Some(last) = engine.load_last_applied_mc_block_id()? {
                    let last = last.as_ref();
                    if id.seqno as u32 > last.seq_no {
                        let msg = make_notready_block_msg(&id, "seqno", id.seqno, last.seq_no);
                        return Err(msg);
                    }
                }
            }

            if let Some((bid, data)) =
                engine.lookup_block_by_seqno(&prefix, id.seqno as u32).await?
            {
                return BlockStuff::deserialize_block(bid, Arc::new(data));
            }

            let shard_ident = ShardIdent::with_tagged_prefix(id.workchain, id.shard as u64)
                .map_err(|e| error!("invalid shard ident: {e}"))?;
            let fallback_id = BlockIdExt {
                shard_id: shard_ident,
                seq_no: id.seqno as u32,
                root_hash: UInt256::ZERO,
                file_hash: UInt256::ZERO,
            };
            return load_block_by_id(engine, &fallback_id).await;
        }

        // search by lt
        if by_lt {
            let lt = lt_opt.ok_or_else(|| error!("lookup_block(mode=lt): `lt` is required"))?;
            if lt < 0 {
                fail!(BlockError::InvalidArg("lt must be non-negative".into()));
            }
            let found = engine.lookup_block_by_lt(&prefix, lt as u64).await?;
            if let Some((bid, data)) = found {
                let res = BlockStuff::deserialize_block(bid, Arc::new(data));
                if let Err(ref err) = res {
                    let is_pkg_missing = err.to_string().contains("Package not found for seq_no");
                    if id.workchain == MASTERCHAIN_ID && is_pkg_missing {
                        let last = engine.load_last_applied_mc_block_id()?;
                        let last_seqno = last.map(|id| id.as_ref().seq_no).unwrap_or_default();
                        let msg = make_notready_block_msg(&id, "lt", lt, last_seqno);
                        return Err(msg);
                    }
                }
                return res;
            }
            if id.workchain == MASTERCHAIN_ID {
                let last = engine.load_last_applied_mc_block_id()?;
                let last_seqno = last.map(|id| id.as_ref().seq_no).unwrap_or_default();
                let msg = make_notready_block_msg(&id, "lt", lt, last_seqno);
                return Err(msg);
            }
            fail!(BlockError::NotFound(format!("no block found for lt={lt}")));
        }

        if by_utime {
            let utime =
                utime_opt.ok_or_else(|| error!("lookup_block(mode=utime): `utime` is required"))?;
            if utime < 0 {
                fail!(BlockError::InvalidArg("utime must be non-negative".into()));
            }

            let mut found: Option<(BlockIdExt, Vec<u8>)> = None;
            engine
                .lookup_blocks_by_utime(
                    &prefix,
                    utime as u32,
                    Box::new(|bid, data| {
                        found = Some((bid, data));
                        Ok(false)
                    }),
                )
                .await?;

            if let Some((bid, data)) = found {
                let res = BlockStuff::deserialize_block(bid, Arc::new(data));
                if let Err(ref err) = res {
                    let is_pkg_missing = err.to_string().contains("Package not found for seq_no");
                    if id.workchain == MASTERCHAIN_ID && is_pkg_missing {
                        let last = engine.load_last_applied_mc_block_id()?;
                        let last_seqno = last.map(|id| id.as_ref().seq_no).unwrap_or_default();
                        let msg = make_notready_block_msg(&id, "utime", utime, last_seqno);
                        return Err(msg);
                    }
                }
                return res;
            }
            if id.workchain == MASTERCHAIN_ID {
                let last = engine.load_last_applied_mc_block_id()?;
                let last_seqno = last.map(|id| id.as_ref().seq_no).unwrap_or_default();
                let msg = make_notready_block_msg(&id, "utime", utime, last_seqno);
                return Err(msg);
            }
            fail!(BlockError::NotFound(format!("no block found for utime={utime}")));
        }
        fail!(BlockError::InvalidArg("lookup_block: unknown mode".into()))
    }

    async fn lookup_block_with_proof(
        engine: &Arc<dyn EngineOperations>,
        mode_raw: LookupMode,
        id: BlockId,
        mc_block_id: BlockIdExt,
        lt_opt: Option<i64>,
        utime_opt: Option<i32>,
    ) -> Result<LookupBlockResult> {
        let mode = LookupBlockMode::from_bits_truncate(mode_raw);
        lkp_check(mode)?;

        if !mc_block_id.is_masterchain() || !mc_block_id.shard().is_full() {
            fail!("mc_block_id must be masterchain ID (optionally without hashes)");
        }
        let mc_prefix = AccountIdPrefixFull::any_masterchain();

        let base_mc_id = if mc_block_id.root_hash().is_zero() || mc_block_id.file_hash().is_zero() {
            let (bid, _) = engine
                .lookup_block_by_seqno(&mc_prefix, mc_block_id.seq_no())
                .await?
                .ok_or_else(|| error!("MC block seqno {} not found", mc_block_id.seq_no()))?;
            bid
        } else {
            mc_block_id.clone()
        };
        let mc_block_handle = engine
            .load_block_handle(&mc_block_id)?
            .ok_or_else(|| error!("Cannot load handle for mc_block_id {}", mc_block_id))?;

        let target_shard = ShardIdent::with_tagged_prefix(id.workchain, id.shard as u64)
            .map_err(|e| error!("invalid shard ident: {e}"))?;
        let prefix: AccountIdPrefixFull = target_shard.account_id_prefix();
        // Lookup target block
        let (target_id, target_root) = if mode.contains(LookupBlockMode::BY_LT) {
            let lt = lt_opt.ok_or_else(|| error!("mode=LookupByLt, but `lt` missing"))?;
            let (bid, data) = engine
                .lookup_block_by_lt(&prefix, lt as u64)
                .await?
                .ok_or_else(|| error!("no block found by lt={lt}"))?;
            (bid, spawn_and_read_boc(data).await?)
        } else if mode.contains(LookupBlockMode::BY_UTIME) {
            let ut = utime_opt.ok_or_else(|| error!("mode=LookupByUtime, but `utime` missing"))?;
            let mut found: Option<(BlockIdExt, Vec<u8>)> = None;
            engine
                .lookup_blocks_by_utime(
                    &prefix,
                    ut as u32,
                    Box::new(|bid, data| {
                        found = Some((bid, data));
                        Ok(false)
                    }),
                )
                .await?;
            let (bid, data) = found.ok_or_else(|| error!("no block found by utime={ut}"))?;
            (bid, spawn_and_read_boc(data).await?)
        } else {
            // LookupBySeqno
            if id.workchain == MASTERCHAIN_ID {
                let (bid, data) = engine
                    .lookup_block_by_seqno(&mc_prefix, id.seqno as u32)
                    .await?
                    .ok_or_else(|| error!("mc seqno {} not found", id.seqno))?;
                (bid, spawn_and_read_boc(data).await?)
            } else if let Some((bid, data)) =
                engine.lookup_block_by_seqno(&prefix, id.seqno as u32).await?
            {
                (bid, spawn_and_read_boc(data).await?)
            } else {
                let fallback = BlockIdExt {
                    shard_id: target_shard.clone(),
                    seq_no: id.seqno as u32,
                    root_hash: UInt256::ZERO,
                    file_hash: UInt256::ZERO,
                };
                let h = engine
                    .load_block_handle(&fallback)?
                    .ok_or_else(|| error!("no handle for {}", fallback))?;
                let raw = engine.load_block_raw(&h).await?;
                (h.id().clone(), spawn_and_read_boc(raw).await?)
            }
        };
        let blk_handle = engine
            .load_block_handle(&target_id)?
            .ok_or_else(|| error!("no handle for {}", target_id))?;
        let mc_ref_seqno = blk_handle.masterchain_ref_seq_no();
        if mc_block_id.seq_no() < mc_ref_seqno {
            fail!(
                "mc_block_id (trusted) {} older than target's mc_ref {}",
                mc_block_id.seq_no(),
                mc_ref_seqno
            );
        }

        let (mc_ref_bid, mc_ref_data) = engine
            .lookup_block_by_seqno(&mc_prefix, mc_ref_seqno)
            .await?
            .ok_or_else(|| error!("MC ref seqno {} not found", mc_ref_seqno))?;
        let mc_ref_root = spawn_and_read_boc(mc_ref_data).await?;

        // Build proofchain for shard block
        let mut shard_links: Vec<ShardBlockLink> = Vec::new();
        if id.workchain != MASTERCHAIN_ID {
            // maybe target_id
            let (top_id, first_link_proof) = proof_mc_to_shard_top(&mc_ref_root, &target_shard)?;
            // MC -> top_of_shard
            shard_links.push(ShardBlockLink { id: top_id.clone(), proof: first_link_proof });

            let mut cur_id = top_id.clone();
            // top -> ... -> target
            while cur_id != target_id {
                if shard_links.len() >= UNREGISTERED_CHAIN_MAX_LEN as usize {
                    fail!(
                        "proof chain is too long: walked {} steps (cap {}) from {} to {}",
                        shard_links.len(),
                        UNREGISTERED_CHAIN_MAX_LEN,
                        top_id.seq_no(),
                        target_id.seq_no()
                    );
                }
                let cur_h = engine
                    .load_block_handle(&cur_id)?
                    .ok_or_else(|| error!("no handle for {}", cur_id))?;
                let cur_raw = engine.load_block_raw(&cur_h).await?;
                let cur_root = spawn_and_read_boc(cur_raw).await?;
                let (prev_id, link_proof) = proof_shard_prev_link(&cur_root, &cur_id, &top_id)?;
                shard_links.push(ShardBlockLink { id: prev_id.clone(), proof: link_proof });
                cur_id = prev_id;
            }
        }

        // Build proof for base mc block.
        // (if mc block is looked, it is base block)
        let mut mc_block_proof = vec![];
        let mut client_mc_state_proof = vec![];
        if mc_ref_bid != base_mc_id {
            let base_mc_raw = engine.load_block_raw(&mc_block_handle).await?;
            let mc_state = engine.load_state(&mc_block_id).await?;

            (client_mc_state_proof, mc_block_proof) =
                tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, Vec<u8>)> {
                    let base_mc_root = read_single_root_boc(&base_mc_raw)?;
                    Ok((
                        create_state_proof(&base_mc_root)?.write_to_bytes()?,
                        create_prev_block_lookup_proof(
                            mc_state.root_cell().clone(),
                            mc_ref_bid.seq_no,
                        )?,
                    ))
                })
                .await??;
        }

        let want_prev = mode.intersects(
            LookupBlockMode::INCLUDE_PREV | LookupBlockMode::BY_LT | LookupBlockMode::BY_UTIME,
        );
        let mut prev_header = Vec::new();
        if want_prev {
            let p1 = engine.load_block_prev1(&target_id).ok();
            let p2 = engine.load_block_prev2(&target_id).ok().flatten();

            let choose = |cand: &BlockIdExt| -> bool {
                let cand_shard = cand.shard();
                cand_shard.intersect_with(&target_shard)
            };

            let chosen = match (p1.as_ref(), p2.as_ref()) {
                (Some(a), Some(b)) => match (choose(a), choose(b)) {
                    (true, false) => Some(a.clone()),
                    (false, true) => Some(b.clone()),
                    _ => Some(a.clone()),
                },
                (Some(a), None) => Some(a.clone()),
                (None, Some(b)) => Some(b.clone()),
                (None, None) => None,
            };
            if let Some(prev_id) = chosen {
                let prev_blk = load_block_by_id(engine, &prev_id).await?;
                prev_header = tokio::task::spawn_blocking(move || {
                    header_proof(prev_blk.root_cell(), HeaderProofKind::Minimal)?.write_to_bytes()
                })
                .await??;
            }
        }
        let ret_mc_id =
            if target_id.is_masterchain() { target_id.clone() } else { mc_ref_bid.clone() };

        let header = tokio::task::spawn_blocking(move || {
            header_proof(&target_root, HeaderProofKind::PrevLinks)?.write_to_bytes()
        })
        .await??;
        Ok(LookupBlockResult {
            id: target_id,
            mode: mode.bits(),
            mc_block_id: ret_mc_id,
            client_mc_state_proof,
            mc_block_proof,
            shard_links,
            header,
            prev_header,
        })
    }

    async fn send_message(
        engine: &Arc<dyn EngineOperations>,
        body: Vec<u8>,
    ) -> Result<SendMsgStatus> {
        // The reference answers a refused message with liteServer.error,
        // prefixing the refusal; only an accepted one gets sendMsgStatus 1.
        match engine.redirect_external_message(&body).await {
            Ok(_) => Ok(SendMsgStatus { status: 1 }),
            Err(e) => {
                log::debug!("SendMessage refused: {e}");
                Err(transaction_query_error(
                    0,
                    format!("cannot apply external message to current state : {e}"),
                ))
            }
        }
    }

    /// Returns the previous key block for the given block ID
    async fn get_prev_key_block(
        engine: &Arc<dyn EngineOperations>,
        id: &BlockIdExt,
    ) -> Result<BlockIdExt> {
        let last_block_id = get_last_liteserver_state_block(engine).await?;
        if id.seq_no > last_block_id.seq_no {
            fail!(
                "Requested block seq_no {} is greater than last known block seq_no {}",
                id.seq_no,
                last_block_id.seq_no
            );
        }
        let state = engine.load_state(&last_block_id).await?;
        let extra = state.shard_state_extra()?;
        if id != last_block_id.as_ref() {
            extra.prev_blocks.check_block(id)?;
        } else if state.shard_state_extra()?.after_key_block {
            return Ok(last_block_id.as_ref().clone());
        }

        if let Some(prev_key) = extra.prev_blocks.get_prev_key_block(id.seq_no)? {
            return Ok(prev_key.master_block_id().1);
        } else {
            fail!("No previous key block found for seq_no {}", id.seq_no);
        }
    }

    async fn state_proof_for_config(
        engine: &Arc<dyn EngineOperations>,
        id: &BlockIdExt,
    ) -> Result<Vec<u8>> {
        if id.seq_no() == 0 {
            Ok(Vec::new())
        } else {
            let cell = state_header_proof(engine, id).await?;
            write_boc(&cell)
        }
    }

    async fn process(
        context: &SubscriberContext,
        query: TLObject,
        is_slow: bool,
    ) -> Result<(Option<Answer>, bool)> {
        let is_slow = Arc::new(AtomicBool::new(is_slow));
        let engine = &context.engine;
        let answer = route!(query,
            GetAccountState =>
                |q| Self::get_account_state_coalesced(
                    context,
                    q.id,
                    q.account,
                    false,
                    is_slow.clone()
                ),
            GetAccountStatePrunned =>
                |q| Self::get_account_state_coalesced(
                    context,
                    q.id,
                    q.account,
                    true,
                    is_slow.clone()
                ),
            GetAllShardsInfo =>
                |q| Self::get_all_shards_info(engine, q.id),
            GetBlock =>
                |q| Self::get_block(engine, q.id),
            GetBlockHeader =>
                |q| Self::get_block_header(engine, q.id, q.mode),
            GetBlockOutMsgQueueSize =>
                |q| Self::get_block_out_msg_queue_size(engine, q.mode, q.id, q.want_proof),
            GetBlockProof =>
                |q| Self::get_block_proof(engine, q.mode, q.known_block, q.target_block),
            GetConfigAll =>
                |q| Self::get_config_params(
                    engine,
                    (q.mode & CONFIG_MODE_RETURN_MASK) | ConfigMode::VISIT_ROOT.bits(),
                    q.id,
                    Vec::new(),
                ),
            GetConfigParams =>
                |q| Self::get_config_params(
                    engine,
                    (q.mode & CONFIG_MODE_RETURN_MASK) | ConfigMode::VISIT_PARAMS.bits(),
                    q.id,
                    q.param_list
                ),
            GetDispatchQueueInfo =>
                |q| Self::get_dispatch_queue_info(
                    engine,
                    q.mode,
                    q.id,
                    q.after_addr,
                    q.max_accounts,
                    q.want_proof
                ),
            GetDispatchQueueMessages =>
                |q| Self::get_dispatch_queue_messages(
                    engine,
                    q.mode,
                    q.id,
                    q.addr,
                    q.after_lt,
                    q.max_messages
                ),
            GetLibraries =>
                |q| Self::get_libraries(engine, q.library_list),
            GetLibrariesWithProof =>
                |q| Self::get_libraries_with_proof(engine, q.id, q.mode, q.library_list),
            GetMasterchainInfo =>
                |_q| Self::get_masterchain_info(engine),
            GetMasterchainInfoExt =>
                |q| Self::get_masterchain_info_ext(engine, q.mode & 0x7fff_ffff),
            GetOneTransaction =>
                |q| Self::get_one_transaction(engine, q.id, q.account, q.lt),
            GetOutMsgQueueSizes =>
                |q| Self::get_out_msg_queue_sizes(engine, q.mode, q.wc, q.shard),
            GetShardBlockProof =>
                |q| Self::get_shard_block_proof(engine, q.id),
            GetShardInfo =>
                |q| Self::get_shard_info(engine, q.id, q.workchain, q.shard, q.exact.into()),
            GetState =>
                |q| Self::get_state(engine, q.id),
            GetTime =>
                |_q| Self::get_time(engine),
            GetTransactions =>
                |q| Self::get_transactions(engine, q.count, q.account, q.lt, q.hash),
            GetValidatorStats =>
                |q| Self::get_validator_stats(
                    engine,
                    q.mode,
                    q.id,
                    q.limit,
                    q.start_after,
                    q.modified_after
                ),
            GetNodeBuildRecords =>
                |_q| Self::get_node_build_records(engine),
            GetVersion =>
                |_q| Self::get_version(engine),
            ListBlockTransactions =>
                |q| Self::list_block_transactions(engine, q.id, q.mode, q.count, q.after),
            ListBlockTransactionsExt =>
                |q| Self::list_block_transactions_ext(engine, q.id, q.mode, q.count, q.after),
            LookupBlock =>
                |q| Self::lookup_block(engine, q.mode, q.id, q.lt, q.utime),
            LookupBlockWithProof =>
                |q| Self::lookup_block_with_proof(
                    engine,
                    q.mode,
                    q.id,
                    q.mc_block_id,
                    q.lt,
                    q.utime
                ),
            RunSmcMethod =>
                |q| Self::run_smc_method(engine, q.mode, q.id, q.account, q.method_id, q.params),
            SendMessage =>
                |q| Self::send_message(engine, q.body),
        );
        Ok((answer, is_slow.load(Ordering::Relaxed)))
    }

    fn maybe_spawn_watcher(&self) {
        if self
            .context
            .wait_registry
            .watcher_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        self.runtime.spawn({
            let context = self.context.clone();
            async move {
                loop {
                    if Self::watcher_loop(&context).await.is_err() {
                        // Don't retry on engine errors — fail pending queries and exit.
                        // New incoming queries will spawn a fresh watcher.
                        Self::fail_all_pending(&context.wait_registry, "watcher error");
                        context.wait_registry.watcher_active.store(false, Ordering::Release);
                        break;
                    }
                    context.wait_registry.watcher_active.store(false, Ordering::Release);
                    // Race: a query may have been inserted after watcher_loop saw
                    // an empty registry but before we cleared the flag. Re-check
                    // and re-acquire if needed, otherwise that query would hang.
                    if context.wait_registry.pending.lock().unwrap().is_empty() {
                        break;
                    }
                    if context
                        .wait_registry
                        .watcher_active
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        // Another watcher was already spawned — let it handle
                        break;
                    }
                }
            }
        });
    }

    fn dispatch_and_expire(context: &Arc<SubscriberContext>, current_seqno: u32) {
        let now = Instant::now();
        let satisfied;
        {
            let mut map = context.wait_registry.pending.lock().unwrap();

            // Split_off returns entries >= key, leaving < key in the original map.
            // We want entries with seqno <= current_seqno (satisfied).
            let remaining = map.split_off(&(current_seqno + 1));
            satisfied = std::mem::replace(&mut *map, remaining);

            // Expire timed-out queries from remaining entries
            for queries in map.values_mut() {
                let mut i = 0;
                while i < queries.len() {
                    if queries[i].deadline <= now {
                        queries.swap_remove(i).reject();
                    } else {
                        i += 1;
                    }
                }
            }
            map.retain(|_, v| !v.is_empty());
        }

        // Dispatch satisfied queries — spawn processing tasks
        for (_seqno, queries) in satisfied {
            for pq in queries {
                if pq.deadline <= now {
                    pq.reject();
                    continue;
                }
                let (query, slow) = match pq.query {
                    WaitedQuery::Run { query, slow } => (query, slow),
                    WaitedQuery::Refuse(answer) => {
                        pq.tx.send(Ok(answered(answer))).ok();
                        continue;
                    }
                };
                #[cfg(feature = "telemetry")]
                let actual_start_at = Some(Instant::now());
                let context = context.clone();
                let tx = pq.tx;
                tokio::spawn(async move {
                    let result = Self::run_query_queued(
                        context.as_ref(),
                        query,
                        slow,
                        #[cfg(feature = "telemetry")]
                        actual_start_at,
                    )
                    .await;
                    tx.send(result).ok();
                });
            }
        }
    }

    fn fail_all_pending(registry: &Arc<WaitRegistry>, error_msg: &str) {
        let mut map = registry.pending.lock().unwrap();
        let all = std::mem::take(&mut *map);
        drop(map);
        for (_seqno, queries) in all {
            for pq in queries {
                pq.tx.send(Err(error!("wait registry failed: {error_msg}"))).ok();
            }
        }
    }

    async fn run_query_queued(
        context: &SubscriberContext,
        query: TLObject,
        is_slow: bool,
        #[cfg(feature = "telemetry")] actual_start_at: Option<Instant>,
    ) -> Result<TimedAnswer<Answer>> {
        let permit = if is_slow { &context.semaphore_slow } else { &context.semaphore_fast }
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| error!("Semaphore closed: {e}"))?;
        let answer = Self::process(&context, query, true).await;
        drop(permit);
        let (answer, _) = answer?;
        Ok(TimedAnswer {
            answer,
            #[cfg(feature = "telemetry")]
            actual_start_at,
        })
    }

    async fn watcher_loop(context: &Arc<SubscriberContext>) -> Result<()> {
        let tip_id = get_last_liteserver_state_block(&context.engine).await?;
        let mut handle = context
            .engine
            .load_block_handle(&tip_id)?
            .ok_or_else(|| error!("no handle for {}", tip_id))?;

        loop {
            Self::dispatch_and_expire(context, handle.id().seq_no);

            // Check if registry is empty — if so, watcher can exit
            let earliest_deadline = {
                let map = context.wait_registry.pending.lock().unwrap();
                if map.is_empty() {
                    return Ok(());
                }
                // Find earliest deadline across all pending queries
                map.values()
                    .flat_map(|queries| queries.iter().map(|q| q.deadline))
                    .min()
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(10))
            };

            let now = Instant::now();
            let timeout_ms = if earliest_deadline > now {
                (earliest_deadline - now).as_millis() as u64
            } else {
                // Already expired — run dispatch_and_expire again to clean up
                continue;
            };

            tokio::select! {
                result = context.engine.wait_next_applied_mc_block(&handle, Some(timeout_ms)) => {
                    // a new masterblock arrived
                    match result {
                        Ok((next_handle, _block)) => {
                            handle = next_handle;
                        }
                        Err(e) => {
                            let is_timeout = e
                                .downcast_ref::<NodeError>()
                                .map_or(false, |ne| matches!(ne, NodeError::Timeout(..)));
                            if is_timeout {
                                continue;
                            } else {
                                return Err(e);
                            }
                        }
                    }
                }
                _ = context.wait_registry.notify.notified() => {
                    // New query registered — loop back to recalculate deadline
                    continue;
                }
            }
        }
    }
}

impl LiteServerQuerySubscriber {
    fn ready(&self, object: TLObject) -> Result<QueryAnswer> {
        QueryAnswer::Ready(Some(Answer::Object(TaggedObject::from(object))))
            .with_profile(self.wire_profile)
    }

    /// The function as the reference query actor reads it. A function its
    /// parser refuses, or a schema function that is not a query, is answered
    /// with the reference code and message. The network wire profile is the
    /// reference schema; the legacy profile shares its constructors only
    /// where the layout is the same.
    fn read_function(&self, function: &[u8]) -> std::result::Result<TLObject, TLObject> {
        if self.wire_profile == rtos_api::WireProfile::T0
            || lite_frame::is_reference_function(function)
        {
            match lite_frame::read_function(function) {
                Ok(lite_frame::Function::Query) => {}
                Ok(lite_frame::Function::NotQuery) => {
                    return Err(make_liteserver_error(
                        lite_frame::UNKNOWN_QUERY_CODE,
                        lite_frame::UNKNOWN_QUERY.to_string(),
                    ))
                }
                Ok(lite_frame::Function::NotAllowed) => {
                    return Err(make_liteserver_error(
                        lite_frame::NOT_ALLOWED_CODE,
                        lite_frame::NOT_ALLOWED.to_string(),
                    ))
                }
                Err(message) => {
                    return Err(make_liteserver_error(lite_frame::PARSE_ERROR_CODE, message))
                }
            }
        }
        let query = self.wire_profile.deserialize(function).map_err(|error| {
            make_liteserver_error(lite_frame::PARSE_ERROR_CODE, error.to_string())
        })?;
        if query.is::<Query>() || query.is::<QueryPrefix>() || query.is::<WaitMasterchainSeqno>() {
            return Err(make_liteserver_error(
                lite_frame::UNKNOWN_QUERY_CODE,
                lite_frame::UNKNOWN_QUERY.to_string(),
            ));
        }
        Ok(query)
    }

    /// Parks a function until the masterchain reaches `want_seqno`.
    fn wait_then(
        &self,
        client: &[u8; 32],
        want_seqno: u32,
        timeout_ms: i32,
        query: WaitedQuery,
    ) -> Result<QueryAnswer> {
        let Some(share) = self.context.client_shares.try_take(client) else {
            return self.ready(Self::share_refusal());
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let timeout_ms = u64::try_from(timeout_ms.clamp(0, WAIT_MAX_TIMEOUT_MS)).unwrap_or(0);
        let now = Instant::now();
        let deadline = now.checked_add(Duration::from_millis(timeout_ms)).unwrap_or(now);
        let pending = PendingWaitQuery { query, deadline, tx };
        self.context
            .wait_registry
            .pending
            .lock()
            .map_err(|_| error!("wait registry lock poisoned"))?
            .entry(want_seqno)
            .or_default()
            .push(pending);
        self.context.wait_registry.notify.notify_one();
        self.maybe_spawn_watcher();
        let handle = self.runtime.spawn(async move {
            let _share = share;
            rx.await.map_err(|_| anyhow::anyhow!("wait registry dropped"))?
        });
        QueryAnswer::Pending(handle).with_profile(self.wire_profile)
    }

    /// The answer to a query its client has no share left for.
    fn share_refusal() -> TLObject {
        make_liteserver_error(
            WAIT_NOT_READY,
            "too many pending queries from this client, retry later".into(),
        )
    }

    /// Answers a `liteServer.query` frame in the order the reference engine
    /// reads it: readiness, the envelope, the wait prefix and its admission,
    /// then the function once the wait is over. Every refusal is an answer.
    async fn consume_frame(
        &self,
        envelope: std::result::Result<&[u8], String>,
        client: &[u8; 32],
    ) -> Result<QueryAnswer> {
        if !self.context.engine.startup_lite_queries_permitted()? {
            return self.ready(make_liteserver_error(WAIT_NOT_READY, "node not synced".into()));
        }
        let data = match envelope {
            Ok(data) => data,
            Err(message) => {
                return self.ready(make_liteserver_error(lite_frame::PARSE_ERROR_CODE, message))
            }
        };
        let (wait, function) = lite_frame::split_wait(data);
        let maybe_wait = match wait {
            None => None,
            Some((want_seqno, timeout_ms)) => {
                let last = get_last_liteserver_state_block(&self.context.engine).await?.seq_no;
                if want_seqno <= last {
                    None
                } else if timeout_ms <= 0 {
                    return self.ready(make_liteserver_error(WAIT_TIMEOUT, "timeout".into()));
                } else if want_seqno > last.saturating_add(WAIT_MAX_AHEAD) {
                    return self.ready(make_liteserver_error(
                        WAIT_NOT_READY,
                        "too big masterchain block seqno".into(),
                    ));
                } else {
                    Some((want_seqno, timeout_ms))
                }
            }
        };
        let query = match (self.read_function(function), maybe_wait) {
            (Ok(query), _) => query,
            (Err(refusal), None) => return self.ready(refusal),
            (Err(refusal), Some((want_seqno, timeout_ms))) => {
                return self.wait_then(client, want_seqno, timeout_ms, WaitedQuery::Refuse(refusal))
            }
        };

        // Three query categories:
        // 1. immediate — lightweight, processed inline without semaphore
        // 2. maybe_immediate — GetAccountState: try inline, falls back to slow
        //    if account is large (is_slow flag from process())
        // 3. slow — goes through semaphore_slow; everything else uses semaphore_fast
        let immediate = maybe_wait.is_none()
            && (query.is::<GetBlock>()
                || query.is::<GetLibraries>()
                || query.is::<GetMasterchainInfo>()
                || query.is::<GetMasterchainInfoExt>()
                || query.is::<GetTime>()
                || query.is::<GetNodeBuildRecords>()
                || query.is::<GetVersion>()
                || query.is::<LookupBlock>()
                || query.is::<SendMessage>());
        if immediate {
            let (result, _) = Self::process(self.context.as_ref(), query, false).await?;
            return QueryAnswer::Ready(result).with_profile(self.wire_profile);
        }

        let maybe_immediate = query.is::<GetAccountState>() || query.is::<GetAccountStatePrunned>();
        if maybe_immediate && maybe_wait.is_none() {
            let (result, is_slow) =
                Self::process(self.context.as_ref(), query.clone(), false).await?;
            if !is_slow {
                return QueryAnswer::Ready(result).with_profile(self.wire_profile);
            }
        }

        // maybe_immediate that fell through (big account) is also slow
        let slow = maybe_immediate
            || query.is::<GetBlockProof>()
            || query.is::<GetShardBlockProof>()
            || query.is::<ListBlockTransactions>()
            || query.is::<ListBlockTransactionsExt>()
            || query.is::<LookupBlockWithProof>()
            || query.is::<RunSmcMethod>();

        // Wait-prefixed queries go through the shared wait registry
        if let Some((want_seqno, timeout_ms)) = maybe_wait {
            return self.wait_then(
                client,
                want_seqno,
                timeout_ms,
                WaitedQuery::Run { query, slow },
            );
        }

        // Non-immediate queries without wait prefix — spawn with semaphore,
        // within the client's share of pending queries
        let Some(share) = self.context.client_shares.try_take(client) else {
            return self.ready(Self::share_refusal());
        };
        let handle = self.runtime.spawn({
            let context = self.context.clone();
            async move {
                let _share = share;
                Self::run_query_queued(
                    context.as_ref(),
                    query,
                    true,
                    #[cfg(feature = "telemetry")]
                    None,
                )
                .await
            }
        });
        QueryAnswer::Pending(handle).with_profile(self.wire_profile)
    }
}

#[async_trait::async_trait]
impl Subscriber for LiteServerQuerySubscriber {
    /// The reference engine's lite-server port takes every query that starts
    /// with the `liteServer.query` constructor and answers a malformed one;
    /// the network wire profile is that engine's schema.
    async fn try_consume_raw_query(
        &self,
        bytes: &[u8],
        peers: &AdnlPeers,
    ) -> Result<Option<QueryAnswer>> {
        if self.wire_profile != rtos_api::WireProfile::T0
            || bytes.get(..4) != Some(&lite_frame::QUERY.to_le_bytes()[..])
        {
            return Ok(None);
        }
        self.consume_frame(lite_frame::read_envelope(bytes), peers.other().data()).await.map(Some)
    }

    async fn try_consume_query(&self, object: TLObject, peers: &AdnlPeers) -> Result<QueryResult> {
        let query = match object.downcast::<Query>() {
            Ok(query) => {
                log::trace!("received query: {query:?}");
                query
            }
            Err(object) => {
                log::warn!("rejected TL object {object:?} (downcast<Query> failed)");
                return Ok(QueryResult::Rejected(object));
            }
        };
        Ok(QueryResult::Consumed(self.consume_frame(Ok(&query.data), peers.other().data()).await?))
    }
}

// VmStack BOC serialization helpers (C++ compatible format)
// Format: vm_stack#_ depth:(## 24) stack:(VmStackList depth) = VmStack;
//  vm_stk_nil#_ = VmStackList 0;
//  vm_stk_cons#_ {n:#} rest:^(VmStackList n) tos:VmStackValue = VmStackList (n + 1);

fn deserialize_vm_stack_boc(boc: &[u8]) -> Result<Vec<StackItem>> {
    if boc.is_empty() {
        return Ok(Vec::new());
    }
    let root = read_single_root_boc(boc)?;
    let mut cs = SliceData::load_cell(root)?;
    let depth = cs.get_next_int(24)? as usize;
    if depth == 0 {
        return Ok(Vec::new());
    }
    if depth > 1024 {
        fail!("VmStack depth {} exceeds limit 1024", depth);
    }
    let rest = cs.checked_drain_reference()?;
    let top = read_vm_stack_value(&mut cs)?;
    let mut items = vec![top];

    let mut rest_cell = rest;
    for _ in 0..depth - 1 {
        let mut rest_cs = SliceData::load_cell(rest_cell)?;
        let next_rest = rest_cs.checked_drain_reference()?;
        let item = read_vm_stack_value(&mut rest_cs)?;
        items.push(item);
        rest_cell = next_rest;
    }
    items.reverse();
    Ok(items)
}

fn serialize_vm_stack(items: &[StackItem]) -> Result<Cell> {
    let n = items.len();
    let mut cb = BuilderData::new();
    cb.append_bits(n, 24)?;
    if n == 0 {
        return cb.into_cell();
    }
    // vm_stk_nil = empty cell
    let mut rest = BuilderData::new().into_cell()?;
    for item in items.iter().take(n - 1) {
        let mut cons = BuilderData::new();
        cons.checked_append_reference(rest)?;
        write_vm_stack_value(item, &mut cons)?;
        rest = cons.into_cell()?;
    }
    cb.checked_append_reference(rest)?;
    write_vm_stack_value(&items[n - 1], &mut cb)?;
    cb.into_cell()
}

fn serialize_vm_stack_value_boc(item: &StackItem) -> Result<Vec<u8>> {
    let mut cb = BuilderData::new();
    write_vm_stack_value(item, &mut cb)?;
    write_boc(&cb.into_cell()?)
}

fn read_vm_stack_value(cs: &mut SliceData) -> Result<StackItem> {
    let tag = cs.get_next_byte()?;
    match tag {
        0x00 => Ok(StackItem::None),
        0x01 => {
            let val = cs.get_next_i64()?;
            Ok(StackItem::int(val))
        }
        0x02 => {
            let next = cs.get_next_byte()?;
            match next {
                0xFF => Ok(StackItem::integer(rtos_vm::stack::integer::IntegerData::nan())),
                0x00 => {
                    let bytes = cs.get_next_u256()?;
                    Ok(StackItem::integer(rtos_vm::stack::integer::IntegerData::from_bytes(
                        bytes, 256, false, true,
                    )?))
                }
                0x01 => {
                    let bytes_256 = cs.get_next_u256()?;
                    let mut bytes = vec![0xff];
                    bytes.extend_from_slice(&bytes_256);
                    Ok(StackItem::integer(rtos_vm::stack::integer::IntegerData::from_bytes(
                        &bytes, 264, true, true,
                    )?))
                }
                _ => fail!("VmStackValue: invalid big int subtag 0x{:02x}", next),
            }
        }
        0x03 => {
            let cell = cs.checked_drain_reference()?;
            Ok(StackItem::cell(cell))
        }
        0x04 => {
            let cell = cs.checked_drain_reference()?;
            let st_bits = cs.get_next_int(10)? as usize;
            let end_bits = cs.get_next_int(10)? as usize;
            let st_ref = cs.get_next_int(3)? as usize;
            let end_ref = cs.get_next_int(3)? as usize;
            if st_bits > end_bits || st_ref > end_ref {
                fail!("VmStackValue: invalid slice window");
            }
            let slice = SliceData::load_cell_with_window(cell, st_bits..end_bits, st_ref..end_ref)?;
            Ok(StackItem::slice(slice))
        }
        0x05 => {
            let cell = cs.checked_drain_reference()?;
            let cell_slice = SliceData::load_cell(cell)?;
            let mut builder = BuilderData::new();
            builder.checked_append_references_and_data(&cell_slice)?;
            Ok(StackItem::builder(builder))
        }
        0x07 => {
            let n = cs.get_next_u16()? as usize;
            read_vm_tuple(cs, n)
        }
        _ => fail!("VmStackValue: unknown tag 0x{:02x}", tag),
    }
}

fn read_vm_tuple(cs: &mut SliceData, n: usize) -> Result<StackItem> {
    if n == 0 {
        return Ok(StackItem::tuple(Vec::new()));
    }
    if n == 1 {
        let cell = cs.checked_drain_reference()?;
        let mut item_cs = SliceData::load_cell(cell)?;
        let item = read_vm_stack_value(&mut item_cs)?;
        return Ok(StackItem::tuple(vec![item]));
    }
    let mut head = cs.checked_drain_reference()?;
    let tail = cs.checked_drain_reference()?;
    let mut tail_cs = SliceData::load_cell(tail)?;
    let last = read_vm_stack_value(&mut tail_cs)?;

    let mut remaining = n - 1;
    let mut items = Vec::with_capacity(n);
    while remaining > 1 {
        let mut head_cs = SliceData::load_cell(head)?;
        let next_head = head_cs.checked_drain_reference()?;
        let item_cell = head_cs.checked_drain_reference()?;
        let mut item_cs = SliceData::load_cell(item_cell)?;
        items.push(read_vm_stack_value(&mut item_cs)?);
        head = next_head;
        remaining -= 1;
    }
    let mut head_cs = SliceData::load_cell(head)?;
    let first = read_vm_stack_value(&mut head_cs)?;
    items.push(first);
    items.reverse();
    items.push(last);
    Ok(StackItem::tuple(items))
}

fn write_vm_stack_value(item: &StackItem, cb: &mut BuilderData) -> Result<()> {
    match item {
        StackItem::None => {
            cb.append_bits(0x00, 8)?;
        }
        StackItem::Integer(value) => {
            if value.is_nan() {
                cb.append_bits(0x02FF, 16)?;
            } else if value.fits_in(64)? {
                cb.append_bits(0x01, 8)?;
                let v: i64 = value.as_integer_value(i64::MIN..=i64::MAX)?;
                cb.append_i64(v)?;
            } else {
                cb.append_bits(0x0100, 15)?;
                let int_builder = value.as_builder(257, true, true)?;
                cb.append_builder(&int_builder)?;
            }
        }
        StackItem::Cell(cell) => {
            cb.append_bits(0x03, 8)?;
            cb.checked_append_reference(cell.clone())?;
        }
        StackItem::Slice(slice) => {
            cb.append_bits(0x04, 8)?;
            cb.checked_append_reference(slice.cell()?)?;
            let refs = slice.get_references();
            cb.append_bits(slice.pos(), 10)?;
            cb.append_bits(slice.pos() + slice.remaining_bits(), 10)?;
            cb.append_bits(refs.start, 3)?;
            cb.append_bits(refs.end, 3)?;
        }
        StackItem::Builder(bd) => {
            cb.append_bits(0x05, 8)?;
            cb.checked_append_reference(bd.as_ref().clone().into_cell()?)?;
        }
        StackItem::Tuple(items) => {
            write_vm_tuple(items, cb)?;
        }
        StackItem::Continuation(_) => {
            fail!("Cannot serialize continuation in liteserver response");
        }
        StackItem::AbsentCell => {
            fail!("Cannot serialize a cell-typed entry without a cell");
        }
    }
    Ok(())
}

fn write_vm_tuple(items: &[StackItem], cb: &mut BuilderData) -> Result<()> {
    let n = items.len();
    cb.append_bits(0x07, 8)?;
    cb.append_u16(n as u16)?;
    if n == 0 {
        return Ok(());
    }
    if n == 1 {
        let cell = serialize_single_vm_value(&items[0])?;
        cb.checked_append_reference(cell)?;
        return Ok(());
    }
    let mut head: Option<Cell> = None;
    let mut tail: Option<Cell> = None;
    for (i, item) in items.iter().enumerate() {
        std::mem::swap(&mut head, &mut tail);
        if i > 1 {
            let mut chain = BuilderData::new();
            chain.checked_append_reference(tail.take().unwrap())?;
            chain.checked_append_reference(head.take().unwrap())?;
            head = Some(chain.into_cell()?);
        }
        tail = Some(serialize_single_vm_value(item)?);
    }
    if let Some(h) = head {
        cb.checked_append_reference(h)?;
    }
    if let Some(t) = tail {
        cb.checked_append_reference(t)?;
    }
    Ok(())
}

fn serialize_single_vm_value(item: &StackItem) -> Result<Cell> {
    let mut cb = BuilderData::new();
    write_vm_stack_value(item, &mut cb)?;
    cb.into_cell()
}

#[cfg(test)]
#[path = "../tests/test_liteserver.rs"]
mod tests;
