/*
 * RTOS project modifications (2026-10-10): project and crate naming; owned consumer readiness and authenticated finality recovery.
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    block::BlockStuff,
    block_proof::BlockProofStuff,
    engine::Engine,
    engine_traits::EngineOperations,
    error::NodeError,
    network::{full_node_overlay_client::NativeNextBlocks, BlockBroadcastV2, NetworkSignatureSet},
    shard_state::ShardStateStuff,
    validating_utils::{build_checked_data, fmt_block_id_short},
    validator::validator_utils::{calc_subset_for_masterchain, calc_subset_for_workchain_standard},
};
use rtos_api::ton::ton_node::{blocksignature::BlockSignature, broadcast::BlockBroadcast};
use rtos_block::{
    error, fail, BlockIdExt, BlockSignaturesPure, BlockSignaturesVariant, CryptoSignature,
    CryptoSignaturePair, Result, BASE_WORKCHAIN_ID,
};
use std::{mem::drop, sync::Arc, time::Duration};

pub fn start_masterchain_client(
    engine: Arc<dyn EngineOperations>,
    last_got_block_id: BlockIdExt,
) -> Result<tokio::task::JoinHandle<()>> {
    let owner = engine.clone();
    owner.register_service_task(
        "masterchain client",
        Engine::MASK_SERVICE_MASTERCHAIN_CLIENT,
        Box::new(move || {
            tokio::spawn(async move {
                while let Err(e) =
                    load_master_blocks_cycle(engine.clone(), last_got_block_id.clone()).await
                {
                    if engine.check_stop() {
                        break;
                    }
                    log::error!("Unexpected error in master blocks loading cycle: {:?}", e);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            })
        }),
    )
}

pub fn start_shards_client(
    engine: Arc<dyn EngineOperations>,
    shards_mc_block_id: BlockIdExt,
) -> Result<tokio::task::JoinHandle<()>> {
    let owner = engine.clone();
    owner.register_service_task(
        "shardchain client",
        Engine::MASK_SERVICE_SHARDCHAIN_CLIENT,
        Box::new(move || {
            tokio::spawn(async move {
                while let Err(e) =
                    load_shard_blocks_cycle(engine.clone(), &shards_mc_block_id).await
                {
                    if engine.check_stop() {
                        break;
                    }
                    log::error!("Unexpected error in shards client: {:?}", e);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            })
        }),
    )
}

// Remember about ShardStatesKeeper::MAX_CATCH_UP_DEPTH and ShardStateDb::MAX_QUEUE_LEN
pub const MC_MAX_SUPERIORITY: u32 = 500;
// The reference waits this long after every failed attempt to get the next
// masterchain block, whatever the error; a success goes on at once.
const NEXT_MASTER_BLOCK_RETRY_DELAY: Duration = Duration::from_millis(100);
// Expected failures are logged at INFO on every this-many attempts.
const EXPECTED_FAILURE_LOG_PERIOD: u32 = 128;

/// Logs a failed attempt as the reference does: a warning for an unexpected
/// failure, and for an expected one (a timeout) INFO on every
/// EXPECTED_FAILURE_LOG_PERIOD-th attempt and DEBUG otherwise. A "not ready"
/// failure has no type of its own here, so it is logged as unexpected.
fn next_master_block_failure_level(attempt: u32, error: &rtos_block::Error) -> log::Level {
    let expected = matches!(error.downcast_ref::<NodeError>(), Some(NodeError::Timeout(_)));
    if !expected {
        log::Level::Warn
    } else if attempt.is_multiple_of(EXPECTED_FAILURE_LOG_PERIOD) {
        log::Level::Info
    } else {
        log::Level::Debug
    }
}

fn log_next_master_block_failure(prev: &BlockIdExt, attempt: u32, error: &rtos_block::Error) {
    let level = next_master_block_failure_level(attempt, error);
    log::log!(
        level,
        "Error while load and apply next master block, prev: {prev}: attempt: {attempt}, err: {error:?}"
    );
}

async fn load_master_blocks_cycle(
    engine: Arc<dyn EngineOperations>,
    mut last_got_block_id: BlockIdExt,
) -> Result<()> {
    let mut attempt = 0u32;
    loop {
        // Checked before every attempt, so a stop waits at most one delay.
        if engine.check_stop() {
            break Ok(());
        }
        if masterchain_ahead_of_shards(engine.as_ref(), &last_got_block_id)? {
            log::info!(
                "load_next_master_block (block {last_got_block_id}): waiting for shard client"
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        last_got_block_id = match load_next_master_block(&engine, &last_got_block_id).await {
            Ok(id) => {
                attempt = 0;
                id
            }
            Err(e) => {
                attempt = attempt.saturating_add(1);
                log_next_master_block_failure(&last_got_block_id, attempt, &e);
                tokio::time::sleep(NEXT_MASTER_BLOCK_RETRY_DELAY).await;
                continue;
            }
        };
    }
}

fn masterchain_ahead_of_shards(engine: &dyn EngineOperations, last: &BlockIdExt) -> Result<bool> {
    Ok(engine.load_shard_client_mc_block_id()?.is_some_and(|shard_client| {
        last.seq_no().saturating_sub(shard_client.seq_no()) > MC_MAX_SUPERIORITY
    }))
}

async fn load_next_master_block(
    engine: &Arc<dyn EngineOperations>,
    prev_id: &BlockIdExt,
) -> Result<BlockIdExt> {
    log::debug!("load_next_master_block: prev block: {}", prev_id);
    if let Some(prev_handle) = engine.load_block_handle(prev_id)? {
        if prev_handle.has_next1() {
            let next_id = engine.load_block_next1(prev_id)?;
            if !next_id.shard().is_masterchain_ext()
                || Some(next_id.seq_no) != prev_id.seq_no.checked_add(1)
            {
                fail!("Cached next masterchain pointer has invalid coordinates");
            }
            log::debug!(
                "load_next_master_block: has_next1, will download_and_apply_block {}, prev: {}",
                next_id,
                prev_id
            );
            engine.clone().download_and_apply_block(&next_id, next_id.seq_no(), false).await?;
            return Ok(next_id);
        }
    } else {
        fail!("Cannot load handle for prev block {}", prev_id)
    };

    if let Some(batch) = engine.download_native_next_masterchain(prev_id).await? {
        return apply_native_masterchain_batch(engine, prev_id, batch).await;
    }

    log::debug!("load_next_master_block: downloading next block... prev: {}", prev_id);
    let (block, proof) = engine.download_next_block(prev_id).await?;
    apply_next_master_block(engine, prev_id, block, proof).await
}

pub(crate) async fn apply_native_masterchain_batch(
    engine: &Arc<dyn EngineOperations>,
    prev_id: &BlockIdExt,
    mut batch: NativeNextBlocks,
) -> Result<BlockIdExt> {
    let mut accepted = prev_id.clone();
    for entry in std::mem::take(&mut batch.entries) {
        if &accepted != prev_id {
            if engine.check_stop() {
                break;
            }
            match masterchain_ahead_of_shards(engine.as_ref(), &accepted) {
                Ok(false) => {}
                Ok(true) => break,
                Err(error) => {
                    log::warn!("Stopping masterchain batch at {accepted}: {error:#}");
                    break;
                }
            }
        }
        let result = match batch.decode(engine, entry, &accepted).await {
            Ok((block, proof)) => apply_next_master_block(engine, &accepted, block, proof).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(next) => accepted = next,
            Err(error) if &accepted == prev_id => return Err(error),
            Err(error) => {
                log::warn!("Partial masterchain batch after {prev_id}, applied through {accepted}: {error:#}");
                break;
            }
        }
    }
    Ok(accepted)
}

async fn apply_next_master_block(
    engine: &Arc<dyn EngineOperations>,
    prev_id: &BlockIdExt,
    block: BlockStuff,
    proof: BlockProofStuff,
) -> Result<BlockIdExt> {
    log::debug!("load_next_master_block: downloaded next block {}, prev: {}", block.id(), prev_id);
    if !block.id().shard().is_masterchain_ext()
        || Some(block.id().seq_no) != prev_id.seq_no.checked_add(1)
    {
        fail!("Invalid next master block got: {}, prev: {}", block.id(), prev_id);
    }

    log::debug!("load_next_master_block: waiting for prev state {}", prev_id);
    let _prev_state = engine.clone().wait_state(prev_id, None, true).await?;
    log::debug!("load_next_master_block: got prev state, checking proof for {}", block.id());
    crate::block_proof::check_block_proof_pair(engine.as_ref(), block.id(), &block, &proof).await?;
    if block.construct_prev_id()?.0 != *prev_id {
        fail!("Downloaded master block does not extend the requested predecessor");
    }
    let mut next_handle = loop {
        if let Some(next_handle) = engine.load_block_handle(block.id())? {
            if !next_handle.has_data() {
                log::warn!(
                    "load_next_master_block: unitialized handle detected for block {}",
                    block.id()
                )
            } else {
                break next_handle;
            }
        }
        if let Some(next_handle) = engine.store_block(&block).await?.to_non_created() {
            break next_handle;
        } else {
            continue;
        }
    };
    if !next_handle.has_proof() {
        next_handle = engine
            .store_block_proof(block.id(), Some(next_handle), &proof)
            .await?
            .to_non_created()
            .ok_or_else(|| {
                error!(
                    "INTERNAL ERROR: load_next_master_block: bad result for store block {} proof",
                    block.id()
                )
            })?;
    }
    log::debug!("load_next_master_block: applying block {}", block.id());
    engine.clone().apply_block(&next_handle, &block, next_handle.id().seq_no(), false).await?;
    Ok(block.id().clone())
}

// TODO: We limited this window to 1 thread instead of 2 because of the issue with archives.
//       If we still need to process 2 parallel MC blocks or more, we should develop an algorithm
//       to mark correctly shard blocks with appropriate mc_seq_no despite of application order.
const SHARD_CLIENT_WINDOW: usize = 1;

async fn load_shard_blocks_cycle(
    engine: Arc<dyn EngineOperations>,
    shards_mc_block_id: &BlockIdExt,
) -> Result<()> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(SHARD_CLIENT_WINDOW));
    let mut mc_handle = engine.load_block_handle(shards_mc_block_id)?.ok_or_else(|| {
        error!("Cannot load handle for shard master block {}", shards_mc_block_id)
    })?;
    loop {
        if engine.check_stop() {
            break Ok(());
        }
        log::debug!("load_shard_blocks_cycle: mc block: {}", mc_handle.id());
        let r = match engine.wait_next_applied_mc_block(&mc_handle, Some(5_000)).await {
            Err(e) => {
                log::debug!("load_shard_blocks_cycle: no next mc block: {}", e);
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            Ok(r) => r,
        };
        mc_handle = r.0;
        let mc_block = r.1;

        log::debug!("load_shard_blocks_cycle: waiting semaphore: {}", mc_block.id());
        let semaphore_permit = Arc::clone(&semaphore).acquire_owned().await?;

        log::debug!("load_shard_blocks_cycle: process next mc block: {}", mc_block.id());

        let engine = Arc::clone(&engine);
        engine.clone().register_service_task(
            "shard block batch",
            0,
            Box::new(move || {
                tokio::spawn(async move {
                    if let Err(e) =
                        load_shard_blocks(engine.clone(), semaphore_permit, &mc_block).await
                    {
                        log::error!(
                    "FATAL!!! Unexpected error in shard blocks processing for mc block {}: {:?}",
                    mc_block.id(),
                    e
                );
                    }
                })
            }),
        )?;
    }
}

pub async fn load_shard_blocks(
    engine: Arc<dyn EngineOperations>,
    semaphore_permit: tokio::sync::OwnedSemaphorePermit,
    mc_block: &BlockStuff,
) -> Result<()> {
    fn start_apply_block_task(
        engine: Arc<dyn EngineOperations>,
        shard_block_id: BlockIdExt,
        mc_seq_no: u32,
        msg: String,
    ) -> Result<tokio::task::JoinHandle<()>> {
        engine.clone().register_service_task(
            "shard apply",
            0,
            Box::new(move || {
                tokio::spawn(async move {
                    let mut attempt = 0;
                    log::debug!("load_shard_blocks_cycle: {}, applying block...", msg);
                    loop {
                        if engine.check_stop() {
                            break;
                        }
                        if let Err(e) = Arc::clone(&engine)
                            .download_and_apply_block(&shard_block_id, mc_seq_no, false)
                            .await
                        {
                            log::error!(
                                "Error while applying shard block (attempt {}) {}: {:?}",
                                attempt,
                                shard_block_id,
                                e
                            );
                            attempt += 1;
                            // TODO make method to ban bad peer who gave bad block
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            if engine.check_stop() {
                                break;
                            }
                        } else {
                            log::debug!("load_shard_blocks_cycle: {}, applied block", msg);
                            break;
                        }
                    }
                })
            }),
        )
    }

    let mut apply_tasks = Vec::new();
    let mc_seq_no = mc_block.id().seq_no();

    // Apply full shard blocks (classic single wc config)
    for shard_block_id in mc_block.top_blocks(BASE_WORKCHAIN_ID)? {
        let msg = format!(
            "load_shard_blocks: mc block {}, shard block {}",
            mc_block.id(),
            shard_block_id
        );
        if let Some(shard_block_handle) = engine.load_block_handle(&shard_block_id)? {
            if shard_block_handle.is_applied() {
                continue;
            }
        }
        apply_tasks.push(start_apply_block_task(
            engine.clone(),
            shard_block_id.clone(),
            mc_seq_no,
            msg,
        )?);
    }

    futures::future::join_all(apply_tasks)
        .await
        .into_iter()
        .find(|r| r.is_err())
        .unwrap_or(Ok(()))?;

    if engine.check_stop() {
        return Ok(());
    }

    log::debug!("load_shard_blocks_cycle: processed mc block: {}", mc_block.id());
    engine.save_shard_client_mc_block_id(mc_block.id())?;
    engine.observe_served_shard_progress(mc_block.id()).await?;
    drop(semaphore_permit);
    Ok(())
}

pub const SHARD_BROADCAST_WINDOW: u32 = 8;

pub async fn process_block_broadcast(
    engine: &Arc<dyn EngineOperations>,
    broadcast: BlockBroadcast,
) -> Result<Option<BlockStuff>> {
    let block_descr = fmt_block_id_short(&broadcast.id);
    log::trace!("({}): process_block_broadcast: {}", block_descr, broadcast.id);
    if let Some(handle) = engine.load_block_handle(&broadcast.id)? {
        if handle.has_data() {
            #[cfg(feature = "telemetry")]
            {
                let duplicate = handle.got_by_broadcast();
                let unneeded = !duplicate;
                engine.full_node_telemetry().new_block_broadcast(
                    &broadcast.id,
                    duplicate,
                    unneeded,
                );
            }
            return Ok(None);
        }
    }
    #[cfg(feature = "telemetry")]
    engine.full_node_telemetry().new_block_broadcast(&broadcast.id, false, false);

    let is_master = broadcast.id.shard().is_masterchain();

    let last_applied_mc_state = engine
        .load_last_applied_mc_state()
        .await
        .map_err(|e| error!("INTERNAL ERROR: can't load last mc state: {}", e))?;

    let proof = BlockProofStuff::deserialize_broadcast(&broadcast.id, broadcast.proof, !is_master)?;
    let (virt_block, _) = proof.virtualize_block()?;
    let block_info = virt_block.read_info()?;
    let prev_key_block_seqno = block_info.prev_key_block_seqno();
    if prev_key_block_seqno > last_applied_mc_state.block_id().seq_no() {
        log::debug!(
            "({}): Skipped block broadcast {} because it refers too new key block: {}, \
            but last processed mc block is {})",
            block_descr,
            broadcast.id,
            prev_key_block_seqno,
            last_applied_mc_state.block_id().seq_no()
        );
        return Ok(None);
    }

    validate_brodcast(
        broadcast.catchain_seqno as u32,
        broadcast.validator_set_hash as u32,
        &broadcast.signatures,
        &last_applied_mc_state,
        &broadcast.id,
    )?;

    log::trace!(
        "({}): validated that broadcast {} is from right validators set, last_applied_mc_state {}",
        block_descr,
        broadcast.id,
        last_applied_mc_state.block_id(),
    );

    // Build and save block and proof
    if is_master {
        proof.check_proof(engine.as_ref()).await?;
    } else {
        proof.check_proof_link()?;
    }

    let block =
        BlockStuff::deserialize_block_checked(broadcast.id.clone(), Arc::new(broadcast.data))?;

    let mut handle = if let Some(handle) = engine.store_block(&block).await?.to_updated() {
        handle
    } else {
        log::debug!(
            "({}): Skipped apply for block {} broadcast because block is already in processing",
            block_descr,
            block.id()
        );
        return Ok(None);
    };

    #[cfg(feature = "telemetry")]
    handle.set_got_by_broadcast(true);

    if !handle.has_proof() {
        let result = engine.store_block_proof(block.id(), Some(handle), &proof).await?;
        handle = if let Some(handle) = result.to_updated() {
            handle
        } else {
            log::debug!(
                "({}): Skipped apply for block {} broadcast because block is already in processing",
                block_descr,
                block.id()
            );
            return Ok(None);
        }
    }

    // Apply (only blocks that is not too new for us)
    if is_master {
        if block.id().seq_no() == last_applied_mc_state.block_id().seq_no() + 1 {
            engine.clone().apply_block(&handle, &block, block.id().seq_no(), false).await?;
        } else {
            log::debug!(
                "({}): Skipped apply for block broadcast {} because it is too new (last master block: {})",
                block_descr,
                block.id(), last_applied_mc_state.block_id().seq_no()
            )
        }
    } else {
        let master_ref = block.block()?.read_info()?.read_master_ref()?.ok_or_else(|| {
            NodeError::InvalidData(format!(
                "Block {} doesn't contain masterchain block extra",
                block.id(),
            ))
        })?;
        let shard_client_mc_block_id = engine
            .load_shard_client_mc_block_id()?
            .ok_or_else(|| error!("INTERNAL ERROR: No shard client MC block after sync"))?;
        if shard_client_mc_block_id.seq_no() + SHARD_BROADCAST_WINDOW >= master_ref.master.seq_no {
            engine
                .clone()
                .apply_block(&handle, &block, shard_client_mc_block_id.seq_no(), true)
                .await?;
        } else {
            log::debug!(
                "({}): Skipped pre-apply for block broadcast {} because it refers to master block {}, but shard client is on {}",
                block_descr,
                block.id(), master_ref.master.seq_no, shard_client_mc_block_id.seq_no()
            )
        }
    }
    Ok(Some(block))
}

/// A broadcast cannot carry more signatures than its validator subset has
/// members: such a set must hold a duplicate or an unknown signer, which the
/// signature check refuses anyway. Refusing it by count first keeps the work
/// before that check bounded by the subset size.
pub(crate) fn admit_broadcast_signature_count(
    signatures: usize,
    validators: usize,
    block_id: &BlockIdExt,
) -> Result<()> {
    if signatures > validators || signatures > rtos_block::MAX_CLASSICAL_SIGNATURES {
        fail!(NodeError::InvalidData(format!(
            "broadcast with block {block_id} carries {signatures} signatures for {validators} \
             validators"
        )));
    }
    Ok(())
}

fn validate_brodcast(
    cc_seqno: u32,
    validator_set_hash: u32,
    signatures: &[BlockSignature],
    mc_state: &ShardStateStuff,
    block_id: &BlockIdExt,
) -> Result<()> {
    let config = mc_state.config_params()?;
    let val_set = config.validator_set()?;

    // build validator set
    let subset = if block_id.shard().is_masterchain() {
        calc_subset_for_masterchain(&val_set, config, cc_seqno)?
    } else {
        let subset =
            calc_subset_for_workchain_standard(&val_set, config, block_id.shard(), cc_seqno)?;
        subset
    };

    if subset.short_hash != validator_set_hash as u32 {
        fail!(NodeError::InvalidData(format!(
            "Bad validator set hash in broadcast with block {}, calculated: {}, found: {}",
            block_id, subset.short_hash, validator_set_hash
        )));
    }

    admit_broadcast_signature_count(signatures.len(), subset.validators.len(), block_id)?;

    // extract signatures - build rtos_block::BlockSignaturesPure

    let mut blk_pure_signatures = BlockSignaturesPure::default();
    for api_sig in signatures {
        blk_pure_signatures.add_sigpair(CryptoSignaturePair {
            node_id_short: api_sig.who.clone(),
            sign: CryptoSignature::from_bytes(&api_sig.signature)?,
        });
    }

    // Check signatures
    let checked_data =
        rtos_block::Block::build_data_for_sign(&block_id.root_hash, &block_id.file_hash);
    let total_weight: u64 =
        rtos_block::checked_validator_weight_sum(subset.validators.iter().map(|v| v.weight))?;
    let weight =
        blk_pure_signatures.check_signatures(&subset.validators, &checked_data).map_err(|err| {
            NodeError::InvalidData(format!(
                "Bad signatures in broadcast with block {}: {}",
                block_id, err
            ))
        })?;

    if !rtos_block::has_quorum(weight, total_weight) {
        fail!(NodeError::InvalidData(format!(
            "Too small signatures weight in broadcast with block {}",
            block_id,
        )));
    }

    Ok(())
}

/// Validate V2 block broadcast with variant signature support.
///
/// For Ordinary signatures: Uses standard block data signing
/// For Simplex signatures: Uses session-aware signing with CandidateHashData
pub(crate) fn validate_brodcast_v2(
    signatures: &BlockSignaturesVariant,
    mc_state: &ShardStateStuff,
    block_id: &BlockIdExt,
) -> Result<()> {
    let cc_seqno = signatures.validator_info().catchain_seqno;
    let validator_set_hash = signatures.validator_info().validator_list_hash_short;

    let config = mc_state.config_params()?;
    let val_set = config.validator_set()?;

    // Build validator set
    let subset = if block_id.shard().is_masterchain() {
        calc_subset_for_masterchain(&val_set, config, cc_seqno)?
    } else {
        calc_subset_for_workchain_standard(&val_set, config, block_id.shard(), cc_seqno)?
    };

    if subset.short_hash != validator_set_hash as u32 {
        fail!(NodeError::InvalidData(format!(
            "Bad validator set hash in V2 broadcast with block {}, calculated: {}, found: {}",
            block_id, subset.short_hash, validator_set_hash
        )));
    }

    admit_broadcast_signature_count(
        signatures.pure_signatures()?.count() as usize,
        subset.validators.len(),
        block_id,
    )?;

    // Use variant-aware signature checking
    let data_to_verify = build_checked_data(signatures, block_id)?;

    let total_weight: u64 =
        rtos_block::checked_validator_weight_sum(subset.validators.iter().map(|v| v.weight))?;
    let weight = signatures
        .pure_signatures()?
        .check_signatures(&subset.validators, &data_to_verify)
        .map_err(|err| {
            NodeError::InvalidData(format!(
                "Bad signatures in V2 broadcast with block {}: {}",
                block_id, err
            ))
        })?;

    if !rtos_block::has_quorum(weight, total_weight) {
        fail!(NodeError::InvalidData(format!(
            "Too small signatures weight in V2 broadcast with block {}",
            block_id,
        )));
    }

    Ok(())
}

/// Authenticate network evidence only after a hash-bound header is available.
pub(crate) fn pq_broadcast_context(
    mc_state: &ShardStateStuff,
    block_id: &BlockIdExt,
    block: &rtos_block::Block,
) -> Result<rtos_api::pq_finality::PqVerificationContext> {
    let block_info = block.read_info()?;
    let extra = mc_state.shard_state_extra()?;
    let governing_key_seqno = if extra.after_key_block {
        mc_state.block_id().seq_no()
    } else {
        extra.last_key_block.as_ref().map(|key| key.seq_no).unwrap_or(0)
    };
    if governing_key_seqno != block_info.prev_key_block_seqno() {
        fail!("PQ broadcast governing state belongs to a different key-block epoch");
    }
    let global_id = mc_state.state()?.global_id();
    if block.global_id() != global_id {
        fail!("PQ broadcast global_id differs from governing state");
    }
    let context = rtos_api::pq_finality::PqVerificationContext::from_governing_config(
        global_id,
        mc_state.config_params()?,
        block_id.clone(),
        block_info.vert_seq_no(),
        block_info.prev_key_block_seqno(),
        block_info.gen_catchain_seqno(),
    )?;
    if context.subset_hash() != block_info.gen_validator_list_hash_short() {
        fail!("PQ broadcast header disagrees with the trusted governing validator set");
    }
    Ok(context)
}

pub(crate) async fn resolve_pq_broadcast_context(
    engine: &dyn EngineOperations,
    mc_state: &ShardStateStuff,
    block_id: &BlockIdExt,
    block: &rtos_block::Block,
) -> Result<rtos_api::pq_finality::PqVerificationContext> {
    let extra = mc_state.shard_state_extra()?;
    let current_epoch = if extra.after_key_block {
        mc_state.block_id().seq_no()
    } else {
        extra.last_key_block.as_ref().map(|key| key.seq_no).unwrap_or(0)
    };
    let epoch = block.read_info()?.prev_key_block_seqno();
    if epoch == current_epoch {
        return pq_broadcast_context(mc_state, block_id, block);
    }
    if epoch > current_epoch {
        fail!("PQ broadcast governing epoch is not yet applied");
    }
    engine.historical_pq_broadcast_context(block_id, block).await
}

/// Process V2 block broadcast with variant signature support.
///
/// Similar to `process_block_broadcast` but handles `BlockSignaturesVariant`
/// which supports both Ordinary (catchain) and Simplex signature schemes.
pub async fn process_block_broadcast_v2(
    engine: &Arc<dyn EngineOperations>,
    broadcast: BlockBroadcastV2,
) -> Result<Option<BlockStuff>> {
    process_block_broadcast_v2_inner(engine, broadcast, false).await
}

/// A recovery attempt must resume a partially stored block after a failed proof
/// write or state application. It still authenticates the entire carrier and
/// proof before touching storage; ordinary broadcast duplicate handling stays
/// unchanged.
pub(crate) async fn process_recovered_block_broadcast_v2(
    engine: &Arc<dyn EngineOperations>,
    broadcast: BlockBroadcastV2,
) -> Result<Option<BlockStuff>> {
    process_block_broadcast_v2_inner(engine, broadcast, true).await
}

async fn process_block_broadcast_v2_inner(
    engine: &Arc<dyn EngineOperations>,
    broadcast: BlockBroadcastV2,
    resume: bool,
) -> Result<Option<BlockStuff>> {
    let block_descr = fmt_block_id_short(&broadcast.id);
    log::trace!("({}): process_block_broadcast_v2: {}", block_descr, broadcast.id);

    // Check if block already exists
    if let Some(handle) = engine.load_block_handle(&broadcast.id)? {
        if handle.has_data() && !resume {
            #[cfg(feature = "telemetry")]
            {
                let duplicate = handle.got_by_broadcast();
                let unneeded = !duplicate;
                engine.full_node_telemetry().new_block_broadcast(
                    &broadcast.id,
                    duplicate,
                    unneeded,
                );
            }
            return Ok(None);
        }
    }
    #[cfg(feature = "telemetry")]
    engine.full_node_telemetry().new_block_broadcast(&broadcast.id, false, false);

    let is_master = broadcast.id.shard().is_masterchain();

    let last_applied_mc_state = engine
        .load_last_applied_mc_state()
        .await
        .map_err(|e| error!("INTERNAL ERROR: can't load last mc state: {}", e))?;

    let proof = BlockProofStuff::deserialize_broadcast(&broadcast.id, broadcast.proof, !is_master)?;
    let (virt_block, _) = proof.virtualize_block()?;
    let block_info = virt_block.read_info()?;
    let prev_key_block_seqno = block_info.prev_key_block_seqno();

    if prev_key_block_seqno > last_applied_mc_state.block_id().seq_no() {
        log::debug!(
            "({}): Skipped block broadcast V2 {} because it refers too new key block: {}, \
            but last processed mc block is {})",
            block_descr,
            broadcast.id,
            prev_key_block_seqno,
            last_applied_mc_state.block_id().seq_no()
        );
        return Ok(None);
    }

    // Validate with V2 signature support
    match &broadcast.signatures {
        NetworkSignatureSet::Classical(signatures) => {
            validate_brodcast_v2(signatures, &last_applied_mc_state, &broadcast.id)?;
        }
        NetworkSignatureSet::PostQuantum(signatures) => {
            resolve_pq_broadcast_context(
                engine.as_ref(),
                &last_applied_mc_state,
                &broadcast.id,
                &virt_block,
            )
            .await?
            .verify_network(signatures)?;
        }
    }

    log::trace!(
        "({}): validated that V2 broadcast {} is from right validators set, last_applied_mc_state {}",
        block_descr,
        broadcast.id,
        last_applied_mc_state.block_id(),
    );

    // Build and save block and proof
    if is_master {
        proof.check_proof(engine.as_ref()).await?;
    } else {
        proof.check_proof_link()?;
    }

    let block =
        BlockStuff::deserialize_block_checked(broadcast.id.clone(), Arc::new(broadcast.data))?;

    let stored = engine.store_block(&block).await?;
    let mut handle = if resume {
        stored.to_any()
    } else if let Some(handle) = stored.to_updated() {
        handle
    } else {
        log::debug!(
            "({}): Skipped apply for block {} V2 broadcast because block is already in processing",
            block_descr,
            block.id()
        );
        return Ok(None);
    };

    #[cfg(feature = "telemetry")]
    handle.set_got_by_broadcast(true);

    if !handle.has_proof() {
        let result = engine.store_block_proof(block.id(), Some(handle), &proof).await?;
        handle = if resume {
            result.to_any()
        } else if let Some(handle) = result.to_updated() {
            handle
        } else {
            log::debug!(
                "({}): Skipped apply for block {} V2 broadcast because block is already in processing",
                block_descr,
                block.id()
            );
            return Ok(None);
        }
    }

    // Apply (only blocks that are not too new for us) - same as V1
    if is_master {
        if block.id().seq_no() == last_applied_mc_state.block_id().seq_no() + 1 {
            engine.clone().apply_block(&handle, &block, block.id().seq_no(), false).await?;
        } else {
            log::debug!(
                "({}): Skipped apply for V2 broadcast {} because it is too new (last master block: {})",
                block_descr,
                block.id(),
                last_applied_mc_state.block_id().seq_no()
            )
        }
    } else {
        let master_ref = block.block()?.read_info()?.read_master_ref()?.ok_or_else(|| {
            NodeError::InvalidData(format!(
                "Block {} doesn't contain masterchain block extra",
                block.id(),
            ))
        })?;
        let shard_client_mc_block_id = engine
            .load_shard_client_mc_block_id()?
            .ok_or_else(|| error!("INTERNAL ERROR: No shard client MC block after sync"))?;
        if shard_client_mc_block_id.seq_no() + SHARD_BROADCAST_WINDOW >= master_ref.master.seq_no {
            engine
                .clone()
                .apply_block(&handle, &block, shard_client_mc_block_id.seq_no(), true)
                .await?;
        } else {
            log::debug!(
                "({}): Skipped pre-apply for V2 broadcast {} because it refers to master block {}, but shard client is on {}",
                block_descr,
                block.id(),
                master_ref.master.seq_no,
                shard_client_mc_block_id.seq_no()
            )
        }
    }
    Ok(Some(block))
}

#[cfg(test)]
#[path = "../network/tests/test_next_master_block_retry.rs"]
mod next_master_block_retry_tests;
