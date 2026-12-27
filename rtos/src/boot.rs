/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * RTOS project modifications (2026-12-19): retry failed key block id requests during boot;
 * walk key blocks to the reported tip before choosing the persistent state.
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
    block_proof::{BlockProofStuff, BootstrapAuthority, VerifiedMasterchainState},
    engine::Engine,
    engine_traits::EngineOperations,
    shard_state::ShardStateStuff,
    shard_states_keeper::plan_split_pss_parts,
    validator::accept_block::create_new_proof_link,
    CHECK,
};
use rtos_block::{error, fail, BlockIdExt, Result, ShardIdent, UInt256, SHARD_FULL};
use std::{ops::Deref, path::Path, sync::Arc, time::Duration};
use storage::{block_handle_db::BlockHandle, types::PersistentStatePartId};

pub const PSS_PERIOD_BITS: u32 = 17;
const RETRY_MASTER_STATE_DOWNLOAD: usize = 30;
const RETRY_SHARD_STATE_DOWNLOAD: usize = 30;
#[cfg(not(test))]
const KEY_BLOCK_IDS_RETRY_DELAY: Duration = Duration::from_secs(1);
#[cfg(test)]
const KEY_BLOCK_IDS_RETRY_DELAY: Duration = Duration::from_millis(1);

/// cold boot entry point
/// download zero state or block proof link and check it
pub(crate) async fn run_cold(
    engine: &dyn EngineOperations,
) -> Result<(Arc<BlockHandle>, Option<Arc<ShardStateStuff>>, Option<BlockProofStuff>)> {
    let block_id = engine.init_mc_block_id();
    log::info!(target: "boot", "cold boot start: init_block_id={}", block_id);
    CHECK!(block_id.shard().is_masterchain());
    CHECK!(block_id.seq_no >= engine.get_last_fork_masterchain_seqno());
    if block_id.seq_no() == 0 {
        if block_id != engine.zerostate_id()? {
            fail!("Boot zerostate differs from the configured network anchor");
        }
        let handle = download_zerostate(engine, block_id).await?;
        let zero_state = engine.load_state(handle.id()).await?;
        // Before its configuration authorizes any overlay or key-block history.
        admit_initial_state(&zero_state)?;
        return Ok((handle, Some(zero_state), None));
    }

    // id should be key block if not it will never sync
    log::info!(target: "boot", "check if block proof is in database {}", block_id);
    let handle = if let Some(handle) = engine.load_block_handle(block_id)? {
        if handle.has_proof_link() || handle.has_proof() {
            let proof = match engine.load_block_proof(&handle, false).await {
                Ok(proof) => proof,
                Err(err) => {
                    log::warn!(
                        target: "boot",
                        "load_block_proof for init_block {} error: {}",
                        handle.id(), err
                    );
                    engine.load_block_proof(&handle, true).await?
                }
            };
            proof.check_trusted_checkpoint(block_id)?;
            CHECK!(handle.id() == block_id);
            CHECK!(handle.is_key_block()?);
            return Ok((handle, None, Some(proof)));
        }
        Some(handle)
    } else {
        None
    };

    let (handle, proof) = loop {
        if engine.check_stop() {
            fail!("Boot was stopped");
        }

        log::info!(target: "boot", "download init block proof {}", block_id);
        match engine.download_block_proof(block_id, false, true).await {
            Ok(proof) => match proof.check_trusted_checkpoint(block_id) {
                Ok(_) => {
                    log::info!(target: "boot", "block proof downloaded {}", block_id);
                    let handle = engine
                        .store_block_proof(block_id, handle, &proof)
                        .await?
                        .to_non_created()
                        .ok_or_else(|| {
                            error!("INTERNAL ERROR: Bad result in store block proof {}", block_id)
                        })?;
                    break (handle, proof);
                }
                Err(err) => log::warn!(
                    target: "boot",
                    "check_proof for init_block {} error: {}",
                    block_id, err
                ),
            },
            Err(err) => log::warn!(
                target: "boot",
                "download block proof for init_block {} error: {}",
                block_id, err
            ),
        }
        futures_timer::Delay::new(Duration::from_secs(1)).await;

        log::info!(target: "boot", "download init block proof link {}", block_id);
        match engine.download_block_proof(block_id, true, true).await {
            Ok(proof) => match proof.check_trusted_checkpoint(block_id) {
                Ok(_) => {
                    let handle = engine
                        .store_block_proof(block_id, handle, &proof)
                        .await?
                        .to_non_created()
                        .ok_or_else(|| {
                            error!(
                                "INTERNAL ERROR: Bad result in store block proof link {}",
                                block_id
                            )
                        })?;
                    break (handle, proof);
                }
                Err(err) => log::warn!(
                    target: "boot",
                    "check_proof_link for init_block {} error: {}",
                    block_id, err
                ),
            },
            Err(err) => log::warn!(
                target: "boot",
                "download block proof link for init_block {} error: {}",
                block_id, err
            ),
        }
        futures_timer::Delay::new(Duration::from_secs(1)).await;
    };

    CHECK!(handle.id() == block_id);
    CHECK!(handle.is_key_block()?);
    Ok((handle, None, Some(proof)))
}

/// download key blocks
/// 1. define time period
/// 2. get next key blocks ids infinitely
/// 3. download key block proofs and check with each other or with zero state for the first
/// 4. check if last key block can be selected for current state
pub(crate) async fn get_key_blocks(
    engine: &dyn EngineOperations,
    mut handle: Arc<BlockHandle>,
    zero_state: Option<&Arc<ShardStateStuff>>,
    prev_block_proof: Option<BlockProofStuff>,
) -> Result<Vec<Arc<BlockHandle>>> {
    const MAX_RETRIES: usize = 100;
    let mut history = match prev_block_proof {
        Some(proof) => BootstrapAuthority::from_checkpoint(engine.init_mc_block_id(), proof)?,
        None => BootstrapAuthority::from_zerostate(
            engine.zerostate_id()?,
            zero_state.ok_or_else(|| error!("Zero state is not set"))?.clone(),
        )?,
    };
    if handle.id() != history.id() {
        fail!("Bootstrap handle differs from authenticated history");
    }
    log::debug!(target: "boot", "bootstrap authority anchored at {}", history.anchor());
    let mut hardfork_iter = engine.hardforks().iter();
    let mut hardfork = hardfork_iter.next();
    let mut key_blocks = vec![handle.clone()];
    let mut stuck_count = 0;
    let mut failed_count = 0usize;
    // The reference allows one fresh peer selection after a failed request at
    // a cursor before it treats a recent key block as the tip; only progress
    // restores that allowance.
    let mut retried = false;
    let init_block_seqno = history.id().seq_no;
    'main_loop: loop {
        if engine.check_stop() {
            fail!("Boot was stopped");
        }
        // Checked before every request, as the reference does: a key block
        // inside the sync window ends the walk at once.
        if let Some(last) = key_blocks.last() {
            if key_block_age(engine, last)? < engine.sync_blocks_before() {
                return finish_key_block_walk(engine, &history, key_blocks).await;
            }
        }
        log::info!(target: "boot", "download_next_key_blocks_ids {}", handle.id());
        // this information is not trusted
        let ids = match engine.download_next_key_blocks_ids(handle.id()).await {
            Err(err) => {
                // One peer that times out or answers badly must not end the
                // walk: stopping here would fall back to the oldest
                // authenticated key block and replay the whole chain from it.
                failed_count = failed_count.saturating_add(1);
                log::warn!(
                    target: "boot",
                    "download_next_key_blocks_ids {} (failure {} of {}): {}",
                    handle.id(), failed_count, MAX_RETRIES, err
                );
                if failed_count >= MAX_RETRIES {
                    return Ok(key_blocks);
                }
                if retried && key_block_walk_at_recent_tip(engine, &key_blocks)? {
                    return finish_key_block_walk(engine, &history, key_blocks).await;
                }
                retried = true;
                futures_timer::Delay::new(KEY_BLOCK_IDS_RETRY_DELAY).await;
                continue 'main_loop;
            }
            Ok(ids) => {
                failed_count = 0;
                if let Some(block_id) = ids.last() {
                    stuck_count = 0;
                    log::info!(target: "boot", "last key block is {}", block_id);
                    ids
                } else {
                    // No newer key block: the newest one is the tip if it is
                    // recent. An old tip is asked again, since a newer key
                    // block must exist.
                    stuck_count += 1;
                    if let Some(handle) = key_blocks.last() {
                        log::info!(
                            target: "boot",
                            "Stuck {} times on last key block time diff: {}",
                            stuck_count, key_block_age(engine, handle)?
                        );
                    }
                    if key_block_walk_at_recent_tip(engine, &key_blocks)? {
                        return finish_key_block_walk(engine, &history, key_blocks).await;
                    }
                    if stuck_count >= MAX_RETRIES {
                        return Ok(key_blocks);
                    }
                    futures_timer::Delay::new(KEY_BLOCK_IDS_RETRY_DELAY).await;
                    continue 'main_loop;
                }
            }
        };
        let walked_before = key_blocks.len();
        for block_id in &ids {
            if block_id.seq_no() == 0 {
                log::warn!("somebody sent next key block with zero state {}", block_id);
                continue;
            }

            if let Some(last_handle) = key_blocks.last() {
                if block_id.seq_no() <= last_handle.id().seq_no() {
                    log::warn!("somebody sent next key block id with seq_no less or equal to already got {}", block_id);
                    continue;
                }
                // we need to check presence and correctness of every hardfork
                if let Some(hardfork_id) = hardfork {
                    match hardfork_id.seq_no.cmp(&block_id.seq_no) {
                        std::cmp::Ordering::Equal => {
                            if hardfork_id == block_id {
                                log::debug!(target: "boot", "hardfork {} found", block_id);
                                hardfork = hardfork_iter.next();
                            } else {
                                log::warn!(target: "boot", "keyblock is {}, but must equal to hardfork {}", block_id, hardfork_id);
                                break;
                            }
                        }
                        std::cmp::Ordering::Less if hardfork_id.seq_no > init_block_seqno => {
                            log::warn!(target: "boot", "keyblock is {}, but missed hardfork {}", block_id, hardfork_id);
                            break;
                        }
                        _ => (),
                    }
                }
                //let prev_time = handle.gen_utime();
                match download_and_check_key_block_proof(engine, block_id, &history).await {
                    Ok((next_handle, proof)) => {
                        handle = next_handle;
                        CHECK!(handle.is_key_block()?);
                        CHECK!(handle.gen_utime() != 0);
                        // if engine.is_persistent_state(handle.gen_utime(), prev_time) {
                        //     engine.set_init_mc_block_id(block_id);
                        // }
                        key_blocks.push(handle.clone());
                        history = proof;
                        retried = false;
                    }
                    Err(err) => {
                        log::warn!(target: "boot", "cannot get block proof link for {}: {}", block_id, err);
                        futures_timer::Delay::new(Duration::from_secs(1)).await;
                        continue 'main_loop;
                    }
                }
            }
        }
        if let Some(handle) = key_blocks.last() {
            let utime = handle.gen_utime();
            log::info!(target: "boot", "id: {}, utime: {}, now: {}", handle.id(), utime, engine.now());
            CHECK!(utime != 0);
            CHECK!(utime < engine.now());
        }
        if key_blocks.len() == walked_before {
            // Nothing usable in the reply: pace the next request.
            futures_timer::Delay::new(KEY_BLOCK_IDS_RETRY_DELAY).await;
        }
        // A reply that advanced the walk never ends it here, even when the new
        // key block is recent: the walk goes on until peers report no newer key
        // block. Stopping at the first key block younger than two key-block
        // steps, as the upstream code did, can pick a persistent state older
        // than the history peers keep.
    }
}

fn key_block_age(engine: &dyn EngineOperations, handle: &BlockHandle) -> Result<u32> {
    let utime = handle.gen_utime();
    CHECK!(utime != 0);
    Ok(engine.now().saturating_sub(utime))
}

/// Whether the newest walked key block is recent enough to be the tip once
/// peers report nothing newer.
fn key_block_walk_at_recent_tip(
    engine: &dyn EngineOperations,
    key_blocks: &[Arc<BlockHandle>],
) -> Result<bool> {
    let Some(last) = key_blocks.last() else {
        return Ok(false);
    };
    let window = engine.key_block_utime_step().saturating_mul(2);
    Ok(key_block_age(engine, last)? < window)
}

async fn finish_key_block_walk(
    engine: &dyn EngineOperations,
    history: &BootstrapAuthority,
    key_blocks: Vec<Arc<BlockHandle>>,
) -> Result<Vec<Arc<BlockHandle>>> {
    let handle =
        key_blocks.last().ok_or_else(|| error!("INTERNAL ERROR: key block walk is empty"))?;
    if history.id().seq_no != 0 {
        log::info!(target: "boot", "downloading last known block to update overlays: {}", history.id());
        match engine.download_block(history.id(), Some(5)).await {
            Ok((block, _)) => {
                block.verify_expected_id(history.id())?;
                let config = block.read_config_params()?;
                admit_initial_config(block.id(), &config)?;
                engine.update_public_overlays(block.id(), &config).await?;
            }
            Err(err) => {
                log::warn!(target: "boot", "cannot download block {}, skipping overlays update: {}", history.id(), err);
            }
        }
    } else {
        let config = history.config()?;
        admit_initial_config(history.id(), &config)?;
        engine.update_public_overlays(handle.id(), &config).await?;
    }
    Ok(key_blocks)
}

/// choose correct masterchain state
async fn choose_masterchain_state(
    engine: &dyn EngineOperations,
    key_blocks: &mut Vec<Arc<BlockHandle>>,
    pss_period_bits: u32,
) -> Result<Arc<BlockHandle>> {
    while let Some(handle) = key_blocks.pop() {
        // The configured zerostate is a permanent trust anchor, not a rotating
        // persistent snapshot. Its timestamp may be zero, outside the TTL
        // formula's domain. run_cold has already authenticated this handle.
        if handle.id().seq_no() == 0 {
            log::info!(target: "boot", "using zerostate handle {}", handle.id());
            return Ok(handle);
        }
        let utime = handle.gen_utime();
        let ptime = if let Some(handle) = key_blocks.last() { handle.gen_utime() } else { 0 };
        log::info!(target: "boot", "key block candidate: seqno={} \
            is_persistent={} ttl={} syncbefore={}", handle.id().seq_no(),
                ptime == 0 || engine.is_persistent_state(utime, ptime, pss_period_bits),
                engine.persistent_state_ttl(utime, pss_period_bits),
                engine.sync_blocks_before());
        if engine.sync_blocks_before() > engine.now() - utime {
            log::info!(target: "boot", "ignoring: too new block");
            continue;
        }
        if ptime == 0 || engine.is_persistent_state(utime, ptime, pss_period_bits) {
            let ttl = engine.persistent_state_ttl(utime, pss_period_bits);
            let time_to_download = 3600;
            if ttl > engine.now() + time_to_download {
                log::info!(target: "boot", "best handle is {}", handle.id());
            } else {
                log::info!(target: "boot", "state is expiring shortly: expire_at={}", ttl);
            }
            return Ok(handle);
        } else {
            log::info!(target: "boot", "ignoring: state is not persistent");
        }
    }
    CHECK!(key_blocks.is_empty());
    fail!("Cannot boot node")
}

/// Download zerostate for all workchains
async fn download_wc_zerostates(
    engine: &dyn EngineOperations,
    mc_zerostate: &ShardStateStuff,
) -> Result<()> {
    let workchains = mc_zerostate.config_params()?.workchains()?;
    let mut ids = vec![];
    workchains.iterate_with_keys(|wc_id, wc| {
        ids.push(BlockIdExt {
            shard_id: ShardIdent::with_tagged_prefix(wc_id, SHARD_FULL)?,
            seq_no: 0,
            root_hash: wc.zerostate_root_hash,
            file_hash: wc.zerostate_file_hash,
        });
        Ok(true)
    })?;
    for zerostate_id in ids {
        download_zerostate(engine, &zerostate_id).await?;
    }
    Ok(())
}

/// Download persistent master block & state, enumerate shards and download block & state for each
pub(crate) async fn download_start_blocks_and_states(
    engine: &dyn EngineOperations,
    mc_handle: &Arc<BlockHandle>,
    pss_downloading_threads: usize,
) -> Result<()> {
    engine.set_sync_status(Engine::SYNC_STATUS_LOAD_STATES);

    let mut states_hashes = vec![];
    let mut handles = vec![];
    let mut downloads = vec![];

    // Download master block to obtain shards list

    let (mc_block, _proof) = engine.download_block(mc_handle.id(), None).await?;
    mc_block.verify_expected_id(mc_handle.id())?;
    engine.store_block(&mc_block).await?.to_any();
    let top_blocks = mc_block.top_blocks_all()?;
    let pss_split_depth =
        mc_block.read_config_params()?.base_workchain()?.persistent_state_split_depth;

    let mc_state_hash = mc_block.block()?.read_state_update()?.new_hash;
    states_hashes.push(mc_state_hash.clone());
    handles.push(mc_handle.clone());
    downloads.push((
        PersistentStatePartId::WholeState(mc_handle.id().clone()),
        None,
        retained_state(mc_handle),
    ));

    // Downloading start blocks of all shardchains

    for block_id in &top_blocks {
        if block_id.seq_no() == 0 {
            download_zerostate(engine, block_id).await?;
        } else {
            log::info!(target: "boot", "downloading block {}", block_id);

            // If block is already exists in db, it will be just loaded
            let (block, proof) = engine.download_block(block_id, None).await?;
            // The identity comes from the authenticated masterchain block; the
            // peer's body and proof link must both be for exactly that block.
            crate::block_proof::check_block_proof_pair(engine, block_id, &block, &proof).await?;
            let handle = engine.store_block(&block).await?.to_any();
            engine.store_block_proof(block_id, Some(handle.clone()), &proof).await?;

            log::info!(target: "boot", "start downloading shardchain state {}", block_id);

            let pss_split_depth = if block_id.shard().is_base_workchain() {
                pss_split_depth
            } else {
                mc_block
                    .read_config_params()?
                    .workchains()?
                    .get(&block_id.shard().workchain_id())?
                    .map_or(0, |wc| wc.persistent_state_split_depth)
            };

            let state_hash = block.block()?.read_state_update()?.new_hash;
            states_hashes.push(state_hash.clone());

            if let Some(retained) = retained_state(&handle) {
                // As the native downloader does for a state already stored,
                // fetch nothing: a new file would replace the authenticated
                // one under the same key before it is checked.
                let id = PersistentStatePartId::WholeState(handle.id().clone());
                downloads.push((id, None, Some(retained)));
            } else if block_id.shard().prefix_len() >= pss_split_depth {
                let id = PersistentStatePartId::WholeState(handle.id().clone());
                downloads.push((id, None, None));
            } else {
                let head = PersistentStatePartId::Head(block_id.clone());
                let downloaded = engine
                    .download_persistent_state(
                        head.clone(),
                        mc_handle.id(),
                        Some(RETRY_SHARD_STATE_DOWNLOAD),
                    )
                    .await?;
                let bytes = load_split_state_header(engine, &head).await?;
                let parts =
                    plan_split_pss_parts(block_id, &state_hash, pss_split_depth, &bytes, &|| {
                        engine.check_stop()
                    })?;
                for (prefix, expected_root) in parts {
                    let id = PersistentStatePartId::Part(block_id.clone(), prefix);
                    downloads.push((id, Some(expected_root), None));
                }
                // The apply phase merges the parts when it reaches the authenticated header.
                downloads.push((head, None, Some(downloaded)));
            }
            // one handle for all parts of single state
            handles.push(handle);
        }
    }

    let tasks: Vec<_> = downloads
        .iter()
        .map(|(id, _, downloaded)| async move {
            if let Some(result) = downloaded {
                return Ok(*result);
            }
            let attempts = if id.block_id().shard().is_masterchain() {
                RETRY_MASTER_STATE_DOWNLOAD
            } else {
                RETRY_SHARD_STATE_DOWNLOAD
            };
            engine.download_persistent_state(id.clone(), mc_handle.id(), Some(attempts)).await
        })
        .collect();

    // Download states
    if pss_downloading_threads > 0 && tasks.len() > pss_downloading_threads {
        log::info!(
            target: "boot",
            "downloading shardchain states with {} parallel threads (limited by node's config)",
            pss_downloading_threads
        );
        let mut limited_tasks = Vec::with_capacity(tasks.len());
        let semaphore = Arc::new(tokio::sync::Semaphore::new(pss_downloading_threads));
        for task in tasks {
            let s = semaphore.clone();
            limited_tasks.push(async move {
                let _permit = s.acquire().await?;
                task.await
            });
        }
        futures::future::try_join_all(limited_tasks)
            .await
            .map_err(|err| error!("Error while downloading shard state: {}", err))?
    } else {
        // All states in parallel
        futures::future::try_join_all(tasks)
            .await
            .map_err(|err| error!("Error while downloading shard state: {}", err))?
    };
    log::info!(target: "boot", "all shardchain states were succesfully downloaded");

    // Whole states and split parts can stay on disk during import. Only the
    // split header needs a contiguous buffer for Merkle proof reconstruction.
    let mut cells_index = Vec::new();
    let mut parts = Vec::new();
    let mut handle_index = 0;
    for (id, part_hash, _) in &downloads {
        log::info!(target: "boot", "applying state {}", id);

        if matches!(id, PersistentStatePartId::Part(_, _)) {
            let expected_root = part_hash
                .as_ref()
                .ok_or_else(|| error!("No authenticated part root for {}", id))?;
            parts.push((id.clone(), expected_root.clone()));
        } else {
            if handles.is_empty() {
                fail!("INTERNAL ERROR: no handle for persistent state {}", id);
            }
            let handle = handles.get(handle_index).ok_or_else(|| {
                error!(
                    "INTERNAL ERROR: no handle at index {} for persistent state {}",
                    handle_index, id
                )
            })?;
            handle_index += 1;
            if handle.id() != id.block_id() {
                fail!(
                    "INTERNAL ERROR: persistent state id {} does not match handle id {}",
                    id,
                    handle.id()
                );
            }
            if states_hashes.is_empty() {
                fail!("INTERNAL ERROR: no hash for persistent state {}", id);
            }
            let state_hash = states_hashes.remove(0);

            if matches!(id, PersistentStatePartId::WholeState(_)) && !parts.is_empty() {
                fail!("Persistent state parts are missing their split header before {}", id);
            }
            if retained_state(handle).is_some() {
                // The stored state and its file were authenticated by the
                // import that set both flags; only its root is checked again.
                engine
                    .load_state(handle.id())
                    .await?
                    .verify_state_root(handle.id(), &state_hash)?;
            } else if matches!(id, PersistentStatePartId::WholeState(_)) {
                cells_index = engine
                    .apply_downloaded_persistent_state(handle, &state_hash, cells_index)
                    .await?;
            } else {
                let header_boc = load_split_state_header(engine, id).await?;
                cells_index = engine
                    .apply_downloaded_split_persistent_state(
                        handle,
                        &state_hash,
                        &parts,
                        Arc::new(header_boc),
                        cells_index,
                    )
                    .await?;
                parts.clear();
            }
        };
    }
    if !parts.is_empty() {
        fail!("Persistent state parts are missing their split header");
    }

    // The downloaded masterchain state is admitted before anything is marked
    // applied; a refusal is not a download failure and is never retried.
    admit_initial_state(engine.load_state(mc_handle.id()).await?.as_ref())?;

    // Mark all states as applied
    for handle in handles {
        engine.persist_downloaded_state(&handle).await?;
        engine.set_applied(&handle, mc_handle.id().seq_no()).await?;
    }

    log::info!(target: "boot", "all shardchain states were succesfully applied");

    engine.cleanup_persistent_states().await?;

    Ok(())
}

/// A state that an earlier cold bootstrap imported and flagged persistent
/// after authenticating its downloaded file. Its download is skipped.
fn retained_state(handle: &BlockHandle) -> Option<(usize, usize)> {
    (handle.has_state() && handle.has_persistent_state()).then_some((0, 0))
}

/// The native in-memory persistent-state parse ceiling. A split-state header
/// holds only the state above the split depth, far below this bound.
pub(crate) const MAX_SPLIT_STATE_HEADER_BYTES: u64 = 512 << 20;

/// Reads a downloaded split-state header into memory. The transport admits
/// files of up to 16 GiB, so the size is checked before any allocation.
pub(crate) async fn load_split_state_header(
    engine: &dyn EngineOperations,
    id: &PersistentStatePartId,
) -> Result<Vec<u8>> {
    let size = engine.load_persistent_state_size(id).await?;
    if size > MAX_SPLIT_STATE_HEADER_BYTES {
        fail!(
            "Split state header {id} of {size} bytes exceeds {MAX_SPLIT_STATE_HEADER_BYTES} bytes"
        );
    }
    let mut header = Vec::new();
    header.try_reserve_exact(usize::try_from(size)?)?;
    engine.load_persistent_state_to(id, &mut header).await?;
    if header.len() as u64 != size {
        fail!("Split state header {id} changed size while it was read");
    }
    Ok(header)
}

/// download zero state and store it
pub(crate) async fn download_zerostate(
    engine: &dyn EngineOperations,
    block_id: &BlockIdExt,
) -> Result<Arc<BlockHandle>> {
    if let Some(handle) = engine.load_block_handle(block_id)? {
        if handle.has_state() {
            CHECK!(handle.id() == block_id);
            let state = engine.load_state(block_id).await?;
            state.verify_zerostate(block_id)?;
            if !handle.is_applied() {
                engine.set_applied(&handle, 0).await?;
            }
            return Ok(handle);
        }
    }
    log::info!(target: "boot", "download zero state {}", block_id);
    loop {
        if engine.check_stop() {
            fail!("Boot was stopped");
        }
        match engine.download_zerostate(block_id).await {
            Ok((state, state_bytes)) => {
                state.verify_zerostate(block_id)?;
                if UInt256::calc_file_hash(&state_bytes) != block_id.file_hash {
                    fail!("Downloaded zerostate file differs from the pinned file hash");
                }
                log::info!(target: "boot", "zero state {} received", block_id);
                let (_, handle) = engine.store_zerostate(state, &state_bytes).await?;
                CHECK!(handle.id() == block_id);
                engine.set_applied(&handle, 0).await?;
                return Ok(handle);
            }
            Err(err) => log::warn!(target: "boot", "download_zerostate error: {}", err),
        }
        futures_timer::Delay::new(Duration::from_secs(1)).await;
    }
}

/// One audit line per adopted governing key block, so an operator can compare
/// every validator-set transition the walk authenticated with another reader.
fn log_key_block_transition(governing: &BootstrapAuthority, next: &BootstrapAuthority) {
    match next.transition_record(governing) {
        Ok(record) => log::info!(target: "boot", "key block authority transition: {record}"),
        Err(error) => {
            log::warn!(target: "boot", "key block authority transition {}: {error}", next.id())
        }
    }
}

/// download key block proof, check it and store
pub(crate) async fn download_and_check_key_block_proof(
    engine: &dyn EngineOperations,
    block_id: &BlockIdExt,
    history: &BootstrapAuthority,
) -> Result<(Arc<BlockHandle>, BootstrapAuthority)> {
    if let Some(handle) = engine.load_block_handle(block_id)? {
        if let Ok(proof) = engine.load_block_proof(&handle, false).await {
            match history.advance_key_block(block_id, proof) {
                Ok(next) => {
                    if handle.id() != block_id {
                        fail!("Cached key-block handle identity mismatch");
                    }
                    log_key_block_transition(history, &next);
                    return Ok((handle, next));
                }
                Err(err) => log::warn!(target: "boot", "cached proof failed verification: {}", err),
            }
        }
    }
    loop {
        if engine.check_stop() {
            fail!("Boot was stopped");
        }
        let proof = engine.download_block_proof(block_id, false, true).await?;
        let result = history.advance_key_block(block_id, proof);
        match result {
            Ok(next) => {
                let proof = next
                    .key_block_proof()
                    .ok_or_else(|| error!("Verified key block is missing"))?;
                let handle = engine
                    .store_block_proof(block_id, None, proof)
                    .await?
                    .to_non_created()
                    .ok_or_else(|| {
                        error!("INTERNAL ERROR: Bad result in store block {} proof", block_id)
                    })?;
                if handle.id() != block_id {
                    fail!("Stored key-block handle identity mismatch");
                }
                log_key_block_transition(history, &next);
                return Ok((handle, next));
            }
            Err(err) => {
                log::warn!(target: "boot", "check_proof error: {}", err);
                futures_timer::Delay::new(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Cold load best key block and its state
/// Must be used only zero_state or key_block id
pub async fn cold_boot(
    engine: Arc<dyn EngineOperations>,
    pss_downloading_threads: usize,
) -> Result<Arc<BlockHandle>> {
    const MAX_RETRIES: usize = 5;

    let (handle, zero_state, init_block_proof_link) = run_cold(engine.deref()).await?;
    let mut key_blocks = if !engine.flags().initial_sync_disabled {
        get_key_blocks(engine.deref(), handle, zero_state.as_ref(), init_block_proof_link).await?
    } else {
        vec![handle]
    };

    let mut i = 0;
    loop {
        let handle =
            choose_masterchain_state(engine.deref(), &mut key_blocks, PSS_PERIOD_BITS).await?;
        if handle.id().seq_no() == 0 {
            let Some(zero_state) = zero_state.as_ref() else { fail!("Zero state is not set") };
            download_wc_zerostates(engine.deref(), zero_state).await?;
            break Ok(handle);
        } else {
            if let Err(err) =
                download_start_blocks_and_states(engine.deref(), &handle, pss_downloading_threads)
                    .await
            {
                i += 1;
                if i >= MAX_RETRIES || crate::error::AuthPolicyRefused::is(&err) {
                    break Err(err);
                }
                log::warn!(target: "boot", "{}", err)
            } else {
                break Ok(handle);
            }
        }
    }
}

/// Rebuild authority from the explicit local pin. The recovered state's history
/// dictionary is only a lookup hint until its own root is authenticated below.
/// Keep one key proof at a time; no unbounded vector of historical proofs.
pub(crate) async fn authenticate_recovered_state<E: EngineOperations + ?Sized>(
    engine: &E,
    block_id: &BlockIdExt,
) -> Result<VerifiedMasterchainState> {
    if !block_id.shard().is_masterchain_ext() || block_id.seq_no < engine.init_mc_block_id().seq_no
    {
        fail!("Recovery position is outside the pinned masterchain history");
    }
    let state = engine.load_state(block_id).await?;
    authenticate_recovered_state_evidence(engine, block_id, state, None, None).await
}

/// The same pinned proof verification for either live or independently retained
/// state. Supplied evidence is untrusted; it never bypasses proof verification.
pub(crate) async fn authenticate_recovered_state_evidence<E: EngineOperations + ?Sized>(
    engine: &E,
    block_id: &BlockIdExt,
    state: Arc<crate::shard_state::ShardStateStuff>,
    evidence: Option<&[BlockProofStuff]>,
    captured: Option<&mut Vec<BlockProofStuff>>,
) -> Result<VerifiedMasterchainState> {
    authenticate_recovered_state_evidence_with_budget(
        engine, block_id, state, evidence, captured, None,
    )
    .await
}

pub(crate) async fn authenticate_recovered_state_evidence_with_budget<
    E: EngineOperations + ?Sized,
>(
    engine: &E,
    block_id: &BlockIdExt,
    state: Arc<crate::shard_state::ShardStateStuff>,
    evidence: Option<&[BlockProofStuff]>,
    captured: Option<&mut Vec<BlockProofStuff>>,
    budget: Option<&Arc<crate::history_read_budget::HistoryReadBudget>>,
) -> Result<VerifiedMasterchainState> {
    authenticate_recovered_state_inner(engine, block_id, state, evidence, captured, budget, true)
        .await
}

/// Detached history candidates have no ordinary state DB custody. Authentication
/// is identical; callers may record capsule provenance only after durable commit.
pub(crate) async fn authenticate_detached_history_state<E: EngineOperations + ?Sized>(
    engine: &E,
    block_id: &BlockIdExt,
    state: Arc<crate::shard_state::ShardStateStuff>,
    captured: &mut Vec<BlockProofStuff>,
    budget: &Arc<crate::history_read_budget::HistoryReadBudget>,
) -> Result<VerifiedMasterchainState> {
    authenticate_recovered_state_inner(
        engine,
        block_id,
        state,
        None,
        Some(captured),
        Some(budget),
        false,
    )
    .await
}

async fn authenticate_recovered_state_inner<E: EngineOperations + ?Sized>(
    engine: &E,
    block_id: &BlockIdExt,
    state: Arc<crate::shard_state::ShardStateStuff>,
    evidence: Option<&[BlockProofStuff]>,
    mut captured: Option<&mut Vec<BlockProofStuff>>,
    budget: Option<&Arc<crate::history_read_budget::HistoryReadBudget>>,
    ordinary_state: bool,
) -> Result<VerifiedMasterchainState> {
    if let Some(budget) = budget {
        budget.step()?;
        budget.graph(state.root_cell())?;
    }
    let pin = engine.init_mc_block_id();
    if !block_id.shard().is_masterchain_ext() || block_id.seq_no < pin.seq_no {
        fail!("Recovery position is outside the pinned masterchain history");
    }
    if state.block_id() != block_id {
        fail!("Recovery state identity mismatch");
    }
    let mut history = if pin.seq_no == 0 {
        if pin != engine.zerostate_id()? {
            fail!("Recovery pin differs from network zerostate");
        }
        let zero = match budget {
            Some(budget) => engine.load_mc_zero_state_bounded(budget.clone()).await?,
            None => engine.load_mc_zero_state().await?,
        };
        if let Some(budget) = budget {
            budget.graph(zero.root_cell())?;
            budget.record_state(pin, zero.root_cell())?;
        }
        BootstrapAuthority::from_zerostate_with_budget(pin, zero, budget.map(Arc::as_ref))?
    } else {
        let proof =
            recovery_evidence_proof(engine, pin, true, true, evidence, &mut captured, budget)
                .await?;
        BootstrapAuthority::from_checkpoint_with_budget(pin, proof, budget.map(Arc::as_ref))?
    };
    if block_id == pin {
        let verified = history.authenticate_current_state(state)?;
        if ordinary_state && evidence.is_none() {
            if let Some(budget) = budget {
                budget.record_state(block_id, verified.state().root_cell())?;
            }
        }
        return Ok(verified);
    }
    // Untrusted augmented dictionaries may omit or substitute keys. Every
    // returned proof must still name the preceding authenticated governing epoch.
    let index = &state.shard_state_extra()?.prev_blocks;
    loop {
        if engine.check_stop() {
            fail!("Recovery authentication stopped");
        }
        let seq = history
            .id()
            .seq_no
            .checked_add(1)
            .ok_or_else(|| error!("Recovery key sequence overflow"))?;
        let next = match budget {
            Some(budget) => index.get_next_key_block_bounded(
                seq,
                &crate::bounded_session_derivation::ConfigBudget(budget),
            )?,
            None => index.get_next_key_block(seq)?,
        };
        let Some(next) = next else {
            break;
        };
        let next = next.master_block_id().1;
        if next.seq_no < seq || next.seq_no >= block_id.seq_no {
            fail!("Recovery history index has an invalid key-block position");
        }
        let proof =
            recovery_evidence_proof(engine, &next, false, true, evidence, &mut captured, budget)
                .await?;
        history = history.advance_key_block_with_budget(&next, proof, budget.map(Arc::as_ref))?;
    }
    let proof =
        recovery_evidence_proof(engine, block_id, false, false, evidence, &mut captured, budget)
            .await?;
    let verified = history
        .authenticate_block_with_budget(block_id, proof, budget.map(Arc::as_ref))?
        .authenticate_state(state)?;
    if let Some(budget) = budget {
        rtos_block::config_read_budget::lookup(
            &crate::bounded_session_derivation::ConfigBudget(budget),
            32,
        )?;
    }
    if !verified.state().has_prev_block(pin)? {
        fail!("Authenticated recovered state does not contain the local pin");
    }
    if ordinary_state && evidence.is_none() {
        if let Some(budget) = budget {
            budget.record_state(block_id, verified.state().root_cell())?;
        }
    }
    Ok(verified)
}

async fn recovery_evidence_proof<E: EngineOperations + ?Sized>(
    engine: &E,
    id: &BlockIdExt,
    checkpoint: bool,
    key_block: bool,
    evidence: Option<&[BlockProofStuff]>,
    captured: &mut Option<&mut Vec<BlockProofStuff>>,
    budget: Option<&Arc<crate::history_read_budget::HistoryReadBudget>>,
) -> Result<BlockProofStuff> {
    if let Some(budget) = budget {
        budget.step()?;
    }
    // Bound chain traversal before downloads or untrusted proof accumulation.
    if captured.as_ref().is_some_and(|proofs| proofs.len() >= 4096) {
        fail!("Recovery history proof chain exceeds bound");
    }
    if let Some(budget) = budget {
        let visits = evidence
            .map_or(0, |proofs| proofs.len())
            .checked_add(captured.as_ref().map_or(0, |proofs| proofs.len()))
            .ok_or_else(|| error!("History evidence traversal overflow"))?;
        rtos_block::config_read_budget::steps(
            &crate::bounded_session_derivation::ConfigBudget(budget),
            visits,
        )?;
    }
    let proof = match evidence {
        Some(proofs) => proofs
            .iter()
            .find(|p| p.id() == id)
            .ok_or_else(|| error!("Retained history proof missing for {id}"))?
            .clone_with_budget(budget.map(Arc::as_ref))?,
        None => load_history_proof_with_budget(engine, id, checkpoint, key_block, budget).await?,
    };
    if let Some(budget) = budget {
        budget.proof(&proof)?;
        budget.record_history_proof(&proof)?;
    }
    if let Some(captured) = captured.as_mut() {
        if proof.data().len() > 8 << 20 {
            fail!("Recovery history proof exceeds bound");
        }
        if captured.iter().map(|p| p.data().len()).sum::<usize>().saturating_add(proof.data().len())
            > 128 << 20
        {
            fail!("Recovery history proof bytes exceed bound");
        }
        if let Some(budget) = budget {
            use storage::bounded_cell::CellReadBudget;
            budget.metadata(std::mem::size_of::<BlockProofStuff>())?;
            captured.try_reserve_exact(1)?;
        }
        captured.push(proof.clone_with_budget(budget.map(Arc::as_ref))?);
    }
    Ok(proof)
}

pub(crate) async fn load_history_proof<E: EngineOperations + ?Sized>(
    engine: &E,
    id: &BlockIdExt,
    checkpoint: bool,
    key_block: bool,
) -> Result<BlockProofStuff> {
    load_history_proof_with_budget(engine, id, checkpoint, key_block, None).await
}

pub(crate) async fn load_history_proof_with_budget<E: EngineOperations + ?Sized>(
    engine: &E,
    id: &BlockIdExt,
    checkpoint: bool,
    key_block: bool,
    budget: Option<&Arc<crate::history_read_budget::HistoryReadBudget>>,
) -> Result<BlockProofStuff> {
    let proof = load_history_proof_impl(engine, id, checkpoint, key_block, budget).await?;
    if let Some(budget) = budget {
        budget.record_history_proof(&proof)?;
    }
    Ok(proof)
}

async fn load_history_proof_impl<E: EngineOperations + ?Sized>(
    engine: &E,
    id: &BlockIdExt,
    checkpoint: bool,
    key_block: bool,
    budget: Option<&Arc<crate::history_read_budget::HistoryReadBudget>>,
) -> Result<BlockProofStuff> {
    if let Some(budget) = budget {
        budget.step()?;
        if let Some(handle) = engine.load_block_handle(id)? {
            if handle.id() != id {
                fail!("Bounded history handle identity mismatch");
            }
            for link in [false, true] {
                if link && !checkpoint {
                    break;
                }
                match engine.load_block_proof_bounded(&handle, link, budget.clone()).await {
                    Ok(proof) => return Ok(proof),
                    Err(error) if crate::history_read_budget::stops_fallback(&error) => {
                        return Err(error)
                    }
                    Err(_) => {}
                }
            }
        }
        #[cfg(test)]
        budget.note_local_proof_fallback();
        if let Some(proof) =
            crate::retired_history::load_proof_with_budget(engine, id, checkpoint, Some(budget))
                .await?
        {
            return Ok(proof);
        }
        return engine
            .download_block_proof_bounded(id, checkpoint, key_block, budget.clone())
            .await;
    }

    if let Some(handle) = engine.load_block_handle(id)? {
        if handle.id() != id {
            fail!("Recovery proof handle identity mismatch");
        }
        if let Ok(proof) = engine.load_block_proof(&handle, false).await {
            return Ok(proof);
        }
        if checkpoint {
            if let Ok(proof) = engine.load_block_proof(&handle, true).await {
                return Ok(proof);
            }
        }
    }
    if let Some(proof) = crate::retired_history::load_proof(engine, id, checkpoint).await? {
        return Ok(proof);
    }
    // A checkpoint may use a proof link because its complete ID is pinned.
    // Every unpinned successor requires a finality proof.
    engine.download_block_proof(id, checkpoint, key_block).await
}

pub async fn warm_boot(
    engine: Arc<Engine>,
    block_id: Arc<BlockIdExt>,
    hardfork_path: impl AsRef<Path>,
) -> Result<BlockIdExt> {
    Ok(warm_boot_with_startup_entry(engine, block_id, hardfork_path, false).await?.0)
}

pub(crate) async fn warm_boot_with_startup_entry(
    engine: Arc<Engine>,
    block_id: Arc<BlockIdExt>,
    hardfork_path: impl AsRef<Path>,
    catchup_enabled: bool,
) -> Result<(BlockIdExt, Option<crate::startup_sync::catchup::Admission>)> {
    log::info!(target: "boot", "Warm boot");
    ensure_block_chain_for_state(&engine, &block_id).await?;
    if let Some(hardfork_id) = engine.hardforks().last() {
        authenticate_recovered_state(engine.as_ref(), &block_id).await?;
        // A refused restored state must stop startup here; it must not be
        // truncated and repaired past by applying a crafted successor.
        admit_restored_state(engine.as_ref(), &block_id).await?;
        if let Some(block_id) =
            check_hardfork(&engine, hardfork_id, &block_id, hardfork_path).await?
        {
            authenticate_recovered_state(engine.as_ref(), &block_id).await?;
            let entry = catchup_enabled
                .then_some(Err(crate::startup_sync::catchup_policy::EntryRefusal::HardforkNext));
            return Ok((block_id, entry));
        }
    }
    let replay_base = find_warm_boot_replay_base(engine.as_ref(), &block_id)?;
    let entry = if catchup_enabled {
        let admission = crate::startup_sync::catchup::assess_entry(&engine, &replay_base)?;
        if admission.is_ok() {
            authenticate_recovered_state(engine.as_ref(), &replay_base).await?;
            admit_restored_state(engine.as_ref(), &replay_base).await?;
        }
        Some(admission)
    } else {
        None
    };
    let tip = advance_warm_boot_position(engine.as_ref(), replay_base).await?;
    Ok((tip, entry))
}

#[cfg(test)]
pub(crate) async fn recover_warm_boot_position(
    engine: &dyn EngineOperations,
    start: &BlockIdExt,
) -> Result<BlockIdExt> {
    let replay_base = find_warm_boot_replay_base(engine, start)?;
    advance_warm_boot_position(engine, replay_base).await
}

fn find_warm_boot_replay_base(
    engine: &dyn EngineOperations,
    start: &BlockIdExt,
) -> Result<BlockIdExt> {
    if !start.shard().is_masterchain_ext() {
        fail!("Recovery cursor is not a full masterchain block");
    }
    let mut block_id = start.clone();
    loop {
        if engine.check_stop() {
            fail!("Warm boot recovery stopped");
        }
        let handle = engine
            .load_block_handle(&block_id)?
            .ok_or_else(|| error!("Cannot load handle for block {}", block_id))?;
        if handle.id() != &block_id {
            fail!("Recovery handle identity mismatch");
        }
        // go back to find last applied block
        if handle.is_applied() {
            break;
        }
        CHECK!(handle.has_state());
        CHECK!(handle.has_prev1());
        let previous = engine.load_block_prev1(&block_id)?;
        if !previous.shard().is_masterchain_ext()
            || previous.seq_no.checked_add(1) != Some(block_id.seq_no)
        {
            fail!("Recovery previous pointer does not move to the preceding masterchain block");
        }
        block_id = previous;
    }
    Ok(block_id)
}

async fn advance_warm_boot_position(
    engine: &dyn EngineOperations,
    mut block_id: BlockIdExt,
) -> Result<BlockIdExt> {
    // walk forward via next1 to find the most recent applied block
    // (LAST_APPLIED_MC_BLOCK pointer may lag behind actual applied state after crash)
    loop {
        if engine.check_stop() {
            fail!("Warm boot recovery stopped");
        }
        let handle = engine
            .load_block_handle(&block_id)?
            .ok_or_else(|| error!("Cannot load handle for block {}", block_id))?;
        if handle.id() != &block_id {
            fail!("Recovery handle identity mismatch");
        }
        if !handle.has_next1() {
            break;
        }
        let next_id = engine.load_block_next1(&block_id)?;
        if !next_id.shard().is_masterchain_ext()
            || block_id.seq_no.checked_add(1) != Some(next_id.seq_no)
        {
            fail!("Recovery next pointer does not move to the next masterchain block");
        }
        let Some(next_handle) = engine.load_block_handle(&next_id)? else {
            break;
        };
        if next_handle.id() != &next_id {
            fail!("Recovery next handle identity mismatch");
        }
        if !next_handle.is_applied() {
            break;
        }
        block_id = next_id;
    }
    authenticate_recovered_state(engine, &block_id).await?;
    engine.save_last_applied_mc_block_id(&block_id)?;
    log::info!(target: "boot", "last applied block id = {}", block_id);
    Ok(block_id)
}

pub(crate) async fn ensure_block_chain_for_state(
    engine: &Arc<Engine>,
    start: &BlockIdExt,
) -> Result<()> {
    let mut id = start.clone();
    if !id.shard().is_masterchain_ext() {
        fail!("Recovery source is not masterchain");
    }
    loop {
        if engine.check_stop() {
            fail!("Warm boot recovery stopped");
        }
        let handle = engine
            .load_block_handle(&id)?
            .ok_or_else(|| error!("Cannot load handle for block {}", id))?;
        if handle.id() != &id {
            fail!("Recovery source handle identity mismatch");
        }
        if handle.has_saved_state() {
            return Ok(());
        }
        let needs_download = if !handle.has_data() {
            true
        } else {
            match engine.load_block_raw(&handle).await {
                Ok(_) => false,
                Err(e) => {
                    log::warn!(target: "boot", "Block {id} read failed: {e}, will re-download");
                    true
                }
            }
        };
        if needs_download {
            log::warn!(target: "boot", "Block {id} data is missing, downloading");
            let (block, proof) = engine.download_block(&id, None).await?;
            store_recovery_download(engine.as_ref(), &id, &block, &proof).await?;
        }
        if !handle.has_prev1() {
            fail!("ensure_block_chain_for_state: no prev1 for {id}")
        }
        let previous = engine.load_block_prev1(&id)?;
        if !previous.shard().is_masterchain_ext()
            || previous.seq_no.checked_add(1) != Some(id.seq_no)
        {
            fail!("Recovery data chain has an invalid previous pointer");
        }
        id = previous;
    }
}

/// Store a block and proof that warm-boot recovery fetched again. The peer's
/// reply is not authority: the pair must name the requested block and its proof
/// must authenticate from the pinned history before either is written.
pub(crate) async fn store_recovery_download(
    engine: &dyn EngineOperations,
    id: &BlockIdExt,
    block: &BlockStuff,
    proof: &BlockProofStuff,
) -> Result<()> {
    crate::block_proof::check_block_proof_pair(engine, id, block, proof).await?;
    let handle = engine.store_block(block).await?.to_any();
    engine.store_block_proof(id, Some(handle), proof).await?;
    Ok(())
}

/// Admit the restored masterchain state on its own, as the reference does for
/// the state it restarts from. A refusal is fatal to startup.
pub(crate) async fn admit_restored_state(
    engine: &dyn EngineOperations,
    block_id: &BlockIdExt,
) -> Result<()> {
    let state = engine.load_state(block_id).await?;
    crate::auth_admission::admit_auth_policy_state(
        "refusing restored masterchain AUTH policy of",
        &state,
        None,
    )
}

/// Admit an initial masterchain state (zero state or downloaded persistent
/// state) before it is used as trusted state. A refusal is fatal to startup.
pub(crate) fn admit_initial_state(state: &ShardStateStuff) -> Result<()> {
    crate::auth_admission::admit_auth_policy_state(
        "refusing initial masterchain AUTH policy of",
        state,
        None,
    )
}

fn admit_initial_config(id: &BlockIdExt, config: &rtos_block::ConfigParams) -> Result<()> {
    crate::auth_admission::admit_auth_policy_config(
        "refusing initial masterchain AUTH policy of",
        id,
        config,
    )
}

pub(crate) async fn check_hardfork(
    engine: &Arc<Engine>,
    hardfork_id: &BlockIdExt,
    last_applied_mc_block: &Arc<BlockIdExt>,
    hardfork_path: impl AsRef<Path>,
) -> Result<Option<BlockIdExt>> {
    log::info!(
        target: "boot",
        "last hardfork block id = {} last applied block id = {}",
        hardfork_id, last_applied_mc_block);
    if hardfork_id.seq_no == 0 {
        fail!("hardfork block id wrong seq_no 0")
    }
    let mc_state = engine.load_state(last_applied_mc_block).await?;
    if mc_state.seq_no() + 1 == hardfork_id.seq_no {
        log::info!(target: "boot", "previous block of hardfork is the last, just apply hardfork");
    } else if mc_state.seq_no() < hardfork_id.seq_no {
        fail!(
            "we cannot continue, because database does not have enough blocks to make hardfork by {}",
            hardfork_id
        )
    } else if &mc_state.find_block_id(hardfork_id.seq_no)? != hardfork_id {
        log::info!(
            target: "boot",
            "last hardfork block id = {} is not yet applied, truncating database",
            hardfork_id
        );
        engine.truncate_database(hardfork_id.seq_no).await?;
    } else {
        log::info!(target: "boot", "last hardfork block id = {} already applied", hardfork_id);
        return Ok(None);
        // hardfork already applied
    }
    let (block, proof);
    let handle = if let Some(handle) = engine.load_block_handle(hardfork_id)? {
        log::info!(target: "boot", "crafted block is already in the database");
        block = engine.load_block(&handle).await?;
        // we don't check error loading proof, if so - create new proof
        proof = match engine.load_block_proof(&handle, true).await {
            Ok(proof) => {
                log::info!(
                    target: "boot",
                    "the proof for crafted block is already in the database"
                );
                Some(proof)
            }
            Err(err) => {
                log::info!(
                    target: "boot",
                    "the proof for crafted block is not in the database: {}",
                    err
                );
                None
            }
        };
        handle
    } else {
        // then find new master block file in folders by root hash
        let file_name = hardfork_path.as_ref().join(hardfork_id.root_hash().as_hex_string());
        // if we have such block in folder - apply it
        match std::fs::read(&file_name) {
            Ok(data) => {
                block = BlockStuff::deserialize_block(hardfork_id.clone(), Arc::new(data))?;
                // we don't want to check presence of this block
                let handle = engine
                    .store_block(&block)
                    .await?
                    .to_non_created()
                    .ok_or_else(|| error!("crafted block is already in the database"))?;
                log::info!(
                    target: "boot",
                    "crafted block was loaded from the file and stored to the database"
                );
                proof = None;
                handle
            }
            // if we don't have crafted block
            Err(err) => {
                log::warn!(
                    target: "boot",
                    "cannot read crafted block {:?} : {}",
                    file_name, err
                );
                return Ok(Some(mc_state.find_block_id(hardfork_id.seq_no - 1)?));
            }
        }
    };
    if proof.is_none() {
        let proof = create_new_proof_link(&block)
            .map_err(|err| error!("cannot create proof link for crafted block : {}", err))?;
        engine.store_block_proof(hardfork_id, Some(handle.clone()), &proof).await?;
        log::info!(
            target: "boot",
            "the proof for crafted block is created and stored to the database"
        );
    }
    if !handle.is_applied() {
        let prev_id = mc_state.find_block_id(hardfork_id.seq_no - 1)?;
        let hardfork_prev_id = block.construct_prev_id()?.0;
        if prev_id != hardfork_prev_id {
            fail!(
                "prev block id of crafted block doesn't equal to previous block in the database {} != {}",
                prev_id, hardfork_prev_id
            )
        }
        // The (truncated) base is what the crafted block is admitted against.
        admit_restored_state(engine.as_ref(), &prev_id).await?;
        match engine.clone().apply_hardfork_block(&handle, &block).await {
            Ok(()) => {}
            // As in the reference, a refused crafted block stays unapplied and
            // the node continues from its predecessor; later attempts to adopt
            // the block are refused again. Every other failure keeps failing boot.
            Err(error) if crate::error::AuthPolicyRefused::is(&error) => {
                log::error!(
                    target: "boot",
                    "crafted block {} is not adopted, continuing from {}: {}",
                    hardfork_id, prev_id, error
                );
                engine.save_last_applied_mc_block_id(&prev_id)?;
                return Ok(Some(prev_id));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Some(hardfork_id.clone()))
}
