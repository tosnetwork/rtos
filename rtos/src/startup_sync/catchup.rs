// Copyright (C) 2026 TOS Blockchain Teams
// SPDX-License-Identifier: GPL-3.0-only

use super::{
    catchup_policy::{
        active_is_synced, AfterRediscovery, EntryInputs, EntryRefusal, ImportAccounting,
        ENTRY_AGE_SECONDS,
    },
    discovery::{discover_verified_successor, DiscoveryDecision},
    SyncReason,
};
use crate::{
    engine::Engine,
    engine_traits::EngineOperations,
    sync::import_startup_archive_attempt,
    validator::validator_utils::{calc_subset_for_masterchain, get_masterchain_seqno},
};
use rtos_block::{error, fail, BlockIdExt, Result, UInt256};
use rtos_pq_consensus::{local_consensus_member, PqConsensusCustody};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::time::{sleep, Instant};

const ATTEMPT_WINDOW: Duration = Duration::from_secs(300);
const RETRY_DELAY: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug)]
pub(crate) enum Exit {
    NotStale,
    Fresh,
    NoVerifiedSuccessor,
    Abandoned,
}

pub(crate) type Admission = std::result::Result<(), EntryRefusal>;

pub(crate) fn assess_entry(engine: &Engine, masterchain: &BlockIdExt) -> Result<Admission> {
    let shard_client = engine
        .load_shard_client_mc_block_id()?
        .ok_or_else(|| error!("Missing shard-client cursor during startup catch-up"))?;
    let handle = engine
        .load_block_handle(masterchain)?
        .ok_or_else(|| error!("Missing applied masterchain handle at startup"))?;
    let next_is_hardfork =
        handle.has_next1() && engine.hardforks().contains(&engine.load_block_next1(masterchain)?);
    let reason = engine.classify_sync_at(masterchain, &shard_client, false)?;
    let age_seconds = i64::from(engine.now()) - i64::from(handle.gen_utime());
    let admission = EntryInputs {
        reason,
        age_seconds,
        holds_validator_keys: engine.has_local_validator_keys(),
        groups_empty: true,
        imports_empty: true, // The Engine has no pending operator import queue.
        next_is_hardfork,
    }
    .evaluate();
    log::info!(
        "startup catch-up decision at {masterchain}, age {age_seconds}s, sync reason: {reason:?}, decision {admission:?}"
    );
    Ok(admission)
}

/// Runs once after authenticated local boot, before the validator manager can
/// open a validator or observer session database.
pub(crate) async fn run(
    engine: &Arc<Engine>,
    archive_prefetch: usize,
    warm_boot_admission: Option<Admission>,
) -> Result<Option<Exit>> {
    let (tip, _) = cursors(engine)?;
    let admission = match warm_boot_admission {
        Some(admission) => admission,
        None => assess_entry(engine, &tip)?,
    };
    if let Err(reason) = admission {
        log::info!("startup catch-up not entered: {reason:?}");
        return Ok(None);
    }
    let handle = engine
        .load_block_handle(&tip)?
        .ok_or_else(|| error!("Missing applied masterchain handle after startup replay"))?;
    let age = i64::from(engine.now()) - i64::from(handle.gen_utime());
    log::warn!("startup catch-up entered at {tip}, replayed tip age {age}s");
    if age < ENTRY_AGE_SECONDS {
        return Ok(Some(Exit::NotStale));
    }
    drive(engine, archive_prefetch).await.map(Some)
}

async fn drive(engine: &Arc<Engine>, archive_prefetch: usize) -> Result<Exit> {
    if !verify_frontier(engine).await? {
        return Ok(Exit::NoVerifiedSuccessor);
    }
    let mut accounting = ImportAccounting::default();
    let mut last_error = None;
    loop {
        if engine.check_stop() {
            fail!("Engine stopped during startup archive catch-up");
        }
        if active_is_synced(engine.startup_sync_reason()?) {
            return Ok(Exit::Fresh);
        }
        let (master_before, shard_before) = cursors(engine)?;
        engine.set_sync_status(Engine::SYNC_STATUS_SYNC_ARCHIVES);
        let result = import_startup_archive_attempt(
            engine.clone(),
            archive_prefetch,
            Instant::now() + ATTEMPT_WINDOW,
        )
        .await;
        let (master_after, shard_after) = cursors(engine)?;
        let needs_rediscovery =
            accounting.needs_rediscovery(shard_before.seq_no(), shard_after.seq_no());
        if let Err(error) = &result {
            last_error = Some(format!("{error:#}"));
        }
        log::info!(
            "startup catch-up attempt {}: masterchain {} -> {}, shard client {} -> {}, outcome: {:?}",
            accounting.attempts, master_before.seq_no(), master_after.seq_no(),
            shard_before.seq_no(), shard_after.seq_no(), result,
        );
        if !needs_rediscovery {
            continue;
        }
        match accounting.after_rediscovery(verify_frontier(engine).await?) {
            AfterRediscovery::NoVerifiedSuccessor => return Ok(Exit::NoVerifiedSuccessor),
            AfterRediscovery::Abandoned => {
                log::warn!(
                    "startup catch-up abandoned after {} attempts ({} consecutive without progress); last error: {}; masterchain {master_after}, shard client {}",
                    accounting.attempts, accounting.consecutive_failures,
                    last_error.as_deref().unwrap_or("none"), shard_after.seq_no(),
                );
                return Ok(Exit::Abandoned);
            }
            AfterRediscovery::Retry => {
                let stop = engine.stopper()._token();
                tokio::select! {
                    _ = stop.cancelled() => fail!("Engine stopped during startup archive catch-up"),
                    _ = sleep(RETRY_DELAY) => {}
                }
            }
        }
    }
}

async fn verify_frontier(engine: &Arc<Engine>) -> Result<bool> {
    match discover_verified_successor(engine).await? {
        DiscoveryDecision::Verified { predecessor, successor } => {
            let matches_tip = *cursors(engine)?.0 == predecessor;
            if matches_tip {
                log::info!("startup catch-up verified successor {successor} of {predecessor}");
            }
            Ok(matches_tip)
        }
        DiscoveryDecision::NoVerifiedSuccessor => Ok(false),
    }
}

fn cursors(engine: &Engine) -> Result<(Arc<BlockIdExt>, Arc<BlockIdExt>)> {
    let masterchain = engine
        .load_last_applied_mc_block_id()?
        .ok_or_else(|| error!("Missing applied masterchain cursor during startup catch-up"))?;
    let shard_client = engine
        .load_shard_client_mc_block_id()?
        .ok_or_else(|| error!("Missing shard-client cursor during startup catch-up"))?;
    Ok((masterchain, shard_client))
}

/// Before the group manager runs, derive the stale-validator fallback from
/// the authenticated current masterchain subset and held consensus keys.
pub(crate) async fn follows_blocks_after_exit(engine: &Arc<Engine>) -> Result<bool> {
    match engine.startup_sync_reason()? {
        SyncReason::StaleNonValidator | SyncReason::StaleValidator => {}
        reason => return Ok(reason.is_synced()),
    }
    let state = engine.load_last_applied_mc_state().await?;
    let config = state.config_params()?;
    let cc_seqno = get_masterchain_seqno(engine.clone(), &state).await?;
    let subset = calc_subset_for_masterchain(&config.validator_set()?, config, cc_seqno)?;
    let empty = BTreeSet::new();
    let mut classical = BTreeSet::new();
    let handler = engine.network().config_handler();
    for key in handler.get_actual_validator_key_ids()? {
        if handler.get_validator_key(&key).await.is_some() {
            classical.insert(UInt256::from(*key.data()));
        }
    }
    let now = engine.pq_custody_now();
    let member = |custody: &PqConsensusCustody| {
        local_consensus_member(&subset.validators, &classical, &empty, custody, now).is_some()
    };
    Ok(match engine.pq_consensus_custody() {
        Some(custody) => custody.read(member),
        None => member(&PqConsensusCustody::default()),
    })
}
