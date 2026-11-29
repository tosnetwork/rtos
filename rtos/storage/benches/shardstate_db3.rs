/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use rand::SeedableRng;
use rtos_block::{BlockIdExt, BocWriterStack, Result, ShardIdent, MAX_SAFE_DEPTH};
use std::{collections::HashMap, fs::OpenOptions, path::Path, sync::Arc};
#[cfg(feature = "telemetry")]
use storage::StorageTelemetry;
use storage::{
    db::rocksdb::{destroy_rocks_db, AccessType, RocksDb},
    dynamic_boc_rc_db::DynamicBocDb,
    shardstate_db_async::{CellsDbConfig, ShardStateDb, SsNotificationCallback},
    StorageAlloc,
};

#[allow(dead_code)] // the helper's update functions are shardstate_db1's
mod helper;
use helper::*;

// include!("../../../common/src/log.rs");

const DB_PATH: &str = "../target/test";
/// The database shardstate_db1 writes; a real run exports its state.
const DB_NAME: &str = "bench_shardstate_db";
/// The bench smoke's own small database, kept apart so that `--test` never
/// replaces or shadows the database shardstate_db1 leaves behind.
const SMOKE_DB_NAME: &str = "bench_shardstate_db3_smoke";

fn open_db(db_name: &str, access: AccessType) -> Result<(Arc<RocksDb>, Arc<ShardStateDb>)> {
    let mut cfs_opts = HashMap::new();
    cfs_opts.insert(
        "cells".to_string(),
        DynamicBocDb::build_cells_cf_options(&CellsDbConfig::default()).0,
    );
    cfs_opts.insert(
        "counters".to_string(),
        DynamicBocDb::build_counters_cf_options(&CellsDbConfig::default()).0,
    );
    let db = RocksDb::new(DB_PATH, db_name, cfs_opts, access)?;
    let ss_db = ShardStateDb::new(
        db.clone(),
        "shardstate_db",
        "cells",
        "counters",
        CellsDbConfig::default(),
        #[cfg(feature = "telemetry")]
        Arc::new(StorageTelemetry::default()),
        Arc::new(StorageAlloc::default()),
    )?;
    Ok((db, ss_db))
}

/// Writes one small generated masterchain state, for the bench smoke.
async fn populate(db_name: &str) -> Result<()> {
    destroy_rocks_db(DB_PATH, db_name).await?;
    let (db, ss_db) = open_db(db_name, AccessType::ReadWrite)?;
    let mut rng = rand::rngs::SmallRng::from_seed([123; 32]);
    let cell = generate_boc(10_000, &mut rng);
    let block_id = BlockIdExt {
        shard_id: ShardIdent::masterchain(),
        seq_no: 0,
        root_hash: cell.repr_hash().clone(),
        file_hash: Default::default(),
    };
    let cb = SsNotificationCallback::new();
    ss_db.put(&block_id, cell, Some(cb.clone())).await?;
    cb.wait().await;
    ss_db.stop().await?;
    drop(ss_db);
    drop(db);
    Ok(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<()> {
    // init_log("../../common/config/log_cfg_debug.yml");

    // `--test` (the bench smoke) exports a small state it writes itself into its
    // own database; a real run exports the masterchain state shardstate_db1 wrote.
    let db_name = if std::env::args().any(|arg| arg == "--test") {
        populate(SMOKE_DB_NAME).await?;
        SMOKE_DB_NAME
    } else if Path::new(DB_PATH).join(DB_NAME).is_dir() {
        DB_NAME
    } else {
        println!(
            "shardstate_db3 skipped: it exports the masterchain state of the shard-state \
             database shardstate_db1 writes at {DB_PATH}/{DB_NAME}, which does not exist"
        );
        return Ok(());
    };

    let (_db, ss_db) = open_db(db_name, AccessType::ReadOnly)?;

    let mut mc_state_id = BlockIdExt::default();
    ss_db.enumerate_ids(&mut |id| {
        if id.shard().is_masterchain() {
            mc_state_id = id.clone();
            Ok(false)
        } else {
            Ok(true)
        }
    })?;

    if mc_state_id == BlockIdExt::default() {
        println!(
            "shardstate_db3 skipped: the shard-state database at {DB_PATH}/{db_name} holds no \
             masterchain state"
        );
        return Ok(());
    }
    println!("Masterchain state id: {}", mc_state_id);

    let root_cell = ss_db.get(&mc_state_id)?;
    let now = std::time::Instant::now();
    let mut dest = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(format!("{}/pss.boc", DB_PATH))?;
    let temp_dir = Path::new(DB_PATH);
    let cells_storage = ss_db.create_hashed_cell_storage(None, 0)?;

    BocWriterStack::write(&mut dest, &temp_dir, root_cell, MAX_SAFE_DEPTH, cells_storage, &|| {
        false
    })?;

    println!("TIME {:#?}", now.elapsed());
    Ok(())
}
