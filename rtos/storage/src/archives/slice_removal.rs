// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Removal of the files and tables of an archive slice that readers no longer
//! see. Every step can be repeated: the index entry of the slice names the
//! files and stays until all of them and all tables are gone.
use super::{
    archive_slice::tables_hold_data,
    context::ArchiveProvider,
    package::{remove_file_native, sync_directory_native, PKG_HEADER_SIZE},
    package_entry_meta_db::PackageEntryInfo,
    package_id::{PackageId, PackageType},
    ARCHIVE_SLICE_SIZE,
};
use crate::{db::rocksdb::RocksDb, TARGET};
use rtos_block::{error, Result, ShardIdent};
use std::{
    collections::BTreeSet,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::OwnedRwLockWriteGuard;

/// Names of the tables of a slice, in the order a removal drops them.
pub(super) fn slice_tables(package_type: PackageType, archive_id: u32) -> [String; 4] {
    let prefix = match package_type {
        PackageType::Blocks => "",
        PackageType::KeyBlocks => "key_",
    };
    ["entry_meta", "offsets", "status", "block_index"]
        .map(|table| format!("{table}_{prefix}db_{archive_id}"))
}

/// The package files on disk that belong to the slice with the masterchain
/// seqnos from `archive_id` up to `end`. For a slice whose tables, which name
/// its files, are gone or cannot be read.
pub(super) fn slice_packages(
    db_root_path: &Path,
    package_type: PackageType,
    archive_id: u32,
    end: u32,
) -> Result<Vec<PackageEntryInfo>> {
    let directory_of =
        |seqno| db_root_path.join(PackageId::with_values(seqno, package_type).path());
    let prefix = match package_type {
        PackageType::Blocks => "archive.",
        PackageType::KeyBlocks => "key.archive.",
    };
    let mut packages = Vec::new();
    // A slice is smaller than a directory, so it has files in two at most.
    let end = end.min(archive_id.saturating_add(ARCHIVE_SLICE_SIZE));
    let directories =
        BTreeSet::from([directory_of(archive_id), directory_of(end.saturating_sub(1))]);
    for directory in directories {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(error!("Cannot list {}: {e}", directory.display())),
        };
        for entry in entries {
            let path = entry?.path();
            let Some(name) = path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_prefix(prefix))
                .and_then(|name| name.strip_suffix(".pack"))
            else {
                continue;
            };
            let (seqno, shard) = match name.split_once('.') {
                Some((seqno, shard)) => (seqno, shard.parse().ok()),
                None => (name, Some(ShardIdent::masterchain())),
            };
            let (Ok(seqno), Some(shard)) = (seqno.parse::<u32>(), shard) else { continue };
            // Only a name that leads back to this very file is a package.
            let named = PackageId::with_values(seqno, package_type).full_path(db_root_path, &shard);
            if (archive_id..end).contains(&seqno) && named.is_ok_and(|named| named == path) {
                packages.push(PackageEntryInfo { seqno, shard });
            }
        }
    }
    Ok(packages)
}

/// The package files of a slice that never got a block, although it is in the
/// index: a power loss can take what its tables held. None if it is in use, or
/// if a file holds data that no table describes, which is not thrown away.
pub(super) fn unwritten_slice(
    db: &RocksDb,
    db_root_path: &Path,
    package_type: PackageType,
    archive_id: u32,
    end: u32,
) -> Result<Option<Vec<PackageEntryInfo>>> {
    let [_, _, status, _] = slice_tables(package_type, archive_id);
    if let Some(cf) = db.db().cf_handle(&status) {
        if let Some(row) = db.db().iterator_cf(&cf, rocksdb::IteratorMode::Start).next() {
            row?;
            return Ok(None);
        }
    }
    if tables_hold_data(db, package_type, archive_id)? {
        return Ok(None);
    }
    let packages = slice_packages(db_root_path, package_type, archive_id, end)?;
    for package in &packages {
        let path = PackageId::with_values(package.seqno, package_type)
            .full_path(db_root_path, &package.shard)?;
        let size = std::fs::metadata(&path)?.len();
        if size > PKG_HEADER_SIZE as u64 {
            log::error!(
                target: TARGET,
                "The tables of archive slice {archive_id} are empty, but {} has {size} bytes. \
                The file is kept. If its blocks are not needed or can be downloaded again, \
                move it away and start again",
                path.display()
            );
            return Ok(None);
        }
    }
    Ok(Some(packages))
}

/// Lets a test hold a removal right before it deletes the file of this path.
#[cfg(test)]
pub(super) type Stop = (PathBuf, std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
#[cfg(test)]
pub(super) static STOP: std::sync::Mutex<Option<Stop>> = std::sync::Mutex::new(None);
#[cfg(test)]
fn stop_at(path: &Path) {
    let stop = STOP.lock().unwrap().take_if(|(at, ..)| at == path);
    if let Some((_, reached, go_on)) = stop {
        reached.send(()).unwrap();
        go_on.recv_timeout(std::time::Duration::from_secs(60)).unwrap();
    }
}

pub(super) struct SliceRemoval {
    pub archive_id: u32,
    pub package_type: PackageType,
    pub provider: ArchiveProvider,
    pub db_root_path: Arc<PathBuf>,
    pub packages: Vec<PackageEntryInfo>,
}

impl SliceRemoval {
    /// Deletes the package files, except those `in_use` by another slice, and
    /// then the tables. A file that cannot be deleted does not stop the others
    /// from being deleted, but it keeps the tables and fails the removal. It
    /// says nothing about the rest of the archive, which stays open: the slice
    /// has no readers and no writers left. The guard, from the deletion side of
    /// the repair protection, comes back after a success.
    pub async fn run(
        &self,
        in_use: &BTreeSet<PackageEntryInfo>,
        deletion: OwnedRwLockWriteGuard<()>,
    ) -> Result<OwnedRwLockWriteGuard<()>> {
        let mut paths = Vec::new();
        for package in &self.packages {
            if in_use.contains(package) {
                log::warn!(
                    target: TARGET,
                    "Removal of archive slice {}: package {} {} belongs to another slice now",
                    self.archive_id, package.seqno, package.shard
                );
                continue;
            }
            paths.push(
                PackageId::with_values(package.seqno, self.package_type)
                    .full_path(self.db_root_path.as_path(), &package.shard)?,
            );
        }
        let tables = slice_tables(self.package_type, self.archive_id);
        // The job may outlive a caller that is cancelled, so it owns its admission
        // and the guard. Without the guard another pass could end this removal,
        // and the job would delete the files of a new slice.
        let operation = self.provider.view()?.enter()?;
        let db = self.provider.db().clone();
        tokio::task::spawn_blocking(move || {
            let _operation = operation;
            let mut failed = 0usize;
            let mut first = None;
            for path in &paths {
                #[cfg(test)]
                stop_at(path);
                if let Err(e) = remove_file_native(path) {
                    failed = failed.saturating_add(1);
                    first.get_or_insert_with(|| error!("{}: {e}", path.display()));
                }
                crate::durability::crash_point("slice_removal.after_file");
            }
            if let Some(e) = first {
                return Err(error!("{failed} of {} files not deleted, first {e}", paths.len()));
            }
            // The deletions must last before anything that names the files goes.
            let directories: BTreeSet<_> = paths.iter().filter_map(|path| path.parent()).collect();
            for directory in directories {
                sync_directory_native(directory)?;
            }
            crate::durability::crash_point("slice_removal.after_files");
            for table in &tables {
                db.drop_table_if_present(table)?;
                crate::durability::crash_point("slice_removal.after_table");
            }
            Ok(deletion)
        })
        .await
        .map_err(|e| error!("Archive slice removal task failed: {e}"))?
    }
}
