// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Removal of the files and tables of an archive slice that readers no longer
//! see. Every step can be repeated: the index entry of the slice names the
//! files and stays until all of them and all tables are gone.
use super::{
    context::ArchiveProvider,
    package::{remove_file_native, sync_directory_native},
    package_entry_meta_db::PackageEntryInfo,
    package_id::{PackageId, PackageType},
};
use crate::TARGET;
use rtos_block::{error, Result};
use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

/// Names of the tables of a slice, in the order a removal drops them.
pub(super) fn slice_tables(package_type: PackageType, archive_id: u32) -> [String; 4] {
    let prefix = match package_type {
        PackageType::Blocks => "",
        PackageType::KeyBlocks => "key_",
    };
    ["entry_meta", "offsets", "status", "block_index"]
        .map(|table| format!("{table}_{prefix}db_{archive_id}"))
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
    /// has no readers and no writers left.
    pub async fn run(&self, in_use: &BTreeSet<PackageEntryInfo>) -> Result<()> {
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
        // The job may outlive a caller that is cancelled, so it owns its admission.
        let operation = self.provider.view()?.enter()?;
        let db = self.provider.db().clone();
        tokio::task::spawn_blocking(move || {
            let _operation = operation;
            let mut failed = 0usize;
            let mut first = None;
            for path in &paths {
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
            Ok(())
        })
        .await
        .map_err(|e| error!("Archive slice removal task failed: {e}"))?
    }
}
