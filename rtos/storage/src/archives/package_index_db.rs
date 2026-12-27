/*
 * RTOS project modifications (2026-10-10): project and crate naming.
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
    archives::{file_maps::BlockRanges, package_entry_meta_db::PackageEntryInfo},
    db::U32Key,
    db_impl_cbor,
};
use rtos_block::{Result, ShardIdent};
use std::{collections::HashMap, convert::TryInto};

#[derive(serde::Serialize, serde::Deserialize)]
pub struct PackageIndexEntry {
    deleted: bool,
    finalized: bool,
    blocks_ranges: HashMap<(i32, u64), BlockRanges>,
    /// The slice is being removed. These are its package files: first seqno,
    /// workchain and shard prefix. They are named here because the tables that
    /// know them can be gone before the last file is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removing: Option<Vec<(u32, i32, u64)>>,
}

impl PackageIndexEntry {
    pub fn new() -> Self {
        Self::with_data(false, false, &lockfree::map::Map::new())
    }

    pub fn with_data(
        deleted: bool,
        finalized: bool,
        blocks_ranges: &lockfree::map::Map<ShardIdent, BlockRanges>,
    ) -> Self {
        let mut fb_map = HashMap::new();
        for guard in blocks_ranges {
            fb_map.insert(
                (guard.key().workchain_id(), guard.key().shard_prefix_with_tag()),
                guard.val().clone(),
            );
        }
        Self { deleted, finalized, blocks_ranges: fb_map, removing: None }
    }

    /// Hides the slice from every later start and names the files to delete.
    pub fn for_removal(packages: &[PackageEntryInfo]) -> Self {
        let removing = packages
            .iter()
            .map(|p| (p.seqno, p.shard.workchain_id(), p.shard.shard_prefix_with_tag()))
            .collect();
        Self {
            deleted: true,
            finalized: true,
            blocks_ranges: HashMap::new(),
            removing: Some(removing),
        }
    }

    /// The package files still to delete, if the slice is being removed.
    pub fn removing(&self) -> Result<Option<Vec<PackageEntryInfo>>> {
        let Some(packages) = &self.removing else { return Ok(None) };
        let packages = packages
            .iter()
            .map(|&(seqno, workchain_id, prefix)| {
                let shard = ShardIdent::with_tagged_prefix(workchain_id, prefix)?;
                Ok(PackageEntryInfo { seqno, shard })
            })
            .collect::<Result<_>>()?;
        Ok(Some(packages))
    }

    pub const fn deleted(&self) -> bool {
        self.deleted
    }

    pub const fn finalized(&self) -> bool {
        self.finalized
    }

    pub fn blocks_ranges(self) -> Result<lockfree::map::Map<ShardIdent, BlockRanges>> {
        let map = lockfree::map::Map::new();
        for ((workchain_id, shard_prefix), info) in self.blocks_ranges {
            let shard_ident = ShardIdent::with_tagged_prefix(workchain_id, shard_prefix)?;
            map.insert(shard_ident, info);
        }
        Ok(map)
    }
}

db_impl_cbor!(PackageIndexDb, U32Key, PackageIndexEntry);

impl PackageIndexDb {
    /// Stores one entry and waits until it is durable.
    pub fn put_value_sync(&self, key: u32, value: &PackageIndexEntry) -> Result<()> {
        let bytes = serde_cbor::to_vec(value)?;
        self.write_batch_sync(&[(key.to_le_bytes().as_slice(), bytes.as_slice())], &[])
    }

    pub fn for_each_deserialized(
        &self,
        mut predicate: impl FnMut(u32, PackageIndexEntry) -> Result<bool>,
    ) -> Result<bool> {
        self.for_each(&mut |key_data, data| {
            let key = u32::from_le_bytes(key_data.try_into()?);
            let value = serde_cbor::from_slice(data)?;
            predicate(key, value)
        })
    }
}
