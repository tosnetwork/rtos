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
use super::{
    bounded_read::ArchiveSliceClosed,
    context::{ArchiveContextError, ArchiveOperation},
    truncation_selection::TruncationSelection,
    ARCHIVE_SLICE_SIZE,
};
#[cfg(feature = "telemetry")]
use crate::StorageTelemetry;
use crate::{
    archives::{
        archive_slice::ArchiveSlice,
        db_provider::{ArchiveDbProvider, SingleDbProvider},
        package::UnusablePackage,
        package_entry_meta_db::PackageEntryInfo,
        package_id::{PackageId, PackageType},
        package_index_db::{PackageIndexDb, PackageIndexEntry},
        slice_removal::{slice_packages, unwritten_slice, SliceRemoval},
    },
    block_handle_db::BlockHandle,
    db::{rocksdb::RocksDb, DbKey, U32Key},
    StorageAlloc, TARGET,
};
use adnl::{
    common::{add_unbound_object_to_map_with_update, CountedObject, Counter},
    declare_counted,
};
use rtos_block::{error, fail, BlockIdExt, Result, ShardIdent, LT_ALIGN};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Display,
    path::PathBuf,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc,
    },
};
use tokio::sync::OwnedRwLockWriteGuard;

pub const FILES_DB_NAME: &str = "files";
pub const KEY_FILES_DB_NAME: &str = "key_files";

pub type BlocksRanges = lockfree::map::Map<ShardIdent, BlockRanges>;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct BlockRanges {
    pub min_seqno: AtomicU32,
    pub max_seqno: AtomicU32,
    pub min_utime: AtomicU32,
    pub max_utime: AtomicU32,
    pub min_lt: AtomicU64,
    pub max_lt: AtomicU64,
}
impl Display for BlockRanges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "seqno: {}-{}, utime: {}-{}, lt: {}-{}",
            self.min_seqno.load(Ordering::Relaxed),
            self.max_seqno.load(Ordering::Relaxed),
            self.min_utime.load(Ordering::Relaxed),
            self.max_utime.load(Ordering::Relaxed),
            self.min_lt.load(Ordering::Relaxed),
            self.max_lt.load(Ordering::Relaxed)
        )
    }
}
impl Clone for BlockRanges {
    fn clone(&self) -> Self {
        Self {
            min_seqno: AtomicU32::new(self.min_seqno.load(Ordering::Relaxed)),
            max_seqno: AtomicU32::new(self.max_seqno.load(Ordering::Relaxed)),
            min_utime: AtomicU32::new(self.min_utime.load(Ordering::Relaxed)),
            max_utime: AtomicU32::new(self.max_utime.load(Ordering::Relaxed)),
            min_lt: AtomicU64::new(self.min_lt.load(Ordering::Relaxed)),
            max_lt: AtomicU64::new(self.max_lt.load(Ordering::Relaxed)),
        }
    }
}
impl BlockRanges {
    pub fn compare_seqno(&self, seqno: &u32) -> std::cmp::Ordering {
        let min_sn = self.min_seqno.load(Ordering::Relaxed);
        let max_sn = self.max_seqno.load(Ordering::Relaxed);
        log::trace!(target: TARGET, "Comparing seqno {seqno} with range {min_sn} - {max_sn}");
        if seqno < &min_sn {
            std::cmp::Ordering::Greater
        } else if seqno > &max_sn {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    }

    pub fn compare_utime(&self, utime: &u32) -> std::cmp::Ordering {
        let min_ut = self.min_utime.load(Ordering::Relaxed);
        let max_ut = self.max_utime.load(Ordering::Relaxed);
        if utime < &min_ut {
            std::cmp::Ordering::Greater
        } else if utime > &max_ut {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    }

    pub fn compare_lt(&self, lt: &u64) -> std::cmp::Ordering {
        let min_lt = self.min_lt.load(Ordering::Relaxed);
        let max_lt = self.max_lt.load(Ordering::Relaxed);
        if lt < &min_lt {
            std::cmp::Ordering::Greater
        } else if lt > &max_lt {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    }
}

pub struct FileDescription {
    id: PackageId,
    deleted: bool,
    archive_slice: ArchiveSlice,
    blocks_ranges: lockfree::map::Map<ShardIdent, BlockRanges>,
}

impl FileDescription {
    pub fn with_data(
        id: PackageId,
        archive_slice: ArchiveSlice,
        deleted: bool,
        blocks_ranges: lockfree::map::Map<ShardIdent, BlockRanges>,
    ) -> Self {
        Self { id, deleted, archive_slice, blocks_ranges }
    }

    pub const fn id(&self) -> &PackageId {
        &self.id
    }

    pub const fn deleted(&self) -> bool {
        self.deleted
    }

    pub const fn archive_slice(&self) -> &ArchiveSlice {
        &self.archive_slice
    }

    pub fn update_block_ranges(&self, handle: &BlockHandle) -> bool {
        self.update_block_ranges_raw(
            handle.id().shard(),
            handle.id().seq_no(),
            handle.gen_utime(),
            handle.end_lt(),
        )
    }

    pub fn update_block_ranges_raw(
        &self,
        shard: &ShardIdent,
        seq_no: u32,
        gen_utime: u32,
        end_lt: u64,
    ) -> bool {
        macro_rules! update_atomic {
            ($atomic:expr, $new:expr, $cmp_fn:expr) => {{
                let mut prev = $atomic.load(Ordering::Relaxed);
                while $cmp_fn($new, prev) {
                    match $atomic.compare_exchange_weak(
                        prev,
                        $new,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => return true,
                        Err(next) => prev = next,
                    }
                }
                false
            }};
        }
        fn update_min_32(atomic: &AtomicU32, new: u32) -> bool {
            update_atomic!(atomic, new, |new, prev| new < prev)
        }
        fn update_max_32(atomic: &AtomicU32, new: u32) -> bool {
            update_atomic!(atomic, new, |new, prev| new > prev)
        }
        fn update_min_64(atomic: &AtomicU64, new: u64) -> bool {
            update_atomic!(atomic, new, |new, prev| new < prev)
        }
        fn update_max_64(atomic: &AtomicU64, new: u64) -> bool {
            update_atomic!(atomic, new, |new, prev| new > prev)
        }

        let mut updated = false;
        let _ = add_unbound_object_to_map_with_update(&self.blocks_ranges, shard.clone(), |prev| {
            if let Some(prev) = prev {
                updated |= update_min_32(&prev.min_seqno, seq_no);
                updated |= update_max_32(&prev.max_seqno, seq_no);
                updated |= update_min_32(&prev.min_utime, gen_utime);
                updated |= update_max_32(&prev.max_utime, gen_utime);
                updated |= update_min_64(&prev.min_lt, end_lt - end_lt % LT_ALIGN);
                updated |= update_max_64(&prev.max_lt, end_lt);
                Ok(None)
            } else {
                updated = true;
                Ok(Some(BlockRanges {
                    min_seqno: AtomicU32::new(seq_no),
                    max_seqno: AtomicU32::new(seq_no),
                    min_utime: AtomicU32::new(gen_utime),
                    max_utime: AtomicU32::new(gen_utime),
                    min_lt: AtomicU64::new(end_lt - end_lt % LT_ALIGN),
                    max_lt: AtomicU64::new(end_lt),
                }))
            }
        });

        updated
    }

    async fn destroy(&mut self) -> Result<()> {
        self.archive_slice.destroy().await
    }

    async fn trunc(&mut self, selection: Arc<TruncationSelection>) -> Result<()> {
        self.archive_slice.trunc(selection).await
    }

    pub fn blocks_ranges(&self) -> &lockfree::map::Map<ShardIdent, BlockRanges> {
        &self.blocks_ranges
    }
}

declare_counted!(
    pub struct FileMapEntry {
        key: u32,
        value: Arc<FileDescription>,
    }
);

#[cfg(any(test, feature = "integration-test-support"))]
type GcSelectionPause = (tokio::sync::oneshot::Sender<Vec<u32>>, Arc<tokio::sync::Notify>);

pub struct FileMap {
    #[cfg(any(test, feature = "integration-test-support"))]
    test_gc_selection: std::sync::Mutex<Option<GcSelectionPause>>,
    protection: Arc<crate::repair_protection::RepairProtection>,
    storage: PackageIndexDb,
    elements: tokio::sync::RwLock<Vec<FileMapEntry>>, // new FileMapEntry every key_block
    // Slices marked in the index as being removed; readers do not see them.
    removals: std::sync::Mutex<BTreeMap<u32, Arc<SliceRemoval>>>,
    // Slices in the index that could not be read at the start, with the ranges
    // of blocks that the index has for them.
    unreadable: BTreeMap<u32, BlocksRanges>,
}

impl FileMap {
    pub async fn new(
        index_db: Arc<RocksDb>,
        startup: &ArchiveOperation,
        db_provider: &Arc<dyn ArchiveDbProvider>,
        path: impl ToString,
        package_type: PackageType,
        last_unneeded_key_block: u32,
        #[cfg(feature = "telemetry")] telemetry: &Arc<StorageTelemetry>,
        allocated: &Arc<StorageAlloc>,
    ) -> Result<Self> {
        let _startup = startup.inherit(db_provider.main_binding())?;
        if !Arc::ptr_eq(&index_db, db_provider.main_binding().db()) {
            return Err(ArchiveContextError::BindingConflict.into());
        }
        let protection = index_db.repair_protection().clone();
        let storage = PackageIndexDb::with_db(index_db, path, true)?;
        let mut index_pairs = Vec::new();

        storage.for_each_deserialized(|key, value| {
            index_pairs.push((key, value));
            Ok(true)
        })?;

        index_pairs.sort_by_key(|pair| pair.0);
        let keys: Vec<_> = index_pairs.iter().map(|pair| pair.0).collect();
        let end_of = |position: usize, key| {
            slice_end(key, position.checked_add(1).and_then(|next| keys.get(next)).copied())
        };
        // Only a slice that was being created can have lost all its rows, so
        // nothing before the newest slice with rows is looked at.
        let mut unwritten = BTreeMap::new();
        let mut unchecked = None;
        for (position, (key, value)) in index_pairs.iter().enumerate().rev() {
            if value.removing()?.is_some() {
                continue;
            }
            if protection.archive_range(*key, None) {
                break;
            }
            let Some(resolved) = db_provider.resolve_for_read(startup, *key).await? else {
                break;
            };
            let (db, root) = (resolved.provider.db(), &resolved.root_path);
            match unwritten_slice(db, root, package_type, *key, end_of(position, *key)) {
                Ok(Some(packages)) => {
                    unwritten.insert(*key, packages);
                }
                Ok(None) => break,
                Err(e) => {
                    log::error!(target: TARGET, "Can't use archive slice {key}: {e}");
                    unchecked = Some((*key, e));
                    break;
                }
            }
        }
        let mut last = None;
        for (key, value) in index_pairs.iter().rev() {
            if !unwritten.contains_key(key) && value.removing()?.is_none() {
                last = Some(*key);
                break;
            }
        }

        let mut elements = Vec::new();
        let mut removals = BTreeMap::new();
        let mut unreadable = BTreeMap::new();
        for (position, (key, value)) in index_pairs.into_iter().enumerate() {
            if let Some(packages) = value.removing()? {
                let Some(resolved) = db_provider.resolve_for_read(startup, key).await? else {
                    log::warn!(target: TARGET, "No provider for removed archive slice {key}");
                    continue;
                };
                super::recovery_guard::ensure_slice_clear(
                    resolved.provider.db().db(),
                    &resolved.root_path,
                    key,
                    matches!(package_type, PackageType::KeyBlocks),
                )?;
                let removal = SliceRemoval {
                    archive_id: key,
                    package_type,
                    provider: resolved.provider,
                    db_root_path: resolved.root_path,
                    packages,
                };
                removals.insert(key, Arc::new(removal));
                continue;
            }
            let protected = protection.archive_range(key, None);
            let end = end_of(position, key);
            // The slice that contains the last unneeded key block is needed.
            let unneeded = end <= last_unneeded_key_block && !protected;
            let finalized = value.finalized() && Some(key) != last;
            log::info!(
                target: TARGET,
                "Opening archive slice {}, finalized {}, unneeded {}",
                key, finalized, unneeded
            );
            let resolved = db_provider
                .resolve_for_read(startup, key)
                .await?
                .ok_or_else(|| error!("Indexed archive {key} has no existing epoch provider"))?;
            if let Some(packages) = unwritten.remove(&key) {
                log::warn!(
                    target: TARGET,
                    "Archive slice {key} is in the index but has no data. It is removed, \
                    and created anew with its next block"
                );
                let mark = PackageIndexEntry::for_removal(&packages);
                storage.put_value_sync(key, &mark)?;
                let removal = SliceRemoval {
                    archive_id: key,
                    package_type,
                    provider: resolved.provider,
                    db_root_path: resolved.root_path,
                    packages,
                };
                removals.insert(key, Arc::new(removal));
                continue;
            }
            let slice_root_path = resolved.root_path.clone();
            let archive_slice = match ArchiveSlice::with_data(
                protection.clone(),
                resolved.provider.clone(),
                &resolved.operation,
                slice_root_path,
                key,
                package_type,
                finalized,
                #[cfg(feature = "telemetry")]
                telemetry.clone(),
                allocated.clone(),
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    if e.is::<super::recovery_guard::ArchiveRecoveryRequired>()
                        || e.is::<ArchiveContextError>()
                    {
                        return Err(e);
                    }
                    // A package that the index needs can be put back. Without
                    // it, the next blocks could be written over what is left.
                    let package = e.is::<UnusablePackage>();
                    if protected || (package && !unneeded) {
                        return Err(e);
                    }
                    // Without the newest slice no block can be applied. An
                    // older one with lost rows stays closed.
                    if Some(key) == last && !unneeded {
                        let advice = match &unchecked {
                            Some((checked, reason)) if *checked == key => reason.to_string(),
                            _ => "Restore the whole database".to_owned(),
                        };
                        fail!(
                            "Cannot open archive slice {key}, which is needed to start: {e}. \
                            Its files and tables were not changed. {advice}"
                        );
                    }
                    if unneeded {
                        log::warn!(target: TARGET, "Can't read archive slice {key}: {e}");
                        // Its tables may be unusable, so the files are found by name.
                        let marked = slice_packages(&resolved.root_path, package_type, key, end)
                            .and_then(|packages| {
                                let mark = PackageIndexEntry::for_removal(&packages);
                                storage.put_value_sync(key, &mark)?;
                                Ok(packages)
                            });
                        match marked {
                            Ok(packages) => {
                                let removal = SliceRemoval {
                                    archive_id: key,
                                    package_type,
                                    provider: resolved.provider,
                                    db_root_path: resolved.root_path,
                                    packages,
                                };
                                removals.insert(key, Arc::new(removal));
                            }
                            // The entry stays, so the next start tries again.
                            Err(e) => {
                                log::error!(
                                    target: TARGET,
                                    "Can't remove unneeded archive slice {key}: {e}. \
                                    Archiving in its range fails until this is repaired"
                                );
                                unreadable.insert(key, value.blocks_ranges()?);
                            }
                        }
                    } else {
                        log::error!(
                            target: TARGET,
                            "Can't read archive slice {key}: {e}. Its blocks are not available, \
                            and archiving in its range fails until it is repaired"
                        );
                        unreadable.insert(key, value.blocks_ranges()?);
                    }
                    continue;
                }
            };
            let deleted = value.deleted();
            let ranges = value.blocks_ranges()?;
            // A truncation boundary resets the parent cache. Rebuild retained
            // ranges from the actual indexes before deciding the slice is empty.
            let ranges = if ranges.iter().next().is_none() {
                archive_slice.rebuild_block_ranges()?
            } else {
                ranges
            };
            let value = Arc::new(FileDescription::with_data(
                PackageId::with_values(key, package_type),
                archive_slice,
                deleted,
                ranges,
            ));
            elements.push(FileMapEntry {
                key,
                value,
                counter: allocated.file_entries.clone().into(),
            });
            #[cfg(feature = "telemetry")]
            telemetry.file_entries.update(allocated.file_entries.load(Ordering::Relaxed))
        }

        let map = Self {
            protection,
            storage,
            elements: tokio::sync::RwLock::new(elements),
            removals: std::sync::Mutex::new(removals),
            unreadable,
            #[cfg(any(test, feature = "integration-test-support"))]
            test_gc_selection: Default::default(),
        };
        map.retry_removals().await?;
        Ok(map)
    }

    pub async fn put(
        &self,
        mc_seq_no: u32,
        file_description: Arc<FileDescription>,
        #[cfg(feature = "telemetry")] telemetry: &Arc<StorageTelemetry>,
        allocated: &Arc<StorageAlloc>,
    ) -> Result<()> {
        let entry = FileMapEntry {
            key: mc_seq_no,
            value: file_description,
            counter: allocated.file_entries.clone().into(),
        };
        #[cfg(feature = "telemetry")]
        telemetry.file_entries.update(allocated.file_entries.load(Ordering::Relaxed));
        // Durable before the slice gets data, which can be in another database.
        self.storage.put_value_sync(mc_seq_no, &PackageIndexEntry::new())?;
        let mut guard = self.elements.write().await;
        match guard.binary_search_by(|entry| entry.key.cmp(&mc_seq_no)) {
            Ok(index) => guard[index] = entry,
            Err(index) => guard.insert(index, entry),
        }
        Ok(())
    }

    pub async fn update(&self, key: u32, fd: &FileDescription) -> Result<()> {
        let val = PackageIndexEntry::with_data(
            fd.deleted(),
            fd.archive_slice().finalized(),
            &fd.blocks_ranges,
        );
        self.storage.put_value(&key.into(), &val)?;
        Ok(())
    }

    async fn get_unneeded_entries(&self, last_unneeded_key_block: &BlockIdExt) -> Vec<u32> {
        let elements = self.elements.read().await;
        let mut marked_packages = Vec::new();

        for (i, element) in elements.iter().enumerate() {
            let next = i.checked_add(1).and_then(|next| elements.get(next)).map(|next| next.key);
            if element.value.archive_slice.package_type() == PackageType::Blocks
                && slice_end(element.key, next) <= last_unneeded_key_block.seq_no()
            {
                marked_packages.push(element.key);
            }
        }
        marked_packages
    }

    /// Pause exactly one selection before taking any deletion lock. Only keys
    /// are observed: retaining archive Arcs here would itself prevent real GC.
    #[cfg(any(test, feature = "integration-test-support"))]
    pub fn test_pause_gc_selection(
        &self,
    ) -> (tokio::sync::oneshot::Receiver<Vec<u32>>, Arc<tokio::sync::Notify>) {
        let (sent, received) = tokio::sync::oneshot::channel();
        let release = Arc::new(tokio::sync::Notify::new());
        *self.test_gc_selection.lock().unwrap() = Some((sent, release.clone()));
        (received, release)
    }

    pub async fn gc(&self, last_unneeded_key_block: &BlockIdExt) -> Result<()> {
        log::info!(
            target: TARGET,
            "Archives GC started, last_unneeded_key_block: {last_unneeded_key_block}"
        );
        self.retry_removals().await?;
        let slices = self.get_unneeded_entries(last_unneeded_key_block).await;
        #[cfg(any(test, feature = "integration-test-support"))]
        {
            let pause = self.test_gc_selection.lock().unwrap().take();
            if let Some((sent, release)) = pause {
                let _ = sent.send(slices.clone());
                release.notified().await;
            }
        }
        log::info!(target: TARGET, "Archives GC: found {} unneeded slices", slices.len());

        for key in slices {
            let deletion = self.protection.deletion().await;
            // Skip and retry next cycle on outstanding refs.
            let entry = {
                let mut guard = self.elements.write().await;
                let Some(pos) = guard.iter().position(|e| e.key == key) else {
                    log::error!(target: TARGET, "Archives GC: slice {key} not found");
                    continue;
                };
                let end = guard.get(pos + 1).map(|entry| entry.key);
                if self.protection.archive_range(key, end) {
                    continue;
                }
                if Arc::strong_count(&guard[pos].value) > 1 {
                    log::warn!(target: TARGET, "Archives GC: outstanding refs on {key}, skip");
                    continue;
                }
                // The index entry is durably marked before any file is deleted,
                // so a restart never opens a slice whose files are gone. Until
                // the mark is stored the slice stays as it is.
                let removal = guard[pos].value.archive_slice.removal();
                let mark = PackageIndexEntry::for_removal(&removal.packages);
                crate::durability::crash_point("archive_gc.before_mark");
                if let Err(e) = self.storage.put_value_sync(key, &mark) {
                    log::error!(target: TARGET, "Archives GC: can't mark {key} in index: {e}");
                    continue;
                }
                self.removals()?.insert(key, Arc::new(removal));
                guard.remove(pos)
            };
            // Closes the package files.
            drop(entry);
            crate::durability::crash_point("archive_gc.after_mark");
            self.finish_removal(key, deletion).await;
        }
        log::info!(target: TARGET, "Archives GC finished.");
        Ok(())
    }

    fn removals(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<u32, Arc<SliceRemoval>>>> {
        self.removals.lock().map_err(|_| error!("Archive removal list is poisoned"))
    }

    /// Repeats the removals that an earlier pass or process did not finish.
    async fn retry_removals(&self) -> Result<()> {
        let keys: Vec<_> = self.removals()?.keys().copied().collect();
        for key in keys {
            let deletion = self.protection.deletion().await;
            self.finish_removal(key, deletion).await;
        }
        Ok(())
    }

    /// `deletion` is the deletion side of the repair protection. After a
    /// failure the slice stays hidden and marked, and is tried again later.
    async fn finish_removal(&self, key: u32, deletion: OwnedRwLockWriteGuard<()>) {
        match self.try_finish_removal(key, deletion).await {
            Ok(()) => log::info!(target: TARGET, "Archives GC: collected {key}."),
            Err(e) => log::error!(
                target: TARGET,
                "Archives GC: can't remove archive slice {key}, will retry: {e}"
            ),
        }
    }

    async fn try_finish_removal(
        &self,
        key: u32,
        deletion: OwnedRwLockWriteGuard<()>,
    ) -> Result<()> {
        let Some(removal) = self.removals()?.get(&key).cloned() else { return Ok(()) };
        // Imports and migrations, which create packages, wait for the
        // guard. So the set is still right when the files are deleted.
        let in_use: BTreeSet<_> = {
            let elements = self.elements.read().await;
            let end = elements.iter().map(|entry| entry.key).find(|next| *next > key);
            if self.protection.archive_range(key, end) {
                fail!("Archive slice {key} is under repair custody");
            }
            let live = |package: &&PackageEntryInfo| {
                elements.iter().any(|entry| entry.value.archive_slice.has_package(package))
            };
            removal.packages.iter().filter(live).cloned().collect()
        };
        let _deletion = removal.run(&in_use, deletion).await?;
        // Last, because the entry names what is left to remove.
        self.storage.delete_raw_sync(U32Key::from(key).key())?;
        crate::durability::crash_point("archive_gc.after_index_delete");
        self.removals()?.remove(&key);
        Ok(())
    }

    /// A slice being removed still owns its files and tables. A new slice with
    /// the same number would share them.
    pub fn ensure_not_removing(&self, key: u32) -> Result<()> {
        if self.removals()?.contains_key(&key) {
            fail!("Archive slice {key} is still being removed");
        }
        Ok(())
    }

    /// Refuses a block of `mc_seq_no` that was assigned to the slice `key` when
    /// it belongs to a slice that could not be read: creating that slice anew
    /// would overwrite it, and an earlier slice is the wrong place.
    pub fn ensure_readable(&self, key: u32, mc_seq_no: u32) -> Result<()> {
        match self.unreadable.range(key..=mc_seq_no.max(key)).next() {
            Some((hidden, _)) => Err(ArchiveSliceClosed::new(*hidden).into()),
            None => Ok(()),
        }
    }

    /// Refuses a block of `mc_seq_no` if the slice that has it could not be
    /// read: the slice found before that one does not have the block.
    pub async fn ensure_open(&self, mc_seq_no: u32) -> Result<()> {
        if self.unreadable.is_empty() {
            return Ok(());
        }
        let found = self.get_closest_id(mc_seq_no).await;
        self.ensure_readable(found.unwrap_or(0), mc_seq_no)
    }

    pub fn ensure_all_open(&self) -> Result<()> {
        self.ensure_readable(0, u32::MAX)
    }

    pub async fn get(&self, mc_seq_no: u32) -> Option<Arc<FileDescription>> {
        let guard = self.elements.read().await;
        log::trace!(
            target: TARGET,
            "Searching for file description (elements count = {})",
            guard.len()
        );
        match guard.binary_search_by(|entry| entry.key.cmp(&mc_seq_no)) {
            Ok(index) => Some(Arc::clone(&guard[index].value)),
            Err(_) => None,
        }
    }

    /// The slice with the first blocks that `f` does not call less, or the last
    /// one with blocks. An error if a slice that could not be read has them.
    pub async fn get_closest_by(
        &self,
        mut f: impl FnMut(&BlocksRanges) -> std::cmp::Ordering,
    ) -> Result<Option<Arc<FileDescription>>> {
        let guard = self.elements.read().await;
        log::trace!(
            target: TARGET,
            "Searching for file description (elements count = {})",
            guard.len()
        );
        let filled = |entry: &FileMapEntry| entry.value.blocks_ranges().iter().next().is_some();
        let index = closest_nonempty_range(
            guard.len(),
            |index| filled(&guard[index]),
            |index| f(guard[index].value.blocks_ranges()),
        );
        let found = index.map(|index| &guard[index]);
        let order = found.map(|entry| f(entry.value.blocks_ranges()));
        // The last slice whose blocks are all before what is looked for.
        let before = match order {
            Some(std::cmp::Ordering::Less) => found,
            _ => guard[..index.unwrap_or(0)].iter().rfind(|entry| filled(entry)),
        };
        for (hidden, ranges) in &self.unreadable {
            if found.is_some_and(|entry| entry.key < *hidden)
                && order.is_some_and(|order| order.is_ge())
            {
                break;
            }
            // Without ranges, it can have what is between the slices around it.
            let unknown = ranges.iter().next().is_none()
                && order.is_none_or(|order| order.is_ne())
                && before.is_none_or(|entry| entry.key < *hidden);
            if unknown || f(ranges).is_ge() {
                return Err(ArchiveSliceClosed::new(*hidden).into());
            }
        }
        Ok(found.map(|entry| Arc::clone(&entry.value)))
    }

    pub async fn get_closest(&self, mc_seq_no: u32) -> Option<Arc<FileDescription>> {
        let guard = self.elements.read().await;
        log::trace!(
            target: TARGET,
            "Searching for file description (elements count = {})",
            guard.len()
        );
        let index = match guard.binary_search_by(|entry| entry.key.cmp(&mc_seq_no)) {
            Ok(index) => index,
            Err(0) => return None,
            Err(index) => index - 1,
        };
        Some(Arc::clone(&guard[index].value))
    }

    pub async fn get_closest_id(&self, mc_seq_no: u32) -> Option<u32> {
        self.get_closest(mc_seq_no).await.map(|fd| fd.id().id())
    }

    pub async fn get_closest_archive_id(&self, mc_seq_no: u32, shard: &ShardIdent) -> Option<u64> {
        match self.get_closest(mc_seq_no).await {
            Some(fd) => fd.archive_slice().get_archive_id(mc_seq_no, shard).await,
            None => None,
        }
    }

    pub async fn trunc(&self, selection: Arc<TruncationSelection>) -> Result<()> {
        let block_id = selection.cutoff();
        let _deletion = self.protection.deletion().await;
        if self.protection.archive_range(0, None) {
            fail!("Archive truncation conflicts with repair custody");
        }
        let mut guard = self.elements.write().await;
        log::trace!(
            target: TARGET,
            "Searching for file description (elements count = {})", guard.len()
        );
        // TODO: may be iterate from end
        let index = match guard.binary_search_by(|entry| entry.key.cmp(&block_id.seq_no)) {
            Ok(index) => index,
            Err(0) => return Ok(()),
            Err(index) => index - 1,
        };
        if guard.len() > index + 1 {
            for mut entry in guard.drain(index + 1..) {
                if let Some(entry) = Arc::get_mut(&mut entry.value) {
                    if let Err(e) = entry.destroy().await {
                        log::warn!(target: TARGET, "Can't destroy entry {}: {}", index, e);
                    }
                } else {
                    log::warn!(target: TARGET, "Can't get_mut entry {}", index);
                }
                self.storage.delete(&entry.key.into())?;
            }
        }
        debug_assert_eq!(guard.len(), index + 1);
        let entry =
            guard.last_mut().ok_or_else(|| error!("internal error during trunc {index}"))?;
        let fd = Arc::get_mut(&mut entry.value)
            .ok_or_else(|| error!("unable to get FileDescription as mutable"))?;
        // clear finalized flag
        self.storage.put_value(&entry.key.into(), &PackageIndexEntry::new())?;
        fd.trunc(selection).await
    }
}

/// The first masterchain seqno after the slice `key`: the start of the next
/// slice, or the most the last slice can hold.
pub(crate) fn slice_end(key: u32, next: Option<u32>) -> u32 {
    next.unwrap_or_else(|| key.saturating_add(ARCHIVE_SLICE_SIZE))
}

pub struct FileMaps {
    files: FileMap,
    key_files: FileMap, // temp_files: FileMap,
}

impl FileMaps {
    pub async fn new(
        db: Arc<RocksDb>,
        startup: &ArchiveOperation,
        db_root_path: &Arc<PathBuf>,
        db_provider: &Arc<dyn ArchiveDbProvider>,
        last_unneeded_key_block: u32,
        #[cfg(feature = "telemetry")] telemetry: &Arc<StorageTelemetry>,
        allocated: &Arc<StorageAlloc>,
    ) -> Result<Self> {
        let key_db_provider: Arc<dyn ArchiveDbProvider> = Arc::new(SingleDbProvider::new(
            db_provider.main_binding().clone(),
            db_root_path.clone(),
        ));
        Ok(Self {
            files: FileMap::new(
                db.clone(),
                startup,
                db_provider,
                FILES_DB_NAME,
                PackageType::Blocks,
                last_unneeded_key_block,
                #[cfg(feature = "telemetry")]
                telemetry,
                allocated,
            )
            .await?,
            key_files: FileMap::new(
                db.clone(),
                startup,
                &key_db_provider,
                KEY_FILES_DB_NAME,
                PackageType::KeyBlocks,
                0,
                #[cfg(feature = "telemetry")]
                telemetry,
                allocated,
            )
            .await?,
        })
    }

    pub fn files(&self) -> &FileMap {
        &self.files
    }

    pub fn key_files(&self) -> &FileMap {
        &self.key_files
    }

    pub fn get(&self, package_type: PackageType) -> &FileMap {
        match package_type {
            PackageType::Blocks => &self.files,
            PackageType::KeyBlocks => &self.key_files,
            //PackageType::Temp => &self.temp_files,
        }
    }

    pub async fn trunc(&self, selection: Arc<TruncationSelection>) -> Result<()> {
        self.files.trunc(selection.clone()).await?;
        self.key_files.trunc(selection).await
    }
}

// Empty boundary rows remain valid append destinations after truncation, but
// they cannot answer seqno/LT/time queries. Resolve each binary-search probe to
// the preceding nonempty row (or the first), preserving comparator ordering
// across gaps without allocating a second index or dropping persisted rows.
fn closest_nonempty_range(
    len: usize,
    nonempty: impl Fn(usize) -> bool,
    mut compare: impl FnMut(usize) -> std::cmp::Ordering,
) -> Option<usize> {
    let first = (0..len).find(|&index| nonempty(index))?;
    let resolve = |index: usize| {
        (first..=index.max(first)).rev().find(|&candidate| nonempty(candidate)).unwrap()
    };
    let (mut low, mut high) = (0, len);
    while low < high {
        let middle = low + (high - low) / 2;
        let index = resolve(middle);
        match compare(index) {
            std::cmp::Ordering::Equal => return Some(index),
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle,
        }
    }
    Some(resolve(low.min(len - 1)))
}

#[cfg(test)]
mod empty_range_tests {
    use super::closest_nonempty_range;
    #[test]
    fn every_empty_range_layout_matches_linear_lookup() {
        for len in 0..=6 {
            for mask in 0..(1usize << len) {
                let present: Vec<_> = (0..len).filter(|&i| mask & (1 << i) != 0).collect();
                for query in 0..=70 {
                    let expected = present
                        .iter()
                        .copied()
                        .find(|&i| (i + 1) * 10 >= query)
                        .or_else(|| present.last().copied());
                    assert_eq!(
                        closest_nonempty_range(
                            len,
                            |i| mask & (1 << i) != 0,
                            |i| ((i + 1) * 10).cmp(&query)
                        ),
                        expected,
                        "len={len} mask={mask} query={query}"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/test_archive_removal.rs"]
mod removal_tests;
