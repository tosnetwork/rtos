/*
 * RTOS project modifications (2026-10-10): project naming and deterministic archive import boundaries.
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
    context::{ArchiveOperation, ArchiveProvider, ArchiveView},
    truncation_selection::TruncationSelection,
};
#[cfg(feature = "telemetry")]
use crate::StorageTelemetry;
use crate::{
    archives::{
        archive_slice::{tables_hold_data, ArchiveSlice},
        db_provider::ArchiveDbProvider,
        file_maps::{BlockRanges, FileDescription, FileMap, FileMaps},
        get_mc_seq_no,
        package::{sync_directory_and_parents, PKG_HEADER_SIZE},
        package_entry::PackageEntry,
        package_entry_id::{parse_short_filename, GetFileName, PackageEntryId},
        package_id::{PackageId, PackageType},
        ARCHIVE_SLICE_SIZE, KEY_ARCHIVE_PACKAGE_SIZE,
    },
    block_handle_db::BlockHandle,
    db::rocksdb::RocksDb,
    StorageAlloc, TARGET,
};
use rtos_block::{
    error, fail, time_checker, AccountIdPrefixFull, BlockIdExt, Result, ShardIdent, MASTERCHAIN_ID,
};
use std::{
    borrow::Borrow,
    hash::Hash,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::io::AsyncWriteExt;

/// Metadata about a block being imported into the archive.
pub struct ImportBlockMeta {
    pub seq_no: u32,
    pub shard: ShardIdent,
    pub gen_utime: u32,
    pub end_lt: u64,
    pub mc_ref_seq_no: u32,
}

/// A single entry from a .pack file being imported.
pub struct ImportEntry {
    pub entry_id: PackageEntryId<BlockIdExt>,
    pub offset: u64,
    /// Metadata for Block entries. Must be Some for PackageEntryId::Block,
    /// None for Proof/ProofLink.
    pub block_meta: Option<ImportBlockMeta>,
}

struct PublishedArchive {
    view: ArchiveView,
    file_maps: FileMaps,
    db_provider: Arc<dyn ArchiveDbProvider>,
}

pub struct ArchiveManager {
    published: std::sync::RwLock<Arc<PublishedArchive>>,
    db: Arc<RocksDb>,
    db_root_path: Arc<PathBuf>,
    factory: super::recovery_root::FactoryMode,
    last_unneeded_key_block: u32,
    recovery_mutex: tokio::sync::Mutex<()>,
    shard_split_depth: Arc<AtomicU8>,
    unapplied_files_path: PathBuf,
    unapplied_directory: UnappliedDirectory,
    create_slice_mutex: tokio::sync::Mutex<()>,
    #[cfg(feature = "telemetry")]
    telemetry: Arc<StorageTelemetry>,
    allocated: Arc<StorageAlloc>,
}

/// Puts the package `source` in the place of `target` in one step, and returns
/// its size without the header. The new file is durable on return, so the index
/// may name its data. Until the rename, `target` is as it was before.
fn place_imported_package(
    source: &Path,
    target: &Path,
    temporary: &Path,
    move_file: bool,
) -> Result<u64> {
    let failed = |action: &str, e: std::io::Error| {
        error!("Failed to {action} {} for {}: {e}", source.display(), target.display())
    };
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| failed("create the directory of", e))?;
    }
    let mut file = std::fs::File::open(source).map_err(|e| failed("open", e))?;
    // The archive takes no symlink, so one may be copied but not moved.
    let kind = if move_file { std::fs::symlink_metadata(source)? } else { file.metadata()? };
    if !kind.is_file() {
        fail!("Package {} is not a regular file", source.display());
    }
    let length = file.metadata()?.len();
    let size = length
        .checked_sub(PKG_HEADER_SIZE as u64)
        .ok_or_else(|| error!("Package file {} is too short ({length} bytes)", source.display()))?;
    // A file that cannot get the mode of a new package is copied.
    let moved = move_file && set_new_file_mode(source, temporary)? && {
        file.sync_all().map_err(|e| failed("sync", e))?;
        match std::fs::rename(source, target) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::CrossesDevices => false,
            Err(e) => return Err(failed("move", e)),
        }
    };
    if !moved {
        remove_if_exists(temporary)?;
        let copied = copy_and_sync(&mut file, temporary, length)
            .and_then(|_| Ok(std::fs::rename(temporary, target)?));
        if let Err(e) = copied {
            if let Err(e) = remove_if_exists(temporary) {
                log::warn!(target: TARGET, "{e}");
            }
            fail!("Failed to copy {} to {}: {e}", source.display(), target.display());
        }
    }
    if let Some(directory) = target.parent() {
        sync_directory_and_parents(directory)?;
    }
    if move_file && !moved {
        if let Err(e) = std::fs::remove_file(source) {
            log::warn!(target: TARGET, "Can't remove imported {}: {e}", source.display());
        }
    }
    Ok(size)
}

fn copy_and_sync(source: &mut std::fs::File, path: &Path, length: u64) -> Result<()> {
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    let copied = std::io::copy(source, &mut file)?;
    if copied != length {
        fail!("{copied} bytes were copied, not {length}");
    }
    file.sync_all()?;
    Ok(())
}

/// Gives `path` the mode that a new file gets, for which `probe` is created for
/// a moment. Returns false if the mode cannot be changed.
fn set_new_file_mode(path: &Path, probe: &Path) -> Result<bool> {
    remove_if_exists(probe)?;
    let created = std::fs::OpenOptions::new().write(true).create_new(true).open(probe)?;
    let mode = created.metadata()?.permissions();
    remove_if_exists(probe)?;
    Ok(std::fs::metadata(path)?.permissions() == mode
        || std::fs::set_permissions(path, mode).is_ok())
}

fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => {
            Err(error!("Can't remove {}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Suffix of temporary files an unapplied artifact is written to before it
/// is published under its final name.
pub(crate) const UNAPPLIED_TEMPORARY_SUFFIX: &str = "unapplied-tmp";

static UNAPPLIED_WRITE_ATTEMPT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Durable publication of loose artifacts in the unapplied directory.
///
/// The directory chain is synchronized once when it is opened. Each artifact
/// is written to a unique temporary file, synchronized, renamed to its final
/// name and then waits for a directory synchronization that started after its
/// rename. Concurrent renames share one directory synchronization.
pub(crate) struct UnappliedDirectory {
    path: PathBuf,
    renamed: std::sync::atomic::AtomicU64,
    synced: tokio::sync::Mutex<u64>,
}

impl UnappliedDirectory {
    pub(crate) async fn open(path: PathBuf, db_root: PathBuf) -> Result<Self> {
        let directory = path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            // Remove temporaries of interrupted writes; none was published.
            for entry in std::fs::read_dir(&directory)? {
                let entry = entry?;
                let name = entry.file_name();
                if name.to_str().is_some_and(|name| name.ends_with(UNAPPLIED_TEMPORARY_SUFFIX)) {
                    std::fs::remove_file(entry.path())?;
                }
            }
            // Make the directory chain durable once: the unapplied directory,
            // the archive directory and the database root that contains them.
            let mut current = Some(directory.as_path());
            while let Some(dir) = current {
                std::fs::File::open(dir)?.sync_all()?;
                if dir == db_root.as_path() {
                    break;
                }
                current = dir.parent();
            }
            Ok(())
        })
        .await
        .map_err(|e| error!("Unapplied directory preparation failed: {e}"))??;
        Ok(Self { path, renamed: Default::default(), synced: tokio::sync::Mutex::new(0) })
    }

    /// Writes `data` under `final_name` and returns after the contents and
    /// the name are durable.
    pub(crate) async fn publish(&self, final_name: &std::ffi::OsStr, data: &[u8]) -> Result<()> {
        use std::sync::atomic::Ordering;
        let destination = self.path.join(final_name);
        let mut selected = None;
        for _ in 0..16 {
            let attempt = UNAPPLIED_WRITE_ATTEMPT
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
                .map_err(|_| error!("Unapplied write attempt counter exhausted"))?;
            let mut name = final_name.to_os_string();
            name.push(format!(".{}.{attempt}.{UNAPPLIED_TEMPORARY_SUFFIX}", std::process::id()));
            let temporary = self.path.join(name);
            match tokio::fs::OpenOptions::new().write(true).create_new(true).open(&temporary).await
            {
                Ok(file) => {
                    selected = Some((temporary, file));
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(error!("{} : {}", error, temporary.display()));
                }
            }
        }
        let (temporary, mut file) =
            selected.ok_or_else(|| error!("Unapplied temporary collision limit reached"))?;
        let written: Result<()> = async {
            file.write_all(data).await?;
            // Drain buffered writes and surface their error before syncing.
            file.flush().await?;
            crate::durability::crash_point("unapplied.after_write");
            file.sync_all().await?;
            crate::durability::crash_point("unapplied.after_file_sync");
            Ok(())
        }
        .await;
        drop(file);
        if let Err(error) = written {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(error);
        }
        if let Err(error) = tokio::fs::rename(&temporary, &destination).await {
            let _ = tokio::fs::remove_file(&temporary).await;
            return Err(error!("{} : {}", error, destination.display()));
        }
        crate::durability::crash_point("unapplied.after_rename");
        let ticket = self.renamed.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        self.sync_through(ticket).await
    }

    /// Returns after a directory synchronization that started after rename
    /// number `ticket` has succeeded.
    async fn sync_through(&self, ticket: u64) -> Result<()> {
        use std::sync::atomic::Ordering;
        let mut synced = self.synced.lock().await;
        if *synced >= ticket {
            return Ok(());
        }
        let covered = self.renamed.load(Ordering::SeqCst);
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            std::fs::File::open(&path)?.sync_all()?;
            Ok(())
        })
        .await
        .map_err(|e| error!("Unapplied directory sync task failed: {e}"))??;
        crate::durability::crash_point("unapplied.after_dir_sync");
        *synced = (*synced).max(covered);
        Ok(())
    }
}

impl ArchiveManager {
    // Readers capture one immutable generation without holding a lock across IO.
    // The recovery coordinator replaces the view and both maps together.
    fn snapshot(&self) -> Arc<PublishedArchive> {
        self.published.read().unwrap_or_else(|error| error.into_inner()).clone()
    }

    pub const ARCHIVE_DIR: &'static str = "archive";
    /// Copy of a package that is being imported. It is outside the directory of
    /// the packages, where every file must have an owner in the index.
    const IMPORT_TEMPORARY: &'static str = "archive/import.tmp";

    pub async fn with_node_data(
        binding: ArchiveProvider,
        startup: &ArchiveOperation,
        db_root_path: Arc<PathBuf>,
        db_provider: Arc<dyn ArchiveDbProvider>,
        last_unneeded_key_block: u32,
        shard_split_depth: Arc<AtomicU8>,
        #[cfg(feature = "telemetry")] telemetry: Arc<StorageTelemetry>,
        allocated: Arc<StorageAlloc>,
    ) -> Result<Self> {
        let mut manager = Self::with_data(
            binding,
            startup,
            db_root_path,
            db_provider,
            last_unneeded_key_block,
            shard_split_depth,
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        )
        .await?;
        manager.factory = super::recovery_root::FactoryMode::Node;
        Ok(manager)
    }

    pub async fn with_data(
        binding: ArchiveProvider,
        startup: &ArchiveOperation,
        db_root_path: Arc<PathBuf>,
        db_provider: Arc<dyn ArchiveDbProvider>,
        last_unneeded_key_block: u32,
        shard_split_depth: Arc<AtomicU8>,
        #[cfg(feature = "telemetry")] telemetry: Arc<StorageTelemetry>,
        allocated: Arc<StorageAlloc>,
    ) -> Result<Self> {
        let startup = startup.inherit(&binding)?;
        let view = startup.view();
        // The main/key provider must be the same actual DB as the factory binding.
        if !Arc::ptr_eq(binding.db(), db_provider.main_binding().db()) {
            return Err(super::context::ArchiveContextError::BindingConflict.into());
        }
        let _provider_check = startup.inherit(db_provider.main_binding())?;
        let db = binding.db().clone();
        super::recovery_guard::ensure_open_provider_clear(db.db(), &db_root_path)?;
        let file_maps = FileMaps::new(
            db.clone(),
            &startup,
            &db_root_path,
            &db_provider,
            last_unneeded_key_block,
            #[cfg(feature = "telemetry")]
            &telemetry,
            &allocated,
        )
        .await?;
        let unapplied_files_path = db_root_path.join(Self::ARCHIVE_DIR).join("unapplied");
        tokio::fs::create_dir_all(unapplied_files_path.as_path()).await.map_err(|e| {
            error!("Cannot create unapplied files directory {:?}: {}", unapplied_files_path, e)
        })?;
        let unapplied_directory =
            UnappliedDirectory::open(unapplied_files_path.clone(), db_root_path.as_ref().clone())
                .await?;
        let ret = Self {
            published: std::sync::RwLock::new(Arc::new(PublishedArchive {
                view,
                file_maps,
                db_provider,
            })),
            db,
            db_root_path,
            factory: super::recovery_root::FactoryMode::Standalone,
            last_unneeded_key_block,
            recovery_mutex: tokio::sync::Mutex::new(()),
            shard_split_depth,
            unapplied_files_path,
            unapplied_directory,
            create_slice_mutex: tokio::sync::Mutex::new(()),
            #[cfg(feature = "telemetry")]
            telemetry,
            allocated,
        };
        Ok(ret)
    }

    pub const fn db_root_path(&self) -> &Arc<PathBuf> {
        &self.db_root_path
    }

    pub const fn unapplied_files_path(&self) -> &PathBuf {
        &self.unapplied_files_path
    }

    fn check_repair_write<B: Borrow<BlockIdExt>>(
        &self,
        entry: &PackageEntryId<B>,
        bytes: &[u8],
    ) -> Result<()> {
        match entry {
            PackageEntryId::Block(id) => {
                self.db.repair_protection().check_artifact_write(id.borrow(), "block", bytes)
            }
            PackageEntryId::Proof(id) => {
                self.db.repair_protection().check_artifact_write(id.borrow(), "proof", bytes)
            }
            PackageEntryId::ProofLink(id) => {
                self.db.repair_protection().check_artifact_write(id.borrow(), "proof-link", bytes)
            }
            _ => Ok(()),
        }
    }

    pub async fn add_file<B: Borrow<BlockIdExt>>(
        &self,
        entry_id: &PackageEntryId<B>,
        data: &[u8],
    ) -> Result<()> {
        let _mutation = self.db.repair_protection().artifact_mutation().await;
        self.check_repair_write(entry_id, data)?;
        log::debug!(target: TARGET, "Saving unapplied file: {entry_id}");
        if data.is_empty() {
            fail!("Added file's {entry_id} data can't have zero length");
        }
        // The caller sets the handle flag after this returns, so the artifact
        // must be durable under its final name first.
        self.unapplied_directory
            .publish(std::ffi::OsStr::new(&entry_id.filename_short()), data)
            .await
    }

    pub fn check_file<B: Borrow<BlockIdExt>>(
        &self,
        handle: &BlockHandle,
        entry_id: &PackageEntryId<B>,
    ) -> bool {
        if handle.is_archived() {
            true
        } else {
            self.unapplied_files_path.join(entry_id.filename_short()).exists()
        }
    }

    /// Caller holds the corresponding handle file lock. A failed replacement
    /// never truncates the previous artifact in place.
    pub async fn replace_file_durable<B: Borrow<BlockIdExt>>(
        &self,
        entry_id: &PackageEntryId<B>,
        bytes: &[u8],
    ) -> Result<()> {
        let _mutation = self.db.repair_protection().artifact_mutation().await;
        self.check_repair_write(entry_id, bytes)?;
        if bytes.is_empty() {
            fail!("Empty publication artifact");
        }
        let path = self.unapplied_files_path.join(entry_id.filename_short());
        let temporary = path.with_extension("publication-tmp");
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)
            .await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
        drop(file);
        tokio::fs::rename(&temporary, &path).await?;
        super::package::sync_file_and_parents(&path).await
    }

    pub async fn sync_file<B: Borrow<BlockIdExt> + Hash>(
        &self,
        handle: &BlockHandle,
        entry_id: &PackageEntryId<B>,
        observer: crate::durability::SyncObservation,
    ) -> Result<()> {
        let _guard = match entry_id {
            PackageEntryId::Block(_) => handle.block_file_lock().write().await,
            PackageEntryId::Proof(_) | PackageEntryId::ProofLink(_) => {
                handle.proof_file_lock().write().await
            }
            _ => fail!("Unsupported durable publication artifact"),
        };
        if handle.is_archived() {
            let id = self.get_package_id(get_mc_seq_no(handle), handle.is_key_block()?).await?;
            let descriptor = self
                .get_file_desc(&id, false)
                .await?
                .ok_or_else(|| error!("Required archive descriptor is absent"))?;
            descriptor.archive_slice().sync_block_package(handle, observer.clone()).await?;
        } else {
            super::package::sync_file_and_parents_observed(
                &self.unapplied_files_path.join(entry_id.filename_short()),
                observer.clone(),
            )
            .await?;
        }
        self.db.sync_wal_observed(observer.as_deref())?;
        Ok(())
    }

    /// Commit one block's body and selected proof as a single artifact group.
    /// Both file locks prevent loose artifact deletion until the shared file,
    /// namespace, provider-index and node metadata barriers have completed.
    pub async fn sync_block_artifacts(
        &self,
        handle: &BlockHandle,
        proof_is_link: bool,
        observer: crate::durability::SyncObservation,
    ) -> Result<()> {
        let _body = handle.block_file_lock().write().await;
        let _proof = handle.proof_file_lock().write().await;
        if handle.is_archived() {
            let id = self.get_package_id(get_mc_seq_no(handle), handle.is_key_block()?).await?;
            let descriptor = self
                .get_file_desc(&id, false)
                .await?
                .ok_or_else(|| error!("Required archive descriptor is absent"))?;
            // Both entries belong to this block's same package/provider.
            descriptor.archive_slice().sync_block_package(handle, observer.clone()).await?;
        } else {
            let body = PackageEntryId::Block(handle.id());
            let proof = if proof_is_link {
                PackageEntryId::ProofLink(handle.id())
            } else {
                PackageEntryId::Proof(handle.id())
            };
            super::package::sync_files_and_parents_observed(
                &[
                    self.unapplied_files_path.join(body.filename_short()),
                    self.unapplied_files_path.join(proof.filename_short()),
                ],
                observer.clone(),
            )
            .await?;
        }
        self.db.sync_wal_observed(observer.as_deref())?;
        Ok(())
    }

    /// Strict bounded read. Unlike the legacy recovery loader, errors do not
    /// clear handle flags or fall back to another source.
    #[cfg(any(test, feature = "integration-test-support"))]
    pub async fn test_remove_archived_artifacts(&self, handle: &BlockHandle) -> Result<()> {
        if !handle.is_archived() {
            fail!("Fault fixture requires real archived block");
        }
        let _body = handle.block_file_lock().write().await;
        let _proof = handle.proof_file_lock().write().await;
        let id = self.get_package_id(get_mc_seq_no(handle), handle.is_key_block()?).await?;
        let fd = self
            .get_file_desc(&id, false)
            .await?
            .ok_or_else(|| error!("Fault fixture slice absent"))?;
        fd.archive_slice().test_remove_entry_offset(&PackageEntryId::Block(handle.id()))?;
        fd.archive_slice().test_remove_entry_offset(&PackageEntryId::Proof(handle.id()))
    }

    pub async fn get_file_bounded<B: Borrow<BlockIdExt> + Hash>(
        &self,
        handle: &BlockHandle,
        entry_id: &PackageEntryId<B>,
        limits: super::bounded_read::ArchiveReadLimits,
    ) -> Result<Vec<u8>> {
        let current = self.snapshot();
        let operation = current.view.enter()?;
        let _lock = match entry_id {
            PackageEntryId::Block(_) => handle.block_file_lock().read().await,
            PackageEntryId::Proof(_) | PackageEntryId::ProofLink(_) => {
                handle.proof_file_lock().read().await
            }
            _ => fail!("Unsupported bounded archive entry"),
        };
        let _after_lock = current.view.inherit(&operation)?;
        if handle.is_archived() {
            let package_id = if handle.is_key_block()? {
                PackageId::for_key_block(get_mc_seq_no(handle) / KEY_ARCHIVE_PACKAGE_SIZE)
            } else {
                // If the slice of the block is closed, another one is found.
                // It does not have the entry, so that is missing as well.
                let found = current.file_maps.files().get_closest_id(get_mc_seq_no(handle)).await;
                let _checked = current.view.inherit(&operation)?;
                let id = found.ok_or_else(|| {
                    super::bounded_read::ArchiveArtifactMissing::new("package route")
                })?;
                PackageId::for_block(id)
            };
            let fd = self
                .get_file_desc_in(&operation, &package_id)
                .await?
                .ok_or_else(|| super::bounded_read::ArchiveArtifactMissing::new("descriptor"))?;
            let entry = fd
                .archive_slice()
                .get_file_bounded_in(&operation, handle, entry_id, limits)
                .await?
                .ok_or_else(|| super::bounded_read::ArchiveArtifactMissing::new("entry offset"))?;
            return Ok(entry.take_data());
        }
        let filename = entry_id.filename_short();
        super::bounded_read::check_length(
            "filename",
            filename.len() as u64,
            limits.filename_bytes,
        )?;
        super::native_read::read_loose(
            current.view.inherit(&operation)?,
            self.unapplied_files_path.join(filename),
            limits,
        )
        .await
    }

    pub async fn get_file<B: Borrow<BlockIdExt> + Hash>(
        &self,
        handle: &BlockHandle,
        entry_id: &PackageEntryId<B>,
    ) -> Result<Vec<u8>> {
        let _lock = match &entry_id {
            PackageEntryId::Block(_) => handle.block_file_lock().read().await,
            PackageEntryId::Proof(_) => handle.proof_file_lock().read().await,
            PackageEntryId::ProofLink(_) => handle.proof_file_lock().read().await,
            _ => fail!("Unsupported package entry"),
        };
        if handle.is_archived() {
            let file = self
                .get_package_entry(handle, entry_id, handle.is_key_block()?)
                .await?
                .ok_or_else(|| error!("{entry_id} is archived, but archive was not found"))?;
            return Ok(file.take_data());
        }
        match self.read_temp_file(entry_id).await {
            Ok((_filename, data)) => Ok(data),
            Err(e) => {
                match &entry_id {
                    PackageEntryId::Block(_) => handle.reset_data(),
                    PackageEntryId::Proof(_) => handle.reset_proof(),
                    PackageEntryId::ProofLink(_) => handle.reset_proof_link(),
                    _ => (),
                }
                log::error!(target: TARGET, "Error getting file: {e}");
                Err(e)
            }
        }
    }

    pub async fn move_to_archive(
        &self,
        handle: &BlockHandle,
        mut on_success: impl FnMut() -> Result<()>,
    ) -> Result<()> {
        // Compatibility entry point: the caller defines the synchronous
        // completion semantics. It does not imply a metadata WAL barrier.
        self.move_to_archive_with_completion(handle, || std::future::ready(on_success())).await
    }

    /// The owned caller can wait for its actual metadata WAL before loose
    /// evidence is removed. The callback must not claim durability on enqueue.
    pub async fn move_to_archive_with_completion<F, Fut>(
        &self,
        handle: &BlockHandle,
        mut on_success: F,
    ) -> Result<()>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let _migration = self.db.repair_protection().deletion().await;
        let _routing = handle.archive_routing_lock().lock().await;
        if handle.is_archived() {
            return Ok(());
        }
        let _owner = handle
            .try_begin_archive_migration()
            .ok_or_else(|| error!("Archive migration already active for {}", handle.id()))?;

        let proof_inited = handle.has_proof();
        let prooflink_inited = handle.has_proof_link();
        let data_inited = handle.has_data();

        if data_inited && !(proof_inited || prooflink_inited) {
            fail!(
                "Can't move block {} to archive: proof are not stored (proof = {}, prooflink = {})",
                handle.id(),
                proof_inited,
                prooflink_inited
            );
        }

        let proof_filename = if proof_inited {
            let _lock = handle.proof_file_lock().write().await;
            self.move_file_to_archives(handle, &PackageEntryId::Proof(handle.id())).await?
        } else if prooflink_inited {
            let _lock = handle.proof_file_lock().write().await;
            self.move_file_to_archives(handle, &PackageEntryId::ProofLink(handle.id())).await?
        } else {
            None
        };
        let block_filename = if data_inited {
            let _lock = handle.block_file_lock().write().await;
            self.move_file_to_archives(handle, &PackageEntryId::Block(handle.id())).await?
        } else {
            None
        };

        on_success().await?;

        Self::remove(handle, proof_filename, block_filename).await
    }

    async fn remove(
        handle: &BlockHandle,
        proof_filename: Option<PathBuf>,
        block_filename: Option<PathBuf>,
    ) -> Result<()> {
        if let Some(filename) = proof_filename {
            let _lock = handle.proof_file_lock().write().await;
            tokio::fs::remove_file(&filename)
                .await
                .map_err(|err| error!("Cannot remove file with proof {:?}: {}", filename, err))?;
        }
        if let Some(filename) = block_filename {
            let _lock = handle.block_file_lock().write().await;
            tokio::fs::remove_file(&filename)
                .await
                .map_err(|err| error!("Cannot remove file with block {:?}: {}", filename, err))?;
        }
        Ok(())
    }

    pub async fn remove_file(&self, handle: &BlockHandle) -> Result<()> {
        let _deletion = self.db.repair_protection().deletion().await;
        if self.db.repair_protection().artifact(handle.id()) {
            return Ok(());
        }
        let proof_filename = if handle.has_proof_link() {
            let entry_id = PackageEntryId::ProofLink(handle.id());
            log::debug!(target: TARGET, "Remove unapplied proof link file: {}", entry_id);
            Some(self.unapplied_files_path.join(entry_id.filename_short()))
        } else if handle.has_proof() {
            let entry_id = PackageEntryId::Proof(handle.id());
            log::debug!(target: TARGET, "Remove unapplied proof file: {}", entry_id);
            Some(self.unapplied_files_path.join(entry_id.filename_short()))
        } else {
            None
        };
        let entry_id = PackageEntryId::Block(handle.id());
        log::debug!(target: TARGET, "Remove unapplied block file: {}", entry_id);
        let block_filename = Some(self.unapplied_files_path.join(entry_id.filename_short()));
        Self::remove(handle, proof_filename, block_filename).await
    }

    pub async fn clean_unapplied_files(&self, ids: &[BlockIdExt]) {
        const MAX_SLOT_MS: u128 = 500;
        fn parse_entry(entry: &tokio::fs::DirEntry) -> Result<(ShardIdent, u32)> {
            let (workchain_id, shard_prefix_tagged, seq_no) = parse_short_filename(
                &entry.file_name().into_string().map_err(|_| error!("unreadable file name"))?,
            )?;
            Ok((ShardIdent::with_tagged_prefix(workchain_id, shard_prefix_tagged)?, seq_no))
        }
        let mut state = match tokio::fs::read_dir(self.unapplied_files_path.as_path()).await {
            Err(err) => {
                log::warn!("clean_unapplied_files: cannot get directory list: {} ", err);
                return;
            }
            Ok(state) => state,
        };
        let start = Instant::now();
        loop {
            if start.elapsed().as_millis() > MAX_SLOT_MS {
                break;
            }
            let entry = match state.next_entry().await {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                Err(err) => {
                    log::warn!("clean_unapplied_files: next_entry: {}", err);
                    continue;
                }
            };
            match parse_entry(&entry) {
                Ok((shard, seq_no)) => {
                    for id in ids {
                        if shard.intersect_with(id.shard()) && (seq_no < id.seq_no()) {
                            let _deletion = self.db.repair_protection().deletion().await;
                            if self.db.repair_protection().artifact_position(&shard, seq_no) {
                                continue;
                            }
                            if let Err(err) = tokio::fs::remove_file(entry.path()).await {
                                log::warn!(
                                    "clean_unapplied_files: cannot remove {:?}: {}",
                                    entry.path(),
                                    err
                                );
                            }
                        }
                    }
                }
                Err(err) => log::warn!(
                    "clean_unapplied_files: wrong file name: {:?}: {}",
                    entry.path(),
                    err
                ),
            }
        }
    }

    pub async fn get_archive_id(&self, mc_seq_no: u32, shard: &ShardIdent) -> Option<u64> {
        let current = self.snapshot();
        if let Err(e) = current.file_maps.files().ensure_open(mc_seq_no).await {
            // Neither another slice nor the key archive has the blocks.
            log::warn!(target: TARGET, "No archive for {mc_seq_no}: {e}");
            return None;
        }
        if let Some(id) = current.file_maps.files().get_closest_archive_id(mc_seq_no, shard).await {
            Some(id)
        } else if shard.is_masterchain() {
            current.file_maps.key_files().get_closest_archive_id(mc_seq_no, shard).await
        } else {
            None
        }
    }

    pub async fn get_archive_slice(
        &self,
        archive_id: u64,
        offset: u64,
        limit: u32,
    ) -> Result<Vec<u8>> {
        let current = self.snapshot();
        let operation = current.view.enter()?;
        super::bounded_read::check_length(
            "range",
            u64::from(limit),
            super::bounded_read::ARCHIVE_RANGE_MAX_BYTES,
        )?;
        let slice = archive_id as u32;
        current.file_maps.files().ensure_readable(slice, slice)?;
        let fd = match self
            .get_file_desc_in(&operation, &PackageId::for_block(archive_id as u32))
            .await?
        {
            Some(file_desc) => file_desc,
            None => {
                match self
                    .get_file_desc_in(
                        &operation,
                        &PackageId::for_key_block(archive_id as u32 / KEY_ARCHIVE_PACKAGE_SIZE),
                    )
                    .await?
                {
                    Some(key_file_desc) => key_file_desc,
                    None => fail!("Archive not found"),
                }
            }
        };
        fd.archive_slice().get_slice_in(&operation, archive_id, offset, limit).await
    }

    /// Sums the main node DB (which always lives here regardless of mode)
    /// and any extra DBs known to the provider (epoch DBs in archival mode).
    pub fn rocksdb_memory_usage(&self) -> crate::RocksDbMemoryUsage {
        let current = self.snapshot();
        let mut usage = self.db.memory_usage();
        usage += current.db_provider.memory_usage();
        usage
    }

    #[cfg(any(test, feature = "integration-test-support"))]
    pub fn test_archive_view(&self) -> ArchiveView {
        let current = self.snapshot();
        current.view.clone()
    }

    #[cfg(any(test, feature = "integration-test-support"))]
    pub fn test_pause_gc_selection(
        &self,
    ) -> (tokio::sync::oneshot::Receiver<Vec<u32>>, Arc<tokio::sync::Notify>) {
        let current = self.snapshot();
        current.file_maps.files().test_pause_gc_selection()
    }

    pub async fn gc(&self, last_unneeded_key_block: &BlockIdExt) {
        let current = self.snapshot();
        let Ok(_admission) = current.view.enter() else {
            return;
        };
        if let Err(e) = current.file_maps.files().gc(last_unneeded_key_block).await {
            log::info!(target: TARGET, "archive_manager gc is error: {:?}", e);
        }
    }

    async fn get_package_entry<B: Borrow<BlockIdExt> + Hash>(
        &self,
        handle: &BlockHandle,
        entry_id: &PackageEntryId<B>,
        is_key: bool,
    ) -> Result<Option<PackageEntry>> {
        let package_id = self.get_package_id(get_mc_seq_no(handle), is_key).await?;
        let fd = self
            .get_file_desc(&package_id, false)
            .await?
            .ok_or_else(|| error!("file descriptor was not found for {:?}", package_id))?;
        let pi = fd.archive_slice().get_file(handle, entry_id).await?.ok_or_else(|| {
            error!(
                "file was not read for {:?}, entry {entry_id}, handle {} \
                     (is_archived={}, has_data={}, has_proof={}, has_proof_link={})",
                fd.id(),
                handle.id(),
                handle.is_archived(),
                handle.has_data(),
                handle.has_proof(),
                handle.has_proof_link(),
            )
        })?;
        Ok(Some(pi))
    }

    async fn move_file_to_archives<B: Borrow<BlockIdExt> + Hash>(
        &self,
        handle: &BlockHandle,
        entry_id: &PackageEntryId<B>,
    ) -> Result<Option<PathBuf>> {
        let _tc =
            time_checker!(|| format!("move_file_to_archives {}", entry_id.filename_short()), 100);
        log::debug!(target: TARGET, "Moving entry to archive: {}", entry_id.filename_short());
        let _rt_tc = time_checker!(
            || format!("move_file_to_archives read_temp {}", entry_id.filename_short()),
            50
        );
        let (filename, data) = match self.read_temp_file(entry_id).await {
            Err(e) => {
                // this case if file is already moved
                if self.get_package_entry(handle, entry_id, false).await?.is_none() {
                    return Err(e);
                }
                if handle.is_key_block()?
                    && self.get_package_entry(handle, entry_id, true).await?.is_none()
                {
                    return Err(e);
                }
                return Ok(None);
            }
            Ok(read) => read,
        };
        drop(_rt_tc);
        let data = {
            let _t = time_checker!(
                || format!("add_block_data_to_package(false) {}", entry_id.filename_short()),
                50
            );
            self.add_block_data_to_package(data, handle, entry_id, false).await?
        };
        if handle.is_key_block()? {
            let _t = time_checker!(
                || format!("add_block_data_to_package(true) {}", entry_id.filename_short()),
                50
            );
            self.add_block_data_to_package(data, handle, entry_id, true).await?;
        }
        Ok(Some(filename))
    }

    pub async fn add_block_data_to_package<B: Borrow<BlockIdExt> + Hash>(
        &self,
        data: Vec<u8>,
        handle: &BlockHandle,
        entry_id: &PackageEntryId<B>,
        key_archive: bool,
    ) -> Result<Vec<u8>> {
        let current = self.snapshot();
        let _admission = current.view.enter()?;
        let _mutation = self.db.repair_protection().artifact_mutation().await;
        self.check_repair_write(entry_id, &data)?;
        let mc_seq_no = get_mc_seq_no(handle);
        let is_key = handle.is_key_block()?;
        let package_id = {
            let _t = time_checker!(
                || format!("get_package_id_force mc={mc_seq_no} key_arch={key_archive}"),
                30
            );
            self.get_package_id_force(mc_seq_no, key_archive, is_key).await?
        };
        log::debug!(
            target: TARGET,
            "PackageId for ({},{},{}) (mc_seq_no = {}, key block = {:?}) is {:?}",
            handle.id().shard().workchain_id(),
            handle.id().shard().shard_prefix_as_str_with_tag(),
            handle.id().seq_no(),
            mc_seq_no,
            is_key,
            package_id
        );
        let fd = {
            let _t = time_checker!(|| format!("get_file_desc {package_id:?}"), 30);
            self.get_file_desc(&package_id, true)
                .await?
                .ok_or_else(|| error!("Expected some value for {package_id:?}"))?
        };
        if fd.update_block_ranges(handle) {
            let _t = time_checker!(|| format!("file_map.update {package_id:?}"), 30);
            let file_map =
                if key_archive { current.file_maps.key_files() } else { current.file_maps.files() };
            file_map.update(fd.id().id(), &fd).await?;
        }
        let _t = time_checker!(
            || format!("archive_slice.add_file {} {}", package_id.id(), entry_id.filename_short()),
            30
        );
        fd.archive_slice().add_file(handle, entry_id, data).await
    }

    async fn read_temp_file<B: Borrow<BlockIdExt>>(
        &self,
        entry_id: &PackageEntryId<B>,
    ) -> Result<(PathBuf, Vec<u8>)> {
        let temp_filename = self.unapplied_files_path.join(entry_id.filename_short());
        let data = tokio::fs::read(&temp_filename).await.map_err(|error| {
            if error.kind() == ErrorKind::NotFound {
                error!("File {} not found in archive: {error}", temp_filename.display())
            } else {
                error!("Error reading file {}: {error}", temp_filename.display())
            }
        })?;
        if data.is_empty() {
            fail!(
                "Read temp file {} ({entry_id}) is corrupted! It cannot have zero length!",
                temp_filename.display()
            )
        }
        Ok((temp_filename, data))
    }

    /// Existing descriptor lookup for an already-admitted read; never creates.
    async fn get_file_desc_in(
        &self,
        parent: &ArchiveOperation,
        id: &PackageId,
    ) -> Result<Option<Arc<FileDescription>>> {
        let current = self.snapshot();
        let operation = current.view.inherit(parent)?;
        let resolved = match id.package_type() {
            PackageType::KeyBlocks => super::db_provider::ResolvedArchive {
                provider: current.view.binding().clone(),
                root_path: self.db_root_path.clone(),
                operation: current.view.inherit(&operation)?,
            },
            PackageType::Blocks => {
                let Some(resolved) =
                    current.db_provider.resolve_for_read(&operation, id.id()).await?
                else {
                    return Ok(None);
                };
                resolved
            }
        };
        let found = current.file_maps.get(id.package_type()).get(id.id()).await;
        let _checked = resolved.operation.view().inherit(&resolved.operation)?;
        Ok(found.filter(|fd| !fd.deleted()))
    }

    async fn get_file_desc(
        &self,
        id: &PackageId,
        force_create: bool,
    ) -> Result<Option<Arc<FileDescription>>> {
        let current = self.snapshot();
        if let Some(fd) = current.file_maps.get(id.package_type()).get(id.id()).await {
            if fd.deleted() {
                return Ok(None);
            }
            return Ok(Some(fd));
        }
        if force_create {
            let _guard = self.create_slice_mutex.lock().await;
            if let Some(fd) = current.file_maps.get(id.package_type()).get(id.id()).await {
                if fd.deleted() {
                    return Ok(None);
                }
                return Ok(Some(fd));
            }
            Ok(Some(self.add_file_desc(id).await?))
        } else {
            Ok(None)
        }
    }

    async fn add_file_desc(&self, id: &PackageId) -> Result<Arc<FileDescription>> {
        let current = self.snapshot();
        let operation = current.view.enter()?;
        let file_map = current.file_maps.get(id.package_type());
        assert!(file_map.get(id.id()).await.is_none());
        file_map.ensure_not_removing(id.id())?;
        let resolved = match id.package_type() {
            PackageType::KeyBlocks => super::db_provider::ResolvedArchive {
                provider: current.view.binding().clone(),
                root_path: self.db_root_path.clone(),
                operation: current.view.inherit(&operation)?,
            },
            PackageType::Blocks => current.db_provider.db_for_archive(&operation, id.id()).await?,
        };
        let slice_db = resolved.provider.db().clone();
        let slice_root_path = resolved.root_path.clone();
        super::recovery_guard::ensure_slice_clear(
            slice_db.db(),
            &slice_root_path,
            id.id(),
            matches!(id.package_type(), PackageType::KeyBlocks),
        )?;
        let dir = slice_root_path.join(id.path());
        tokio::fs::create_dir_all(&dir).await?;
        if let Some(slice) = self.open_unindexed_slice(&resolved, id, false).await? {
            return self.register_slice(file_map, id, slice).await;
        }
        let archive_slice = ArchiveSlice::new_empty(
            resolved.provider.clone(),
            &resolved.operation,
            slice_root_path,
            id.id(),
            id.package_type(),
            self.shard_split_depth.load(Ordering::Relaxed),
            #[cfg(feature = "telemetry")]
            self.telemetry.clone(),
            self.allocated.clone(),
        )
        .await?;
        self.register_slice(file_map, id, archive_slice).await
    }

    /// The tables of a slice can be in another database than its index entry, so
    /// a power loss may take the entry alone. The slice is then used as it is,
    /// under the same checks as at a start: its tables describe its packages.
    async fn open_unindexed_slice(
        &self,
        resolved: &super::db_provider::ResolvedArchive,
        id: &PackageId,
        finalized: bool,
    ) -> Result<Option<ArchiveSlice>> {
        if !tables_hold_data(resolved.provider.db(), id.package_type(), id.id())? {
            return Ok(None);
        }
        log::warn!(
            target: TARGET,
            "Archive slice {} has data but no index entry. It is put back into the index",
            id.id()
        );
        ArchiveSlice::open_existing(
            self.db.repair_protection(),
            resolved.provider.clone(),
            &resolved.operation,
            resolved.root_path.clone(),
            id.id(),
            id.package_type(),
            finalized,
            #[cfg(feature = "telemetry")]
            self.telemetry.clone(),
            self.allocated.clone(),
        )
        .await
        .map(Some)
        .map_err(|e| {
            let message = format!("Archive slice {} has data but no index entry: {e}", id.id());
            e.context(message)
        })
    }

    /// Puts a slice into the index. What its tables hold is made durable first
    /// and the entry before any data, because they can be in two databases: an
    /// entry without tables, or data without an entry, would block the slice.
    async fn register_slice(
        &self,
        file_map: &FileMap,
        id: &PackageId,
        slice: ArchiveSlice,
    ) -> Result<Arc<FileDescription>> {
        slice.sync_index()?;
        let ranges = slice.rebuild_block_ranges()?;
        let fd = Arc::new(FileDescription::with_data(id.clone(), slice, false, ranges));
        file_map
            .put(
                id.id(),
                Arc::clone(&fd),
                #[cfg(feature = "telemetry")]
                &self.telemetry,
                &self.allocated,
            )
            .await?;
        Ok(fd)
    }

    async fn get_package_id(&self, mc_seq_no: u32, is_key: bool) -> Result<PackageId> {
        let current = self.snapshot();
        if is_key {
            let id = mc_seq_no / KEY_ARCHIVE_PACKAGE_SIZE;
            current.file_maps.key_files().ensure_readable(id, id)?;
            Ok(PackageId::for_key_block(id))
        } else {
            current.file_maps.files().ensure_open(mc_seq_no).await?;
            let package_id = current
                .file_maps
                .files()
                .get_closest_id(mc_seq_no)
                .await
                .ok_or_else(|| error!("Package not found for seq_no: {}", mc_seq_no))?;
            Ok(PackageId::for_block(package_id))
        }
    }

    async fn get_package_id_force(
        &self,
        mc_seq_no: u32,
        key_archive: bool,
        is_key: bool,
    ) -> Result<PackageId> {
        let current = self.snapshot();
        if is_key && key_archive {
            let id = mc_seq_no / KEY_ARCHIVE_PACKAGE_SIZE;
            current.file_maps.key_files().ensure_readable(id, id)?;
            return Ok(PackageId::for_key_block(id));
        }
        let files = current.file_maps.files();
        let mut package_id = mc_seq_no;
        if !is_key {
            package_id -= mc_seq_no % ARCHIVE_SLICE_SIZE;
            if let Some(found_package_id) = files.get_closest_id(mc_seq_no).await {
                if package_id < found_package_id {
                    package_id = found_package_id;
                }
            }
        }
        files.ensure_readable(package_id, mc_seq_no)?;
        Ok(PackageId::for_block(package_id))
    }

    /// Register the authenticated group's slice before its MC and shard packages
    /// are imported concurrently. Non-key groups retain normal slice selection.
    /// This reserves metadata only: failed imports may leave an empty descriptor,
    /// which a retry reuses; package contents and completion are not committed here.
    pub async fn prepare_import_group(
        &self,
        archive_id: u32,
        starts_with_key_block: bool,
    ) -> Result<()> {
        let current = self.snapshot();
        let _admission = current.view.enter()?;
        let _registration = self.db.repair_protection().deletion().await;
        if self.db.repair_protection().archive_range(0, None) {
            fail!("Archive regrouping conflicts with repair custody");
        }
        let slice_id = self.get_package_id_force(archive_id, false, starts_with_key_block).await?;
        self.get_or_create_import_desc(&slice_id, ShardIdent::masterchain().prefix_len()).await?;
        Ok(())
    }

    pub async fn import_package(
        &self,
        source_path: &Path,
        archive_id: u32,
        shard: &ShardIdent,
        entries: &[ImportEntry],
        move_file: bool,
        contains_key_block: bool,
    ) -> Result<()> {
        let current = self.snapshot();
        let _admission = current.view.enter()?;
        let replacement = self.db.repair_protection().deletion().await;
        if self.db.repair_protection().archive_range(0, None) {
            fail!("Archive package replacement conflicts with persistent repair custody");
        }
        let slice_id = self.get_package_id_force(archive_id, false, contains_key_block).await?;
        let fd = self.get_or_create_import_desc(&slice_id, shard.prefix_len()).await?;

        let pkg_id = PackageId::for_block(archive_id);
        let target_path = pkg_id.full_path(fd.archive_slice().db_root_path(), shard)?;

        let temporary = fd.archive_slice().db_root_path().join(Self::IMPORT_TEMPORARY);
        let source = source_path.to_path_buf();
        // The guard goes with the files: a cancelled import still finishes this
        // step before another one can use the same names.
        let (file_size, _replacement) = tokio::task::spawn_blocking(move || {
            let size = place_imported_package(&source, &target_path, &temporary, move_file)?;
            Ok::<_, anyhow::Error>((size, replacement))
        })
        .await
        .map_err(|e| error!("Package import task failed: {e}"))??;

        fd.archive_slice().import_package_entries(archive_id, &shard, file_size, entries).await?;

        let file_map = current.file_maps.get(PackageType::Blocks);
        let mut ranges_updated = false;
        for entry in entries {
            if let Some(meta) = &entry.block_meta {
                ranges_updated |= fd.update_block_ranges_raw(
                    &meta.shard,
                    meta.seq_no,
                    meta.gen_utime,
                    meta.end_lt,
                );
            }
        }
        if ranges_updated {
            file_map.update(fd.id().id(), &fd).await?;
        }
        // A moved source is gone, so the index must last like the file. The
        // slice may be in the database of an epoch.
        fd.archive_slice().sync_index()?;
        self.db.sync_wal()
    }

    async fn get_or_create_import_desc(
        &self,
        id: &PackageId,
        shard_split_depth: u8,
    ) -> Result<Arc<FileDescription>> {
        let current = self.snapshot();
        if let Some(fd) = current.file_maps.get(id.package_type()).get(id.id()).await {
            if !fd.deleted() {
                return Ok(fd);
            }
        }
        let _guard = self.create_slice_mutex.lock().await;
        if let Some(fd) = current.file_maps.get(id.package_type()).get(id.id()).await {
            if !fd.deleted() {
                return Ok(fd);
            }
        }
        self.add_file_desc_for_import(id, shard_split_depth).await
    }

    async fn add_file_desc_for_import(
        &self,
        id: &PackageId,
        shard_split_depth: u8,
    ) -> Result<Arc<FileDescription>> {
        let current = self.snapshot();
        let operation = current.view.enter()?;
        let file_map = current.file_maps.get(id.package_type());
        file_map.ensure_not_removing(id.id())?;
        let resolved = match id.package_type() {
            PackageType::KeyBlocks => super::db_provider::ResolvedArchive {
                provider: current.view.binding().clone(),
                root_path: self.db_root_path.clone(),
                operation: current.view.inherit(&operation)?,
            },
            PackageType::Blocks => current.db_provider.db_for_archive(&operation, id.id()).await?,
        };
        let slice_db = resolved.provider.db().clone();
        let slice_root_path = resolved.root_path.clone();
        super::recovery_guard::ensure_slice_clear(
            slice_db.db(),
            &slice_root_path,
            id.id(),
            matches!(id.package_type(), PackageType::KeyBlocks),
        )?;
        let dir = slice_root_path.join(id.path());
        tokio::fs::create_dir_all(&dir).await?;
        // Finalized like a new one, so no imported package is cut.
        if let Some(slice) = self.open_unindexed_slice(&resolved, id, true).await? {
            return self.register_slice(file_map, id, slice).await;
        }
        let archive_slice = ArchiveSlice::new_for_import(
            resolved.provider.clone(),
            &resolved.operation,
            slice_root_path,
            id.id(),
            id.package_type(),
            shard_split_depth,
            #[cfg(feature = "telemetry")]
            self.telemetry.clone(),
            self.allocated.clone(),
        )
        .await?;
        self.register_slice(file_map, id, archive_slice).await
    }

    /// A truncation rewrites the archive and needs every file of it. So it is
    /// refused, before anything changes, while a slice is closed.
    pub fn check_truncation(&self) -> Result<()> {
        let current = self.snapshot();
        for files in [current.file_maps.files(), current.file_maps.key_files()] {
            files.ensure_all_open().map_err(|e| {
                error!(
                    "Cannot truncate the archive: {e}. The log of the start names the cause. If \
                    rows of its tables are lost, restore the whole database"
                )
            })?;
        }
        Ok(())
    }

    pub async fn trunc(&self, selection: Arc<TruncationSelection>) -> Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = selection;
            fail!("Durable archive truncation requires Linux");
        }
        #[cfg(target_os = "linux")]
        {
            let _serial = self.recovery_mutex.lock().await;
            self.check_truncation()?;
            let current = self.snapshot();
            let protection = self.db.repair_protection().clone();
            {
                let _check = protection.deletion().await;
                if protection.archive_range(0, None) {
                    fail!("Archive truncation conflicts with repair custody");
                }
            }
            let domain = current.view.binding().domain().clone();
            let closed = domain.close(current.view.epoch())?;
            closed.wait().await;
            let participants = current.db_provider.recovery_participants()?;
            let execution = domain.begin_recovery(current.view.epoch(), &participants.bindings)?;
            execution.wait_for_old_io().await?;
            execution
                .retire_packages()?
                .await
                .map_err(|e| error!("Archive retirement failed: {e}"))??
                .consume(|_| Ok(()))?;
            let ledger = self.db.db().cf_handle("repair_dependency_leases_v1").is_some();
            use super::recovery_root::{FactoryMode, Policy};
            let policy = match (self.factory, ledger) {
                (FactoryMode::Node, _) => Policy::Node,
                (FactoryMode::Standalone, true) => Policy::StandaloneWithLedger,
                (FactoryMode::Standalone, false) => Policy::StandaloneWithoutLedger,
            };
            policy.check_environment(self.factory, ledger)?;
            let deletion = protection.deletion().await;
            let mutation = protection.artifact_mutation().await;
            let receipt = execution
                .spawn_recovery_phase(move || {
                    let _guards = (mutation, deletion);
                    let plan =
                        super::recovery_producer::Plan::new(&participants.providers, &selection)?;
                    let root = plan.produce(policy)?;
                    Ok(Some(super::recovery_worker::recover_live(participants.providers, root)?))
                })?
                .await
                .map_err(|e| error!("Native archive truncation failed: {e}"))??;
            let mut completion = None;
            receipt.consume(|value| {
                completion = value.take();
                Ok(())
            })?;
            let startup = execution.begin_rebuild(
                completion.ok_or_else(|| error!("Missing recovery completion"))?,
                current.view.binding(),
            )?;
            let db_provider = current.db_provider.rebuilt(&startup)?;
            let file_maps = FileMaps::new(
                self.db.clone(),
                &startup,
                &self.db_root_path,
                &db_provider,
                self.last_unneeded_key_block,
                #[cfg(feature = "telemetry")]
                &self.telemetry,
                &self.allocated,
            )
            .await?;
            let published =
                Arc::new(PublishedArchive { view: startup.view(), file_maps, db_provider });
            drop(startup);
            execution.publish(|| {
                *self.published.write().unwrap_or_else(|error| error.into_inner()) = published;
            })
        }
    }

    pub async fn lookup_block_by_seqno(
        &self,
        prefix: &AccountIdPrefixFull,
        seqno: u32,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        if let Some(fd) =
            self.lookup_file_descr_by(prefix, &mut |br| br.compare_seqno(&seqno)).await?
        {
            return fd.archive_slice().lookup_block_by_seqno(prefix, seqno).await;
        }
        Ok(None)
    }

    pub async fn lookup_block_by_lt(
        &self,
        prefix: &AccountIdPrefixFull,
        lt: u64,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        if let Some(fd) = self.lookup_file_descr_by(prefix, &mut |br| br.compare_lt(&lt)).await? {
            return fd.archive_slice().lookup_block_by_lt(prefix, lt).await;
        }
        Ok(None)
    }

    pub async fn lookup_blocks_by_utime<'a>(
        &self,
        prefix: &AccountIdPrefixFull,
        utime: u32,
        f: Box<dyn FnMut(BlockIdExt, Vec<u8>) -> Result<bool> + Send + 'a>,
    ) -> Result<()> {
        if let Some(fd) =
            self.lookup_file_descr_by(prefix, &mut |br| br.compare_utime(&utime)).await?
        {
            return fd.archive_slice().lookup_blocks_by_utime(prefix, utime, f).await;
        }
        Ok(())
    }

    pub async fn get_max_mc_seqno(&self) -> Option<u32> {
        let current = self.snapshot();
        let fd = current.file_maps.files().get_closest(u32::MAX).await?;
        let guard = fd.blocks_ranges().get(&ShardIdent::masterchain())?;
        Some(guard.val().max_seqno.load(Ordering::Relaxed))
    }

    pub async fn get_max_key_block_seqno(&self) -> Option<u32> {
        let current = self.snapshot();
        let fd = current.file_maps.key_files().get_closest(u32::MAX).await?;
        let guard = fd.blocks_ranges().get(&ShardIdent::masterchain())?;
        Some(guard.val().max_seqno.load(Ordering::Relaxed))
    }

    pub async fn lookup_proof_by_seqno(
        &self,
        prefix: &AccountIdPrefixFull,
        seqno: u32,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        if let Some(fd) =
            self.lookup_file_descr_by(prefix, &mut |br| br.compare_seqno(&seqno)).await?
        {
            return fd.archive_slice().lookup_proof_by_seqno(prefix, seqno).await;
        }
        Ok(None)
    }

    async fn lookup_file_descr_by<F>(
        &self,
        prefix: &AccountIdPrefixFull,
        compare: &mut F,
    ) -> Result<Option<Arc<FileDescription>>>
    where
        F: FnMut(&BlockRanges) -> std::cmp::Ordering + Send,
    {
        let current = self.snapshot();
        current
            .file_maps
            .files()
            .get_closest_by(|blocks_ranges| {
                let mut result = std::cmp::Ordering::Less;
                if prefix.workchain_id == MASTERCHAIN_ID {
                    if let Some(g) = blocks_ranges.get(&ShardIdent::masterchain()) {
                        log::trace!(target: TARGET, "mc ranges {}", g.val());
                        result = compare(g.val());
                    }
                } else {
                    // We have full prefix so it is need to find proper shard
                    for i in 0..=60 {
                        let info =
                            blocks_ranges.get(&prefix.shard_ident_with_len(i).unwrap_or_default());
                        if let Some(g) = info {
                            result = compare(g.val());
                            log::trace!(
                                target: TARGET,
                                "shard {} ranges {}",
                                prefix.shard_ident_with_len(i).unwrap(),
                                g.val()
                            );
                            if result == std::cmp::Ordering::Equal {
                                return result;
                            }
                        }
                    }
                }
                result
            })
            .await
    }
}

#[cfg(test)]
#[path = "../tests/test_archive_manager.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/test_archive_recovery_guard_manager.rs"]
mod recovery_guard_tests;
