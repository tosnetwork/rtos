// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! A power loss while a slice is created, with its tables and its index entry
//! in one database or in two.
use super::{import_interrupted::write_package, *};
use crate::archives::{
    archive_manager::{ImportBlockMeta, ImportEntry},
    db_provider::{ArchiveDbProvider, EpochDbProvider},
    epoch::{ArchivalModeConfig, EpochRouter},
    package_entry_meta_db::PackageEntryMeta,
    truncation_selection::TruncationSelection,
};
use rtos_block::fail;

const SLICE: u32 = ARCHIVE_SLICE_SIZE;
const TABLES: [&str; 4] = ["entry_meta_db_", "offsets_db_", "status_db_", "block_index_db_"];

struct Net {
    manager: ArchiveManager,
    db: Arc<RocksDb>,
    router: Option<Arc<EpochRouter>>,
}

impl Net {
    async fn open(root: &Path, epochs: bool) -> Result<Self> {
        let db = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
        let binding = db.bind_archive_domain(crate::archives::context::ArchiveDomain::new())?;
        let startup = binding.view()?.enter()?;
        let path = Arc::new(root.to_path_buf());
        let router = if epochs {
            let config = ArchivalModeConfig {
                epoch_size: 2 * SLICE,
                new_epochs_path: root.join("epochs"),
                existing_epochs: vec![],
            };
            Some(Arc::new(EpochRouter::new(&config, &startup).await?))
        } else {
            None
        };
        let provider: Arc<dyn ArchiveDbProvider> = match &router {
            Some(router) => Arc::new(EpochDbProvider::new(router.clone())),
            None => Arc::new(SingleDbProvider::new(binding.clone(), path.clone())),
        };
        let manager = ArchiveManager::with_data(
            binding,
            &startup,
            path,
            provider,
            0,
            Arc::new(AtomicU8::new(0)),
            #[cfg(feature = "telemetry")]
            Arc::new(StorageTelemetry::default()),
            Arc::new(StorageAlloc::default()),
        )
        .await?;
        Ok(Self { manager, db, router })
    }

    /// The database of the tables of the slice `key`.
    fn tables(&self, key: u32) -> Arc<RocksDb> {
        match &self.router {
            Some(router) => router.resolve(key).unwrap().db().clone(),
            None => self.db.clone(),
        }
    }

    async fn put(&self, handle: &Arc<BlockHandle>, done: impl FnMut() -> Result<()>) -> Result<()> {
        let id = handle.id();
        self.manager.add_file(&PackageEntryId::Proof(id), &seqno_of(handle).to_le_bytes()).await?;
        self.manager.move_to_archive(handle, done).await?;
        handle.set_archived();
        Ok(())
    }
}

fn seqno_of(handle: &BlockHandle) -> u32 {
    handle.id().seq_no()
}

fn package(root: &Path, epochs: bool, seqno: u32) -> PathBuf {
    let epoch = seqno / (2 * SLICE);
    let root = if epochs { root.join(format!("epochs/epoch_{epoch}")) } else { root.to_path_buf() };
    PackageId::for_block(seqno - seqno % 100).full_path(root, &ShardIdent::masterchain()).unwrap()
}

/// Handles kept apart from what is lost.
struct Handles(Arc<RocksDb>);
impl Handles {
    fn new(dir: &Path) -> Result<Self> {
        Ok(Self(RocksDb::new(dir, "handles", None, AccessType::ReadWrite)?))
    }
    fn get(&self, id: BlockIdExt, mc_seqno: u32) -> Result<Arc<BlockHandle>> {
        let (handles, _) = create_block_handle_storage(self.0.clone());
        let meta = BlockMeta::with_data(0, 0, 0, mc_seqno, 0);
        let handle = handles.create_handle(id, meta, None)?.unwrap();
        handle.set_proof();
        handle.set_block_applied();
        Ok(handle)
    }
    fn block(&self, seqno: u32) -> Result<Arc<BlockHandle>> {
        self.get(block(seqno), 0)
    }
}

async fn import(net: &Net, source: &Path, seqno: u32, move_file: bool) -> Result<()> {
    let id = block(seqno);
    write_package(source, &[(&PackageEntryId::Proof(&id), &seqno.to_le_bytes())])?;
    let first = seqno - seqno % 100;
    net.manager.prepare_import_group(first, false).await?;
    let entry = |entry_id, offset, block_meta| ImportEntry { entry_id, offset, block_meta };
    let meta = ImportBlockMeta {
        seq_no: seqno,
        shard: ShardIdent::masterchain(),
        gen_utime: 1,
        end_lt: 1,
        mc_ref_seq_no: seqno,
    };
    let entries = [entry(PackageEntryId::Proof(id), 0, Some(meta))];
    let shard = ShardIdent::masterchain();
    net.manager.import_package(source, first, &shard, &entries, move_file, false).await
}

const CHILD_DIR: &str = "RTOS_SLICE_POWER_LOSS_DIR";
const CHILD_CASE: &str = "RTOS_SLICE_POWER_LOSS_CASE";

/// Syncs `db` and ends the process as soon as the table has a row.
fn cut_at_first_row(db: Arc<RocksDb>, tables: impl Fn() -> Option<Arc<RocksDb>> + Send + 'static) {
    std::thread::spawn(move || loop {
        let Some(from) = tables() else { continue };
        let family = if Arc::ptr_eq(&from, &db) && from.db().cf_handle("files").is_some() {
            "files".to_owned()
        } else {
            format!("offsets_db_{SLICE}")
        };
        let Some(cf) = from.db().cf_handle(&family) else { continue };
        let found = if family == "files" {
            from.db().get_cf(&cf, SLICE.to_le_bytes()).unwrap().is_some()
        } else {
            from.db().iterator_cf(&cf, rocksdb::IteratorMode::Start).next().is_some()
        };
        if found {
            db.sync_wal().unwrap();
            println!("\nCUT");
            std::process::abort();
        }
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slice_power_loss_child_entry() -> Result<()> {
    let Some(dir) = std::env::var_os(CHILD_DIR) else { return Ok(()) };
    let root = Path::new(&dir);
    let case = std::env::var(CHILD_CASE)?;
    let epochs = case.contains("epochs");
    let side = tempfile::tempdir()?;
    let handles = Handles::new(side.path())?;
    let net = Net::open(root, epochs).await?;
    net.put(&handles.block(1)?, || Ok(())).await?;
    net.db.sync_wal()?;
    net.tables(0).sync_wal()?;
    let source = root.join("source.pack");
    if case.contains("moved") {
        // The caller of an import that returned may rely on it.
        import(&net, &source, SLICE + 1, true).await?;
        assert!(!source.exists());
        println!("\nCUT");
        std::process::abort();
    }
    if case.contains("entry") {
        // The main database is synced right after the index entry is written.
        let db = net.db.clone();
        cut_at_first_row(db.clone(), move || Some(db.clone()));
    }
    if case.contains("import") {
        if case.contains("data") {
            // The tables are synced as soon as they name data.
            let tables = net.tables(SLICE);
            cut_at_first_row(tables.clone(), move || Some(tables.clone()));
        }
        import(&net, &source, SLICE + 1, false).await?;
    } else {
        // Before the main database is synced. The tables were, with the block.
        let cut = || {
            println!("\nCUT");
            std::process::abort()
        };
        if case.contains("data") {
            net.put(&handles.block(SLICE + 1)?, cut).await?;
        } else {
            net.put(&handles.block(SLICE + 1)?, || Ok(())).await?;
        }
    }
    std::thread::sleep(std::time::Duration::from_secs(20));
    println!("\nNOT CUT");
    Ok(())
}

fn lose_power(root: &Path, case: &str) -> Result<()> {
    let name = "slice_power_loss::slice_power_loss_child_entry";
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &format!("archives::file_maps::removal_tests::{name}")])
        .args(["--nocapture", "--test-threads=1"])
        .env(CHILD_DIR, root)
        .env(CHILD_CASE, case)
        .env("RTOS_CRASH_BUFFERED_WAL", "1")
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.contains("\nCUT"), "{case}: {stdout} {stderr}");
    assert!(!stdout.contains("NOT CUT"), "{case}");
    Ok(())
}

/// The tables have the status before the index names the slice, and the index
/// names it before the tables have data. The next start repairs a slice without
/// this order, so it is checked on what the power loss left.
fn check_order(root: &Path, epochs: bool) -> Result<()> {
    let main = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
    let tables = if epochs {
        let epoch = root.join(format!("epochs/epoch_{}", SLICE / (2 * SLICE)));
        RocksDb::new(&epoch, "archive_db", None, AccessType::ReadWrite)?
    } else {
        main.clone()
    };
    let has_rows = |table: &str| {
        let Some(cf) = tables.db().cf_handle(&format!("{table}{SLICE}")) else { return false };
        let found = tables.db().iterator_cf(&cf, rocksdb::IteratorMode::Start).next().is_some();
        found
    };
    let index = main.db().cf_handle("files").unwrap();
    let named = main.db().get_cf(&index, SLICE.to_le_bytes())?.is_some();
    if named && !has_rows("status_db_") {
        fail!("the index names a slice without tables");
    }
    if !named && has_rows("offsets_db_") {
        fail!("a slice with data is not in the index");
    }
    Ok(())
}

async fn check_use(root: &Path, epochs: bool, import_again: bool) -> Result<()> {
    let side = tempfile::tempdir()?;
    let handles = Handles::new(side.path())?;
    let (old, new) = (handles.block(1)?, handles.block(SLICE + 1)?);
    let net = Net::open(root, epochs).await?;
    if import_again {
        import(&net, &root.join("source.pack"), SLICE + 1, false).await?;
    } else {
        net.put(&new, || Ok(())).await?;
    }
    old.set_archived();
    new.set_archived();
    drop(net);
    let net = Net::open(root, epochs).await?;
    assert_readable(&net.manager, &old).await;
    assert_readable(&net.manager, &new).await;
    Ok(())
}

/// Whatever is lost, the next start works and the block can be archived again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_slice_survives_a_power_loss() -> Result<()> {
    let mut failed = Vec::new();
    for databases in ["epochs", "one database"] {
        for path in ["node", "import"] {
            for place in ["entry", "data"] {
                for _ in 0..3 {
                    let case = format!("{databases} {path} {place}");
                    let epochs = databases == "epochs";
                    let dir = tempfile::tempdir()?;
                    lose_power(dir.path(), &case)?;
                    if let Err(e) = check_order(dir.path(), epochs) {
                        failed.push(format!("{case}: {e:#}"));
                    }
                    if let Err(e) = check_use(dir.path(), epochs, path == "import").await {
                        failed.push(format!("{case}: {e:#}"));
                    }
                }
            }
        }
    }
    assert!(failed.is_empty(), "{failed:#?}");
    Ok(())
}

/// The source of a moved package is gone, so its index must not be lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finished_import_survives_a_power_loss() -> Result<()> {
    for epochs in ["epochs", "one database"] {
        let dir = tempfile::tempdir()?;
        let side = tempfile::tempdir()?;
        lose_power(dir.path(), &format!("{epochs} moved"))?;
        let handles = Handles::new(side.path())?;
        let net = Net::open(dir.path(), epochs == "epochs").await?;
        let handle = handles.block(SLICE + 1)?;
        handle.set_archived();
        assert_readable(&net.manager, &handle).await;
    }
    Ok(())
}

/// What an earlier version could leave: the entry is there, the rows of the
/// tables are lost. With no data in the files the slice is created anew. Data
/// that no table describes is kept, and the start is refused.
#[tokio::test]
async fn entry_without_tables_is_repaired_if_no_data_is_lost() -> Result<()> {
    for (epochs, data) in [(true, false), (true, true), (false, false), (false, true)] {
        let dir = tempfile::tempdir()?;
        let side = tempfile::tempdir()?;
        let root = dir.path();
        let handles = Handles::new(side.path())?;
        let net = Net::open(root, epochs).await?;
        let (old, new) = (handles.block(1)?, handles.block(SLICE + 1)?);
        net.put(&old, || Ok(())).await?;
        net.put(&handles.block(SLICE + 2)?, || Ok(())).await?;
        let tables = net.tables(SLICE);
        for table in TABLES {
            let cf = tables.db().cf_handle(&format!("{table}{SLICE}")).unwrap();
            for row in tables.db().iterator_cf(&cf, rocksdb::IteratorMode::Start) {
                tables.db().delete_cf(&cf, row?.0)?;
            }
        }
        if !data && epochs {
            // The first row of a creation can be there without the status.
            let base = PackageEntryInfo { seqno: SLICE, shard: ShardIdent::masterchain() };
            let row = serde_cbor::to_vec(&PackageEntryMeta::with_data(0, 1, Some(&base)))?;
            let cf = tables.db().cf_handle(&format!("entry_meta_db_{SLICE}")).unwrap();
            tables.db().put_cf(&cf, 0u32.to_le_bytes(), row)?;
        }
        drop((net, tables));
        let file = package(root, epochs, SLICE);
        if !data {
            let header = std::fs::read(&file)?[..4].to_vec();
            std::fs::write(&file, header)?;
        }
        let left = std::fs::read(&file)?;

        if data {
            for _ in 0..2 {
                let e = Net::open(root, epochs).await.err().expect("started without the slice");
                let message = format!("{e:#}");
                assert!(message.contains(&format!("archive slice {SLICE}")), "{message}");
                assert!(message.contains(&file.display().to_string()), "{message}");
                assert!(message.contains("move it away and start again"), "{message}");
                assert_eq!(std::fs::read(&file)?, left);
            }
            // What the error tells the operator to do.
            std::fs::rename(&file, side.path().join("aside"))?;
        }
        let net = Net::open(root, epochs).await?;
        net.put(&new, || Ok(())).await?;
        drop(net);
        let net = Net::open(root, epochs).await?;
        assert_readable(&net.manager, &old).await;
        assert_readable(&net.manager, &new).await;
    }
    Ok(())
}

/// Without the split depth the packages of a slice would be matched to the
/// wrong files, and a healthy one would be cut.
#[tokio::test]
async fn slice_without_its_split_depth_is_not_opened() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let side = tempfile::tempdir()?;
    let root = dir.path();
    let handles = Handles::new(side.path())?;
    let net = Net::open(root, false).await?;
    let shard = BlockIdExt::with_params(
        ShardIdent::full(0),
        5,
        UInt256::from([5; 32]),
        UInt256::from([6; 32]),
    );
    // The package of the shard comes second, before the next of the masterchain.
    let saved = [
        handles.block(1)?,
        handles.get(shard, 1)?,
        handles.get(block(101), 101)?,
        handles.get(block(102), 102)?,
    ];
    for handle in &saved {
        net.put(handle, || Ok(())).await?;
    }
    let status = net.db.db().cf_handle("status_db_0").unwrap();
    let depth = net.db.db().get_cf(&status, b"ShardSplitDepth")?.unwrap();
    net.db.db().delete_cf(&status, b"ShardSplitDepth")?;
    drop(status);
    drop(net);
    let files = [0, 100].map(|seqno| package(root, false, seqno));
    let before = files.each_ref().map(|file| std::fs::read(file).unwrap());

    for _ in 0..2 {
        let e = Net::open(root, false).await.err().expect("started without the slice");
        assert!(format!("{e:#}").contains("Cannot open archive slice 0,"), "{e:#}");
        assert_eq!(files.each_ref().map(|file| std::fs::read(file).unwrap()), before);
    }
    let db = RocksDb::new(root, "db", None, AccessType::ReadWrite)?;
    let status = db.db().cf_handle("status_db_0").unwrap();
    db.db().put_cf(&status, b"ShardSplitDepth", depth)?;
    drop(status);
    drop(db);
    let net = Net::open(root, false).await?;
    for handle in &saved {
        assert_readable(&net.manager, handle).await;
    }
    Ok(())
}

/// The numbers of removed slices can be used again at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_are_archived_again_after_a_truncation() -> Result<()> {
    for epochs in [true, false] {
        let dir = tempfile::tempdir()?;
        let side = tempfile::tempdir()?;
        let root = dir.path();
        let handles = Handles::new(side.path())?;
        let net = Net::open(root, epochs).await?;
        let seqnos = [1, 2, SLICE + 1, 2 * SLICE + 1];
        for seqno in seqnos {
            net.put(&handles.block(seqno)?, || Ok(())).await?;
        }
        let top = BlockIdExt::with_params(
            ShardIdent::full(0),
            5,
            UInt256::from([5; 32]),
            UInt256::from([6; 32]),
        );
        net.manager.trunc(Arc::new(TruncationSelection::new(block(2), vec![top])?)).await?;
        let side = tempfile::tempdir()?;
        let handles = Handles::new(side.path())?;
        let again = seqnos.map(|seqno| handles.block(seqno).unwrap());
        again[0].set_archived();
        for handle in &again[1..] {
            net.put(handle, || Ok(())).await?;
        }
        drop(net);
        let net = Net::open(root, epochs).await?;
        for handle in &again {
            assert_readable(&net.manager, handle).await;
        }
    }
    Ok(())
}
