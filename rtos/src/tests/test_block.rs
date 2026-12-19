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
use super::*;
use crate::shard_state::ShardStateStuff;
use rtos_block::{read_single_root_boc, Block, BlockIdExt, BlockProof, MerkleProof, ShardIdent};

#[test]
fn test_block_stuff_deserialize() {
    // block	(-1,8000000000000000,2429446)
    // roothash	A3A94C6D84B310D35A15A8ACC731EF3E04661C871200C2488952AC892A5543E8
    // filehash	F2BC2888EAE466FC172140A90949EDBC7091D81CCB4194A225C56C0F1D095097

    let name =
        "src/tests/static/F2BC2888EAE466FC172140A90949EDBC7091D81CCB4194A225C56C0F1D095097.boc";
    let bs = BlockStuff::read_block_from_file(name).unwrap();
    let id = BlockIdExt {
        shard_id: ShardIdent::masterchain(),
        seq_no: 2429446,
        root_hash: "A3A94C6D84B310D35A15A8ACC731EF3E04661C871200C2488952AC892A5543E8"
            .parse()
            .unwrap(),
        file_hash: "F2BC2888EAE466FC172140A90949EDBC7091D81CCB4194A225C56C0F1D095097"
            .parse()
            .unwrap(),
    };
    assert_eq!(bs.id(), &id);
}

#[test]
fn test_proof_from_proof() {
    let proof_data =
        std::fs::read("src/tests/static/test_master_block_proof_shuffle/proof__3236531").unwrap();
    let proof_root = read_single_root_boc(&proof_data).unwrap();
    let proof = BlockProof::construct_from_cell(proof_root.clone()).unwrap();
    let original_proof = MerkleProof::construct_from_cell(proof.root.clone()).unwrap();
    let block_virt_root = original_proof.proof.clone().virtualize(1);

    let usage_tree = UsageTree::with_params(block_virt_root.clone(), true);

    let block = Block::construct_from_cell(usage_tree.root_cell()).unwrap();
    let info = block.read_info().unwrap();
    let _prev = info.read_prev_ref().unwrap();
    let _vprev = info.read_prev_vert_ref().unwrap();
    let _mc_ref = info.read_master_ref().unwrap();
    let _su = block.read_state_update().unwrap();
    let new_proof = MerkleProof::create_by_usage_tree(&block_virt_root, &usage_tree).unwrap();

    let _cell = proof.serialize().unwrap();

    assert_eq!(new_proof.hash, *new_proof.proof.hash(0));
    assert_eq!(new_proof.proof.hash(0), original_proof.proof.hash(0));
}

#[test]
fn test_construct_and_check_prev_stuff_master() {
    let proof_data =
        std::fs::read("src/tests/static/test_master_block_proof_shuffle/proof__3236531").unwrap();
    let proof_root = read_single_root_boc(&proof_data).unwrap();
    let proof = BlockProof::construct_from_cell(proof_root.clone()).unwrap();
    let merkle_proof = MerkleProof::construct_from_cell(proof.root.clone()).unwrap();
    let block_virt_root = merkle_proof.proof.clone().virtualize(1);

    let (id, stuff) =
        construct_and_check_prev_stuff(&block_virt_root, &proof.proof_for, true).unwrap();

    let virt_block = Block::construct_from_cell(block_virt_root.clone()).unwrap();
    let virt_block_info = virt_block.read_info().unwrap();
    let prev = virt_block_info.read_prev_ids().unwrap();
    let prev = &prev[0];

    let mc_block_id = BlockIdExt {
        shard_id: virt_block_info.shard().clone(),
        seq_no: prev.seq_no,
        root_hash: prev.root_hash.clone(),
        file_hash: prev.file_hash.clone(),
    };

    let mut id2 = proof.proof_for.clone();
    id2.file_hash = UInt256::default();

    assert_eq!(id, id2);
    assert_eq!(stuff.mc_block_id, mc_block_id);
    assert_eq!(stuff.prev[0], mc_block_id);
    assert_eq!(stuff.prev.len(), 1);
    assert!(!stuff._after_split);
}

#[test]
fn test_construct_and_check_prev_stuff_shard() {
    let proof_data =
        std::fs::read("src/tests/static/test_shard_block_proof/proof_4377262").unwrap();
    let proof_root = read_single_root_boc(&proof_data).unwrap();
    let proof = BlockProof::construct_from_cell(proof_root.clone()).unwrap();
    let merkle_proof = MerkleProof::construct_from_cell(proof.root.clone()).unwrap();
    let block_virt_root = merkle_proof.proof.clone().virtualize(1);

    let (id, stuff) =
        construct_and_check_prev_stuff(&block_virt_root, &proof.proof_for, true).unwrap();

    let virt_block = Block::construct_from_cell(block_virt_root.clone()).unwrap();
    let virt_block_info = virt_block.read_info().unwrap();

    let prev = virt_block_info.read_prev_ids().unwrap();
    let prev = &prev[0];
    let prev_block_id = BlockIdExt {
        shard_id: virt_block_info.shard().clone(),
        seq_no: prev.seq_no,
        root_hash: prev.root_hash.clone(),
        file_hash: prev.file_hash.clone(),
    };

    let mc_block_id = virt_block_info.read_master_ref().unwrap().unwrap().master;
    let mc_block_id = BlockIdExt {
        shard_id: ShardIdent::masterchain(),
        seq_no: mc_block_id.seq_no,
        root_hash: mc_block_id.root_hash.clone(),
        file_hash: mc_block_id.file_hash.clone(),
    };

    let mut id2 = proof.proof_for.clone();
    id2.file_hash = UInt256::default();

    assert_eq!(id, id2);
    assert_eq!(stuff.mc_block_id, mc_block_id);
    assert_eq!(stuff.prev[0], prev_block_id);
    assert_eq!(stuff.prev.len(), 1);
    assert!(!stuff._after_split);
}

#[tokio::test]
async fn test_snapshot_boot_rejects_unchecked_block_file_and_header() {
    let block = BlockStuff::read_block_from_file(
        "src/tests/static/F2BC2888EAE466FC172140A90949EDBC7091D81CCB4194A225C56C0F1D095097.boc",
    )
    .unwrap();
    block.verify_expected_id(block.id()).unwrap();
    for mutation in 0..3 {
        let mut id = block.id().clone();
        match mutation {
            0 => id.file_hash = UInt256::default(),
            1 => id.seq_no += 1,
            _ => id.shard_id = ShardIdent::full(0),
        }
        let unchecked =
            BlockStuff::deserialize_block(id.clone(), Arc::new(block.data().to_vec())).unwrap();
        let error = unchecked.verify_expected_id(&id).unwrap_err().to_string();
        assert!(error.contains(if mutation == 0 { "file hash" } else { "header" }));
        if mutation == 0 {
            let handles = crate::collator_test_bundle::create_block_handle_storage(None).unwrap();
            let handle = handles
                .create_handle(id, storage::types::BlockMeta::default(), None)
                .unwrap()
                .unwrap();
            let engine = BadSnapshotBlockEngine {
                block: unchecked,
                writes: std::sync::atomic::AtomicUsize::new(0),
            };
            let error = crate::boot::download_start_blocks_and_states(&engine, &handle, 1)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("file hash"), "unexpected bootstrap error: {error}");
            assert_eq!(engine.writes.load(std::sync::atomic::Ordering::Relaxed), 0);
        }
    }
    let mut another = block.id().clone();
    another.root_hash = UInt256::default();
    assert!(block.verify_expected_id(&another).is_err());
}

/// Blocks and states of one authenticated masterchain and workchain step.
struct StoredSnapshotEngine {
    blocks: std::collections::HashMap<BlockIdExt, BlockStuff>,
    states: std::collections::HashMap<BlockIdExt, Arc<ShardStateStuff>>,
    handles: std::collections::HashMap<BlockIdExt, Arc<BlockHandle>>,
    downloads: std::sync::Mutex<Vec<storage::types::PersistentStatePartId>>,
    imports: std::sync::atomic::AtomicUsize,
    verified: std::sync::atomic::AtomicUsize,
}

impl StoredSnapshotEngine {
    fn new() -> Result<(Self, Arc<BlockHandle>)> {
        #[cfg(feature = "telemetry")]
        use crate::collator_test_bundle::create_engine_telemetry;
        use crate::collator_test_bundle::{create_block_handle_storage, create_engine_allocated};
        let data: serde_json::Value =
            serde_json::from_str(include_str!("static/archive-mc-wc.json"))?;
        let storage = create_block_handle_storage(None)?;
        let mut engine = Self {
            blocks: Default::default(),
            states: Default::default(),
            handles: Default::default(),
            downloads: Default::default(),
            imports: Default::default(),
            verified: Default::default(),
        };
        let mut mc_handle = None;
        for (shard, block_field, state_field) in [
            (ShardIdent::masterchain(), "block_boc", "state_boc"),
            (
                ShardIdent::with_tagged_prefix(0, rtos_block::SHARD_FULL)?,
                "wc_block_boc",
                "wc_state_boc",
            ),
        ] {
            let case = &data["cases"][0];
            let bytes = hex::decode(case[block_field].as_str().unwrap())?;
            let root = read_single_root_boc(&bytes)?;
            let id = BlockIdExt::with_params(
                shard,
                1,
                root.repr_hash().clone(),
                UInt256::calc_file_hash(&bytes),
            );
            let block = BlockStuff::deserialize_block(id.clone(), Arc::new(bytes))?;
            block.verify_expected_id(&id)?;
            let state = ShardStateStuff::deserialize_state(
                id.clone(),
                &hex::decode(case[state_field].as_str().unwrap())?,
                #[cfg(feature = "telemetry")]
                &create_engine_telemetry(),
                &create_engine_allocated(),
            )?;
            let handle = storage
                .create_handle(id.clone(), storage::types::BlockMeta::default(), None)?
                .ok_or_else(|| rtos_block::error!("handle exists"))?;
            // An earlier boot imported, authenticated and flagged this state,
            // then stopped before it published the cold checkpoint.
            handle.set_state();
            handle.set_persistent_state();
            if id.shard().is_masterchain() {
                mc_handle = Some(handle.clone());
            }
            engine.blocks.insert(id.clone(), block);
            engine.states.insert(id.clone(), state);
            engine.handles.insert(id, handle);
        }
        let mc_handle = mc_handle.ok_or_else(|| rtos_block::error!("no masterchain handle"))?;
        Ok((engine, mc_handle))
    }
}

#[async_trait::async_trait]
impl crate::engine_traits::EngineOperations for StoredSnapshotEngine {
    fn set_sync_status(&self, _: u32) {}
    fn check_stop(&self) -> bool {
        false
    }
    async fn download_block(
        &self,
        id: &BlockIdExt,
        _: Option<u32>,
    ) -> Result<(BlockStuff, crate::block_proof::BlockProofStuff)> {
        let block = self.blocks.get(id).ok_or_else(|| rtos_block::error!("no block {id}"))?;
        // Boot checks that the peer's proof link is for exactly this block.
        let link = crate::validator::accept_block::create_new_proof_link(block)?;
        Ok((block.clone(), link))
    }
    async fn store_block(&self, block: &BlockStuff) -> Result<crate::internal_db::BlockResult> {
        let handle = self.handles.get(block.id()).ok_or_else(|| rtos_block::error!("no handle"))?;
        Ok(crate::internal_db::BlockResult::with_status(
            handle.clone(),
            crate::internal_db::DataStatus::Fetched,
        ))
    }
    async fn store_block_proof(
        &self,
        _: &BlockIdExt,
        handle: Option<Arc<BlockHandle>>,
        _: &crate::block_proof::BlockProofStuff,
    ) -> Result<crate::internal_db::BlockResult> {
        let handle = handle.ok_or_else(|| rtos_block::error!("no handle"))?;
        Ok(crate::internal_db::BlockResult::with_status(
            handle,
            crate::internal_db::DataStatus::Fetched,
        ))
    }
    async fn download_persistent_state(
        &self,
        id: storage::types::PersistentStatePartId,
        _: &BlockIdExt,
        _: Option<usize>,
    ) -> Result<(usize, usize)> {
        // A download finalizes a new, not yet authenticated, file under the
        // key of the state that was authenticated before.
        self.downloads.lock().unwrap().push(id);
        Ok((0, 0))
    }
    async fn apply_downloaded_persistent_state(
        &self,
        _: &Arc<BlockHandle>,
        _: &UInt256,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<Vec<(UInt256, u16)>> {
        self.imports.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(cells_index)
    }
    async fn load_state(&self, id: &BlockIdExt) -> Result<Arc<ShardStateStuff>> {
        self.verified.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.states.get(id).cloned().ok_or_else(|| rtos_block::error!("no state {id}"))
    }
    async fn persist_downloaded_state(&self, handle: &Arc<BlockHandle>) -> Result<()> {
        assert!(handle.has_persistent_state());
        Ok(())
    }
    async fn set_applied(&self, handle: &Arc<BlockHandle>, _: u32) -> Result<bool> {
        Ok(handle.set_block_applied())
    }
    async fn cleanup_persistent_states(&self) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn test_cold_restart_keeps_the_authenticated_persistent_state_file() -> Result<()> {
    let (engine, mc_handle) = StoredSnapshotEngine::new()?;
    assert_eq!(engine.handles.len(), 2);
    crate::boot::download_start_blocks_and_states(&engine, &mc_handle, 1).await?;
    // The native downloader does not fetch a state its handle already holds.
    // A new download would replace the authenticated file before any check.
    assert_eq!(*engine.downloads.lock().unwrap(), Vec::new());
    assert_eq!(engine.imports.load(std::sync::atomic::Ordering::Relaxed), 0);
    // Each retained state is checked against its block's state hash; the
    // masterchain state is loaded once more for admission.
    assert_eq!(engine.verified.load(std::sync::atomic::Ordering::Relaxed), 3);
    for handle in engine.handles.values() {
        assert!(handle.is_applied(), "{}", handle.id());
    }
    Ok(())
}

/// A downloaded split-state header file of a given size on disk.
struct HugeHeaderEngine {
    size: u64,
    reads: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl crate::engine_traits::EngineOperations for HugeHeaderEngine {
    async fn load_persistent_state_size(
        &self,
        _: &storage::types::PersistentStatePartId,
    ) -> Result<u64> {
        Ok(self.size)
    }
    async fn load_persistent_state_to(
        &self,
        _: &storage::types::PersistentStatePartId,
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Stands in for the whole-file read without allocating the file.
        buffer.resize(usize::try_from(self.size.min(4096))?, 0);
        Ok(())
    }
}

#[tokio::test]
async fn test_split_state_header_size_is_checked_before_it_is_read() -> Result<()> {
    let id = storage::types::PersistentStatePartId::Head(BlockIdExt::with_params(
        ShardIdent::with_tagged_prefix(0, rtos_block::SHARD_FULL)?,
        1,
        UInt256::from([1; 32]),
        UInt256::from([2; 32]),
    ));
    // The transport admits a 16 GiB file; a header that large is refused
    // before any buffer is allocated for it.
    let engine = HugeHeaderEngine { size: 16 << 30, reads: Default::default() };
    let error = crate::boot::load_split_state_header(&engine, &id)
        .await
        .err()
        .expect("a 16 GiB header must be refused");
    assert!(error.to_string().contains("exceeds"), "{error}");
    assert_eq!(engine.reads.load(std::sync::atomic::Ordering::Relaxed), 0);

    let limit = crate::boot::MAX_SPLIT_STATE_HEADER_BYTES;
    let engine = HugeHeaderEngine { size: limit + 1, reads: Default::default() };
    assert!(crate::boot::load_split_state_header(&engine, &id).await.is_err());
    assert_eq!(engine.reads.load(std::sync::atomic::Ordering::Relaxed), 0);

    let engine = HugeHeaderEngine { size: 4096, reads: Default::default() };
    assert_eq!(crate::boot::load_split_state_header(&engine, &id).await?.len(), 4096);
    assert_eq!(engine.reads.load(std::sync::atomic::Ordering::Relaxed), 1);
    Ok(())
}

struct BadSnapshotBlockEngine {
    block: BlockStuff,
    writes: std::sync::atomic::AtomicUsize,
}
#[async_trait::async_trait]
impl crate::engine_traits::EngineOperations for BadSnapshotBlockEngine {
    fn set_sync_status(&self, _: u32) {}
    async fn download_block(
        &self,
        _: &BlockIdExt,
        _: Option<u32>,
    ) -> Result<(BlockStuff, crate::block_proof::BlockProofStuff)> {
        Ok((self.block.clone(), crate::block_proof::BlockProofStuff::default()))
    }
    async fn store_block(&self, _: &BlockStuff) -> Result<crate::internal_db::BlockResult> {
        self.writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        rtos_block::fail!("unexpected state bootstrap write")
    }
    // State download methods remain unimplemented: the invalid block must
    // already be rejected before storage or download is attempted.
}
