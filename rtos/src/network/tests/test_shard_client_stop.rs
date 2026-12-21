// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! The shard client ends on a stop while it waits for the next masterchain
//! block, instead of when that wait times out. Time is Tokio's paused clock.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use storage::block_handle_db::BlockHandle;
use tokio_util::sync::CancellationToken;

struct WaitingEngine {
    handle: Arc<BlockHandle>,
    stop: CancellationToken,
    waits: AtomicUsize,
}

fn mc_id(seqno: u32) -> BlockIdExt {
    BlockIdExt::with_params(
        rtos_block::ShardIdent::masterchain(),
        seqno,
        [seqno as u8; 32].into(),
        [seqno as u8 + 100; 32].into(),
    )
}

impl WaitingEngine {
    fn new() -> Arc<Self> {
        let storage = crate::collator_test_bundle::create_block_handle_storage(None).unwrap();
        let handle = storage
            .create_handle(mc_id(1), storage::types::BlockMeta::default(), None)
            .unwrap()
            .unwrap();
        Arc::new(Self { handle, stop: CancellationToken::new(), waits: AtomicUsize::new(0) })
    }
}

#[async_trait::async_trait]
impl EngineOperations for WaitingEngine {
    fn check_stop(&self) -> bool {
        self.stop.is_cancelled()
    }
    fn stop_token(&self) -> CancellationToken {
        self.stop.clone()
    }
    fn load_block_handle(&self, _id: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
        Ok(Some(self.handle.clone()))
    }
    async fn wait_next_applied_mc_block(
        &self,
        _prev_handle: &BlockHandle,
        timeout_ms: Option<u64>,
    ) -> Result<(Arc<BlockHandle>, BlockStuff)> {
        self.waits.fetch_add(1, Ordering::SeqCst);
        // No next block is applied: the wait runs to its timeout, as the
        // engine's wait does on a node that is stopping.
        tokio::time::sleep(Duration::from_millis(timeout_ms.unwrap_or(60_000))).await;
        fail!(NodeError::Timeout("next masterchain block".to_string()))
    }
}

/// Lets the client task run until it waits on the clock.
async fn settle() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn a_stop_ends_the_wait_for_the_next_masterchain_block_at_once() {
    let engine = WaitingEngine::new();
    let client = engine.clone();
    let task = tokio::spawn(async move { load_shard_blocks_cycle(client, &mc_id(1)).await });
    settle().await;
    assert_eq!(engine.waits.load(Ordering::SeqCst), 1, "the client waits for the next block");
    tokio::time::advance(Duration::from_millis(100)).await;
    settle().await;
    assert!(!task.is_finished());
    engine.stop.cancel();
    settle().await;
    assert!(task.is_finished(), "the stop ends the 5 s wait without the clock moving");
    task.await.unwrap().unwrap();
    assert_eq!(engine.waits.load(Ordering::SeqCst), 1, "no wait after the stop");
}

#[tokio::test(start_paused = true)]
async fn a_stop_ends_the_retry_delay_after_a_timed_out_wait_at_once() {
    let engine = WaitingEngine::new();
    let client = engine.clone();
    let task = tokio::spawn(async move { load_shard_blocks_cycle(client, &mc_id(1)).await });
    settle().await;
    // The first wait times out; the client is in its 1 s retry delay.
    tokio::time::advance(Duration::from_millis(5_100)).await;
    settle().await;
    assert_eq!(engine.waits.load(Ordering::SeqCst), 1);
    assert!(!task.is_finished());
    engine.stop.cancel();
    settle().await;
    assert!(task.is_finished(), "the stop ends the retry delay without the clock moving");
    task.await.unwrap().unwrap();
    assert_eq!(engine.waits.load(Ordering::SeqCst), 1, "no wait after the stop");
}
