// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Production propagation retry against per-target transport faults: the
//! durable outbox checkpoints a target only after that target's own send
//! completed, and a retry of a failed target never runs acceptance again.
use super::*;
use crate::propagation_outbox::{PublicationEffect, PublicationStage, PublicationTarget};
use std::sync::atomic::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Public,
    FastSync,
    Custom,
}

const CUSTOM: &str = "checkpoint-custom";

impl Fault {
    fn target(self) -> PublicationTarget {
        match self {
            Self::Public => PublicationTarget::Public,
            Self::FastSync => PublicationTarget::FastSync,
            Self::Custom => PublicationTarget::Custom(CUSTOM.into()),
        }
    }
    fn set(self, engine: &Arc<Engine>, failing: bool) {
        let router = engine.overlays_router().unwrap();
        let flag = match self {
            Self::Public => &router.fail_public_sends,
            Self::FastSync => &router.fail_fast_sync_sends,
            Self::Custom => &router.fail_custom_sends,
        };
        flag.store(failing, Ordering::Relaxed);
    }
}

/// A custom overlay this node sends blocks to on every shard. Its only member
/// is this node, so an uninjected send reaches no peer.
async fn add_custom_overlay(engine: &Arc<Engine>) {
    use rtos_api::ton::{
        engine::validator::{customoverlay::CustomOverlay, customoverlaynode::CustomOverlayNode},
        Bool,
    };
    let key =
        engine.network().context().stack.adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY).unwrap();
    let overlay = CustomOverlay {
        name: CUSTOM.to_string().into(),
        nodes: vec![CustomOverlayNode {
            adnl_id: UInt256::from(*key.id().data()),
            block_sender: Bool::BoolTrue,
            ..Default::default()
        }]
        .into(),
        ..Default::default()
    };
    let router = engine.overlays_router().unwrap();
    router.update_custom_overlays(Some(&[overlay])).await.unwrap();
}

fn targets(effects: &[PublicationEffect]) -> Vec<PublicationTarget> {
    let mut targets: Vec<_> = effects.iter().map(|effect| effect.target.clone()).collect();
    targets.sort();
    targets.dedup();
    targets
}

/// One record of each carrier, with one target failing at the transport.
/// The failing target stays pending through several retry intervals while
/// every other target is checkpointed; clearing the fault completes the
/// record. Acceptance ran once for the record and never again on a retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publication_checkpoints_each_target_only_after_its_own_send() {
    for fault in [Fault::Public, Fault::FastSync, Fault::Custom] {
        for final_role in [true, false] {
            let case = format!("{fault:?} final={final_role}");
            let SpoolFixture { dir, engine, runtime, block, row, state_root } =
                SpoolFixture::new(0).await;
            let domain = spool_domain(&runtime);
            let staged = std::panic::AssertUnwindSafe(async {
                let sink = engine.clone().durable_finality_sink(runtime.clone()).await.unwrap();
                stage_spool(&sink, spool_draft(&runtime, &block, &row, final_role)).await.unwrap()
            })
            .catch_unwind()
            .await;
            engine.clone().wait_stop().await.unwrap();
            drop(engine);
            let id = staged.unwrap_or_else(|panic| std::panic::resume_unwind(panic));

            let engine = open_engine(dir.path()).await;
            let result = std::panic::AssertUnwindSafe(async {
                initialize_spool_router(&engine).await;
                add_custom_overlay(&engine).await;
                fault.set(&engine, true);
                let worker = engine.ensure_publication_worker().await.unwrap();
                engine.enable_publication_worker().await.unwrap();
                let ready = tokio::time::timeout(Duration::from_secs(20), async {
                    loop {
                        let entry = inspect_spool(&engine, &domain, &id);
                        assert_ne!(
                            entry.stage,
                            PublicationStage::Completed,
                            "{case}: a failing target completed the record"
                        );
                        if entry.stage == PublicationStage::Ready
                            && targets(&entry.pending) == vec![fault.target()]
                        {
                            break entry;
                        }
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{case}: {:?}", inspect_spool(&engine, &domain, &id)));
                // Every other resolved target was checkpointed on its own.
                let resolved = targets(&ready.record.effects);
                assert!(resolved.contains(&PublicationTarget::Public), "{case}: {resolved:?}");
                assert!(resolved.contains(&PublicationTarget::FastSync), "{case}: {resolved:?}");
                assert!(
                    resolved.contains(&PublicationTarget::Custom(CUSTOM.into())),
                    "{case}: {resolved:?}"
                );
                assert!(
                    ready.pending.iter().all(|effect| effect.target == fault.target()),
                    "{case}: {:?}",
                    ready.pending
                );
                let accepted_runs = worker.test_actual_acceptance_runs();
                assert!(accepted_runs > 0, "{case}: acceptance never ran");
                // Several retry intervals: the failed target is retried and
                // stays pending, and no retry runs acceptance again.
                let until = tokio::time::Instant::now() + Duration::from_millis(3500);
                while tokio::time::Instant::now() < until {
                    let entry = inspect_spool(&engine, &domain, &id);
                    assert_eq!(entry.stage, PublicationStage::Ready, "{case}");
                    assert_eq!(entry.pending, ready.pending, "{case}: failed send checkpointed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                assert_eq!(
                    worker.test_actual_acceptance_runs(),
                    accepted_runs,
                    "{case}: a failed retry ran acceptance again"
                );
                fault.set(&engine, false);
                tokio::time::timeout(Duration::from_secs(20), async {
                    while inspect_spool(&engine, &domain, &id).stage != PublicationStage::Completed
                    {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{case}: {:?}", inspect_spool(&engine, &domain, &id)));
                assert_eq!(
                    worker.test_actual_acceptance_runs(),
                    accepted_runs,
                    "{case}: the completing retry ran acceptance again"
                );
                let handle = engine.load_block_handle(block.id()).unwrap().unwrap();
                assert!(handle.has_state(), "{case}");
                assert!(!handle.is_applied(), "{case}: propagation cannot apply a block");
                assert_eq!(
                    engine.load_state(block.id()).await.unwrap().root_cell().repr_hash(),
                    &state_root,
                    "{case}"
                );
            })
            .catch_unwind()
            .await;
            engine.clone().wait_stop().await.unwrap();
            drop(engine);
            result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            drop(dir);
        }
    }
}
