// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
//! Actual executable restart with authenticated nonzero MC and WC history.
use super::*;
use std::{
    collections::BTreeMap,
    fs,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Process(Child);

// Truncation fault scenarios explicitly request the forced recovery path.
// A healthy shard-client lag is no longer an implicit truncation request.
fn forced_cursor_fixture_args(root: &Path) -> Vec<&'static str> {
    if root.join("forced-truncation-fixture").exists() {
        eprintln!("Explicit --force-check-db selected for truncation fault fixture");
        vec!["--force-check-db"]
    } else {
        Vec::new()
    }
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn package_inventory(root: &Path) -> Result<BTreeMap<PathBuf, [u8; 32]>> {
    fn visit(root: &Path, dir: &Path, rows: &mut BTreeMap<PathBuf, [u8; 32]>) -> Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                visit(root, &entry.path(), rows)?;
            } else if entry.path().extension().is_some_and(|ext| ext == "pack") {
                rows.insert(
                    entry.path().strip_prefix(root)?.to_owned(),
                    rtos_block::sha256_digest(fs::read(entry.path())?),
                );
            }
        }
        Ok(())
    }
    let mut rows = BTreeMap::new();
    for directory in [root.join("node_db"), root.join("epochs")] {
        if directory == root.join("node_db") {
            let packages = directory.join("archive/packages");
            if packages.try_exists()? {
                visit(root, &packages, &mut rows)?;
            }
        } else {
            for entry in fs::read_dir(directory)? {
                let packages = entry?.path().join("archive/packages");
                if packages.try_exists()? {
                    visit(root, &packages, &mut rows)?;
                }
            }
        }
    }
    Ok(rows)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires RTOS_NODE_RECOVERY_BINARY built from this revision"]
async fn actual_node_restarts_with_nonzero_authenticated_history() -> Result<()> {
    exercise_nonzero_recovery(false, None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires RTOS_NODE_RECOVERY_BINARY built from this revision"]
async fn actual_node_restarts_with_legacy_zero_state_files() -> Result<()> {
    exercise_nonzero_recovery_with_genesis_files(false, None, None, false, 0, Some(false)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires RTOS_NODE_RECOVERY_BINARY built from this revision"]
async fn actual_node_restarts_with_expired_legacy_zero_state_files() -> Result<()> {
    exercise_nonzero_recovery_with_genesis_files(false, None, None, false, 0, Some(true)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires gdb and RTOS_NODE_RECOVERY_BINARY with current debug symbols"]
async fn actual_node_resumes_after_interrupting_recovery() -> Result<()> {
    exercise_nonzero_recovery(true, None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires RTOS_NODE_RECOVERY_BINARY built from this revision"]
async fn actual_node_aborts_unstaged_building_with_nonzero_history() -> Result<()> {
    exercise_nonzero_recovery(true, Some("valid")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires gdb and RTOS_NODE_RECOVERY_BINARY built from this revision"]
async fn actual_node_aborts_declared_building_stages_after_interruption() -> Result<()> {
    exercise_nonzero_recovery(true, Some("staged")).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires RTOS_NODE_RECOVERY_BINARY built from this revision"]
async fn actual_node_preserves_building_with_unverified_inputs() -> Result<()> {
    for case in ["bad-data", "unexpected-stage", "staged-bad-data", "staged-unknown"] {
        exercise_nonzero_recovery(false, Some(case)).await?;
    }
    Ok(())
}

#[path = "test_node_truncation_recovery.rs"]
mod truncation_recovery;

#[path = "test_restore_independent_cursors.rs"]
mod independent_cursors;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires RTOS_NODE_RECOVERY_BINARY built from this revision"]
async fn actual_node_retries_truncation_without_publishing_failed_progress() -> Result<()> {
    for retained in [2, 3] {
        exercise_nonzero_recovery_case(false, None, Some((retained, None))).await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires gdb and RTOS_NODE_RECOVERY_BINARY with current debug symbols"]
async fn actual_node_resumes_after_truncation_before_progress_publication() -> Result<()> {
    for retained in [2, 3] {
        exercise_nonzero_recovery_case(
            true,
            None,
            Some((retained, Some("truncation-before-progress"))),
        )
        .await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_repack_before_rename_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("repack-before-rename")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_repack_before_rename_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("repack-before-rename")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_repack_after_rename_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("repack-after-rename")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_repack_after_rename_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("repack-after-rename")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_partial_ready_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("producer-ready-before-finish"))))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_partial_ready_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("producer-ready-before-finish"))))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_partial_selection_before_building() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("producer-selection-before-finish"))))
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_committed_cleanup_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("forward-before-cleanup")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and gdb"]
async fn actual_node_resumes_committed_cleanup_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("forward-before-cleanup")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_selection_enospc_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("selection-enospc")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_selection_enospc_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("selection-enospc")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_selection_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("selection-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_selection_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("selection-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_ready_enospc_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("ready-enospc")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_ready_enospc_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("ready-enospc")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_ready_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("ready-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_ready_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("ready-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_operation_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("operation-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_operation_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("operation-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_publish_rename_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("publish-rename-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_publish_rename_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("publish-rename-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_publish_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("publish-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_publish_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("publish-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_wal_ready_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("wal-ready-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_wal_ready_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("wal-ready-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_wal_publish_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("wal-publish-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_wal_publish_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("wal-publish-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_wal_epoch_enrollment_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("wal-epoch-enrollment-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_wal_epoch_enrollment_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("wal-epoch-enrollment-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_publish_directory_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("publish-directory-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_publish_directory_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("publish-directory-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_stage_enospc_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("stage-enospc")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_stage_enospc_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("stage-enospc")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_stage_sync_eio_retaining_height_two() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((2, Some("stage-sync-eio")))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer, and C compiler"]
async fn actual_node_recovers_stage_sync_eio_retaining_height_three() -> Result<()> {
    exercise_nonzero_recovery_case(false, None, Some((3, Some("stage-sync-eio")))).await
}

async fn exercise_nonzero_recovery(interrupt_recovery: bool, building: Option<&str>) -> Result<()> {
    exercise_nonzero_recovery_case(interrupt_recovery, building, None).await
}

async fn exercise_nonzero_recovery_case(
    interrupt_recovery: bool,
    building: Option<&str>,
    truncation: Option<(u32, Option<&str>)>,
) -> Result<()> {
    exercise_nonzero_recovery_layout(interrupt_recovery, building, truncation, false).await
}

#[path = "test_node_sparse_packages.rs"]
mod sparse_packages;

#[path = "test_node_cache_loss.rs"]
mod cache_loss;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated LazyFS mount, production node binary, fixture signer and GDB"]
async fn actual_node_unfinished_selection_cache_loss() -> Result<()> {
    std::env::var("RTOS_NODE_RECOVERY_FIXTURE_DIR")?;
    std::env::var("RTOS_TEST_LAZYFS_COMMAND")?;
    std::env::var("RTOS_TEST_LAZYFS_COMPLETED")?;
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("producer-selection-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated LazyFS mount, production node binary, fixture signer and GDB"]
async fn actual_node_unfinished_ready_cache_loss() -> Result<()> {
    std::env::var("RTOS_NODE_RECOVERY_FIXTURE_DIR")?;
    std::env::var("RTOS_TEST_LAZYFS_COMMAND")?;
    std::env::var("RTOS_TEST_LAZYFS_COMPLETED")?;
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("producer-ready-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated LazyFS mount, production node binary, fixture signer and GDB"]
async fn actual_node_sparse_packages_cache_loss() -> Result<()> {
    std::env::var("RTOS_NODE_RECOVERY_FIXTURE_DIR")?;
    std::env::var("RTOS_TEST_LAZYFS_COMMAND")?;
    std::env::var("RTOS_TEST_LAZYFS_COMPLETED")?;
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("forward-after-row-sync-cache-loss"))),
        true,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary and public fixture signer"]
async fn actual_node_sparse_packages_restart() -> Result<()> {
    exercise_nonzero_recovery_layout(false, None, Some((3, None)), true).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary, public fixture signer and GDB"]
async fn actual_node_sparse_packages_interrupted_metadata() -> Result<()> {
    exercise_nonzero_recovery_layout(false, None, Some((3, Some("forward-after-row-sync"))), true)
        .await
}

#[path = "test_node_finality_io.rs"]
mod finality_io;
#[path = "test_node_finality_recovery.rs"]
mod finality_recovery;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary and public fixture signer"]
async fn actual_node_recovers_retained_finality_without_validator_keys() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 1).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node binary and GDB"]
async fn actual_node_retries_finality_after_interrupted_source_acknowledgement() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 2).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node, GDB and isolated LazyFS"]
async fn actual_node_finality_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 3).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node, GDB and isolated LazyFS"]
async fn actual_node_finality_ack_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 4).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node, GDB and isolated LazyFS"]
async fn actual_node_finality_write_enospc_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 5).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires production node, GDB and isolated LazyFS"]
async fn actual_node_finality_sync_eio_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 6).await
}

#[cfg(feature = "isolated-consensus-signing")]
#[path = "test_node_active_validator.rs"]
mod active_validator;

#[cfg(feature = "isolated-consensus-signing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated node binary, active fixture generator and public signer"]
async fn actual_node_active_validator_resumes_after_interruption() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 7).await
}

#[cfg(feature = "isolated-consensus-signing")]
#[path = "test_node_active_network.rs"]
mod active_network;

#[cfg(feature = "isolated-consensus-signing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual isolated node binary and public four-validator fixture generator"]
async fn actual_network_validator_catches_up_after_interruption() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 8).await
}

#[cfg(feature = "isolated-consensus-signing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual isolated node binary, public network fixture and cc"]
async fn actual_network_recovers_after_source_write_enospc_and_interruption() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 9).await
}

#[cfg(feature = "isolated-consensus-signing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual isolated node binary, public network fixture and cc"]
async fn actual_network_recovers_after_source_sync_eio_and_interruption() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 10).await
}

#[cfg(feature = "isolated-consensus-signing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual isolated node binary and public network fixture"]
async fn actual_network_recovers_after_signer_expiry_and_interruption() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 11).await
}

#[cfg(feature = "isolated-consensus-signing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual isolated node binary, public network fixture and cc"]
async fn actual_network_recovers_after_signer_expiry_write_enospc_and_interruption() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 12).await
}

#[cfg(feature = "isolated-consensus-signing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual isolated node binary, public network fixture and cc"]
async fn actual_network_recovers_after_signer_expiry_sync_eio_and_interruption() -> Result<()> {
    exercise_nonzero_recovery_with_finality(false, None, None, false, 13).await
}

async fn exercise_nonzero_recovery_layout(
    interrupt_recovery: bool,
    building: Option<&str>,
    truncation: Option<(u32, Option<&str>)>,
    sparse: bool,
) -> Result<()> {
    exercise_nonzero_recovery_with_finality(interrupt_recovery, building, truncation, sparse, 0)
        .await
}

async fn exercise_nonzero_recovery_with_finality(
    interrupt_recovery: bool,
    building: Option<&str>,
    truncation: Option<(u32, Option<&str>)>,
    sparse: bool,
    retained_finality: u8,
) -> Result<()> {
    exercise_nonzero_recovery_with_genesis_files(
        interrupt_recovery,
        building,
        truncation,
        sparse,
        retained_finality,
        None,
    )
    .await
}

async fn exercise_nonzero_recovery_with_genesis_files(
    interrupt_recovery: bool,
    building: Option<&str>,
    truncation: Option<(u32, Option<&str>)>,
    sparse: bool,
    retained_finality: u8,
    legacy_zero_files: Option<bool>,
) -> Result<()> {
    let binary = fs::canonicalize(std::env::var("RTOS_NODE_RECOVERY_BINARY")?)?;
    let dir = match std::env::var_os("RTOS_NODE_RECOVERY_FIXTURE_DIR") {
        Some(parent) => tempfile::tempdir_in(parent)?,
        None => tempfile::tempdir()?,
    };
    let root = dir.path();
    #[cfg(feature = "isolated-consensus-signing")]
    let active_fixture = match retained_finality {
        7 => Some(Fixture::active_validator()?),
        8..=13 => Some(Fixture::active_network()?),
        _ => None,
    };
    #[cfg(not(feature = "isolated-consensus-signing"))]
    let active_fixture: Option<Fixture> = None;
    let fixture = active_fixture.unwrap_or_else(|| {
        if retained_finality > 0 {
            Fixture::node_finality()
        } else {
            Fixture::node_recovery()
        }
    });
    let archives = root.join("archives");
    fixture.prepare(root, &archives).await?;
    let physical = run_import(fixture.config(root, archives)).await?;
    tokio::time::timeout(Duration::from_secs(60), wait_for_db_release(physical)).await?;
    if matches!(retained_finality, 7..=13)
        || matches!(truncation, Some((3, Some(cut))) if cut == "state-cache-loss" || cut.starts_with("state-auto-"))
    {
        truncation_recovery::state_cache_loss::prepare_dynamic(root, &fixture).await?;
    }
    if sparse {
        sparse_packages::prepare(root).await?;
    }
    let db = open_db(root).await?;
    fixture.assert_imported(&db, 4).await?;
    if let Some(keep_marker) = legacy_zero_files {
        for wc in fixture.chains() {
            if keep_marker && !wc {
                // The old PSS cleaner protected MC zero, but could expire WC zero.
                continue;
            }
            db.test_forget_zero_file_commit(&fixture.id(0, wc), keep_marker).await?;
        }
    }
    let lease = if let Some((retained, cut)) = truncation {
        Some(
            truncation_recovery::prepare(
                &db,
                &fixture,
                retained,
                cut.is_some_and(|cut| {
                    cut == "lease-acquire-cache-loss" || cut.starts_with("state-auto-")
                }),
            )
            .await?,
        )
    } else {
        None
    };
    let (physical, catchain) = db.sst_databases_for_test();
    drop(catchain);
    db.stop_storage().await?;
    drop(db);
    tokio::time::timeout(Duration::from_secs(30), wait_for_db_release(physical)).await?;
    if !root.join("dynamic-state-fixture").exists() {
        interrupt_cleaned_writer(root, building).await?;
    }
    let finality = if (1..=6).contains(&retained_finality) {
        Some(finality_recovery::prepare(root, &fixture).await?)
    } else {
        None
    };
    let before = package_inventory(root)?;
    let controls_before = recovery_file_inventory(root)?;
    assert!(!before.is_empty(), "node fixture must contain canonical archive packages");

    let global_path = root.join("authenticated-global.json");
    let mut global: serde_json::Value = serde_json::from_slice(&fs::read(&global_path)?)?;
    global["dht"]["static_nodes"]["nodes"] = serde_json::json!([]);
    global["liteservers"] = serde_json::json!([]);
    fs::write(&global_path, serde_json::to_vec(&global)?)?;
    let zero = root.join("zero");
    fs::create_dir(&zero)?;
    for (wc, name) in [(false, "authenticated-mc-zero.boc"), (true, "authenticated-wc-zero.boc")] {
        fs::copy(
            root.join(name),
            zero.join(format!("{}.boc", fixture.id(0, wc).file_hash.as_hex_string())),
        )?;
    }
    let (adnl, adnl_tcp) = crate::test_helper::reserve_adnl_bindings()?;
    let quic = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let mut config = serde_json::json!({
        "log_config_name": "node-log.yml",
        "ton_global_config_name": "authenticated-global.json",
        "internal_db_path": root.join("node_db"),
        "ip_address": format!("127.0.0.1:{}", adnl.local_addr()?.port()),
        "ip_address_quic": quic.local_addr()?.to_string(),
        "boot_from_zerostate": true,
        "restore_db": true,
        "archival_mode": if root.join("dynamic-state-fixture").exists() { serde_json::Value::Null } else { serde_json::json!({"epoch_size": 20000, "new_epochs_path": root.join("epochs"), "existing_epochs": []}) }
    });
    // These recovery cases have no peers to supply the next archive.
    // Leave active validator and network fixtures on their original defaults.
    if retained_finality <= 6 {
        config["sync_by_archives"] = serde_json::json!(false);
    }
    fs::write(root.join("default_config.json"), serde_json::to_vec(&config)?)?;
    drop((adnl, adnl_tcp, quic));
    fs::write(root.join("node-log.yml"), "appenders:\n  console:\n    kind: console\n    encoder:\n      pattern: '{m}{n}'\nroot:\n  level: info\n  appenders: [console]\n")?;
    #[cfg(feature = "isolated-consensus-signing")]
    if matches!(retained_finality, 7..=13) {
        // Keep owned public fixtures through assertion panics as well as Err;
        // only remove them after the actual process and cold checks succeed.
        let kept = dir.keep();
        let root = kept.as_path();
        eprintln!("Actual active-validator fixture: {}", root.display());
        let result = if retained_finality >= 8 {
            let fault = match retained_finality {
                9 => Some("write-enospc"),
                10 => Some("sync-eio"),
                11 => Some("signer-expiry"),
                12 => Some("signer-expiry-write-enospc"),
                13 => Some("signer-expiry-sync-eio"),
                _ => None,
            };
            active_network::run(&binary, root, &fixture, fault).await
        } else {
            active_validator::run(&binary, root, &zero, &fixture).await
        };
        if result.is_err() {
            eprintln!("Retained public active-validator fixture for diagnosis: {}", kept.display());
        } else {
            fs::remove_dir_all(&kept)?;
        }
        return result;
    }
    prepare_node_config(&binary, root, &zero).await?;
    assert_eq!(package_inventory(root)?, before, "config initialization must not recover archives");
    if let Some(lease) = lease {
        return truncation_recovery::run(
            &binary,
            root,
            &zero,
            &fixture,
            before,
            lease,
            truncation.and_then(|(_, cut)| cut),
        )
        .await;
    }
    if building.is_some_and(|case| !matches!(case, "valid" | "staged")) {
        let path = root.join("building-refused.log");
        let log = fs::File::create(&path)?;
        let mut node = Process(
            Command::new(&binary)
                .env("TOKIO_WORKER_THREADS", "2")
                .arg("--configs")
                .arg(root)
                .arg("--zerostate")
                .arg(&zero)
                .arg("--initial-sync-disabled")
                .args(forced_cursor_fixture_args(root))
                .current_dir(root)
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = node.0.try_wait()? {
                assert!(!status.success());
                break;
            }
            if Instant::now() >= deadline {
                rtos_block::fail!("Building rejection timeout: {}", fs::read_to_string(&path)?);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        keep_evidence(root, &path)?;
        let output = fs::read_to_string(&path)?;
        let expected = if building.is_some_and(|case| case.ends_with("bad-data")) {
            "Building original archive data changed"
        } else if building == Some("staged-unknown") {
            "Undeclared Building stage file"
        } else {
            "Unrecognized remaining recovery artifact"
        };
        assert!(output.contains(expected), "{output}");
        assert!(!output.contains("Node services started."));
        assert_eq!(package_inventory(root)?, before);
        assert_eq!(
            recovery_file_inventory(root)?,
            controls_before,
            "rejected recovery changed control/stage files"
        );
        let bootstrap = storage::db::node::open_node_db_for_bootstrap(
            root.join("node_db"),
            &Default::default(),
            storage::db::rocksdb::AccessType::ReadWrite,
        )?;
        assert!(bootstrap.requires_recovery());
        assert_eq!(
            bootstrap.database().db().get(b"ArchiveTruncationRootV1")?.unwrap(),
            fs::read(root.join("expected-root.bin"))?
        );
        assert_eq!(
            bootstrap.database().db().get(b"ArchiveTruncationParticipantV1")?.unwrap(),
            fs::read(root.join("expected-backlink.bin"))?
        );
        assert_eq!(
            fs::read(
                root.join("node_db/archive/recovery")
                    .join(hex::encode([0x35u8; 16]))
                    .join("selection.v1")
            )?,
            fs::read(root.join("expected-selection.bin"))?
        );
        if building == Some("unexpected-stage") {
            assert_eq!(
                fs::read(
                    root.join("node_db/archive/recovery")
                        .join(hex::encode([0x35u8; 16]))
                        .join("stage.pack")
                )?,
                b"preserve"
            );
        }
        eprintln!("Actual node rejected Building {building:?}; packages, root, backlink, selection and any unknown stage unchanged");
        return Ok(());
    }
    if interrupt_recovery {
        if building == Some("staged") {
            interrupt_actual_recovery(
                &binary,
                root,
                &zero,
                "stage-after-unlink",
                "sync_close(directory)?; // Stage removal durable before advancing Building.",
            )
            .await?;
            assert_eq!(package_inventory(root)?, before);
            let controls = recovery_file_inventory(root)?;
            assert_eq!(
                controls
                    .keys()
                    .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("stage-"))
                    .count(),
                1,
                "cut must remove exactly the first of two present declared stages"
            );
        }
        if building.is_some() {
            interrupt_actual_recovery(
                &binary,
                root,
                &zero,
                "building-before-cleaned",
                "main.database.db().put(ROOT_KEY, cleaned.encode()?)?;",
            )
            .await?;
            assert_eq!(package_inventory(root)?, before);
        }
        for (cut, statement) in [
            ("backlink-before-sync", "participant.database.sync_wal()?;"),
            ("root-before-delete", "main.database.db().delete(ROOT_KEY)?;"),
        ] {
            interrupt_actual_recovery(&binary, root, &zero, cut, statement).await?;
            assert_eq!(package_inventory(root)?, before, "interrupted recovery changed packages");
        }
    }
    if retained_finality >= 3 {
        cache_loss::sync_fixture(root)?;
    }
    if retained_finality >= 5 {
        let mode = if retained_finality == 5 { "write-enospc" } else { "sync-eio" };
        finality_io::refuse(&binary, root, &zero, mode).await?;
        finality_recovery::discard(root, "refusal", false).await?;
    } else if retained_finality >= 2 {
        let (cut, statement) = if retained_finality == 4 {
            ("finality-ack-committed", "match std::fs::remove_file(&path) {")
        } else {
            ("finality-before-source-ack", "source.acknowledge(receipt)")
        };
        interrupt_actual_recovery(&binary, root, &zero, cut, statement).await?;
        if retained_finality >= 3 {
            finality_recovery::discard(root, "takeover", retained_finality == 4).await?;
        } else {
            let pending =
                simplex::finality_delivery::scan_pending_finality(&root.join("node_db/catchains"))?;
            assert_eq!(
                pending.len(),
                1,
                "interrupted source acknowledgement lost retained evidence"
            );
            assert_eq!(pending[0].record().data, finality.as_ref().unwrap().block_data);
            drop(pending);
        }
    }
    for attempt in 0..2 {
        let path = root.join(format!("node-{attempt}.log"));
        let log = fs::File::create(&path)?;
        let mut node = Process(
            Command::new(&binary)
                .env("TOKIO_WORKER_THREADS", "2")
                .arg("--configs")
                .arg(root)
                .arg("--zerostate")
                .arg(&zero)
                .arg("--initial-sync-disabled")
                .args(forced_cursor_fixture_args(root))
                .current_dir(root)
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let output = fs::read_to_string(&path)?;
            if let Some(status) = node.0.try_wait()? {
                keep_evidence(root, &path)?;
                rtos_block::fail!("Node attempt {attempt} exited {status}: {output}");
            }
            if output.contains("Node services started.") {
                break;
            }
            if Instant::now() >= deadline {
                keep_evidence(root, &path)?;
                rtos_block::fail!("Node attempt {attempt} startup timeout: {output}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        node.0.kill()?;
        assert!(!node.0.wait()?.success());
        keep_evidence(root, &path)?;
        eprintln!(
            "Nonzero node attempt {attempt}: services started at imported height 4, then SIGKILL"
        );
        if retained_finality >= 3 && attempt == 0 {
            finality_recovery::discard(root, "started", true).await?;
        }
        // The next actual process must itself open and recover the database.
    }
    assert_eq!(package_inventory(root)?, before, "restart changed canonical package bytes");
    let db = Arc::new(open_db(root).await?);
    fixture.assert_imported(&db, 4).await?;
    if let Some(expected) = &finality {
        finality_recovery::verify(root, &db, expected).await?;
    }
    let (physical, catchain) = db.sst_databases_for_test();
    assert!(physical.db().get(b"ArchiveTruncationRootV1")?.is_none());
    assert!(physical.db().get(b"ArchiveTruncationParticipantV1")?.is_none());
    drop((physical, catchain));
    for provider in std::iter::once(root.join("node_db"))
        .chain(fs::read_dir(root.join("epochs"))?.map(|entry| entry.unwrap().path()))
    {
        assert!(!provider.join("archive/recovery").join(hex::encode([0x35u8; 16])).exists());
    }
    db.stop_storage().await?;
    eprintln!("All MC/WC blocks, proofs, state roots, indexes and four progress cursors remain consistent through height 4");
    Ok(())
}

// First invocation intentionally creates config.json and exits before opening
// the database. That setup operation is separate from either recovery attempt.
async fn prepare_node_config(binary: &Path, root: &Path, zero: &Path) -> Result<()> {
    if root.join("config.json").exists() {
        return Ok(());
    }
    let path = root.join("config-init.log");
    let log = fs::File::create(&path)?;
    let mut node = Process(
        Command::new(binary)
            .env("TOKIO_WORKER_THREADS", "2")
            .arg("--configs")
            .arg(root)
            .arg("--zerostate")
            .arg(zero)
            .arg("--initial-sync-disabled")
            .current_dir(root)
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = node.0.try_wait()? {
            keep_evidence(root, &path)?;
            let output = fs::read_to_string(&path)?;
            if !status.success()
                || !root.join("config.json").exists()
                || !output.contains("created config file")
                || output.contains("Node services started.")
            {
                rtos_block::fail!("Node config initialization failed {status}: {output}");
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            keep_evidence(root, &path)?;
            rtos_block::fail!("Node config initialization timeout");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[path = "test_node_recovery_root_fixture.rs"]
mod pending_root;

#[test]
#[ignore = "child process fixture"]
fn nonzero_cleaned_crash_writer() -> Result<()> {
    pending_root::write_and_hold(Path::new(&std::env::var("RTOS_NONZERO_CLEANED_FIXTURE")?))
}

async fn interrupt_cleaned_writer(root: &Path, building: Option<&str>) -> Result<()> {
    let log_path = root.join("cleaned-writer.log");
    let log = fs::File::create(&log_path)?;
    let mut writer = Process(
        Command::new(std::env::current_exe()?)
            .args([
                "--ignored",
                "--exact",
                "archive_import::tests::node_process_recovery::nonzero_cleaned_crash_writer",
                "--nocapture",
            ])
            .env("RTOS_NONZERO_CLEANED_FIXTURE", root)
            .env("RTOS_NONZERO_BUILDING_FIXTURE", building.unwrap_or("0"))
            .stdout(Stdio::from(log.try_clone()?))
            .stderr(Stdio::from(log))
            .spawn()?,
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !root.join("cleaned-ready").exists() {
        if let Some(status) = writer.0.try_wait()? {
            rtos_block::fail!("Cleaned writer {status}: {}", fs::read_to_string(&log_path)?);
        }
        if Instant::now() >= deadline {
            rtos_block::fail!("Cleaned writer timeout: {}", fs::read_to_string(&log_path)?);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    writer.0.kill()?;
    assert!(!writer.0.wait()?.success());
    Ok(())
}

// Debugger-owned cuts leave the production executable and recovery logic unchanged.
// Every child has a private process group so a timeout also kills the inferior.
struct Debugger(Process, bool);
impl Drop for Debugger {
    fn drop(&mut self) {
        if !self.1 {
            return;
        }
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", self.0 .0.id())])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

async fn interrupt_actual_recovery(
    binary: &Path,
    root: &Path,
    zero: &Path,
    cut: &str,
    statement: &str,
) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let (source, source_file) = if cut.starts_with("repack-") || cut.starts_with("forward-") {
        (include_str!("../../storage/src/archives/recovery_forward.rs"), "recovery_forward.rs")
    } else if cut.starts_with("producer-") {
        (include_str!("../../storage/src/archives/recovery_producer.rs"), "recovery_producer.rs")
    } else if cut == "finality-ack-committed" {
        (include_str!("../../simplex/src/finality_delivery.rs"), "finality_delivery.rs")
    } else if cut == "finality-before-source-ack" {
        (include_str!("../validator/session_publication.rs"), "session_publication.rs")
    } else if cut == "truncation-before-progress" {
        (include_str!("../internal_db/restore.rs"), "restore.rs")
    } else {
        (include_str!("../../storage/src/archives/recovery_worker.rs"), "recovery_worker.rs")
    };
    let matches: Vec<_> =
        source.lines().enumerate().filter(|(_, line)| line.trim() == statement).collect();
    assert_eq!(matches.len(), 1, "crash cut must identify one production statement");
    let line = matches[0].0 + 1;
    let function = if cut.starts_with("repack-") {
        "storage::archives::recovery_forward::publish_package"
    } else if cut.starts_with("forward-") {
        "storage::archives::recovery_forward::recover"
    } else if cut.starts_with("producer-") {
        "storage::archives::recovery_producer::"
    } else if cut == "finality-ack-committed" {
        "finality_delivery::PendingFinalityStore::acknowledge"
    } else if cut == "finality-before-source-ack" {
        "session_publication::recover_retained_finality"
    } else if cut == "truncation-before-progress" {
        "internal_db::restore::restore"
    } else if cut == "stage-after-unlink" {
        "recovery_worker::clean_stage"
    } else {
        "recovery_worker::recover_cleaned"
    };
    let mode = std::env::var("RTOS_TEST_OMIT_MANIFEST_SYNC_FILE");
    let start = if (cut == "forward-committed-cache-loss" && mode.as_deref() == Ok("committed-wal"))
        || (cut == "forward-cleaned-cache-loss" && mode.as_deref() == Ok("cleaned-wal"))
        || (cut == "root-last-cache-loss" && mode.as_deref() == Ok("root-wal"))
    {
        let arm = std::env::var("RTOS_TEST_ROOT_WAL_ARM")?;
        let arm_statement = if cut == "root-last-cache-loss" {
            "main.database.db().delete(ROOT_KEY)?;"
        } else if cut == "forward-cleaned-cache-loss" {
            "store_successor(providers, &committed, &cleaned)?;"
        } else {
            "store_successor(providers, root, &committed)?;"
        };
        let matches: Vec<_> =
            source.lines().enumerate().filter(|(_, line)| line.trim() == arm_statement).collect();
        assert_eq!(matches.len(), 1, "root publication arm must identify one production statement");
        let arm_line = matches[0].0 + 1;
        format!(
            r#"delete breakpoints
break {source_file}:{arm_line}
run
python
import gdb
frame = gdb.newest_frame()
assert frame is not None and '{function}' in frame.name(), 'wrong root publication arm frame'
assert frame.find_sal().line == {arm_line}, 'wrong root publication arm statement'
assert gdb.selected_inferior().pid > 0, 'missing actual node at root publication arm'
with open({arm:?}, 'x') as output:
    output.write('armed before root publication\n')
print('Root WAL omission armed at verified production statement')
end
delete breakpoints
break {source_file}:{line}
continue"#
        )
    } else {
        "run".to_owned()
    };
    let state_check = if cut == "forward-verify-committed" {
        "state = str(gdb.parse_and_eval('root.state'))\nassert state.endswith('::Committed'), 'unexpected persisted root state: ' + state\nprint('Persisted Committed root verified before replay')"
    } else if cut == "root-verify-cleaned" {
        "state = str(gdb.parse_and_eval('root.state'))\nassert state.endswith('::Cleaned'), 'unexpected persisted root state: ' + state\nprint('Persisted Cleaned root verified before cleanup')"
    } else {
        ""
    };
    let marker = root.join(format!("cut-{cut}.reached"));
    let script = root.join(format!("cut-{cut}.gdb"));
    fs::write(
        &script,
        format!(
            r#"set pagination off
set confirm off
set breakpoint pending off
set debuginfod enabled off
break {source_file}:{line}
{start}
python
import gdb
frame = gdb.newest_frame()
assert frame is not None and '{function}' in frame.name(), 'wrong recovery frame'
assert frame.find_sal().line == {line}, 'wrong recovery statement'
assert gdb.selected_inferior().pid > 0, 'missing actual node'
{state_check}
with open({marker:?}, 'w') as output:
    output.write('actual recovery stopped at line {line} before {statement}\n')
end
kill
python
assert gdb.selected_inferior().pid == 0, 'node did not terminate'
end
quit
"#,
            marker = marker.to_string_lossy()
        ),
    )?;
    let path = root.join(format!("cut-{cut}.log"));
    let log = fs::File::create(&path)?;
    let mut debugger = Debugger(
        Process(
            Command::new("gdb")
                .args(["--batch", "-nx", "-x"])
                .arg(&script)
                .arg("--args")
                .arg(binary)
                .arg("--configs")
                .arg(root)
                .arg("--zerostate")
                .arg(zero)
                .arg("--initial-sync-disabled")
                .args(forced_cursor_fixture_args(root))
                .env("TOKIO_WORKER_THREADS", "2")
                .current_dir(root)
                .process_group(0)
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .spawn()?,
        ),
        true,
    );
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = debugger.0 .0.try_wait()? {
            let output = fs::read_to_string(&path)?;
            keep_evidence(root, &path)?;
            keep_evidence(root, &script)?;
            assert!(status.success(), "debugger failed at {cut}: {output}");
            assert!(marker.is_file(), "recovery cut not reached: {output}");
            assert!(output.contains("killed"), "node was not killed: {output}");
            assert!(!output.contains("Node services started."), "cut happened after startup");
            debugger.1 = false;
            eprintln!(
                "Actual node recovery interrupted at {cut}: {}",
                fs::read_to_string(&marker)?.trim()
            );
            break;
        }
        if Instant::now() >= deadline {
            rtos_block::fail!("Recovery cut {cut} timeout: {}", fs::read_to_string(&path)?);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

fn recovery_file_inventory(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut files = BTreeMap::new();
    let providers = std::iter::once(root.join("node_db"))
        .chain(fs::read_dir(root.join("epochs"))?.map(|entry| entry.unwrap().path()));
    for provider in providers {
        let directory = provider.join("archive/recovery").join(hex::encode([0x35u8; 16]));
        if !directory.try_exists()? {
            continue;
        }
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            files.insert(path.strip_prefix(root)?.to_owned(), fs::read(path)?);
        }
    }
    Ok(files)
}

fn keep_evidence(root: &Path, path: &Path) -> Result<()> {
    if let Some(evidence) = std::env::var_os("RTOS_NODE_RECOVERY_EVIDENCE_DIR") {
        let evidence = PathBuf::from(evidence).join(root.file_name().expect("fixture root"));
        fs::create_dir_all(&evidence)?;
        fs::copy(path, evidence.join(path.file_name().expect("evidence filename")))?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_staged_packages_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("forward-before-prepare-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_committed_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("forward-committed-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_cleaned_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("forward-cleaned-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_root_last_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(false, None, Some((3, Some("root-last-cache-loss"))), false)
        .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_lease_release_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("lease-release-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_lease_acquire_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("lease-acquire-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_lease_custody_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("lease-custody-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_floor_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-floor-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_retirement_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-retirement-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_claim_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-claim-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_incarnation_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-incarnation-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_journal_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-journal-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_outbox_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-outbox-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_prune_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-prune-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_validator_prune_empty_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("validator-prune-empty-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_fast_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-fast-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_head_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-head-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_whole_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-whole-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_raw_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-raw-cache-loss"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_fast_file_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-fast-file-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_fast_directory_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-fast-directory-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_head_file_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-head-file-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_head_directory_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-head-directory-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_whole_file_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-whole-file-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_whole_directory_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-whole-directory-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_raw_file_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(false, None, Some((3, Some("persistent-raw-file-eio"))), false)
        .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_raw_directory_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-raw-directory-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_fast_rename_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-fast-rename-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_head_rename_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-head-rename-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_whole_rename_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-whole-rename-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_raw_rename_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-raw-rename-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_fast_published_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-fast-published-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_head_published_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-head-published-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_whole_published_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-whole-published-eio"))),
        false,
    )
    .await
}

#[tokio::test]
#[ignore = "requires actual node binary, signer and isolated LazyFS fixture"]
async fn actual_node_persistent_raw_published_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("persistent-raw-published-eio"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and cache-loss fixture"]
async fn actual_node_state_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(false, None, Some((3, Some("state-cache-loss"))), false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, gdb, signer and cache-loss fixture"]
async fn actual_node_state_auto_cache_loss() -> Result<()> {
    exercise_nonzero_recovery_layout(false, None, Some((3, Some("state-auto-cache-loss"))), false)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and isolated fault fixture"]
async fn actual_node_state_auto_selection_enospc() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-selection-enospc"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and isolated fault fixture"]
async fn actual_node_state_auto_stage_enospc() -> Result<()> {
    exercise_nonzero_recovery_layout(false, None, Some((3, Some("state-auto-stage-enospc"))), false)
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and isolated fault fixture"]
async fn actual_node_state_auto_publish_rename_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-publish-rename-eio"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and isolated fault fixture"]
async fn actual_node_state_auto_publish_sync_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-publish-sync-eio"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and isolated fault fixture"]
async fn actual_node_state_auto_publish_directory_sync_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-publish-directory-sync-eio"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and isolated fault fixture"]
async fn actual_node_state_auto_wal_publish_sync_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-wal-publish-sync-eio"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, signer and isolated state WAL fault fixture"]
async fn actual_node_state_auto_state_sync_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-state-sync-eio"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, gdb, signer and isolated WAL fault fixture"]
async fn actual_node_state_auto_startup_sync_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-startup-sync-eio"))),
        false,
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires actual node executable, gdb, signer and isolated repeated WAL fault fixture"]
async fn actual_node_state_auto_rebuild_startup_sync_eio() -> Result<()> {
    exercise_nonzero_recovery_layout(
        false,
        None,
        Some((3, Some("state-auto-rebuild-startup-sync-eio"))),
        false,
    )
    .await
}
