/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    audit::{AuditLogFactory, factory::AuditComponents},
    elections::election_task::BindingStatusCallback,
    http::http_server_task,
    runtime_config::{ReloadScope, RuntimeConfig, RuntimeConfigStore},
    task::{ContractsTask, ElectionsTask, VotingTask, task_manager::TaskController},
};
use anyhow::Context;
use common::{
    app_config::AppConfig, log::setup_log, snapshot::SnapshotStore,
    task_cancellation::CancellationCtx,
};
use std::{collections::HashMap, path::Path, sync::Arc};

pub async fn run(cancellation_ctx: CancellationCtx, config_path: String) {
    let loaded_revision = RuntimeConfigStore::file_revision(&config_path);
    let app_cfg = Arc::new(match AppConfig::load(Path::new(&config_path)) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("Failed to open config file: {:#}", e);
            return;
        }
    });

    let _log_guard = match setup_log(Some(&app_cfg)) {
        Ok(guard) => guard,
        Err(e) => {
            eprintln!("Failed to setup log file: {:#}", e);
            return;
        }
    };

    tracing::info!("Service started");
    if let Err(e) = run_with_config(cancellation_ctx, app_cfg, config_path, loaded_revision).await {
        tracing::error!("service error: {:#}", e);
    }
    tracing::info!("Service stopped");
}

pub async fn run_with_config(
    cancellation_ctx: CancellationCtx,
    app_cfg: Arc<AppConfig>,
    config_path: String,
    loaded_revision: Option<u64>,
) -> anyhow::Result<()> {
    let runtime_cfg = RuntimeConfigStore::initialize(app_cfg.clone(), config_path, loaded_revision)
        .await
        .context("initialize runtime config store")?;
    let runtime_cfg = Arc::new(runtime_cfg);

    let AuditComponents { log: audit, ring: audit_ring } =
        AuditLogFactory::from_config(&app_cfg.audit_log).await.context("audit log init failed")?;

    let store = Arc::new(SnapshotStore::new());

    // Status callback: when the elections runner detects binding status changes,
    // atomically update the runtime config and persist it to file.
    let cfg = runtime_cfg.clone();
    let on_status_change: BindingStatusCallback =
        Arc::new(move |source, statuses| cfg.save_binding_statuses(source, statuses));

    let mut tasks = HashMap::new();
    tasks.insert(
        "contracts",
        Arc::new(TaskController::new(
            "contracts",
            ContractsTask::new(runtime_cfg.clone()),
            runtime_cfg.clone(),
        )),
    );

    tasks.insert(
        "elections",
        Arc::new(TaskController::new(
            "elections",
            ElectionsTask::new(
                runtime_cfg.clone(),
                store.clone(),
                Some(on_status_change),
                audit.clone(),
            ),
            runtime_cfg.clone(),
        )),
    );

    tasks.insert(
        "voting",
        Arc::new(TaskController::new(
            "voting",
            VotingTask::new(runtime_cfg.clone()),
            runtime_cfg.clone(),
        )),
    );

    start_tasks(&runtime_cfg, &tasks).await;

    let config_changed = Arc::new(tokio::sync::Notify::new());

    let http_task_handle = tokio::spawn(http_server_task::run(
        cancellation_ctx.clone(),
        store.clone(),
        runtime_cfg.clone(),
        tasks.clone(),
        config_changed.clone(),
        audit.clone(),
        audit_ring,
    ));

    let max_wait = std::time::Duration::from_secs(10);
    let mut cancel = cancellation_ctx.subscribe();

    loop {
        let timeout = tokio::time::sleep(max_wait);
        tokio::pin!(timeout);

        tokio::select! {
            _ = &mut timeout => {
                reload_changed_file(&runtime_cfg, &tasks).await;
            }
            _ = config_changed.notified() => {
                // REST mutation changed structural config — rebuild caches.
                // Only restart tasks if caches are consistent; otherwise tasks
                // keep running against the previous caches.
                match runtime_cfg.force_reload().await {
                    Ok(()) => {
                        for task in tasks.values() {
                            let _ = task.restart().await;
                        }
                    }
                    Err(e) => {
                        tracing::error!(
                            "cache rebuild after config mutation failed; skipping task restart: {e:#}"
                        );
                    }
                }
            }
            _ = cancel.changed() => {
                break;
            }
        }
    }
    for task in tasks.values() {
        let _ = task.disable().await;
    }
    if let Err(e) = http_task_handle.await {
        tracing::error!("http server task join failed during shutdown: {e}");
    }

    // Drain and flush the audit log after all producers have stopped, so the
    // final batch is persisted before the process exits.
    audit.shutdown().await;
    Ok(())
}

type Tasks = HashMap<&'static str, Arc<TaskController>>;

/// Starts the tasks the config asks for.
async fn start_tasks(runtime_cfg: &RuntimeConfigStore, tasks: &Tasks) {
    // An edit made during the start, such as disabling a binding, must hold
    // before the first task runs.
    runtime_cfg.reload_from_file().await;
    let app_cfg = runtime_cfg.get();
    for (name, wanted) in [
        ("contracts", true),
        ("elections", app_cfg.elections.is_some()),
        ("voting", app_cfg.voting.is_some()),
    ] {
        if wanted && let Some(task) = tasks.get(name) {
            let _ = task.enable().await;
        }
    }
}

/// Loads the config file if it changed externally, and restarts the tasks that
/// still run with the config before.
async fn reload_changed_file(runtime_cfg: &RuntimeConfigStore, tasks: &Tasks) {
    match runtime_cfg.reload_from_file().await {
        ReloadScope::None => {}
        ReloadScope::Elections => {
            if let Some(task) = tasks.get("elections") {
                let _ = task.restart().await;
            }
        }
        ReloadScope::All => {
            for task in tasks.values() {
                let _ = task.restart().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        runtime_config::tests::{loaded_store, write},
        task::task_manager::ServiceTask,
    };

    /// A task that reports whether the binding "a" was enabled when it started.
    struct Starts(tokio::sync::mpsc::UnboundedSender<bool>);

    #[async_trait::async_trait]
    impl ServiceTask for Starts {
        async fn run(&self, ctx: CancellationCtx, cfg: Arc<AppConfig>) -> anyhow::Result<()> {
            self.0.send(cfg.bindings["a"].enable)?;
            let _ = ctx.subscribe().changed().await;
            Ok(())
        }
    }

    type Seen = HashMap<&'static str, tokio::sync::mpsc::UnboundedReceiver<bool>>;

    /// Three recording tasks, and a store with two enabled bindings.
    fn service(dir: &tempfile::TempDir) -> (Arc<RuntimeConfigStore>, String, Tasks, Seen) {
        let (store, path) = loaded_store(dir);
        store.update_and_save(|cfg| cfg.elections = Some(Default::default())).unwrap();
        let store = Arc::new(store);
        let (mut tasks, mut seen) = (HashMap::new(), HashMap::new());
        for name in ["contracts", "elections", "voting"] {
            let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
            let task = TaskController::new(name, Starts(sender), store.clone());
            tasks.insert(name, Arc::new(task));
            seen.insert(name, receiver);
        }
        (store, path, tasks, seen)
    }

    /// Disables "a" in the file. The store cannot open the wallets of the
    /// config, so this is all of the edit that can be applied.
    fn disable_in_file(store: &RuntimeConfigStore, path: &str) {
        let mut cfg = (*store.get()).clone();
        cfg.bindings.get_mut("a").unwrap().enable = false;
        cfg.tick_interval += 1;
        write(path, &cfg);
    }

    async fn next(seen: &mut Seen, name: &str) -> bool {
        let start = seen.get_mut(name).unwrap().recv();
        tokio::time::timeout(std::time::Duration::from_secs(10), start).await.unwrap().unwrap()
    }

    #[tokio::test]
    async fn an_edit_during_the_start_holds_for_the_first_run() {
        let dir = tempfile::tempdir().unwrap();
        let (store, path, tasks, mut seen) = service(&dir);
        disable_in_file(&store, &path);
        start_tasks(&store, &tasks).await;
        assert!(!next(&mut seen, "elections").await, "started with the old config");
        assert!(!next(&mut seen, "contracts").await);
        assert!(seen.get_mut("voting").unwrap().try_recv().is_err(), "voting is not configured");
    }

    #[tokio::test]
    async fn a_partly_applied_edit_restarts_the_elections_task_only() {
        let dir = tempfile::tempdir().unwrap();
        let (store, path, tasks, mut seen) = service(&dir);
        start_tasks(&store, &tasks).await;
        assert!(next(&mut seen, "elections").await && next(&mut seen, "contracts").await);
        reload_changed_file(&store, &tasks).await;
        assert!(seen.get_mut("elections").unwrap().try_recv().is_err(), "nothing changed");

        disable_in_file(&store, &path);
        reload_changed_file(&store, &tasks).await;
        assert!(!next(&mut seen, "elections").await);
        assert!(seen.get_mut("contracts").unwrap().try_recv().is_err());
    }
}
