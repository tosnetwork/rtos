/*
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use super::{
    providers::{DefaultElectionsProvider, ElectionsProvider, ProvenContractProvider},
    runner::{ElectionRunner, OnStatusChange, PersistStaticAdnls},
};
use crate::{audit::log::AuditLog, runtime_config::RuntimeConfig};
use anyhow::Context;
use common::{
    app_config::{AppConfig, BindingStatus, ElectionsConfig},
    snapshot::SnapshotStore,
    task_cancellation::CancellationCtx,
};
use contracts::{ContractProvider, ElectorWrapperImpl};
use std::{collections::HashMap, sync::Arc, time::Duration};

/// Callback invoked after each tick with updated binding statuses.
///
/// It gets the configuration the statuses were observed under, and fails when
/// they were not saved; the runner then reports them again.
pub type BindingStatusCallback =
    Arc<dyn Fn(&AppConfig, &HashMap<String, BindingStatus>) -> anyhow::Result<()> + Send + Sync>;

pub async fn run(
    cancellation_ctx: CancellationCtx,
    app_config: Arc<AppConfig>,
    runtime_cfg: Arc<dyn RuntimeConfig>,
    store: Arc<SnapshotStore>,
    on_status_change: Option<BindingStatusCallback>,
    audit: Arc<dyn AuditLog>,
) -> anyhow::Result<()> {
    let Some(config) = app_config.elections.as_ref() else {
        anyhow::bail!("elections config is empty");
    };

    let vault = runtime_cfg.vault();
    let mut set = tokio::task::JoinSet::new();
    let mut sorted_nodes: Vec<_> =
        app_config.nodes.iter().map(|(node_name, cfg)| (node_name.clone(), cfg.clone())).collect();
    sorted_nodes.sort_by(|(a, _), (b, _)| a.cmp(b));

    for (node_id, node_cfg) in sorted_nodes.iter().cloned() {
        let vault = vault.clone();
        set.spawn(async move { (node_id, node_cfg.to_node_adnl_config(vault).await) });
    }

    // The elector is read only from proven state on the configured nodes, in
    // name order, and its get-methods run in this process.
    let mut elector_nodes = Vec::with_capacity(sorted_nodes.len());
    for (node_id, node_cfg) in sorted_nodes {
        let config = node_cfg
            .to_node_adnl_config(vault.clone())
            .await
            .with_context(|| format!("node [{node_id}] has wrong ADNL config"))?;
        elector_nodes.push((node_id, config));
    }

    let providers: HashMap<String, Box<dyn ElectionsProvider>> = set
        .join_all()
        .await
        .into_iter()
        .filter_map(|(node_id, config)| match config {
            Ok(config) => {
                let provider: Box<dyn ElectionsProvider> =
                    Box::new(DefaultElectionsProvider::new(config));
                tracing::info!("node [{}] elections provider created", node_id);
                Some((node_id, provider))
            }
            Err(e) => {
                tracing::error!("node [{}] has wrong ADNL config: {}", node_id, e);
                None
            }
        })
        .collect();

    if providers.len() != app_config.nodes.len() {
        anyhow::bail!("cannot proceed: some nodes have invalid configs");
    }

    let elector_provider: Arc<dyn ContractProvider> =
        Arc::new(ProvenContractProvider::new(elector_nodes)?);
    let elector = Arc::new(ElectorWrapperImpl::new(elector_provider));

    let persist_static_adnls: PersistStaticAdnls = {
        let runtime_cfg = runtime_cfg.clone();
        Arc::new(move |generated: HashMap<String, String>| {
            runtime_cfg.update_and_save(Box::new(move |cfg| {
                let elections = cfg.elections.get_or_insert_with(ElectionsConfig::default);
                for (node_id, b64) in generated {
                    elections.static_adnls.insert(node_id, b64);
                }
            }))
        })
    };

    let mut runner = ElectionRunner::new(
        config,
        &app_config.bindings,
        elector,
        providers,
        runtime_cfg.wallets(),
        runtime_cfg.pools(),
        Some(persist_static_adnls),
        audit,
    );
    runner.share_stakes_in_flight(runtime_cfg.stakes_in_flight());
    let on_status_change = on_status_change.map(|callback| {
        let source = app_config.clone();
        let report: OnStatusChange = Arc::new(move |statuses| callback(&source, statuses));
        report
    });
    runner
        .run_loop(
            Duration::from_secs(config.tick_interval),
            cancellation_ctx,
            store,
            on_status_change,
        )
        .await
        .context("elections loop error")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{audit::log::NoopAuditLog, runtime_config::RuntimeConfigStore};

    /// The runner records the stakes it sends where the removal of a binding
    /// looks for them.
    #[tokio::test]
    async fn the_runner_uses_the_stake_records_of_the_service() {
        let key = |type_id: i32, field: &str| {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD.encode([5u8; 32]);
            serde_json::json!({"type_id": type_id, field: bytes})
        };
        let mut config: AppConfig = serde_json::from_value(serde_json::json!({
            "nodes": {"n": {
                "server_address": "127.0.0.1:1",
                "server_key": key(1209251014, "pub_key"),
                "client_key": key(1209251014, "pvt_key"),
                "timeouts": 1,
            }},
            "wallets": {}, "bindings": {},
            "http": {}, "ton_http_api": {"urls": ["http://127.0.0.1:1/"]},
        }))
        .unwrap();
        config.elections = Some(ElectionsConfig::default());
        let config = Arc::new(config);
        let runtime_cfg = Arc::new(RuntimeConfigStore::from_app_config(config.clone()));
        let stakes = runtime_cfg.stakes_in_flight();
        let users = Arc::strong_count(&stakes);
        let task = tokio::spawn(run(
            CancellationCtx::new(),
            config,
            runtime_cfg.clone(),
            Arc::new(SnapshotStore::new()),
            None,
            Arc::new(NoopAuditLog),
        ));
        let shared = async {
            while Arc::strong_count(&stakes) == users && !task.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let shared = tokio::time::timeout(Duration::from_secs(10), shared).await;
        assert!(shared.is_ok(), "the runner has records of its own");
        assert!(!task.is_finished(), "the task ended");
        task.abort();
    }
}
