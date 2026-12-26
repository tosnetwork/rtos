/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::elections::stakes_in_flight::StakesInFlight;
use anyhow::Context;
use common::{
    app_config::{AppConfig, BindingStatus, ElectionsConfig, KeyConfig, PoolConfig, WalletConfig},
    time_format,
    ton_utils::extract_max_factor,
    vault_signer::VaultSigner,
};
use contracts::{
    NominatorWrapper, SingleNominatorWrapper, TonCoreNominatorRouter, TonCoreNominatorWrapper,
    TonWallet, WalletContract, contract_provider,
};
use rtos_block::MsgAddressInt;
use rtos_http_api_client::v2::client_json_rpc::ClientJsonRpc;
use secrets_vault::{
    crypto::factory::CryptoFactory,
    types::{algorithm::Algorithm, secret_id::SecretId, secret_spec::SecretSpec},
    vault::SecretVault,
    vault_block::BlockCryptoFactory,
    vault_builder::SecretVaultBuilder,
};
use std::{
    collections::HashMap,
    path::Path,
    str::FromStr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

pub struct RuntimeConfigStore {
    /// Combined config + dynamic state, swapped atomically on updates.
    state: RwLock<Arc<RuntimeState>>,
    /// Unix timestamp of the last config mutation (seconds).
    updated_at: AtomicU64,
    /// Path to the config file on disk, used for save/reload. `None` in tests
    /// that construct an in-memory store via [`Self::from_app_config`].
    config_path: Option<String>,
    /// What is known about the config file, to detect external changes.
    file: Mutex<FileState>,
    /// Stakes that were sent and that the elector does not show yet.
    stakes_in_flight: Arc<StakesInFlight>,
}

/// How the live config relates to the config file.
#[derive(Clone, Copy, Debug, Default)]
struct FileState {
    /// Hash of the content that was last loaded or saved. `None` when there was
    /// none, and then nothing on disk can be overwritten by mistake.
    revision: Option<u64>,
    /// Only a part of the file was applied, so the live config equals neither
    /// that file nor the one before it. It must be loaded in full, even if it
    /// has the known `revision` again, and must not be saved over before.
    must_reload: bool,
}

struct RuntimeState {
    /// Current application configuration.
    config: Arc<AppConfig>,
    /// Optional secrets vault for key management.
    vault: Option<Arc<SecretVault>>,
    /// Lazily-loaded nominator pools, rebuilt when config changes.
    pools: Arc<HashMap<String, Arc<dyn NominatorWrapper>>>,
    /// Lazily-loaded wallets, rebuilt when config changes.
    wallets: Arc<HashMap<String, Arc<dyn TonWallet>>>,
    /// Shared TOS HTTP API JSON-RPC client.
    rpc_client: Arc<ClientJsonRpc>,
    /// Master wallet used for service-level operations (deploy, transfers).
    master_wallet: Arc<dyn TonWallet>,
}

#[derive(Debug, Clone)]
pub struct RuntimeConfigError {
    message: &'static str,
}

impl std::fmt::Display for RuntimeConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for RuntimeConfigError {}

/// Error from [`RuntimeConfigStore::try_update_and_save`]: validation rejected the mutation (HTTP 400)
/// or persistence / lock failure (HTTP 500).
#[derive(Debug)]
pub enum TryUpdateSaveError {
    /// Closure rejected the update (e.g. merged config failed validation).
    Rejected(String),
    Persist(anyhow::Error),
}

impl std::fmt::Display for TryUpdateSaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TryUpdateSaveError::Rejected(s) => f.write_str(s),
            TryUpdateSaveError::Persist(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for TryUpdateSaveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TryUpdateSaveError::Persist(e) => Some(e.as_ref()),
            TryUpdateSaveError::Rejected(_) => None,
        }
    }
}

/// The tasks that must restart after [`RuntimeConfigStore::reload_from_file`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadScope {
    /// Nothing changed.
    None,
    /// Only bindings were disabled.
    Elections,
    /// The whole config was replaced.
    All,
}

// Public API for the runtime config
pub trait RuntimeConfig: Send + Sync {
    fn get(&self) -> Arc<AppConfig>;
    fn master_wallet(&self) -> Arc<dyn TonWallet>;
    fn pools(&self) -> Arc<HashMap<String, Arc<dyn NominatorWrapper>>>;
    fn wallets(&self) -> Arc<HashMap<String, Arc<dyn TonWallet>>>;
    fn rpc_client(&self) -> Arc<ClientJsonRpc>;
    fn vault(&self) -> Option<Arc<SecretVault>>;
    /// Stakes that were sent and that the elector does not show yet.
    fn stakes_in_flight(&self) -> Arc<StakesInFlight>;
    /// Atomically applies the mutation and persists the resulting config.
    /// Disk write happens before the in-memory swap, so a persistence failure
    /// leaves the live runtime state unchanged.
    fn update_and_save(&self, f: Box<dyn FnOnce(&mut AppConfig) + Send>) -> anyhow::Result<()>;
}

impl RuntimeConfigStore {
    /// Initializes the runtime config store with the given app config.
    ///
    /// Creates an rpc client, opens vault and loads the master wallet.
    /// If any operation fails, returns an error.
    ///
    /// `loaded_revision` is the [`Self::file_revision`] taken before `app_cfg`
    /// was read, so that an edit made since then is seen as a change.
    pub async fn initialize(
        app_cfg: Arc<AppConfig>,
        config_path: String,
        loaded_revision: Option<u64>,
    ) -> anyhow::Result<Self> {
        let state = Self::build_state(app_cfg).await?;
        Ok(Self::with_state(state, Some(config_path), loaded_revision))
    }

    /// A store at the start of the service, or of a test.
    fn with_state(
        state: RuntimeState,
        config_path: Option<String>,
        loaded_revision: Option<u64>,
    ) -> Self {
        Self {
            stakes_in_flight: Arc::new(StakesInFlight::from_saved(&state.config.bindings)),
            state: RwLock::new(Arc::new(state)),
            updated_at: AtomicU64::new(time_format::now()),
            config_path,
            file: Mutex::new(FileState { revision: loaded_revision, must_reload: false }),
        }
    }

    /// Identifies the present content of the config file at `path`; `None` when
    /// it cannot be read.
    pub fn file_revision(path: &str) -> Option<u64> {
        Self::hash_file(Path::new(path))
    }

    /// Opens everything `cfg` describes, without touching the live state.
    async fn build_state(cfg: Arc<AppConfig>) -> anyhow::Result<RuntimeState> {
        let vault = SecretVaultBuilder::from_env(BlockCryptoFactory {}.new_crypto()?)
            .await
            .context("failed to reopen vault")?;
        let rpc_client = Self::load_rpc_client(&cfg).await?;
        if let Some(elections) = cfg.elections.as_ref() {
            Self::validate_max_factor(&rpc_client, elections).await?;
        }
        let master_wallet =
            Self::load_master_wallet(&cfg, rpc_client.clone(), Some(vault.clone())).await?;
        let wallets = Self::load_wallets(&cfg, rpc_client.clone(), Some(vault.clone())).await?;
        let pools = Self::load_pools(&cfg, rpc_client.clone(), &wallets).await?;
        Ok(RuntimeState {
            config: cfg,
            vault: Some(vault),
            pools,
            wallets,
            rpc_client,
            master_wallet,
        })
    }

    async fn reload_state(&self) -> anyhow::Result<()> {
        let built = Self::build_state(self.get()).await?;

        let mut guard =
            self.state.write().map_err(|e| anyhow::anyhow!("state lock poisoned: {e}"))?;
        *guard = Arc::new(RuntimeState { config: guard.config.clone(), ..built });
        self.updated_at.store(time_format::now(), Ordering::Relaxed);
        Ok(())
    }

    async fn validate_max_factor(
        rpc_client: &ClientJsonRpc,
        elections: &ElectionsConfig,
    ) -> anyhow::Result<()> {
        match rpc_client
            .get_config_param(17)
            .await
            .and_then(|param| extract_max_factor(param.accept_unproven()))
        {
            Ok(network_max_factor) => elections.validate(Some(network_max_factor)),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "cannot validate max_factor: failed to get config param 17; max_factor may be clamped"
                );
                elections.validate(None)
            }
        }
    }

    #[cfg(test)]
    pub fn from_app_config(app_config: Arc<AppConfig>) -> Self {
        use contracts::SmartContract;
        use rtos_block::{Cell, StateInit};

        struct NoopWallet;
        #[async_trait::async_trait]
        impl SmartContract for NoopWallet {
            async fn address(&self) -> anyhow::Result<MsgAddressInt> {
                Ok(MsgAddressInt::with_standart(None, 0, [0u8; 32].into()).unwrap())
            }
            async fn balance(&self) -> anyhow::Result<u64> {
                Ok(0)
            }
        }
        #[async_trait::async_trait]
        impl TonWallet for NoopWallet {
            async fn message(
                &self,
                _dest: MsgAddressInt,
                _value: u64,
                _payload: Cell,
            ) -> anyhow::Result<Cell> {
                unimplemented!()
            }

            async fn deploy_message(&self, _value: u64, _payload: Cell) -> anyhow::Result<Cell> {
                unimplemented!()
            }

            async fn build_message(
                &self,
                _dest: MsgAddressInt,
                _value: u64,
                _payload: Cell,
                _bounce: bool,
                _seqno: Option<u32>,
                _state_init_external: Option<StateInit>,
                _state_init_internal: Option<StateInit>,
            ) -> anyhow::Result<Cell> {
                unimplemented!()
            }
        }
        let master_wallet = Arc::new(NoopWallet);
        let rpc_client = Arc::new(
            ClientJsonRpc::connect_many(
                app_config.ton_http_api.resolved_endpoints(),
                app_config.ton_http_api.api_key.clone(),
                app_config.ton_http_api.resolved_timeouts(),
                app_config.ton_http_api.resolved_freshness(),
            )
            .unwrap(),
        );
        let state = RuntimeState {
            config: app_config,
            vault: None,
            pools: Arc::new(HashMap::new()),
            wallets: Arc::new(HashMap::new()),
            master_wallet,
            rpc_client,
        };
        Self::with_state(state, None, None)
    }

    /// Test-only: enable on-disk persistence for an in-memory store. Use when a test
    /// needs to assert the saved JSON after `update_and_save`.
    #[cfg(test)]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    pub fn updated_at(&self) -> u64 {
        self.updated_at.load(Ordering::Relaxed)
    }

    /// Resolves ADNL client configs for all configured nodes concurrently.
    pub async fn node_adnl_configs(&self) -> HashMap<String, adnl::client::AdnlClientConfig> {
        let config = self.get();
        let vault = self.vault();

        let mut set = tokio::task::JoinSet::new();
        let mut sorted_nodes: Vec<_> =
            config.nodes.iter().map(|(name, cfg)| (name.clone(), cfg.clone())).collect();
        sorted_nodes.sort_by(|(a, _), (b, _)| a.cmp(b));

        for (node_id, cfg) in sorted_nodes {
            let vault = vault.clone();
            set.spawn(async move { (node_id, cfg.to_node_adnl_config(vault).await) });
        }

        set.join_all()
            .await
            .into_iter()
            .filter_map(|(node_id, result)| match result {
                Ok(config) => Some((node_id, config)),
                Err(e) => {
                    tracing::error!("node [{}] has wrong ADNL config: {}", node_id, e);
                    None
                }
            })
            .collect()
    }

    /// Updates the config by cloning the current state, applying the mutation
    /// to its config, and atomically swapping in the new snapshot.
    pub fn update_with<F>(&self, f: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut AppConfig),
    {
        let mut guard =
            self.state.write().map_err(|e| anyhow::anyhow!("state lock poisoned: {e}"))?;
        let old = Arc::clone(&guard);
        let mut cfg = (*old.config).clone();
        f(&mut cfg);
        *guard = Arc::new(RuntimeState {
            config: Arc::new(cfg),
            vault: old.vault.clone(),
            pools: Arc::clone(&old.pools),
            wallets: Arc::clone(&old.wallets),
            rpc_client: Arc::clone(&old.rpc_client),
            master_wallet: Arc::clone(&old.master_wallet),
        });
        self.updated_at.store(time_format::now(), Ordering::Relaxed);
        Ok(())
    }

    /// Serializes the given config and persists it to the config file if it
    /// differs from the last write. Called from `update_and_save` so
    /// the disk write happens before the in-memory swap.
    fn save_to_file(&self, cfg: &AppConfig) -> anyhow::Result<()> {
        let Some(path) = self.config_path.as_deref() else {
            return Ok(());
        };
        let path = Path::new(path);
        let json = serde_json::to_string_pretty(cfg)
            .map_err(|e| anyhow::anyhow!("serialize config error: {e}"))?;
        let current_hash = Self::hash_bytes(json.as_bytes());
        let file = self.file_state()?;
        // The file may hold an operator edit that is not loaded yet; writing now
        // would silently undo it.
        anyhow::ensure!(
            !file.must_reload
                && (file.revision.is_none() || Self::hash_file(path) == file.revision),
            "config '{}' changed on disk and is not loaded yet; nothing was saved, retry later",
            path.display()
        );
        if Some(current_hash) == file.revision {
            return Ok(());
        }
        if let Err(failed) = write_config(path, json.as_bytes()) {
            // What is in the file now is not an edit of the operator. Know it as
            // the last content, so that it is not loaded and the next save
            // repairs it.
            if failed.is_damaged
                && let Some(left) = Self::hash_file(path)
            {
                self.set_file_state(FileState { revision: Some(left), must_reload: false })?;
            }
            return Err(failed.error)
                .with_context(|| format!("save config error: path='{}'", path.display()));
        }
        tracing::debug!("config saved to '{}'", path.display());
        // Update the file hash so we don't treat our own write as an external change.
        self.set_file_state(FileState { revision: Some(current_hash), must_reload: false })
    }

    fn file_state(&self) -> anyhow::Result<FileState> {
        self.file
            .lock()
            .map(|file| *file)
            .map_err(|e| anyhow::anyhow!("config file lock poisoned: {e}"))
    }

    fn set_file_state(&self, state: FileState) -> anyhow::Result<()> {
        *self.file.lock().map_err(|e| anyhow::anyhow!("config file lock poisoned: {e}"))? = state;
        Ok(())
    }

    /// Like [`Self::update_and_save`], but the mutation can abort without persisting or swapping
    /// state. Use this when merging partial REST patches so concurrent readers see a consistent
    /// baseline under the config lock (avoids lost-update races).
    pub fn try_update_and_save<F>(&self, f: F) -> Result<(), TryUpdateSaveError>
    where
        F: FnOnce(&mut AppConfig) -> Result<(), String> + Send,
    {
        let mut guard = self.state.write().map_err(|e| {
            TryUpdateSaveError::Persist(anyhow::anyhow!("state lock poisoned: {e}"))
        })?;
        let old = Arc::clone(&guard);
        let mut cfg = (*old.config).clone();
        f(&mut cfg).map_err(TryUpdateSaveError::Rejected)?;

        self.save_to_file(&cfg).map_err(TryUpdateSaveError::Persist)?;

        *guard = Arc::new(RuntimeState {
            config: Arc::new(cfg),
            vault: old.vault.clone(),
            pools: Arc::clone(&old.pools),
            wallets: Arc::clone(&old.wallets),
            rpc_client: Arc::clone(&old.rpc_client),
            master_wallet: Arc::clone(&old.master_wallet),
        });
        self.updated_at.store(time_format::now(), Ordering::Relaxed);
        Ok(())
    }

    /// Atomically applies the mutation and persists the resulting config.
    /// Disk write happens before the in-memory swap, so if persistence fails
    /// the live runtime state is left unchanged (and the error is returned).
    pub fn update_and_save<F>(&self, f: F) -> anyhow::Result<()>
    where
        F: FnOnce(&mut AppConfig) + Send,
    {
        match self.try_update_and_save(move |cfg| {
            f(cfg);
            Ok(())
        }) {
            Ok(()) => Ok(()),
            Err(TryUpdateSaveError::Rejected(msg)) => Err(anyhow::anyhow!(
                "unexpected rejection from infallible update_and_save closure: {msg}"
            )),
            Err(TryUpdateSaveError::Persist(e)) => Err(e),
        }
    }

    /// Saves binding statuses observed by an elections task that was started
    /// with the configuration `source`. That task can outlive an operator edit,
    /// so a status is applied only to the binding it was observed for.
    pub(crate) fn save_binding_statuses(
        &self,
        source: &AppConfig,
        statuses: &HashMap<String, BindingStatus>,
    ) -> anyhow::Result<()> {
        self.update_and_save(|cfg| {
            for (node_id, status) in statuses {
                if let (Some(observed), Some(binding)) =
                    (source.bindings.get(node_id), cfg.bindings.get_mut(node_id))
                    && binding.wallet == observed.wallet
                    && binding.pool == observed.pool
                    && binding.enable == observed.enable
                {
                    binding.status = *status;
                }
            }
        })
    }

    /// Rebuild all cached runtime objects (vault, RPC client, wallets, pools)
    /// from the current in-memory config. Does not read from disk.
    ///
    /// Use after REST mutations that change structural config (entities, endpoints).
    pub async fn force_reload(&self) -> anyhow::Result<()> {
        self.reload_state().await?;
        Ok(())
    }

    /// Loads the config file if it changed externally, and says which tasks
    /// have to restart.
    ///
    /// The new config becomes live only together with the wallets and pools it
    /// describes. When those cannot be opened the previous config stays, except
    /// that a binding the file disables stops staking at once.
    pub async fn reload_from_file(&self) -> ReloadScope {
        match self.try_reload_from_file().await {
            Ok(scope) => scope,
            Err(e) => {
                tracing::error!("reload config error: {e:#}");
                ReloadScope::None
            }
        }
    }

    async fn try_reload_from_file(&self) -> anyhow::Result<ReloadScope> {
        let Some(path) = self.config_path.as_deref() else {
            return Ok(ReloadScope::None);
        };
        let Some(revision) = self.revision_to_load(path)? else {
            return Ok(ReloadScope::None);
        };
        tracing::info!("config changed, reloading from '{path}'");
        let file_cfg = Arc::new(
            AppConfig::load(Path::new(path)).with_context(|| format!("load config '{path}'"))?,
        );
        let built = Self::build_state(file_cfg.clone()).await;
        self.apply_reload(path, Some(revision), &file_cfg, built)
    }

    /// The revision of the file at `path` when it has to be loaded.
    fn revision_to_load(&self, path: &str) -> anyhow::Result<Option<u64>> {
        let revision =
            Self::file_revision(path).with_context(|| format!("config '{path}' cannot be read"))?;
        let file = self.file_state()?;
        Ok((file.must_reload || Some(revision) != file.revision).then_some(revision))
    }

    /// Makes the config read from `path` at `revision` live, with the state
    /// `built` from it.
    fn apply_reload(
        &self,
        path: &str,
        revision: Option<u64>,
        file_cfg: &AppConfig,
        built: anyhow::Result<RuntimeState>,
    ) -> anyhow::Result<ReloadScope> {
        let mut guard =
            self.state.write().map_err(|e| anyhow::anyhow!("state lock poisoned: {e}"))?;
        // The config was read after its revision and built after that, so
        // another edit may have come in between; the next call loads it.
        anyhow::ensure!(
            Self::file_revision(path) == revision,
            "config '{path}' changed while it was loaded"
        );
        let scope = match built {
            Ok(built) => {
                *guard = Arc::new(built);
                self.set_file_state(FileState { revision, must_reload: false })?;
                ReloadScope::All
            }
            Err(e) => {
                tracing::error!("reload config error, keeping the previous config: {e:#}");
                let mut cfg = (*guard.config).clone();
                let mut disabled = false;
                for (node, binding) in cfg.bindings.iter_mut() {
                    if binding.enable
                        && file_cfg.bindings.get(node).is_some_and(|in_file| !in_file.enable)
                    {
                        tracing::warn!("node [{node}] disabled by the config file");
                        binding.enable = false;
                        disabled = true;
                    }
                }
                if !disabled {
                    return Ok(ReloadScope::None);
                }
                self.set_file_state(FileState { must_reload: true, ..self.file_state()? })?;
                *guard = Arc::new(RuntimeState {
                    config: Arc::new(cfg),
                    vault: guard.vault.clone(),
                    pools: guard.pools.clone(),
                    wallets: guard.wallets.clone(),
                    rpc_client: guard.rpc_client.clone(),
                    master_wallet: guard.master_wallet.clone(),
                });
                ReloadScope::Elections
            }
        };
        self.updated_at.store(time_format::now(), Ordering::Relaxed);
        Ok(scope)
    }

    fn hash_file(path: &Path) -> Option<u64> {
        std::fs::read(path).ok().map(|data| Self::hash_bytes(&data))
    }

    fn hash_bytes(data: &[u8]) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        data.hash(&mut hasher);
        hasher.finish()
    }

    async fn load_rpc_client(app_cfg: &AppConfig) -> anyhow::Result<Arc<ClientJsonRpc>> {
        let resolved = app_cfg.ton_http_api.resolved_endpoints();
        let rpc_client = Arc::new(
            ClientJsonRpc::connect_many(
                resolved.clone(),
                app_cfg.ton_http_api.api_key.clone(),
                app_cfg.ton_http_api.resolved_timeouts(),
                app_cfg.ton_http_api.resolved_freshness(),
            )
            .context("ton api connection error")?,
        );
        let urls: Vec<&str> = resolved.iter().map(|(u, _)| u.as_str()).collect();
        tracing::info!("connected to ton api endpoints: {}", urls.join(", "));
        Ok(rpc_client)
    }

    async fn load_master_wallet(
        app_cfg: &AppConfig,
        rpc_client: Arc<ClientJsonRpc>,
        vault: Option<Arc<SecretVault>>,
    ) -> anyhow::Result<Arc<dyn TonWallet>> {
        let master_config = app_cfg
            .master_wallet
            .clone()
            .ok_or_else(|| anyhow::anyhow!("master wallet not configured"))?;
        tracing::info!("opening master wallet");
        let master_wallet = open_wallet(&master_config, rpc_client, vault, true)
            .await
            .context("open master wallet")?;
        tracing::info!(
            "master wallet opened: address={}",
            master_wallet.address().await?.to_string()
        );
        Ok(master_wallet)
    }

    async fn load_pools(
        app_config: &AppConfig,
        rpc_client: Arc<ClientJsonRpc>,
        wallets: &HashMap<String, Arc<dyn TonWallet>>,
    ) -> anyhow::Result<Arc<HashMap<String, Arc<dyn NominatorWrapper>>>> {
        let mut map = HashMap::new();
        for (node_name, binding) in app_config.bindings.iter() {
            if let Some(pool_name) = &binding.pool {
                let cfg = app_config
                    .pools
                    .get(pool_name)
                    .context(format!("pool '{}' not found for node '{}'", pool_name, node_name))?;
                let validator_address = wallets
                    .get(node_name)
                    .context(format!("validator wallet not found: {}", node_name))?
                    .address()
                    .await?;
                let pool = open_nominator_pool(cfg, rpc_client.clone(), &validator_address)
                    .map_err(|e| {
                        anyhow::anyhow!("node [{}] open nominator pool error: {:#}", node_name, e)
                    })?;
                let inner_pools = pool.inner_pools();
                let mut addrs = Vec::with_capacity(inner_pools.len());
                for p in inner_pools {
                    addrs.push(p.address().await?.to_string());
                }
                tracing::info!("[{}] opened nominator pool(s): {}", node_name, addrs.join(", "));
                map.insert(node_name.to_owned(), pool);
            }
        }
        Ok(Arc::new(map))
    }

    async fn load_wallets(
        app_config: &AppConfig,
        rpc_client: Arc<ClientJsonRpc>,
        vault: Option<Arc<SecretVault>>,
    ) -> anyhow::Result<Arc<HashMap<String, Arc<dyn TonWallet>>>> {
        let mut map = HashMap::new();
        for (node_name, binding) in app_config.bindings.iter() {
            let cfg = app_config.wallets.get(&binding.wallet).context(format!(
                "wallet '{}' not found for node '{}'",
                binding.wallet, node_name
            ))?;
            let wallet =
                open_wallet(cfg, rpc_client.clone(), vault.clone(), false).await.map_err(|e| {
                    anyhow::anyhow!("node [{}] open validator wallet error: {:#}", node_name, e)
                })?;
            tracing::info!(
                "[{}] opened wallet: address={}",
                node_name,
                wallet.address().await?.to_string()
            );
            map.insert(node_name.to_owned(), wallet);
        }
        Ok(Arc::new(map))
    }
}

impl RuntimeConfig for RuntimeConfigStore {
    /// Returns a cheap Arc reference to the current config snapshot.
    /// The returned Arc won't reflect future updates.
    fn get(&self) -> Arc<AppConfig> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.config)
    }

    fn master_wallet(&self) -> Arc<dyn TonWallet> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.master_wallet)
    }

    fn pools(&self) -> Arc<HashMap<String, Arc<dyn NominatorWrapper>>> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.pools)
    }

    fn wallets(&self) -> Arc<HashMap<String, Arc<dyn TonWallet>>> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.wallets)
    }

    fn rpc_client(&self) -> Arc<ClientJsonRpc> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        Arc::clone(&state.rpc_client)
    }

    fn vault(&self) -> Option<Arc<SecretVault>> {
        let state = self.state.read().expect("Runtime state poisoned (read)");
        state.vault.clone()
    }

    fn stakes_in_flight(&self) -> Arc<StakesInFlight> {
        self.stakes_in_flight.clone()
    }

    fn update_and_save(&self, f: Box<dyn FnOnce(&mut AppConfig) + Send>) -> anyhow::Result<()> {
        RuntimeConfigStore::update_and_save(self, f)
    }
}

/// A save of the config file that failed.
#[derive(Debug)]
struct WriteFailed {
    error: anyhow::Error,
    /// The file holds neither the old nor the new content.
    is_damaged: bool,
}

impl From<anyhow::Error> for WriteFailed {
    fn from(error: anyhow::Error) -> Self {
        Self { error, is_damaged: false }
    }
}

/// Writes `data` to the config file at `path`; a symbolic link keeps pointing to
/// the file. The file is replaced in one step where that is possible, and
/// written in place where it is not, such as a single file that is mounted into
/// a container.
fn write_config(path: &Path, data: &[u8]) -> Result<(), WriteFailed> {
    use std::io::ErrorKind;

    let target = match std::fs::symlink_metadata(path) {
        Ok(_) => std::fs::canonicalize(path).context("resolve the config path")?,
        Err(e) if e.kind() == ErrorKind::NotFound => path.to_path_buf(),
        Err(e) => return Err(anyhow::Error::new(e).context("read the config path").into()),
    };
    match replace_file(&target, data)? {
        None => Ok(()),
        Some(reason) => {
            tracing::debug!("write '{}' in place: {reason}", target.display());
            write_in_place(&target, data).map_err(|failed| WriteFailed {
                error: failed.error.context(format!(
                    "write in place, because the file cannot be replaced ({reason})"
                )),
                ..failed
            })
        }
    }
}

/// Replaces `target` in one step: a failure at any point leaves the old content.
/// The file keeps its permissions and owner. Returns the reason when this
/// process may not replace the file, or not with one of the same owner; nothing
/// is changed then.
fn replace_file(target: &Path, data: &[u8]) -> anyhow::Result<Option<std::io::Error>> {
    use std::io::{ErrorKind, Write};

    // A full disk is not among these: writing in place would fail as well, and
    // could damage the file.
    let is_not_allowed = |e: &std::io::Error| {
        matches!(
            e.kind(),
            ErrorKind::PermissionDenied
                | ErrorKind::ReadOnlyFilesystem
                | ErrorKind::ResourceBusy
                | ErrorKind::CrossesDevices
        )
    };
    let folder = match target.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    // Readable by the owner only, and removed when it is not renamed below.
    let mut file = match tempfile::Builder::new().prefix(".rtosctl-config-").tempfile_in(folder) {
        Ok(file) => file,
        Err(e) if is_not_allowed(&e) => return Ok(Some(e)),
        Err(e) => {
            return Err(e).with_context(|| format!("create a file in '{}'", folder.display()));
        }
    };
    file.write_all(data).context("write a temporary file")?;
    match std::fs::metadata(target) {
        Ok(old) => {
            // Only root may give a file away. Writing in place keeps the owner.
            if let Err(e) = keep_owner_and_mode(file.as_file(), &old) {
                return Ok(Some(e));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("read the permissions of the config file"),
    }
    file.as_file().sync_all().context("sync")?;
    match file.persist(target) {
        Ok(_) => {}
        Err(e) if is_not_allowed(&e.error) => return Ok(Some(e.error)),
        Err(e) => return Err(e.error).context("rename"),
    }
    // The new content is in place already, so this cannot fail the save.
    if let Err(e) = sync_folder(folder) {
        tracing::warn!("cannot sync the folder '{}': {e}", folder.display());
    }
    Ok(None)
}

/// Overwrites the existing file `target`, and puts the old content back when
/// that fails.
fn write_in_place(target: &Path, data: &[u8]) -> Result<(), WriteFailed> {
    let old = std::fs::read(target).context("read the old content")?;
    let file = std::fs::OpenOptions::new().write(true).open(target).context("open")?;
    let Err(e) = overwrite(&file, data) else { return Ok(()) };
    let error = anyhow::Error::new(e);
    let restored = overwrite(&file, &old);
    // An error of the way back does not matter when the old content is there.
    if std::fs::read(target).is_ok_and(|left| left == old) {
        return Err(error.into());
    }
    let error = match restored {
        Ok(()) => error,
        Err(e) => error.context(format!("the old content cannot be put back: {e}")),
    };
    tracing::error!("the config file '{}' is incomplete until the next save", target.display());
    Err(WriteFailed { error, is_damaged: true })
}

/// Makes `data` the content of `file`. What goes beyond the present end is
/// written first: only that needs room on the disk, and nothing is lost yet when
/// there is none.
fn overwrite(file: &std::fs::File, data: &[u8]) -> std::io::Result<()> {
    let end = file.metadata()?.len();
    let (head, tail) = data.split_at(usize::try_from(end).unwrap_or(usize::MAX).min(data.len()));
    if !tail.is_empty() {
        write_at(file, tail, end)?;
        file.sync_data()?;
    }
    write_at(file, head, 0)?;
    file.set_len(data.len() as u64)?;
    file.sync_all()
}

fn write_at(file: &std::fs::File, data: &[u8], offset: u64) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(room) = tests::room_for(data.len()) {
        write_all_at(file, &data[..room], offset)?;
        return Err(std::io::ErrorKind::StorageFull.into());
    }
    write_all_at(file, data, offset)
}

#[cfg(unix)]
fn write_all_at(file: &std::fs::File, data: &[u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(file, data, offset)
}

#[cfg(not(unix))]
fn write_all_at(mut file: &std::fs::File, data: &[u8], offset: u64) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};

    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

/// Gives the new `file` the owner, group and permissions of the `old` one. The
/// owner comes first, so that no other group can read the file in between.
#[cfg(unix)]
fn keep_owner_and_mode(file: &std::fs::File, old: &std::fs::Metadata) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt, fchown};

    let new = file.metadata()?;
    if (new.uid(), new.gid()) != (old.uid(), old.gid()) {
        fchown(file, Some(old.uid()), Some(old.gid()))?;
    }
    file.set_permissions(old.permissions())
}

/// Other systems have no owner and mode of this kind; the new file gets the
/// rights that the folder gives.
#[cfg(not(unix))]
fn keep_owner_and_mode(_file: &std::fs::File, _old: &std::fs::Metadata) -> std::io::Result<()> {
    Ok(())
}

/// Makes a rename in `folder` last over a power failure.
#[cfg(unix)]
fn sync_folder(folder: &Path) -> std::io::Result<()> {
    std::fs::File::open(folder)?.sync_all()
}

/// Other systems cannot open a folder as a file.
#[cfg(not(unix))]
fn sync_folder(_folder: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(crate) async fn open_wallet(
    wallet_config: &WalletConfig,
    rpc_client: Arc<ClientJsonRpc>,
    vault: Option<Arc<SecretVault>>,
    generate_secret: bool,
) -> anyhow::Result<Arc<dyn TonWallet>> {
    let master_secret = match wallet_config.key.read_secret(vault.clone()).await {
        Ok(secret) => secret,
        Err(e) if !generate_secret => {
            anyhow::bail!("read wallet secret from config error: {:#}", e)
        }
        Err(e) => {
            tracing::warn!("read wallet secret from config error: {:#}", e);
            if let Some(vault) = vault {
                let spec = SecretSpec::new(Algorithm::Ed25519);
                match &wallet_config.key {
                    KeyConfig::VaultKey { name } => {
                        tracing::info!("generate wallet secret in vault: name={}", name);
                        vault
                            .generate_secret(&spec, &SecretId::new(name))
                            .await
                            .context("generate wallet secret")?
                    }
                    _ => anyhow::bail!("invalid master wallet key config: {:#}", e),
                }
            } else {
                anyhow::bail!("vault is required but not configured: {:#}", e);
            }
        }
    };

    let wallet_signer = VaultSigner::new(master_secret).await?;
    let wallet = WalletContract::new(
        Box::new(wallet_signer),
        wallet_config.version,
        wallet_config.subwallet_id,
        wallet_config.workchain,
        contract_provider!(rpc_client),
    )
    .await?;

    Ok(Arc::new(wallet))
}

pub(crate) fn open_nominator_pool(
    config: &PoolConfig,
    rpc_client: Arc<ClientJsonRpc>,
    validator_addr: &MsgAddressInt,
) -> anyhow::Result<Arc<dyn NominatorWrapper>> {
    match config {
        PoolConfig::SNP { address, owner } => {
            let pool = match (address, owner) {
                (Some(address), Some(owner)) => {
                    let addr = MsgAddressInt::from_str(address)
                        .context(format!("invalid pool address: {}", address))?;
                    let owner_addr = MsgAddressInt::from_str(owner)
                        .context(format!("invalid pool owner address: {}", owner))?;
                    let pool = SingleNominatorWrapper::from_init_data(
                        contract_provider!(rpc_client.clone()),
                        &owner_addr,
                        validator_addr,
                        -1,
                    )?;
                    let calculated_addr =
                        SingleNominatorWrapper::calculate_address(-1, &owner_addr, validator_addr)?;
                    if calculated_addr != addr {
                        anyhow::bail!(
                            "calculated pool address does not match the defined address: defined={}, calculated={}",
                            addr,
                            calculated_addr
                        );
                    }
                    pool
                }
                (None, Some(owner)) => {
                    let owner_addr = MsgAddressInt::from_str(owner)
                        .context(format!("invalid pool owner address: {}", owner))?;
                    SingleNominatorWrapper::from_init_data(
                        contract_provider!(rpc_client.clone()),
                        &owner_addr,
                        validator_addr,
                        -1,
                    )?
                }
                (Some(address), None) => {
                    let addr = MsgAddressInt::from_str(address)
                        .context(format!("invalid pool address: {}", address))?;
                    SingleNominatorWrapper::new(contract_provider!(rpc_client.clone()), addr)
                }
                (None, None) => {
                    anyhow::bail!("pool has neither address nor owner configured");
                }
            };
            Ok(Arc::new(pool))
        }
        PoolConfig::TOSCore { pools } => {
            let provider = contract_provider!(rpc_client.clone());
            let open_slot = |i: usize| -> anyhow::Result<Option<Arc<dyn NominatorWrapper>>> {
                let Some(cfg) = &pools[i] else {
                    return Ok(None);
                };
                match (&cfg.address, &cfg.params) {
                    (Some(addr_str), None) => {
                        let addr = MsgAddressInt::from_str(addr_str)
                            .context(format!("invalid TOSCore pool address: {addr_str}"))?;
                        Ok(Some(Arc::new(TonCoreNominatorWrapper::new(provider.clone(), addr))
                            as Arc<dyn NominatorWrapper>))
                    }
                    (_, Some(params)) => {
                        if let Some(addr_str) = &cfg.address {
                            let explicit = MsgAddressInt::from_str(addr_str)
                                .context(format!("invalid TOSCore pool address: {addr_str}"))?;
                            let derived = TonCoreNominatorWrapper::calculate_address(
                                validator_addr,
                                params,
                                cfg.deploy_mode,
                            )?;
                            anyhow::ensure!(
                                explicit == derived,
                                "TOSCore pool address ({}) does not match derived address ({})",
                                explicit,
                                derived
                            );
                        }
                        Ok(Some(Arc::new(TonCoreNominatorWrapper::from_init_data(
                            provider.clone(),
                            validator_addr,
                            params,
                            cfg.deploy_mode,
                        )?) as Arc<dyn NominatorWrapper>))
                    }
                    (None, None) => {
                        anyhow::bail!("TOSCore pool slot {} has neither address nor params", i)
                    }
                }
            };
            let w0 = open_slot(0)?;
            let w1 = open_slot(1)?;
            if w0.is_none() && w1.is_none() {
                anyhow::bail!(
                    "TOSCore pool has no configured slots; at least one pool slot must be configured"
                );
            }
            Ok(Arc::new(TonCoreNominatorRouter::from_wrappers([w0, w1])))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use common::app_config::NodeBinding;

    fn config(tick_interval: u64) -> AppConfig {
        let binding = |status| NodeBinding { wallet: "w".into(), pool: None, enable: true, status };
        let mut cfg: AppConfig = serde_json::from_value(serde_json::json!({
            "nodes": {}, "http": {}, "ton_http_api": {"urls": ["http://127.0.0.1:1/"]},
        }))
        .unwrap();
        cfg.tick_interval = tick_interval;
        cfg.bindings.insert("a".into(), binding(BindingStatus::Validating));
        cfg.bindings.insert("b".into(), binding(BindingStatus::Validating));
        cfg
    }

    impl RuntimeConfigStore {
        /// As if the present content of `path` had been loaded.
        fn set_revision(&self, path: &str) {
            let revision = Self::file_revision(path);
            self.set_file_state(FileState { revision, must_reload: false }).unwrap();
        }

        /// Runs `start` and lets others read the config but not change it, until
        /// one waits to do so. It has then read all it reads before the change.
        pub(crate) fn hold_until_a_writer_waits<T>(&self, start: impl FnOnce() -> T) -> T {
            let _reading = self.state.read().unwrap();
            let started = start();
            while self.state.try_read().is_ok() {
                std::thread::yield_now();
            }
            started
        }
    }

    pub(crate) fn write(path: &str, cfg: &AppConfig) {
        std::fs::write(path, serde_json::to_string_pretty(cfg).unwrap()).unwrap();
    }

    /// A store that has loaded the config `config(1)` from a file.
    pub(crate) fn loaded_store(dir: &tempfile::TempDir) -> (RuntimeConfigStore, String) {
        let path = dir.path().join("cfg.json").to_string_lossy().into_owned();
        write(&path, &config(1));
        let store = RuntimeConfigStore::from_app_config(Arc::new(config(1))).with_path(&path);
        store.set_revision(&path);
        (store, path)
    }

    fn built(cfg: &AppConfig) -> RuntimeState {
        let store = RuntimeConfigStore::from_app_config(Arc::new(cfg.clone()));
        Arc::into_inner(store.state.into_inner().unwrap()).unwrap()
    }

    /// An operator edit that is not loaded yet is not overwritten, neither by a
    /// status nor by a request, and the live config stays as it was.
    #[test]
    fn a_save_does_not_overwrite_an_unloaded_edit() {
        let dir = tempfile::tempdir().unwrap();
        let (store, path) = loaded_store(&dir);
        store.update_and_save(|cfg| cfg.tick_interval = 2).unwrap();
        assert_eq!(AppConfig::load(Path::new(&path)).unwrap().tick_interval, 2);

        write(&path, &config(7));
        let error = store.update_and_save(|cfg| cfg.tick_interval = 3).unwrap_err();
        assert!(format!("{error:#}").contains("changed on disk"), "{error:#}");
        let statuses = HashMap::from([("a".to_string(), BindingStatus::Idle)]);
        assert!(store.save_binding_statuses(&config(2), &statuses).is_err());
        assert_eq!(store.get().tick_interval, 2);
        assert_eq!(AppConfig::load(Path::new(&path)).unwrap().tick_interval, 7);

        std::fs::remove_file(&path).unwrap();
        assert!(store.update_and_save(|cfg| cfg.tick_interval = 3).is_err());
    }

    /// A status is saved only for the binding it was observed for.
    #[test]
    fn a_status_is_not_saved_for_a_changed_binding() {
        let source = config(1);
        let statuses = ["a", "b", "gone"].map(|n| (n.to_string(), BindingStatus::Idle));
        let edits: [fn(&mut NodeBinding); 3] =
            [|b| b.wallet = "other".into(), |b| b.pool = Some("p".into()), |b| b.enable = false];
        for edit in edits {
            let mut cfg = source.clone();
            edit(cfg.bindings.get_mut("a").unwrap());
            let store = RuntimeConfigStore::from_app_config(Arc::new(cfg));
            store.save_binding_statuses(&source, &HashMap::from(statuses.clone())).unwrap();
            let cfg = store.get();
            assert_eq!(cfg.bindings["a"].status, BindingStatus::Validating);
            assert_eq!(cfg.bindings["b"].status, BindingStatus::Idle);
            assert_eq!(cfg.bindings.len(), 2);
        }
    }

    /// A config whose wallets cannot be opened does not become live, but the
    /// bindings it disables stop. It stays pending, so the load is repeated.
    #[tokio::test]
    async fn a_failed_reload_applies_only_disabled_bindings() {
        let dir = tempfile::tempdir().unwrap();
        let (store, path) = loaded_store(&dir);
        assert_eq!(store.reload_from_file().await, ReloadScope::None, "nothing changed");

        // No wallet "w" and no master wallet are configured, so opening fails.
        let mut edited = config(9);
        edited.bindings.get_mut("a").unwrap().enable = false;
        write(&path, &edited);
        assert_eq!(store.reload_from_file().await, ReloadScope::Elections);
        let live = store.get();
        assert!(!live.bindings["a"].enable && live.bindings["b"].enable);
        assert_eq!(live.tick_interval, 1);
        assert_eq!(store.reload_from_file().await, ReloadScope::None, "already disabled");

        // Enabling waits for a config that can be opened.
        write(&path, &config(9));
        assert_eq!(store.reload_from_file().await, ReloadScope::None);
        assert!(!store.get().bindings["a"].enable);

        std::fs::write(&path, "{").unwrap();
        assert_eq!(store.reload_from_file().await, ReloadScope::None);
        assert_eq!(store.get().tick_interval, 1);
    }

    #[test]
    fn a_built_config_becomes_live_only_for_the_file_it_was_read_from() {
        let dir = tempfile::tempdir().unwrap();
        let (store, path) = loaded_store(&dir);
        let edited = config(9);
        write(&path, &edited);
        let revision = RuntimeConfigStore::file_revision(&path);
        write(&path, &config(10));
        assert!(store.apply_reload(&path, revision, &edited, Ok(built(&edited))).is_err());
        assert_eq!(store.get().tick_interval, 1);

        write(&path, &edited);
        let scope = store.apply_reload(&path, revision, &edited, Ok(built(&edited))).unwrap();
        assert_eq!(scope, ReloadScope::All);
        assert_eq!(store.get().tick_interval, 9);
        // The loaded edit no longer blocks saving.
        store.update_and_save(|cfg| cfg.tick_interval = 11).unwrap();
        assert_eq!(AppConfig::load(Path::new(&path)).unwrap().tick_interval, 11);
    }

    /// The write fails for real: the process may write no more than 512 bytes
    /// to a file. Such a limit holds for all threads, so the test runs itself
    /// again in a process of its own.
    #[test]
    fn a_write_that_fails_part_way_leaves_the_config_intact() {
        const CONFIG: &str = "RTOSCTL_TEST_LIMITED_CONFIG";
        const NAME: &str =
            "runtime_config::tests::a_write_that_fails_part_way_leaves_the_config_intact";
        let statuses = HashMap::from([("a".to_string(), BindingStatus::Idle)]);
        if let Ok(path) = std::env::var(CONFIG) {
            let before = std::fs::read(&path).unwrap();
            let live = config(1);
            let store =
                RuntimeConfigStore::from_app_config(Arc::new(live.clone())).with_path(&path);
            store.set_revision(&path);
            for _ in 0..2 {
                let error = store.save_binding_statuses(&live, &statuses).unwrap_err();
                assert!(!format!("{error:#}").contains("changed on disk"), "{error:#}");
                assert_eq!(std::fs::read(&path).unwrap(), before, "the config was damaged");
                assert_eq!(store.get().bindings["a"].status, BindingStatus::Validating);
            }
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (store, path) = loaded_store(&dir);
        assert!(std::fs::metadata(&path).unwrap().len() > 512);
        let output = std::process::Command::new("sh")
            .args(["-c", "trap '' XFSZ; ulimit -f 1; exec \"$0\" --exact \"$1\" --nocapture"])
            .arg(std::env::current_exe().unwrap())
            .arg(NAME)
            .env(CONFIG, &path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success() && text.contains("1 passed"), "{text}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "a file was left behind");

        // Once there is room again, saving works.
        store.save_binding_statuses(&config(1), &statuses).unwrap();
        let saved = AppConfig::load(Path::new(&path)).unwrap();
        assert_eq!(saved.bindings["a"].status, BindingStatus::Idle);
    }

    /// The file keeps its permissions, and a link to it stays a link.
    #[test]
    fn a_save_keeps_the_permissions_and_a_link() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        let folder = dir.path().join("links");
        std::fs::create_dir(&folder).unwrap();
        let link = folder.join("cfg.json");
        symlink("../real.json", &link).unwrap();
        for mode in [0o600, 0o640, 0o644] {
            std::fs::write(&real, "old").unwrap();
            std::fs::set_permissions(&real, PermissionsExt::from_mode(mode)).unwrap();
            let owner = std::fs::metadata(&real).map(|m| (m.uid(), m.gid())).unwrap();
            write_config(&link, b"new").unwrap();
            assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
            assert_eq!(std::fs::read(&real).unwrap(), b"new");
            let meta = std::fs::metadata(&real).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, mode);
            assert_eq!((meta.uid(), meta.gid()), owner);
        }
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);

        // A new file is private: the config can hold secrets.
        let new = dir.path().join("new.json");
        write_config(&new, b"new").unwrap();
        assert_eq!(std::fs::metadata(&new).unwrap().permissions().mode() & 0o777, 0o600);
        // A link to nothing, and a folder that does not exist.
        symlink("nowhere", folder.join("broken")).unwrap();
        assert!(write_config(&folder.join("broken"), b"new").is_err());
        assert!(write_config(&dir.path().join("no/cfg.json"), b"new").is_err());
    }

    thread_local! {
        /// The bytes that can still be written in place, and how many writes fail
        /// once they are used up.
        static ROOM: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
    }

    /// How much of a write of `len` bytes gets through when it is to fail.
    pub(super) fn room_for(len: usize) -> Option<usize> {
        ROOM.with(|cell| match cell.get() {
            (_, 0) => None,
            (room, failures) if room < len => {
                cell.set((0, failures - 1));
                Some(room)
            }
            (room, failures) => {
                cell.set((room - len, failures));
                None
            }
        })
    }

    fn content(path: &str) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    /// An edit of the operator is never saved over.
    fn assert_edit_is_kept(store: &RuntimeConfigStore, path: &str) {
        write(path, &config(77));
        let edit = content(path);
        let error = store.update_and_save(|cfg| cfg.tick_interval = 78).unwrap_err();
        assert!(format!("{error:#}").contains("changed on disk"), "{error:#}");
        assert_eq!(content(path), edit);
    }

    /// Limits the size of the files this process writes.
    fn limit_file_size(limit: &str) {
        let status = std::process::Command::new("prlimit")
            .args([format!("--pid={}", std::process::id()), format!("--fsize={limit}:")])
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Not every system allows what a test needs. CI does, and sets a variable
    /// so that a test cannot stop running there without notice.
    fn skip(reason: &str) {
        let is_required = std::env::var_os("RTOSCTL_TEST_FORBID_SKIP").is_some();
        assert!(!is_required, "cannot run: {reason}");
        eprintln!("skipped: {reason}");
    }

    /// The config is a single file mounted into a container. It cannot be
    /// replaced, neither in a writable folder nor in a read-only one. Nor is a
    /// file whose group a new file cannot get. The mounts are real, so the test
    /// runs itself again in a mount namespace.
    #[test]
    fn a_mounted_config_file_is_saved_in_place() {
        use std::os::unix::fs::MetadataExt;
        const CONFIG: &str = "RTOSCTL_TEST_MOUNTED_CONFIG";
        const NAME: &str = "runtime_config::tests::a_mounted_config_file_is_saved_in_place";
        if let Ok(path) = std::env::var(CONFIG) {
            let store = RuntimeConfigStore::from_app_config(Arc::new(config(1))).with_path(&path);
            store.set_revision(&path);
            for tick_interval in [100, 2] {
                store.update_and_save(|cfg| cfg.tick_interval = tick_interval).unwrap();
                let saved = AppConfig::load(Path::new(&path)).unwrap();
                assert_eq!(saved.tick_interval, tick_interval);
            }
            let before = content(&path);
            limit_file_size("512");
            let error = store.update_and_save(|cfg| cfg.tick_interval = 1000).unwrap_err();
            limit_file_size("unlimited");
            assert_eq!(content(&path), before, "the config was damaged");
            // Too little room is no reason to give up on the temporary file.
            let is_in_place = std::env::var("RTOSCTL_TEST_READ_ONLY").is_ok();
            let error = format!("{error:#}");
            assert_eq!(error.contains("in place"), is_in_place, "{error}");
            store.update_and_save(|cfg| cfg.tick_interval = 1000).unwrap();
            assert_edit_is_kept(&store, &path);
            return;
        }
        let run = |script: &str, args: &[&std::ffi::OsStr]| {
            std::process::Command::new("unshare")
                .args(["-rm", "sh", "-c", script])
                .args(args)
                .output()
        };
        let allowed = run("mount --bind /tmp /tmp", &[]);
        if !allowed.is_ok_and(|output| output.status.success()) {
            return skip("mount namespaces are not allowed here");
        }
        let groups = std::process::Command::new("id").arg("-G").output().unwrap().stdout;
        let own = std::fs::metadata(tempfile::tempdir().unwrap().path()).unwrap().gid();
        let other = String::from_utf8(groups)
            .unwrap()
            .split_whitespace()
            .map(|gid| gid.parse::<u32>().unwrap())
            .find(|gid| *gid != own);
        // What makes the file one that cannot be replaced; $2 is the file on the
        // host, $3 the one in the container.
        let layouts = [
            ("mount --bind \"$2\" \"$3\"; F=\"$3\"", None),
            (
                "D=$(dirname \"$3\"); mount --bind \"$D\" \"$D\"; mount -o remount,ro,bind \"$D\"; \
                 export RTOSCTL_TEST_READ_ONLY=1; mount --bind \"$2\" \"$3\"; F=\"$3\"",
                None,
            ),
            // The namespace has no other group, so a new file cannot get it.
            ("F=\"$2\"", other),
        ];
        for (setup, group) in layouts {
            let host = tempfile::tempdir().unwrap();
            let container = tempfile::tempdir().unwrap();
            let (_, source) = loaded_store(&host);
            std::os::unix::fs::chown(&source, None, group).unwrap();
            let target = container.path().join("cfg.json");
            std::fs::write(&target, "").unwrap();
            let script = format!(
                "set -e; {setup}; trap '' XFSZ; export {CONFIG}=\"$F\"; \
                 exec \"$0\" --exact \"$1\" --nocapture"
            );
            let exe = std::env::current_exe().unwrap();
            let args = [exe.as_os_str(), NAME.as_ref(), source.as_ref(), target.as_os_str()];
            let before = std::fs::metadata(&source).unwrap();
            let output = run(&script, &args).unwrap();
            let text = String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success() && text.contains("1 passed"), "{setup} {text}");
            // It is still the same file, with nothing left next to it.
            assert_eq!(AppConfig::load(Path::new(&source)).unwrap().tick_interval, 77);
            let after = std::fs::metadata(&source).unwrap();
            assert_eq!((after.ino(), after.gid()), (before.ino(), before.gid()), "{setup}");
            assert_eq!(after.mode(), before.mode(), "{setup}");
            assert_eq!(std::fs::read_dir(container.path()).unwrap().count(), 1, "file left");
            assert_eq!(std::fs::read_dir(host.path()).unwrap().count(), 1, "file left");
        }
        if other.is_none() {
            skip("this user has no second group");
        }
    }

    /// A write in place that fails is undone. When that fails as well, the rest
    /// is known to be ours: it is not loaded, and the next save repairs it.
    #[tokio::test]
    async fn a_failed_write_in_place_is_undone_or_repaired() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let closed = |mode| {
            std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(mode)).unwrap();
        };
        let (_, path) = loaded_store(&dir);
        closed(0o555);
        if tempfile::tempfile_in(dir.path()).is_ok() {
            return skip("this user can write to every folder");
        }
        let shorter = |cfg: &mut AppConfig| drop(cfg.bindings.remove("b"));
        let longer = |cfg: &mut AppConfig| {
            let binding = cfg.bindings["a"].clone();
            cfg.bindings.insert("c".repeat(300), binding);
        };
        let mut damaged = 0;
        for change in [&shorter as &(dyn Fn(&mut AppConfig) + Sync), &longer] {
            for (room, failures) in
                (0..2_000).step_by(100).flat_map(|room| [(room, 1), (room, 2), (room, 3)])
            {
                write(&path, &config(1));
                let store =
                    RuntimeConfigStore::from_app_config(Arc::new(config(1))).with_path(&path);
                store.set_revision(&path);
                let before = content(&path);
                ROOM.set((room, failures));
                let saved = store.update_and_save(change);
                ROOM.set((0, 0));
                if saved.is_err() {
                    assert_eq!(store.get().bindings.len(), 2, "not live either");
                    if failures == 1 {
                        assert_eq!(content(&path), before, "not undone, room {room}");
                    }
                    if AppConfig::load(Path::new(&path)).is_err() {
                        damaged += 1;
                        assert_eq!(store.reload_from_file().await, ReloadScope::None);
                        if damaged % 5 == 0 {
                            assert_edit_is_kept(&store, &path);
                            continue;
                        }
                    }
                    store.update_and_save(change).unwrap();
                }
                let bindings = AppConfig::load(Path::new(&path)).unwrap().bindings.len();
                assert_eq!(bindings, store.get().bindings.len(), "room {room}");
                assert_ne!(bindings, 2, "room {room}");
            }
        }
        closed(0o755);
        assert!(damaged >= 5, "only {damaged} writes left a damaged file");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "a file was left behind");
    }

    /// A stake may have been sent before the service started.
    #[test]
    fn a_new_store_knows_the_bindings_that_may_have_a_stake_in_flight() {
        let mut cfg = config(1);
        cfg.bindings.get_mut("a").unwrap().status = BindingStatus::Draining;
        cfg.bindings.get_mut("b").unwrap().status = BindingStatus::Idle;
        let stakes = RuntimeConfigStore::from_app_config(Arc::new(cfg)).stakes_in_flight();
        assert!(stakes.is_pending("a", 0));
        assert!(!stakes.is_pending("b", 0));
    }

    /// An edit that was applied in part leaves a config that is neither the old
    /// nor the new file. Restoring the old file must bring the old config back.
    #[tokio::test]
    async fn restoring_the_file_undoes_a_partly_applied_edit() {
        let dir = tempfile::tempdir().unwrap();
        let (store, path) = loaded_store(&dir);
        let original = std::fs::read(&path).unwrap();
        let mut edited = config(9);
        edited.bindings.get_mut("a").unwrap().enable = false;
        write(&path, &edited);
        assert_eq!(store.reload_from_file().await, ReloadScope::Elections);
        std::fs::write(&path, &original).unwrap();

        // Until the file is loaded again nothing is written over it.
        let statuses = HashMap::from([("b".to_string(), BindingStatus::Idle)]);
        assert!(store.save_binding_statuses(&store.get(), &statuses).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);

        // The test has no wallets to open, so the state is given.
        let revision = store.revision_to_load(&path).unwrap().expect("the file must be loaded");
        let state = built(&config(1));
        let scope = store.apply_reload(&path, Some(revision), &config(1), Ok(state)).unwrap();
        assert_eq!(scope, ReloadScope::All);
        assert!(store.get().bindings["a"].enable);
        assert!(store.revision_to_load(&path).unwrap().is_none(), "loaded once");
        store.save_binding_statuses(&store.get(), &statuses).unwrap();
        let saved = AppConfig::load(Path::new(&path)).unwrap();
        assert!(saved.bindings["a"].enable);
        assert_eq!(saved.bindings["b"].status, BindingStatus::Idle);
    }
}
