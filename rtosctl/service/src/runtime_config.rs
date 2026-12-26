/*
 * RTOS project modifications (2026-10-10): project and crate naming.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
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
    /// Hash of the last config file content we loaded, to detect external changes.
    last_file_hash: Mutex<Option<u64>>,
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
        Ok(Self {
            state: RwLock::new(Arc::new(Self::build_state(app_cfg).await?)),
            updated_at: AtomicU64::new(time_format::now()),
            config_path: Some(config_path),
            last_file_hash: Mutex::new(loaded_revision),
        })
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
        Self {
            state: RwLock::new(Arc::new(RuntimeState {
                config: app_config,
                vault: None,
                pools: Arc::new(HashMap::new()),
                wallets: Arc::new(HashMap::new()),
                master_wallet,
                rpc_client,
            })),
            updated_at: AtomicU64::new(time_format::now()),
            config_path: None,
            last_file_hash: Mutex::new(None),
        }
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
        let last_hash = self.last_file_hash()?;
        // The file may hold an operator edit that is not loaded yet; writing now
        // would silently undo it.
        anyhow::ensure!(
            last_hash.is_none() || Self::hash_file(path) == last_hash,
            "config '{}' changed on disk and is not loaded yet; nothing was saved, retry later",
            path.display()
        );
        if Some(current_hash) == last_hash {
            return Ok(());
        }
        std::fs::write(path, &json).map_err(|e| {
            anyhow::anyhow!("save config error: path='{}' error={e}", path.display())
        })?;
        tracing::debug!("config saved to '{}'", path.display());
        // Update the file hash so we don't treat our own write as an external change.
        self.set_last_file_hash(Some(current_hash))
    }

    fn last_file_hash(&self) -> anyhow::Result<Option<u64>> {
        self.last_file_hash
            .lock()
            .map(|hash| *hash)
            .map_err(|e| anyhow::anyhow!("last_file_hash lock poisoned: {e}"))
    }

    fn set_last_file_hash(&self, hash: Option<u64>) -> anyhow::Result<()> {
        *self
            .last_file_hash
            .lock()
            .map_err(|e| anyhow::anyhow!("last_file_hash lock poisoned: {e}"))? = hash;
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
        let revision = Self::file_revision(path);
        if revision == self.last_file_hash()? {
            return Ok(ReloadScope::None);
        }
        tracing::info!("config changed, reloading from '{path}'");
        let file_cfg = Arc::new(
            AppConfig::load(Path::new(path)).with_context(|| format!("load config '{path}'"))?,
        );
        let built = Self::build_state(file_cfg.clone()).await;
        self.apply_reload(path, revision, &file_cfg, built)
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
                self.set_last_file_hash(revision)?;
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

    fn update_and_save(&self, f: Box<dyn FnOnce(&mut AppConfig) + Send>) -> anyhow::Result<()> {
        RuntimeConfigStore::update_and_save(self, f)
    }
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
mod tests {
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

    fn write(path: &str, cfg: &AppConfig) {
        std::fs::write(path, serde_json::to_string_pretty(cfg).unwrap()).unwrap();
    }

    /// A store that has loaded the config `config(1)` from a file.
    fn loaded_store(dir: &tempfile::TempDir) -> (RuntimeConfigStore, String) {
        let path = dir.path().join("cfg.json").to_string_lossy().into_owned();
        write(&path, &config(1));
        let store = RuntimeConfigStore::from_app_config(Arc::new(config(1))).with_path(&path);
        store.set_last_file_hash(RuntimeConfigStore::file_revision(&path)).unwrap();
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
}
