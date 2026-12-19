/*
 * RTOS project modifications (2026-10-10): project and crate naming; owned consumer readiness and authenticated finality recovery.
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
use crate::{
    block::BlockStuff,
    block_proof::BlockProofStuff,
    config::{CollatorConfig, CollatorTestBundlesGeneralConfig},
    confirmed_blocks::ConfirmedBlockEvents,
    engine::{Engine, EngineFlags, SplitQueues},
    engine_traits::{
        EngineAlloc, EngineOperations, PrivateOverlayOperations, ValidatorKeyBinding,
        ValidatorListOutcome,
    },
    error::NodeError,
    ext_messages::{create_ext_message, MessagesPool, EXT_MESSAGES_TRACE_TARGET},
    full_node::shard_client::{process_block_broadcast, process_block_broadcast_v2},
    internal_db::{
        BlockResult, DESTROYED_VALIDATOR_SESSIONS, INITIAL_MC_BLOCK, LAST_APPLIED_MC_BLOCK,
        LAST_ROTATION_MC_BLOCK, SHARD_CLIENT_MC_BLOCK,
    },
    shard_state::ShardStateStuff,
    shard_states_keeper::PinnedShardStateGuard,
    types::top_block_descr::{TopBlockDescrId, TopBlockDescrStuff},
    validator::{accept_block::create_new_proof_link, validator_manager::ValidationStatus},
};
#[cfg(feature = "telemetry")]
use crate::{
    engine_traits::EngineTelemetry, full_node::telemetry::FullNodeTelemetry,
    network::telemetry::FullNodeNetworkTelemetry, validator::telemetry::CollatorValidatorTelemetry,
};
use adnl::PrivateOverlayShortId;
use catchain::{
    CatchainNode, CatchainOverlay, CatchainOverlayListenerPtr, CatchainOverlayLogReplayListenerPtr,
    PrivateKey,
};
use rtos_api::ton::{
    engine::validator::customoverlay::CustomOverlay,
    ton_node::broadcast::{BlockBroadcast, ExternalMessageBroadcast, NewShardBlockBroadcast},
};
use rtos_block::{
    error, fail, AccountIdPrefixFull, BlockIdExt, BlockSignaturesVariant, BocFlags, BocWriter,
    Cell, CellsFactory, ConfigParams, CryptoSignaturePair, KeyId, Message, OutMsgQueue, Result,
    ShardIdent, UInt256,
};
use std::{collections::HashSet, ops::Deref, sync::Arc};
use storage::{block_handle_db::BlockHandle, types::PersistentStatePartId};
use validator_session::{BlockHash, SessionId, ValidatorBlockCandidate};

pub(crate) fn serialize_destroyed_session_ids(ids: &HashSet<UInt256>) -> Vec<u8> {
    let mut sorted_ids = ids.iter().cloned().collect::<Vec<_>>();
    sorted_ids.sort_by(|left, right| left.as_slice().cmp(right.as_slice()));

    let mut data = Vec::with_capacity(4 + sorted_ids.len() * 32);
    data.extend_from_slice(&(sorted_ids.len() as u32).to_le_bytes());
    for id in sorted_ids {
        data.extend_from_slice(id.as_slice());
    }
    data
}

pub(crate) fn deserialize_destroyed_session_ids(data: &[u8]) -> Result<Vec<UInt256>> {
    if data.len() < 4 {
        fail!("Destroyed-session payload is too short: {}", data.len());
    }

    let count = u32::from_le_bytes(data[..4].try_into()?) as usize;
    let expected_len = 4 + count * 32;
    if data.len() != expected_len {
        fail!(
            "Destroyed-session payload has invalid length: expected {}, got {}",
            expected_len,
            data.len()
        );
    }

    let mut ids = Vec::with_capacity(count);
    for chunk in data[4..].chunks_exact(32) {
        ids.push(UInt256::from_slice(chunk));
    }
    Ok(ids)
}

#[async_trait::async_trait]
impl EngineOperations for Engine {
    fn admission_limits(&self) -> &crate::engine_traits::AdmissionLimits {
        &self.admission_limits
    }

    #[cfg(test)]
    fn now(&self) -> u32 {
        u32::try_from(self.test_chain_time.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or_else(|_| rtos_block::UnixTime::now() as u32)
    }

    async fn check_masterchain_proof_bounded(
        &self,
        proof: &BlockProofStuff,
        budget: Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<()> {
        self.masterchain_proof_verifier.verify_bounded(self, proof, budget).await.map(|_| ())
    }
    async fn historical_pq_publication_context_bounded(
        &self,
        id: &BlockIdExt,
        block: &rtos_block::Block,
        budget: Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<crate::block_proof::PqPublicationContext> {
        self.masterchain_proof_verifier
            .pq_publication_context_bounded(self, id, block, budget)
            .await
    }
    async fn load_block_proof_bounded(
        &self,
        handle: &Arc<BlockHandle>,
        is_link: bool,
        budget: Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<BlockProofStuff> {
        let db = self.db().clone();
        let handle = handle.clone();
        crate::types::service_tasks::spawn_owned(self, "bounded history proof read", async move {
            let reservation = budget.reserve(
                crate::history_read_budget::ReadKind::Proof,
                budget.limits().single_proof_bytes,
            )?;
            let limits = storage::archives::bounded_read::ArchiveReadLimits {
                data_bytes: reservation.allowance(),
                filename_bytes: 1024,
            };
            let bytes = match db.load_block_proof_raw_bounded(&handle, is_link, limits).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    if let Some(evidence) = error
                        .downcast_ref::<storage::archives::bounded_read::ArchiveReadNotStarted>(
                    ) {
                        reservation.refund_not_started(evidence)?;
                    }
                    return Err(error);
                }
            };
            reservation.finish(&bytes)?;
            let proof =
                BlockProofStuff::deserialize_local_history(handle.id(), bytes, is_link, &budget)?;
            budget.proof(&proof)?;
            Ok::<_, anyhow::Error>(proof)
        })?
        .await
        .map_err(|e| error!("Owned bounded history read failed: {e}"))?
    }
    async fn download_block_proof_bounded(
        &self,
        id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
        budget: Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<BlockProofStuff> {
        let client = self.overlay_client(id.shard()).await?;
        let id = id.clone();
        crate::types::service_tasks::spawn_owned(
            self,
            "bounded history proof download",
            async move {
                let reservation = budget.reserve(
                    crate::history_read_budget::ReadKind::Proof,
                    budget.limits().single_proof_bytes,
                )?;
                rtos_block::merkle_apply_budget::MerkleApplyBudget::workspace(
                    budget.as_ref(),
                    adnl::QueryResponseLimits::ENVELOPE_ALLOWANCE,
                )?;
                let graph = budget.reserve_network_graph()?;
                let limits = crate::network::full_node_overlay_client::NetworkDownloadLimits::proof(
                    reservation.allowance().min(graph.bytes),
                    graph.cells,
                    budget.limits().depth,
                );
                let proof = client
                    .download_block_proof_history(
                        &id,
                        is_link,
                        key_block,
                        limits,
                        budget.clone(),
                        graph,
                    )
                    .await
                    .map_err(|e| {
                        if e.downcast_ref::<adnl::ResponseLimitExceeded>().is_some() {
                            anyhow::Error::from(crate::history_read_budget::HistoryBudgetExceeded(
                                "network proof response",
                            ))
                        } else {
                            e
                        }
                    })?;
                reservation.finish(proof.data())?;
                budget.proof(&proof)?;
                Ok::<_, anyhow::Error>(proof)
            },
        )?
        .await
        .map_err(|e| error!("Owned bounded history download failed: {e}"))?
    }

    async fn check_masterchain_proof(&self, proof: &BlockProofStuff) -> Result<()> {
        self.masterchain_proof_verifier.verify(self, proof).await.map(|_| ())
    }

    async fn historical_pq_publication_context(
        &self,
        id: &BlockIdExt,
        block: &rtos_block::Block,
    ) -> Result<crate::block_proof::PqPublicationContext> {
        self.masterchain_proof_verifier.pq_publication_context(self, id, block).await
    }

    async fn historical_pq_broadcast_context(
        &self,
        id: &BlockIdExt,
        block: &rtos_block::Block,
    ) -> Result<rtos_api::pq_finality::PqVerificationContext> {
        self.masterchain_proof_verifier.pq_broadcast_context(self, id, block).await
    }

    // Global node's state

    fn set_sync_status(&self, status: u32) {
        self.set_sync_status(status);
    }

    fn get_sync_status(&self) -> u32 {
        self.get_sync_status()
    }

    fn is_boot_complete(&self) -> bool {
        matches!(
            self.get_sync_status(),
            Engine::SYNC_STATUS_FINISH_BOOT
                | Engine::SYNC_STATUS_SYNC_ARCHIVES
                | Engine::SYNC_STATUS_SYNC_BLOCKS
                | Engine::SYNC_STATUS_FINISH_SYNC
        )
    }

    fn startup_prestart_complete(&self) -> bool {
        matches!(
            self.get_sync_status(),
            Engine::SYNC_STATUS_SYNC_BLOCKS | Engine::SYNC_STATUS_FINISH_SYNC
        )
    }

    fn startup_validator_groups_permitted(&self, masterchain: &BlockIdExt) -> bool {
        Engine::startup_validator_groups_permitted(self, masterchain)
    }

    fn startup_lite_queries_permitted(&self) -> Result<bool> {
        Engine::startup_lite_queries_permitted(self)
    }

    fn need_monitor(&self, shard: &ShardIdent) -> Result<bool> {
        self.need_monitor(shard)
    }

    async fn check_sync(&self) -> Result<bool> {
        Engine::check_sync(self).await
    }

    fn set_will_validate(&self, will_validate: bool) {
        Engine::set_will_validate(self, will_validate);
    }

    fn is_validator(&self) -> bool {
        self.will_validate()
    }

    fn get_monitor_min_split(&self) -> u8 {
        self.get_monitor_min_split()
    }

    // Validator specific operations

    fn consensus_transport_bindings(
        &self,
    ) -> Result<Vec<crate::config::ConsensusTransportBinding>> {
        self.network().config_handler().consensus_transport_bindings()
    }

    fn get_validator_status(&self) -> bool {
        self.network().config_handler().get_validator_status()
    }

    fn pq_consensus_custody(&self) -> Option<Arc<crate::pq_consensus_config::PqCustodyShared>> {
        Engine::pq_consensus_custody(self)
    }

    fn validator_network(&self) -> Arc<dyn PrivateOverlayOperations> {
        Engine::validator_network(self)
    }

    /// expose the OverlayNode for `BlockSyncObserver`
    fn overlay_node(&self) -> Option<Arc<adnl::OverlayNode>> {
        Some(self.network().context().stack.overlay.clone())
    }

    /// look up a local ADNL key by short id
    fn adnl_key_by_id(
        &self,
        id: &Arc<rtos_block::KeyId>,
    ) -> Option<Arc<dyn rtos_block::KeyOption>> {
        self.network().context().stack.adnl.key_by_id(id).ok()
    }

    /// Register the local node's participation in a validator list and update network overlays.
    ///
    /// Delegates to [`PrivateOverlayOperations::set_validator_list`] for key matching and
    /// ADNL setup. Membership is decided by pubkey match only; overlay updates are
    /// performed only when per-list network context is actually available.
    async fn set_validator_list(
        &self,
        validator_list_id: UInt256,
        validators: &[CatchainNode],
    ) -> Result<ValidatorListOutcome> {
        let network = self.validator_network();
        let outcome = network.set_validator_list(validator_list_id.clone(), validators).await?;

        if matches!(&outcome, ValidatorListOutcome::Selected { .. }) {
            if network.has_validator_list_context(&validator_list_id) {
                self.overlays_router()?.refresh_fast_sync_from_applied_state().await?;
                self.overlays_router()?.update_custom_overlays(None).await?;
            } else {
                log::warn!(
                    target: "validator_manager",
                    "Validator list {:x} selected by pubkey, but network context is not ready yet; \
                     overlay refresh is deferred",
                    validator_list_id
                );
            }
        }
        Ok(outcome)
    }

    fn activate_validator_list(&self, validator_list_id: UInt256) -> Result<()> {
        self.network().activate_validator_list(validator_list_id)
    }

    // fn calc_overlay_id(&self, workchain: i32, shard: u64) -> Result<(Arc<adnl::OverlayShortId>, adnl::OverlayId)> {
    //     self.calc_overlay_id(workchain, shard)
    // }

    fn validation_status(&self) -> ValidationStatus {
        self.validation_status()
    }

    fn get_validator_key_bindings(&self) -> Result<Vec<ValidatorKeyBinding>> {
        let keys = self.network().config_handler().get_actual_validator_keys()?;
        Ok(keys
            .into_iter()
            .map(|k| ValidatorKeyBinding {
                election_id: k.election_id,
                validator_key_id: k.validator_key_id,
                validator_adnl_key_id: k.validator_adnl_key_id,
                expire_at: k.expire_at,
            })
            .collect())
    }

    fn set_validation_status(&self, status: ValidationStatus) {
        self.set_validation_status(status)
    }

    fn last_validation_time(&self) -> &lockfree::map::Map<ShardIdent, u64> {
        self.last_validation_time()
    }

    fn set_last_validation_time(&self, shard: ShardIdent, time: u64) {
        self.set_last_validation_time(shard, time)
    }

    fn remove_last_validation_time(&self, shard: &ShardIdent) {
        self.remove_last_validation_time(shard)
    }

    fn last_collation_time(&self) -> &lockfree::map::Map<ShardIdent, u64> {
        self.last_collation_time()
    }

    fn set_last_collation_time(&self, shard: ShardIdent, time: u64) {
        self.set_last_collation_time(shard, time)
    }

    fn remove_last_collation_time(&self, shard: &ShardIdent) {
        self.remove_last_collation_time(shard)
    }

    fn remove_validator_list(&self, validator_list_id: UInt256) -> Result<bool> {
        self.validator_network().remove_validator_list(validator_list_id)
    }

    fn create_catchain_client(
        &self,
        validator_list_id: UInt256,
        local_validator_key: &PrivateKey,
        overlay_short_id: &Arc<PrivateOverlayShortId>,
        nodes_public_keys: &[CatchainNode],
        listener: CatchainOverlayListenerPtr,
        _log_replay_listener: CatchainOverlayLogReplayListenerPtr,
        broadcast_hops: Option<u8>,
        transport_type: consensus_common::OverlayTransportType,
        block_sync_params: Option<consensus_common::BlockSyncOverlayParams>,
    ) -> Result<Arc<dyn CatchainOverlay + Send>> {
        self.validator_network().create_catchain_client(
            validator_list_id,
            local_validator_key,
            overlay_short_id,
            nodes_public_keys,
            listener,
            _log_replay_listener,
            broadcast_hops,
            transport_type,
            block_sync_params,
        )
    }

    fn stop_catchain_client(&self, overlay_short_id: &Arc<PrivateOverlayShortId>) {
        self.validator_network().stop_catchain_client(overlay_short_id)
    }

    fn load_block_handle(&self, id: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
        self.db().load_block_handle(id)
    }

    async fn load_applied_block(&self, handle: &Arc<BlockHandle>) -> Result<BlockStuff> {
        // TODO make cache?
        if handle.is_applied() {
            self.load_block(handle).await
        } else if handle.has_data() {
            fail!("Block is not applied yet")
        } else {
            fail!("No block")
        }
    }

    async fn load_block(&self, handle: &Arc<BlockHandle>) -> Result<BlockStuff> {
        self.db().load_block_data(handle).await
    }

    async fn load_block_raw(&self, handle: &Arc<BlockHandle>) -> Result<Vec<u8>> {
        self.db().load_block_data_raw(handle).await
    }

    async fn wait_applied_block(
        &self,
        id: &BlockIdExt,
        timeout_ms: Option<u64>,
    ) -> Result<Arc<BlockHandle>> {
        loop {
            let is_applied = || {
                if let Some(handle) = self.load_block_handle(id)? {
                    Ok(handle.is_applied())
                } else {
                    Ok(false)
                }
            };

            if let Some(handle) = self.load_block_handle(id)? {
                if handle.is_applied() {
                    return Ok(handle);
                }
            }

            self.block_applying_awaiters().wait(id, timeout_ms, &is_applied).await?;
        }
    }

    async fn wait_next_applied_mc_block(
        &self,
        prev_handle: &BlockHandle,
        timeout_ms: Option<u64>,
    ) -> Result<(Arc<BlockHandle>, BlockStuff)> {
        if !prev_handle.id().shard().is_masterchain() {
            fail!(NodeError::InvalidArg("`prev_handle` doesn't belong masterchain".to_string()))
        }
        let handle = loop {
            if prev_handle.has_next1() {
                let id = self.load_block_next1(prev_handle.id())?;
                break self.wait_applied_block(&id, timeout_ms).await?;
            } else if let Some(id) = self
                .next_block_applying_awaiters()
                .wait(prev_handle.id(), timeout_ms, || Ok(prev_handle.has_next1()))
                .await?
            {
                if let Some(handle) = self.load_block_handle(&id)? {
                    break handle;
                }
            }
        };
        let block = self.load_block(&handle).await?;
        Ok((handle, block))
    }

    async fn lookup_block_by_seqno(
        &self,
        prefix: &AccountIdPrefixFull,
        seqno: u32,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        self.db().lookup_block_by_seqno(prefix, seqno).await
    }
    async fn lookup_block_by_lt(
        &self,
        prefix: &AccountIdPrefixFull,
        lt: u64,
    ) -> Result<Option<(BlockIdExt, Vec<u8>)>> {
        self.db().lookup_block_by_lt(prefix, lt).await
    }
    async fn lookup_blocks_by_utime<'a>(
        &self,
        prefix: &AccountIdPrefixFull,
        utime: u32,
        f: Box<dyn FnMut(BlockIdExt, Vec<u8>) -> Result<bool> + Send + 'a>,
    ) -> Result<()> {
        self.db().lookup_blocks_by_utime(prefix, utime, f).await
    }

    fn find_full_block_id(&self, root_hash: &UInt256) -> Result<Option<BlockIdExt>> {
        self.db().find_full_block_id(root_hash)
    }

    async fn load_last_applied_mc_block(&self) -> Result<BlockStuff> {
        match self.load_last_applied_mc_block_id()? {
            Some(block_id) => {
                let handle = self.load_block_handle(&block_id)?.ok_or_else(|| {
                    error!("Cannot load handle for last applied master block {}", block_id)
                })?;
                self.load_applied_block(&handle).await
            }
            None => fail!("INTERNAL ERROR: No last applied MC block set"),
        }
    }

    async fn load_last_applied_mc_state(&self) -> Result<Arc<ShardStateStuff>> {
        match self.load_last_applied_mc_block_id()? {
            Some(block_id) => self.load_state(&block_id).await,
            None => fail!("INTERNAL ERROR: No last applied MC block set"),
        }
    }

    async fn key_block_provider_state(&self) -> Result<Arc<ShardStateStuff>> {
        Engine::key_block_provider_state(self).await
    }

    async fn native_key_peek(&self) -> Result<Option<(BlockIdExt, Option<u8>)>> {
        // The deadline ends the network phase; a prefix verified before it is
        // still committed, as the native query's timeout abort returns it.
        let deadline = tokio::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(10))
            .ok_or_else(|| rtos_block::error!("Native key peek deadline overflows"))?;
        self.run_native_key_peek(deadline).await
    }

    fn served_masterchain_cache(&self) -> Option<&crate::served_masterchain::ServedMasterchain> {
        Some(&self.served_masterchain)
    }
    fn load_last_applied_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        self.db().load_full_node_state(LAST_APPLIED_MC_BLOCK)
    }

    fn save_last_applied_mc_block_id(&self, id: &BlockIdExt) -> Result<()> {
        self.update_masterchain_head_metrics(id);
        self.db().save_full_node_state(LAST_APPLIED_MC_BLOCK, id)?;
        self.recheck_lite_queries_after_archive_stall();
        Ok(())
    }

    fn load_shard_client_mc_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        self.db().load_full_node_state(SHARD_CLIENT_MC_BLOCK)
    }

    fn save_shard_client_mc_block_id(&self, id: &BlockIdExt) -> Result<()> {
        self.update_shard_client_head_metrics(id);
        self.db().save_full_node_state(SHARD_CLIENT_MC_BLOCK, id)?;
        self.recheck_lite_queries_after_archive_stall();
        Ok(())
    }

    fn load_last_rotation_block_id(&self) -> Result<Option<Arc<BlockIdExt>>> {
        self.db().load_validator_state(LAST_ROTATION_MC_BLOCK)
    }

    /// Synced, like the init-block save it ports; every writer of this key
    /// goes through here, so no queued write can land after it.
    fn save_last_rotation_block_id(&self, id: &BlockIdExt) -> Result<()> {
        self.db().save_validator_state_sync(LAST_ROTATION_MC_BLOCK, id)
    }

    fn load_destroyed_session_ids(&self) -> Result<Vec<UInt256>> {
        match self.db().load_validator_state_raw(DESTROYED_VALIDATOR_SESSIONS)? {
            Some(data) => deserialize_destroyed_session_ids(&data),
            None => Ok(Vec::new()),
        }
    }

    fn save_destroyed_session_ids(&self, ids: &HashSet<UInt256>) -> Result<()> {
        if ids.is_empty() {
            self.db().drop_validator_state_raw(DESTROYED_VALIDATOR_SESSIONS)
        } else {
            let data = serialize_destroyed_session_ids(ids);
            self.db().save_validator_state_raw(DESTROYED_VALIDATOR_SESSIONS, &data)
        }
    }

    fn persist_validator_retirement(
        &self,
        fence: &HashSet<UInt256>,
        records: &[consensus_common::validator_cleanup::PendingValidatorCleanup],
    ) -> Result<()> {
        crate::validator::validator_cleanup_gc::persist_retirement(self.db(), fence, records)
    }

    fn load_validator_cleanup_page(
        &self,
        after: &str,
        max_keys: usize,
    ) -> Result<consensus_common::validator_cleanup::Page> {
        use consensus_common::validator_cleanup::{
            decode_record, Page, MAX_RECORD_BYTES, RECORD_KEY_PREFIX,
        };
        let (entries, last_key, reached_end) = self.db().scan_validator_state_prefix(
            RECORD_KEY_PREFIX,
            after,
            max_keys,
            MAX_RECORD_BYTES,
        )?;
        // A malformed record never grants authority; it is skipped but the
        // cursor still moves past its key.
        let records = entries
            .iter()
            .filter_map(|(key, value)| {
                decode_record(value).filter(|record| {
                    *key == consensus_common::validator_cleanup::record_key(&record.namespace)
                })
            })
            .collect();
        Ok(Page { records, last_key, reached_end })
    }

    fn load_validator_cleanup_record(
        &self,
        namespace: &str,
    ) -> Result<Option<consensus_common::validator_cleanup::PendingValidatorCleanup>> {
        crate::validator::validator_cleanup_gc::load_record(self.db(), namespace)
    }

    fn erase_validator_cleanup_record(
        &self,
        namespace: &str,
        claim: Option<&UInt256>,
    ) -> Result<()> {
        crate::validator::validator_cleanup_gc::erase_record(self.db(), namespace, claim)
    }

    fn session_has_other_cleanup_records(
        &self,
        namespace: &str,
        session: &UInt256,
    ) -> Result<bool> {
        crate::validator::validator_cleanup_gc::session_has_other_records(
            self.db(),
            namespace,
            session,
        )
    }

    fn load_candidate_claims_page(
        &self,
        after: &str,
        max_keys: usize,
    ) -> Result<(Vec<(UInt256, String)>, String, bool)> {
        use consensus_common::validator_cleanup::{
            parse_candidate_claim_key, parse_canonical_namespace_name, CANDIDATE_CLAIM_PREFIX,
        };
        let (entries, last_key, reached_end) =
            self.db().scan_validator_state_prefix(CANDIDATE_CLAIM_PREFIX, after, max_keys, 512)?;
        // A malformed claim never grants a deletion; the cursor still moves.
        let claims = entries
            .into_iter()
            .filter_map(|(key, value)| {
                let session = parse_candidate_claim_key(&key)?;
                let namespace = String::from_utf8(value).ok()?;
                parse_canonical_namespace_name(&namespace, &session)?;
                Some((session, namespace))
            })
            .collect();
        Ok((claims, last_key, reached_end))
    }

    fn erase_candidate_claim(&self, session: &UInt256) -> Result<()> {
        let key = consensus_common::validator_cleanup::candidate_claim_key(session);
        self.db().write_validator_state_batch_sync(&[], &[key])
    }

    fn reserve_cleanup_admission(
        &self,
        session: &UInt256,
        layout: &consensus_common::validator_cleanup::NamespaceLayout,
    ) -> Result<Option<crate::validator::finality_recovery_owner::RecoveryReservation>> {
        self.finality_recovery_registry().reserve_cleanup(session, layout)
    }

    async fn execute_v2_cleanup(
        self: Arc<Self>,
        record: consensus_common::validator_cleanup::PendingValidatorCleanup,
        token: crate::validator::validator_cleanup_gc::AttemptToken,
        held: Arc<crate::validator::validator_cleanup_gc::CleanupHeld>,
    ) -> crate::validator::validator_cleanup_gc::V2Outcome {
        crate::validator::validator_cleanup_gc::execute_v2_cleanup(self, record, token, held).await
    }

    fn next_cleanup_incarnation(&self) -> Result<u64> {
        crate::validator::validator_cleanup_gc::next_cleanup_incarnation(self.db())
    }

    fn rewrite_validator_cleanup_record(
        &self,
        record: &consensus_common::validator_cleanup::PendingValidatorCleanup,
    ) -> Result<()> {
        use consensus_common::validator_cleanup::{encode_record, record_key};
        self.db().write_validator_state_batch_sync(
            &[(record_key(&record.namespace), encode_record(record)?)],
            &[],
        )
    }

    fn admit_candidate_table(&self, session: &UInt256) -> Result<()> {
        self.admit_candidate_session(session)
    }

    fn delete_candidate_table(&self, session: &UInt256) -> Result<bool> {
        crate::validator::validator_cleanup_gc::delete_candidate_table(
            self.db_root_dir()?,
            session,
            &|session| self.revoke_and_destroy_candidate_table(session),
        )
    }

    async fn maintain_validator_cleanup_floor(&self) -> Result<()> {
        crate::validator::validator_cleanup_gc::maintain_cleanup_floor(self).await
    }

    fn validator_cleanup_floor(&self) -> Option<(BlockIdExt, PinnedShardStateGuard)> {
        self.shard_states_keeper().cleanup_floor()
    }

    fn delete_validator_consensus_namespace(
        &self,
        record: &consensus_common::validator_cleanup::PendingValidatorCleanup,
    ) -> Result<bool> {
        crate::validator::validator_cleanup_gc::delete_v1_namespace(self.db_root_dir()?, record)
    }

    fn save_block_candidate(
        &self,
        session_id: &SessionId,
        candidate: Arc<ValidatorBlockCandidate>,
    ) -> Result<()> {
        self.get_candidate_table(session_id)?.save(candidate)
    }

    fn load_block_candidate(
        &self,
        session_id: &SessionId,
        root_hash: &BlockHash,
    ) -> Result<Arc<ValidatorBlockCandidate>> {
        self.get_candidate_table(session_id)?.load(root_hash)
    }

    fn destroy_block_candidates(&self, session_id: &SessionId) -> Result<bool> {
        self.destroy_candidate_table(session_id)
    }

    async fn apply_block_internal(
        self: Arc<Self>,
        handle: &Arc<BlockHandle>,
        block: &BlockStuff,
        mc_seq_no: u32,
        pre_apply: bool,
        recursion_depth: u32,
    ) -> Result<()> {
        #[cfg(test)]
        self.hold_parent_apply_for_test(handle.id(), recursion_depth).await;
        // if it is pre-apply we are waiting for `state_inited` or `applied`
        // otherwise - only for applied
        while !((pre_apply && handle.has_state()) || handle.is_applied()) {
            self.block_applying_awaiters()
                .do_or_wait(
                    handle.id(),
                    Some(1000),
                    self.clone().apply_block_worker(
                        handle,
                        block,
                        mc_seq_no,
                        pre_apply,
                        recursion_depth,
                    ),
                )
                .await?;
        }
        Ok(())
    }

    fn cache_block_candidate(
        &self,
        id: &BlockIdExt,
        _cc_seqno: u32,
        _validator_set_hash: u32,
        _signature: CryptoSignaturePair,
        block_data: Vec<u8>,
    ) -> Result<()> {
        self.cache_block_candidate(id, block_data)?;
        Ok(())
    }

    async fn download_and_apply_block_internal(
        self: Arc<Self>,
        id: &BlockIdExt,
        mc_seq_no: u32,
        pre_apply: bool,
        recursion_depth: u32,
    ) -> Result<()> {
        #[cfg(test)]
        self.hold_parent_apply_for_test(id, recursion_depth).await;
        self.download_and_apply_block_worker(id, mc_seq_no, pre_apply, recursion_depth).await
    }

    async fn download_block(
        &self,
        id: &BlockIdExt,
        limit: Option<u32>,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        loop {
            if let Some(handle) = self.load_block_handle(id)? {
                let mut is_link = false;
                if handle.has_data() && handle.has_proof_or_link(&mut is_link) {
                    let block = self.load_block(&handle).await?;
                    let proof =
                        self.load_block_proof(&handle, !id.shard().is_masterchain()).await?;
                    log::trace!("download_block {} loaded from DB", id);
                    block.verify_expected_id(id)?;
                    if proof.id() != id {
                        fail!("Downloaded block proof identity mismatch");
                    }
                    return Ok((block, proof));
                }
            }

            if !id.shard().is_masterchain() {
                if let Some(block_data) = self.try_get_cached_block_candidate(id) {
                    let block = BlockStuff::deserialize_block(id.clone(), block_data.clone())?;
                    let proof = create_new_proof_link(&block)?;
                    log::trace!("download_block {} loaded from candidates cache", id);
                    block.verify_expected_id(id)?;
                    if proof.id() != id {
                        fail!("Downloaded block proof identity mismatch");
                    }
                    return Ok((block, proof));
                }
            }

            if let Some((block, proof)) = self.download_block_with_policy(id, limit, None).await? {
                log::trace!("download_block {} downloaded", id);
                block.verify_expected_id(id)?;
                if proof.id() != id {
                    fail!("Downloaded block proof identity mismatch");
                }
                return Ok((block, proof));
            }
        }
    }

    async fn download_block_proof(
        &self,
        id: &BlockIdExt,
        is_link: bool,
        key_block: bool,
    ) -> Result<BlockProofStuff> {
        self.download_block_proof_worker(id, is_link, key_block, Some(1)).await
    }

    async fn download_next_block(
        &self,
        prev_id: &BlockIdExt,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        self.download_next_block_worker(prev_id, None).await
    }

    async fn download_native_next_masterchain(
        &self,
        prev_id: &BlockIdExt,
    ) -> Result<Option<crate::network::full_node_overlay_client::NativeNextBlocks>> {
        self.overlay_client(prev_id.shard()).await?.download_native_next_masterchain(prev_id).await
    }

    async fn apply_persistent_state(
        &self,
        handle: &Arc<BlockHandle>,
        root_hash: &UInt256,
        data: Arc<Vec<u8>>,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<(Arc<ShardStateStuff>, Vec<(UInt256, u16)>)> {
        self.shard_states_keeper().check_and_store_state(handle, root_hash, data, cells_index).await
    }

    async fn apply_persistent_state_part(
        &self,
        id: &PersistentStatePartId,
        expected_root: &UInt256,
        data: Arc<Vec<u8>>,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<(Cell, Vec<(UInt256, u16)>)> {
        self.shard_states_keeper().store_state_part(id, expected_root, data, cells_index).await
    }

    async fn apply_downloaded_persistent_state(
        &self,
        handle: &Arc<BlockHandle>,
        root_hash: &UInt256,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<Vec<(UInt256, u16)>> {
        self.shard_states_keeper().store_downloaded_state(handle, root_hash, cells_index).await
    }

    async fn apply_downloaded_persistent_state_part(
        &self,
        id: &PersistentStatePartId,
        expected_root: &UInt256,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<(Cell, Vec<(UInt256, u16)>)> {
        self.shard_states_keeper().read_downloaded_state(id, expected_root, cells_index).await
    }

    async fn apply_downloaded_split_persistent_state(
        &self,
        handle: &Arc<BlockHandle>,
        root_hash: &UInt256,
        parts: &[(PersistentStatePartId, UInt256)],
        header_boc: Arc<Vec<u8>>,
        cells_index: Vec<(UInt256, u16)>,
    ) -> Result<Vec<(UInt256, u16)>> {
        self.shard_states_keeper()
            .store_downloaded_split_state(handle, root_hash, parts, header_boc, cells_index)
            .await
    }

    async fn apply_persistent_state_header(
        &self,
        handle: &Arc<BlockHandle>,
        root_hash: &UInt256,
        part_root_hashes: &[UInt256],
        header_boc: Arc<Vec<u8>>,
    ) -> Result<Arc<ShardStateStuff>> {
        self.shard_states_keeper()
            .merge_and_check_state(handle, root_hash, part_root_hashes, header_boc)
            .await
    }

    async fn download_persistent_state(
        &self,
        id: PersistentStatePartId,
        master_id: &BlockIdExt,
        attempts: Option<usize>,
    ) -> Result<(usize, usize)> {
        // (bytes, cells_count)
        let overlay = self.overlay_client(id.block_id().shard()).await?;

        let total_attempts = attempts.unwrap_or(1);
        let profile = overlay.overlay_client().network_context().stack.overlay.wire_profile();
        let check_stop = || {
            if self.check_stop() {
                fail!("Persistent state downloading was stopped")
            }
            Ok(())
        };
        for attempt in 1..=total_attempts {
            let mut dest_file = self.db().shard_state_persistent_write_obj(&id)?;
            let download = crate::full_node::state_helper::download_pss_part(
                &id,
                master_id,
                &mut dest_file,
                overlay.deref(),
                attempts,
                &check_stop,
            );
            // The native manager gives each DownloadState actor three hours,
            // including peer selection, metadata and any slice retries.
            let result = if profile == rtos_api::WireProfile::T0 {
                tokio::time::timeout(std::time::Duration::from_secs(3 * 3600), download)
                    .await
                    .unwrap_or_else(|elapsed| Err(elapsed.into()))
            } else {
                download.await
            };
            match result {
                Ok(r) => {
                    self.db().finalize_shard_state_persistent(&id, dest_file)?;
                    return Ok(r);
                }
                Err(e) => {
                    log::warn!(
                        "download_persistent_state attempt {} for {} failed: {}",
                        attempt,
                        id,
                        e
                    );
                    continue;
                }
            }
        }
        fail!("download_persistent_state: all {} attempts for {} failed", total_attempts, id)
    }

    // Cleanup all persistent states except given.
    // Used for cleaning partially downloaded states after unsuccesfull boot attempts.
    async fn cleanup_persistent_states(&self) -> Result<()> {
        self.db().cleanup_shard_states_persistent().await
    }

    async fn download_zerostate(&self, id: &BlockIdExt) -> Result<(Arc<ShardStateStuff>, Vec<u8>)> {
        self.download_zerostate_worker(id, None).await
    }

    fn zerostate_id(&self) -> Result<&BlockIdExt> {
        Ok(Engine::zerostate_id(self))
    }

    async fn store_block(&self, block: &BlockStuff) -> Result<BlockResult> {
        let result = self.db().store_block_data(block, None).await?;
        if let Some(handle) = result.clone().to_updated() {
            let id = block.id();
            if id.shard().is_masterchain() {
                let seq_no = id.seq_no();
                if handle.is_key_block()? {
                    self.update_last_known_keyblock_seqno(seq_no);
                }
                self.update_last_known_mc_block_seqno(seq_no);
            }
        }
        Ok(result)
    }

    async fn store_block_proof(
        &self,
        id: &BlockIdExt,
        handle: Option<Arc<BlockHandle>>,
        proof: &BlockProofStuff,
    ) -> Result<BlockResult> {
        self.db().store_block_proof(id, handle, proof, None).await
    }

    async fn load_block_proof(
        &self,
        handle: &Arc<BlockHandle>,
        is_link: bool,
    ) -> Result<BlockProofStuff> {
        // TODO make cache?
        self.db().load_block_proof(handle, is_link).await
    }

    async fn load_block_proof_raw(
        &self,
        handle: &Arc<BlockHandle>,
        is_link: bool,
    ) -> Result<Vec<u8>> {
        self.db().load_block_proof_raw(handle, is_link).await
    }

    async fn load_mc_zero_state(&self) -> Result<Arc<ShardStateStuff>> {
        let block_id = self.zerostate_id();
        let state = self.load_state(block_id).await?;
        state.verify_zerostate(block_id)?;
        Ok(state)
    }

    async fn authenticate_closing_source_with_history(
        self: Arc<Self>,
        request: consensus_common::finality_delivery::CloseFinalityRequest,
        namespace: std::path::PathBuf,
    ) -> Result<Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>> {
        crate::historical_recovery::authenticate_closing(self, request, namespace).await
    }
    async fn authenticate_retired_source_with_history(
        self: Arc<Self>,
        record: simplex::finality_recovery::SessionRecoveryRecord,
    ) -> Result<crate::validator::retired_session_auth::AuthenticatedRetiredSession> {
        crate::historical_recovery::authenticate_retired(self, record).await
    }
    async fn load_state_bounded(
        &self,
        id: &BlockIdExt,
        budget: Arc<crate::history_read_budget::HistoryReadBudget>,
    ) -> Result<Arc<ShardStateStuff>> {
        let keeper = self.shard_states_keeper().clone();
        let id = id.clone();
        crate::types::service_tasks::spawn_owned(self, "bounded state graph read", async move {
            tokio::task::spawn_blocking(move || {
                let pinned = keeper.load_and_pin_bounded_state(&id, &budget)?;
                Ok::<_, anyhow::Error>(pinned.state_arc())
            })
            .await
            .map_err(|error| error!("Bounded state reader failed: {error}"))?
        })?
        .await
        .map_err(|error| error!("Owned state reader failed: {error}"))?
    }
    async fn load_state(&self, block_id: &BlockIdExt) -> Result<Arc<ShardStateStuff>> {
        self.shard_states_keeper().load_state(block_id).await
    }

    // It is prohibited to use any cell from the state after the guard's disposal.
    async fn load_and_pin_state(&self, block_id: &BlockIdExt) -> Result<PinnedShardStateGuard> {
        self.shard_states_keeper().load_and_pin_state(block_id).await
    }

    async fn load_persistent_state_size(&self, id: &PersistentStatePartId) -> Result<u64> {
        self.db().load_shard_state_persistent_size(id).await
    }

    async fn load_persistent_state_slice(
        &self,
        id: &PersistentStatePartId,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>> {
        self.db().load_shard_state_persistent_slice(id, offset, length).await
    }

    async fn load_persistent_state_to(
        &self,
        id: &PersistentStatePartId,
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        self.db().load_shard_state_persistent_to(id, buffer).await
    }

    async fn wait_state(
        self: Arc<Self>,
        id: &BlockIdExt,
        timeout_ms: Option<u64>,
        allow_block_downloading: bool,
    ) -> Result<Arc<ShardStateStuff>> {
        loop {
            let has_state =
                || Ok(self.load_block_handle(id)?.map(|h| h.has_state()).unwrap_or(false));

            if has_state()? {
                break self.load_state(id).await;
            }
            let id1 = id.clone();
            let engine = self.clone();
            if allow_block_downloading {
                tokio::spawn(async move {
                    if let Err(e) = engine.download_and_apply_block(&id1, 0, true).await {
                        log::error!(
                            "Error while pre-apply block (while wait_state) {}: {:?}",
                            id1,
                            e
                        );
                    }
                });
            }
            if let Some(ss) = self.shard_states_awaiters().wait(id, timeout_ms, &has_state).await? {
                break Ok(ss);
            }
        }
    }

    async fn store_state(
        &self,
        handle: &Arc<BlockHandle>,
        state: Arc<ShardStateStuff>,
    ) -> Result<Arc<ShardStateStuff>> {
        let (state, saved) =
            self.shard_states_keeper().store_state(handle, state, None, false).await?;
        if saved {
            #[cfg(feature = "telemetry")]
            self.full_node_telemetry().new_pre_applied_block(handle.got_by_broadcast());
        }
        Ok(state)
    }

    async fn store_state_update(
        &self,
        handle: &Arc<BlockHandle>,
        state_update: Cell,
    ) -> Result<()> {
        self.db().store_state_update(handle, state_update).await?;
        self.shard_states_awaiters().shunt_async(handle.id(), self.load_state(handle.id())).await?;
        Ok(())
    }

    async fn store_zerostate(
        &self,
        state: Arc<ShardStateStuff>,
        state_bytes: &[u8],
    ) -> Result<(Arc<ShardStateStuff>, Arc<BlockHandle>)> {
        let handle = self
            .db()
            .create_or_load_block_handle(
                state.block_id(),
                None,
                Some(state.state()?.gen_time()),
                None,
            )?
            .to_non_updated()
            .ok_or_else(|| error!("INTERNAL ERROR: mismatch in zerostate storing"))?;
        let (state, _) = self
            .shard_states_keeper()
            .store_state(&handle, state, Some(state_bytes), false)
            .await?;
        Ok((state, handle))
    }

    fn store_block_prev1(&self, handle: &Arc<BlockHandle>, prev: &BlockIdExt) -> Result<()> {
        self.db().store_block_prev1(handle, prev, None)
    }

    fn load_block_prev1(&self, id: &BlockIdExt) -> Result<BlockIdExt> {
        self.db().load_block_prev1(id)
    }

    fn store_block_prev2(&self, handle: &Arc<BlockHandle>, prev2: &BlockIdExt) -> Result<()> {
        self.db().store_block_prev2(handle, prev2, None)
    }

    fn load_block_prev2(&self, id: &BlockIdExt) -> Result<Option<BlockIdExt>> {
        self.db().load_block_prev2(id)
    }

    fn store_block_next1(&self, handle: &Arc<BlockHandle>, next: &BlockIdExt) -> Result<()> {
        self.db().store_block_next1(handle, next, None)
    }

    fn load_block_next1(&self, id: &BlockIdExt) -> Result<BlockIdExt> {
        self.db().load_block_next1(id)
    }

    fn store_block_next2(&self, handle: &Arc<BlockHandle>, next2: &BlockIdExt) -> Result<()> {
        self.db().store_block_next2(handle, next2, None)
    }

    fn load_block_next2(&self, id: &BlockIdExt) -> Result<Option<BlockIdExt>> {
        self.db().load_block_next2(id)
    }

    async fn download_next_key_blocks_ids(&self, block_id: &BlockIdExt) -> Result<Vec<BlockIdExt>> {
        let mc_overlay = self.overlay_client(&ShardIdent::masterchain()).await?;
        mc_overlay.download_next_key_blocks_ids(block_id, 5).await
    }

    fn process_block_broadcast(self: Arc<Self>, broadcast: BlockBroadcast, src: Arc<KeyId>) {
        // because of ALL blocks-broadcasts received in one task - spawn for each block
        log::debug!("Processing block broadcast {} from {}", broadcast.id, src);
        let engine = self.clone() as Arc<dyn EngineOperations>;
        let tasks = self.ingress_tasks().clone();
        let _ = tasks.spawn("process_block_broadcast", async move {
            let id = broadcast.id.clone();
            match process_block_broadcast(&engine, broadcast).await {
                Err(e) => {
                    log::error!(
                        "Error while processing block broadcast {} from {}: {:?}",
                        id,
                        src,
                        e
                    )
                }
                Ok(_block_opt) => {
                    log::trace!("Processed block broadcast {} from {}", id, src);
                }
            }
        });
    }

    async fn process_block_finality_broadcast(
        self: Arc<Self>,
        broadcast: rtos_api::ton::ton_node::broadcast::BlockFinalityBroadcast,
        src: Arc<KeyId>,
        received_bytes: usize,
    ) -> Result<()> {
        #[cfg(test)]
        self.test_finality_notifications.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(test)]
        let received_id = broadcast.id.clone();
        #[cfg(test)]
        let observed = self.clone();
        let pending = self.pending_finality.clone();
        crate::full_node::finality::receive(self, pending, broadcast, src, received_bytes).await?;
        #[cfg(test)]
        observed.test_finality_received_ids.lock().unwrap().insert(received_id);
        Ok(())
    }

    fn process_block_broadcast_v2(
        self: Arc<Self>,
        broadcast: crate::network::BlockBroadcastV2,
        src: Arc<KeyId>,
    ) {
        // V2 broadcast processing - spawn for async processing
        log::debug!("Processing block broadcast V2 {} from {}", broadcast.id, src);
        let engine = self.clone() as Arc<dyn EngineOperations>;
        let tasks = self.ingress_tasks().clone();
        let _ = tasks.spawn("process_block_broadcast_v2", async move {
            let id = broadcast.id.clone();
            match process_block_broadcast_v2(&engine, broadcast).await {
                Err(e) => {
                    log::error!(
                        "Error while processing block broadcast V2 {} from {}: {:?}",
                        id,
                        src,
                        e
                    )
                }
                Ok(_block_opt) => {
                    log::trace!("Processed block broadcast V2 {} from {}", id, src);
                }
            }
        });
    }

    async fn process_ext_msg_broadcast(
        &self,
        broadcast: ExternalMessageBroadcast,
        src: Arc<KeyId>,
    ) {
        // just add to list
        if !self.is_validator() {
            log::trace!(
                target: EXT_MESSAGES_TRACE_TARGET,
                "Skipped ext message broadcast {}bytes from {}: NOT A VALIDATOR",
                broadcast.message.data.len(), src
            );
        } else {
            let bytes_len = broadcast.message.data.len();
            let result = admit_ext_msg_broadcast(
                self,
                self.external_messages(),
                &broadcast.message.data,
                self.now(),
            )
            .await;
            match result {
                Err(e) => {
                    log::error!(
                        target: EXT_MESSAGES_TRACE_TARGET,
                        "Error while processing ext message broadcast {}bytes from {}: {}",
                        bytes_len, src, e
                    );
                }
                Ok(_) => {
                    log::debug!(
                        target: EXT_MESSAGES_TRACE_TARGET,
                        "Processed ext message broadcast {}bytes from {}",
                        bytes_len, src,
                    );
                }
            }
        }
    }

    fn process_new_shard_block_broadcast(
        self: Arc<Self>,
        broadcast: NewShardBlockBroadcast,
        src: Arc<KeyId>,
    ) {
        let id = broadcast.block.block.clone();
        log::trace!("Processing new shard block broadcast {} from {}", id, src);
        let tasks = self.ingress_tasks().clone();
        let _ = tasks.spawn("process_new_shard_block_broadcast", async move {
            match self.clone().process_new_shard_block(broadcast).await {
                Err(e) => {
                    log::warn!(
                        "Couldn't process new shard block broadcast {} from {}: {}",
                        id,
                        src,
                        e
                    );
                    #[cfg(feature = "telemetry")]
                    self.full_node_telemetry().bad_top_block_broadcast();
                }
                Ok(id) => {
                    log::trace!("Processed new shard block broadcast {} from {}", id, src);
                    #[cfg(feature = "telemetry")]
                    self.full_node_telemetry().good_top_block_broadcast(&id);
                }
            }
        });
    }

    async fn persist_downloaded_state(&self, handle: &Arc<BlockHandle>) -> Result<()> {
        self.db().store_persistent_state_flag(handle).await
    }

    async fn set_applied(&self, handle: &Arc<BlockHandle>, mc_seq_no: u32) -> Result<bool> {
        if handle.is_applied() {
            return Ok(false);
        }
        self.db().assign_mc_ref_seq_no(handle, mc_seq_no, None)?;
        if handle.id().seq_no() != 0 {
            self.db().archive_block(handle.id(), None).await?;
        }
        if self.db().store_block_applied(handle, None)? {
            #[cfg(feature = "telemetry")]
            self.full_node_telemetry().new_applied_block();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn hardforks(&self) -> &[BlockIdExt] {
        self.hardforks()
    }

    fn flags(&self) -> &EngineFlags {
        Engine::flags(self)
    }

    fn init_mc_block_id(&self) -> &BlockIdExt {
        (self as &Engine).init_mc_block_id()
    }

    fn save_init_mc_block_id(&self, id: &BlockIdExt) -> Result<()> {
        self.db().save_full_node_state(INITIAL_MC_BLOCK, id)
    }

    async fn send_ext_message_broadcast(
        &self,
        to: &AccountIdPrefixFull,
        data: &[u8],
    ) -> Result<()> {
        self.overlays_router()?.send_ext_message_broadcast(to, data).await
    }

    async fn redirect_external_message(&self, message_data: &[u8]) -> Result<()> {
        admit_and_redirect_external_message(self, message_data).await
    }

    async fn get_archive_id(&self, mc_seq_no: u32, shard: &ShardIdent) -> Option<u64> {
        self.db().get_archive_id(mc_seq_no, shard).await
    }

    async fn get_archive_slice(&self, archive_id: u64, offset: u64, limit: u32) -> Result<Vec<u8>> {
        self.db().get_archive_slice(archive_id, offset, limit).await
    }

    async fn download_archive(
        &self,
        shard: Option<ShardIdent>,
        masterchain_seqno: u32,
    ) -> Result<Option<Vec<u8>>> {
        let shard = shard.unwrap_or_else(ShardIdent::masterchain);
        self.overlay_client(&shard).await?.download_archive(masterchain_seqno, &shard).await
    }

    async fn download_scheduled_archive(
        &self,
        shard: Option<ShardIdent>,
        masterchain_seqno: u32,
        window: usize,
        speculative: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<crate::engine_traits::ArchiveDownload>> {
        let shard = shard.unwrap_or_else(ShardIdent::masterchain);
        let workspace = self.archive_workspace();
        let window = if workspace.is_some() { window } else { 0 };
        self.overlay_client(&shard)
            .await?
            .download_scheduled_archive(
                masterchain_seqno,
                &shard,
                window,
                speculative,
                workspace.as_ref(),
                deadline,
            )
            .await
    }

    async fn ensure_publication_acceptance_durable(
        self: Arc<Self>,
        accepted: &crate::validator::accept_block::AcceptedSessionBlock,
    ) -> Result<()> {
        #[cfg(test)]
        crate::publication_repair::assert_ordinary_durability_allowed(self.as_ref());
        #[cfg(all(target_os = "linux", feature = "isolated-consensus-signing"))]
        let observer = crate::publication_io_test_control::for_acceptance(accepted)?;
        #[cfg(not(all(target_os = "linux", feature = "isolated-consensus-signing")))]
        let observer = None;
        let (handle, persisted_proof) = self
            .db()
            .ensure_publication_artifacts_observed(accepted.block(), accepted.proof(), observer)
            .await?;
        if persisted_proof.is_link() {
            persisted_proof.check_proof_link()?;
        } else {
            persisted_proof.check_proof(self.as_ref()).await?;
        }
        self.db().sync_publication_state().await?;
        let expected = accepted.block().block()?.read_state_update()?.new_hash;
        let has_persisted_state = self
            .db()
            .load_shard_state_dynamic(handle.id())
            .is_ok_and(|state| state.root_cell().repr_hash() == &expected);
        if !has_persisted_state {
            handle.reset_state();
            let previous = accepted.previous_blocks();
            let engine: Arc<dyn EngineOperations> = self.clone();
            crate::full_node::apply_block::calc_and_store_state(
                &handle,
                accepted.block(),
                &(previous[0].clone(), previous.get(1).cloned()),
                &engine,
            )
            .await?;
            self.db().sync_publication_state().await?;
        }
        let persisted = self.db().load_shard_state_dynamic(handle.id())?;
        if persisted.root_cell().repr_hash() != &expected {
            fail!("Persisted publication state root mismatch");
        }
        // Force lazy descendants to load. A persisted root/index alone does not
        // establish that all cells required by this state are readable.
        let mut cells = vec![persisted.root_cell().clone()];
        let mut visited = std::collections::HashSet::new();
        while let Some(cell) = cells.pop() {
            if visited.insert(cell.repr_hash().clone()) {
                if visited.len() % 512 == 0 {
                    tokio::task::yield_now().await;
                }
                for index in 0..cell.references_count() {
                    cells.push(cell.reference(index)?);
                }
            }
        }
        self.db().repair_publication_links(&handle, accepted.previous_blocks())?;
        self.db().sync_publication_metadata(&handle).await?;
        Ok(())
    }

    fn reserve_normal_session_namespace(
        &self,
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    ) -> Result<Option<crate::validator::finality_recovery_owner::RecoveryReservation>> {
        self.finality_recovery_registry().reserve_normal(runtime)
    }

    fn finality_recovery_generation(&self) -> u64 {
        self.finality_recovery_registry().generation()
    }
    fn finality_recovery_owns(
        &self,
        runtime: &consensus_common::session_runtime::AuthenticatedSessionRuntime,
    ) -> bool {
        self.finality_recovery_registry().owns(runtime)
    }
    async fn wait_finality_recovery_change(&self, seen: u64) -> Result<()> {
        self.finality_recovery_registry().wait_changed(seen).await
    }

    async fn prepare_retired_history(
        self: Arc<Self>,
        runtime: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
        start_mc: BlockIdExt,
    ) -> Result<()> {
        crate::retired_history::prepare(self, runtime, start_mc).await
    }

    async fn durable_finality_sink(
        self: Arc<Self>,
        runtime: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
    ) -> Result<consensus_common::finality_delivery::DurableFinalitySinkPtr> {
        if runtime.pin().zerostate != *self.zerostate_id()
            || runtime.wire_profile() != self.validator_network().wire_profile()
            || runtime.pin().global_id
                != self.load_last_applied_mc_state().await?.state()?.global_id()
        {
            fail!("Finality sink runtime belongs to another Engine domain");
        }
        if self.adnl_key_by_id(runtime.local_adnl()).is_none() {
            fail!("Finality sink local transport key unavailable");
        }
        if let consensus_common::session_runtime::LocalRole::Validator(index) = runtime.local_role()
        {
            // The validator identity is this node's only if custody is
            // configured for it; a transport binding confers nothing.
            let member = runtime
                .committee()
                .get(index as usize)
                .ok_or_else(|| error!("Finality sink validator index outside the committee"))?;
            let identity = member.validator_id()?;
            if self.pq_consensus_custody().is_none_or(|custody| custody.validator_id() != &identity)
            {
                fail!("Finality sink validator is not the one this node custodies keys for");
            }
            if &member.adnl_addr()? != runtime.local_adnl() {
                fail!("Finality sink validator transport differs from its descriptor");
            }
        }
        Ok(self.ensure_publication_worker().await?.sink(runtime))
    }
    async fn durable_finality_delivered_sink(
        self: Arc<Self>,
        runtime: Arc<consensus_common::session_runtime::AuthenticatedSessionRuntime>,
    ) -> Result<Option<simplex::finality_delivery::DeliveredCompletionSink>> {
        // Reuse the same authenticated local transport/domain admission as the
        // ordinary source factory. This callback cannot be obtained from disk metadata.
        self.clone().durable_finality_sink(runtime.clone()).await?;
        Ok(Some(self.ensure_publication_worker().await?.delivered_sink(runtime)))
    }
    async fn await_publication(
        self: Arc<Self>,
        delivery_id: UInt256,
    ) -> Result<crate::validator::accept_block::AcceptedSessionBlock> {
        self.ensure_publication_worker().await?.query(delivery_id).await
    }
    async fn recover_finality_delivery(
        self: Arc<Self>,
        record: crate::propagation_outbox::PublicationRecord,
        last_mc: u32,
        candidate_already_sent: bool,
        origin: crate::propagation_outbox::RecoveryOrigin,
    ) -> Result<UInt256> {
        self.ensure_publication_worker()
            .await?
            .recover_draft(record, last_mc, candidate_already_sent, origin)
            .await
    }

    async fn submit_publication(
        self: Arc<Self>,
        record: crate::propagation_outbox::PublicationRecord,
    ) -> Result<crate::validator::accept_block::AcceptedSessionBlock> {
        self.ensure_publication_worker().await?.submit(record).await
    }

    async fn resolve_propagation_targets(
        &self,
        id: &BlockIdExt,
        plan: &crate::validator::propagation::PropagationPlan,
    ) -> Result<Vec<crate::validator::propagation::PropagationDestination>> {
        self.overlays_router()?.resolve_propagation_targets(id, plan).await
    }

    async fn propagate_accepted_session_block(
        &self,
        accepted: &crate::validator::accept_block::AcceptedSessionBlock,
        plan: &crate::validator::propagation::PropagationPlan,
    ) -> crate::validator::propagation::PropagationOutcome {
        use crate::validator::propagation::*;
        match self.overlays_router() {
            Ok(router) => router.propagate_accepted_session_block(accepted, plan).await,
            Err(error) => {
                let mut outcome =
                    PropagationOutcome::failed_for_plan(PropagationKind::Block, plan, &error);
                outcome.receipts.extend(
                    PropagationOutcome::failed_for_plan(PropagationKind::Finality, plan, &error)
                        .receipts,
                );
                if plan.send_shard_description {
                    outcome.record(
                        PropagationKind::ShardDescription,
                        PropagationTarget::ShardDescription,
                        PropagationStatus::Failed(error.to_string()),
                    );
                }
                outcome
            }
        }
    }

    async fn relay_validated_candidate(
        &self,
        candidate: &crate::validator::propagation::ValidatedCandidateRelay,
        plan: &crate::validator::propagation::PropagationPlan,
    ) -> crate::validator::propagation::PropagationOutcome {
        use crate::validator::propagation::*;
        match self.overlays_router() {
            Ok(router) => router.relay_validated_candidate(candidate, plan).await,
            Err(error) => {
                PropagationOutcome::failed_for_plan(PropagationKind::Candidate, plan, error)
            }
        }
    }

    async fn send_block_broadcast(
        &self,
        block: &BlockStuff,
        proof: &BlockProofStuff,
        signatures: &BlockSignaturesVariant,
    ) -> Result<()> {
        log::trace!("send_block_broadcast {}", block.id());
        self.overlays_router()?.send_block_broadcast(block, proof, signatures).await?;
        #[cfg(feature = "telemetry")]
        self.full_node_telemetry().sent_block_broadcast();
        Ok(())
    }

    async fn register_top_shard_block_description(
        &self,
        tbd: Arc<TopBlockDescrStuff>,
        cc_seqno: u32,
    ) -> Result<()> {
        self.shard_blocks()
            .process_shard_block(tbd.proof_for(), cc_seqno, || Ok(tbd.clone()), false, self)
            .await?;
        Ok(())
    }

    async fn send_top_shard_block_description(
        &self,
        tbd: Arc<TopBlockDescrStuff>,
        cc_seqno: u32,
        is_resend: bool,
    ) -> Result<()> {
        if !is_resend {
            let id = tbd.proof_for();
            if let Err(e) = self.register_top_shard_block_description(tbd.clone(), cc_seqno).await {
                log::error!("Can't add own shard top block {}: {}", id, e);
            }
        }

        self.overlays_router()?.send_top_shard_block_description(tbd).await?;

        #[cfg(feature = "telemetry")]
        self.full_node_telemetry().sent_top_block_broadcast();
        Ok(())
    }

    async fn send_block_candidate_broadcast(
        &self,
        id: &BlockIdExt,
        cc_seqno: u32,
        validator_set_hash: u32,
        block_root: &Cell,
    ) -> Result<()> {
        log::trace!("send_block_candidate_broadcast {id}");
        self.cache_block_candidate(
            id,
            BocWriter::with_flags([block_root.clone()], BocFlags::all())?.write_to_vec()?,
        )?;
        self.overlays_router()?
            .send_block_candidate_broadcast(id, cc_seqno, validator_set_hash, block_root)
            .await?;
        #[cfg(feature = "telemetry")]
        self.full_node_telemetry().sent_block_candidate_broadcast();
        Ok(())
    }

    fn new_external_message(&self, id: &UInt256, message: Arc<Message>) -> Result<()> {
        if !self.is_validator() {
            return Ok(());
        }
        self.external_messages().new_message(id, message, self.now())
    }

    fn get_external_messages_iterator(
        &self,
        shard: ShardIdent,
        finish_time_ms: u64,
    ) -> Box<dyn Iterator<Item = (Arc<Message>, UInt256)> + Send + Sync> {
        Box::new(self.external_messages().clone().iter(shard, self.now(), finish_time_ms))
    }

    fn get_external_messages_len(&self) -> u32 {
        self.external_messages().total_messages()
    }

    fn complete_external_messages(
        &self,
        to_delay: &[UInt256],
        to_delete: &[UInt256],
    ) -> Result<()> {
        self.external_messages().complete_messages(to_delay, to_delete, self.now())
    }

    fn confirmed_block_events(&self) -> Option<ConfirmedBlockEvents> {
        Some(self.confirmed_block_events())
    }

    // Get current list of new shard blocks with respect to last mc block.
    // If given mc_seq_no is not equal to last mc seq_no - function fails.
    async fn get_shard_blocks(
        &self,
        mc_state: &Arc<ShardStateStuff>,
        actual_last_mc_seqno: Option<&mut u32>,
    ) -> Result<Vec<Arc<TopBlockDescrStuff>>> {
        self.shard_blocks().get_shard_blocks(mc_state, self, false, actual_last_mc_seqno).await
    }
    async fn get_own_shard_blocks(
        &self,
        mc_state: &Arc<ShardStateStuff>,
        actual_last_mc_seqno: Option<&mut u32>,
    ) -> Result<Vec<Arc<TopBlockDescrStuff>>> {
        self.shard_blocks().get_shard_blocks(mc_state, self, true, actual_last_mc_seqno).await
    }

    // Save tsb into persistent storage
    fn save_top_shard_block(&self, id: &TopBlockDescrId, tsb: &TopBlockDescrStuff) -> Result<()> {
        self.db().save_top_shard_block(id, tsb)
    }

    // Remove tsb from persistent storage
    fn remove_top_shard_block(&self, id: &TopBlockDescrId) -> Result<()> {
        self.db().remove_top_shard_block(id)
    }

    fn test_bundles_config(&self) -> &CollatorTestBundlesGeneralConfig {
        Engine::test_bundles_config(self)
    }

    fn collator_config(&self) -> &CollatorConfig {
        Engine::collator_config(self)
    }

    fn collator_config_mc(&self) -> &CollatorConfig {
        Engine::collator_config_mc(self)
    }

    fn db_root_dir(&self) -> Result<&str> {
        self.db().db_root_dir()
    }

    #[cfg(feature = "telemetry")]
    fn full_node_telemetry(&self) -> &FullNodeTelemetry {
        Engine::full_node_telemetry(self)
    }

    #[cfg(feature = "telemetry")]
    fn collator_telemetry(&self) -> &CollatorValidatorTelemetry {
        Engine::collator_telemetry(self)
    }

    #[cfg(feature = "telemetry")]
    fn validator_telemetry(&self) -> &CollatorValidatorTelemetry {
        Engine::validator_telemetry(self)
    }

    #[cfg(feature = "telemetry")]
    fn full_node_service_telemetry(&self) -> &FullNodeNetworkTelemetry {
        Engine::full_node_service_telemetry(self)
    }

    #[cfg(feature = "telemetry")]
    fn engine_telemetry(&self) -> &Arc<EngineTelemetry> {
        Engine::engine_telemetry(self)
    }

    fn engine_allocated(&self) -> &Arc<EngineAlloc> {
        Engine::engine_allocated(self)
    }

    fn calc_tps(&self, period: u64) -> Result<u32> {
        self.tps_counter().calc_tps(period)
    }

    fn adjust_states_gc_interval(&self, interval_ms: u32) {
        self.db().adjust_states_gc_interval(interval_ms)
    }

    fn archive_read_database(&self) -> Option<Arc<crate::internal_db::InternalDb>> {
        Some(self.db().clone())
    }

    fn register_service_task(
        &self,
        name: &'static str,
        mask: u32,
        start: Box<dyn FnOnce() -> tokio::task::JoinHandle<()> + Send>,
    ) -> Result<tokio::task::JoinHandle<()>> {
        self.register_owned_service(name, mask, start)
    }

    fn acquire_stop(&self, mask: u32) {
        self.stopper().acquire_stop(mask);
    }

    fn check_stop(&self) -> bool {
        self.stopper().check_stop()
    }

    fn release_stop(&self, mask: u32) {
        self.stopper().release_stop(mask);
    }

    fn report_service_failure(&self, mask: u32, error: String) {
        self.stopper().report_service_failure(mask, error);
    }

    // returns true if there were no either calculating or done queues before
    fn set_split_queues_calculating(&self, before_split_block: &BlockIdExt) -> bool {
        // insert None is there was not value before and return true
        // return false if there was any value (None or Some) before
        adnl::common::add_unbound_object_to_map_with_update(
            self.split_queues_cache(),
            before_split_block.clone(),
            |v| {
                if v.is_some() {
                    fail!("");
                }
                Ok(Some(None))
            },
        )
        .is_ok()
    }

    fn set_split_queues(
        &self,
        before_split_block: &BlockIdExt,
        queue0: OutMsgQueue,
        queue1: OutMsgQueue,
        visited_cells: ahash::AHashSet<UInt256>,
    ) {
        self.split_queues_cache()
            .insert(before_split_block.clone(), Some((queue0, queue1, visited_cells)));
    }

    fn get_split_queues(&self, before_split_block: &BlockIdExt) -> SplitQueues {
        if let Some(guard) = self.split_queues_cache().get(before_split_block) {
            if let Some(q) = guard.val() {
                return Some(q.clone());
            }
        }
        None
    }

    fn db_cells_factory(&self) -> Result<Arc<dyn CellsFactory>> {
        self.db().cells_factory()
    }

    fn db_cells_loader(&self) -> Result<Arc<dyn Fn(&UInt256) -> Result<Cell> + Send + Sync>> {
        self.db().cells_loader()
    }

    fn get_account_storage_dict(&self, dict_hash: &UInt256) -> Option<Cell> {
        self.get_account_storage_dict(dict_hash)
    }

    fn add_account_storage_dict(&self, dict: Cell, size: u64) {
        self.add_account_storage_dict(dict, size)
    }

    fn trace_collector(&self) -> Option<simplex::TraceCollector> {
        self.get_trace_collector().cloned()
    }

    async fn update_custom_overlays(&self, configs: Option<&[CustomOverlay]>) -> Result<()> {
        self.overlays_router()?.update_custom_overlays(configs).await
    }

    async fn update_public_overlays(
        &self,
        keyblock_id: &BlockIdExt,
        config: &ConfigParams,
    ) -> Result<()> {
        self.update_public_overlays(keyblock_id, config).await
    }

    fn is_archival_mode(&self) -> bool {
        self.db().is_archival_mode()
    }
}

/// Pool admission of an external message broadcast, under the limits of the
/// last applied masterchain state (ConfigParam 43).
pub(crate) async fn admit_ext_msg_broadcast(
    engine: &dyn EngineOperations,
    pool: &MessagesPool,
    data: &[u8],
    now: u32,
) -> Result<()> {
    let limits = engine.ext_msg_limits().await?;
    pool.new_message_raw(data, now, limits)
}

/// Admission of an external message a client submits (LiteServer
/// `sendMessage` and the JSON-RPC send methods): the node must be in sync,
/// and the message is parsed under the limits of the last applied
/// masterchain state (ConfigParam 43) before it is pooled and broadcast.
pub(crate) async fn admit_and_redirect_external_message(
    engine: &dyn EngineOperations,
    message_data: &[u8],
) -> Result<()> {
    if !engine.check_sync().await? {
        fail!("Can't process external message because node is out of sync");
    }
    let limits = engine.ext_msg_limits().await?;
    let (id, message) = match create_ext_message(message_data, limits) {
        Ok(parsed) => parsed,
        Err(e) => {
            let err = format!(
                "Can't deserialize external message with len {}: {}",
                message_data.len(),
                e
            );
            log::warn!(target: EXT_MESSAGES_TRACE_TARGET, "{}", &err);
            fail!("{}", err);
        }
    };
    if let Err(e) = redirect_external_message(engine, message, id.clone(), message_data).await {
        let err = format!("Can't redirect external message {:x}: {}", id, e);
        log::error!(target: EXT_MESSAGES_TRACE_TARGET, "{}", &err);
        fail!("{}", err);
    }
    log::debug!(target: EXT_MESSAGES_TRACE_TARGET, "Redirected external message {:x}", id);
    Ok(())
}

async fn redirect_external_message(
    engine: &dyn EngineOperations,
    message: Message,
    id: UInt256,
    message_data: &[u8],
) -> Result<()> {
    let message = Arc::new(message);
    engine.new_external_message(&id, message.clone())?;
    if let Some(header) = message.ext_in_header() {
        let res = engine
            .send_ext_message_broadcast(
                &AccountIdPrefixFull::checked_prefix(&header.dst)?,
                message_data,
            )
            .await;
        #[cfg(feature = "telemetry")]
        engine.full_node_telemetry().sent_ext_msg_broadcast();
        res
    } else {
        fail!("External message is not properly formatted: {}", message)
    }
}

#[cfg(test)]
#[path = "tests/test_engine_operations.rs"]
mod tests;
