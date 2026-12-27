/*
 * RTOS project modifications (2026-10-10): project and crate naming; explicit target wire profile integration; owned consumer readiness and authenticated finality recovery.
 * Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
#[cfg(feature = "telemetry")]
use crate::network::telemetry::FullNodeNetworkTelemetry;
use crate::{
    network::{
        neighbours::{
            Neighbour, Neighbours, MAX_NEIGHBOURS, UPDATE_FLAG_IS_REGISTER,
            UPDATE_FLAG_IS_REG_IN_COMMON_STAT, UPDATE_FLAG_IS_RLDP,
        },
        node_build_record::has_record_shape,
        node_network::NetworkContext,
    },
    types::owned_tasks::OwnedTasks,
};
use adnl::{
    common::{spawn_cancelable, Subscriber, TaggedByteSlice, TaggedObject, TaggedTlObject},
    node::{AdnlNode, AdnlSendMethod},
    BroadcastSendInfo, DhtNode, DhtSearchPolicy, OverlayCertificate, OverlayId, OverlayNode,
    OverlayNodeInfo, OverlayNodesResolveContext, OverlayNodesSearchContext, OverlayParams,
    OverlayPrivacyRules, OverlayShortId, PublicBroadcastCheck, SimpleBroadcastConsumer,
};
use rand::{
    seq::{IteratorRandom, SliceRandom},
    Rng,
};
use rtos_api::{
    ton::{
        overlay::{
            membercertificate::MemberCertificate, node::Node as OverlayNodeV1,
            nodev2::NodeV2 as OverlayNodeV2,
        },
        ton_node::Broadcast,
        validator::Telemetry,
    },
    BoxedDeserialize, BoxedSerialize,
};
use rtos_block::{error, fail, KeyId, KeyOption, Result};
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const TIMEOUT_LATENCY_SEC: Duration = Duration::from_secs(1);
/// Other nodes use our overlay record for this long after it was signed, and
/// keep it in the DHT for this long after it was stored.
const OVERLAY_NODE_LIFETIME: Duration = Duration::from_secs(600);
/// Several renewals fit into the lifetime, so that one that fails does no harm.
const OVERLAY_NODE_RENEWAL: Duration = Duration::from_secs(200);
/// Wait before another try if no DHT node took the record, as at the start.
const OVERLAY_NODE_RETRY: Duration = Duration::from_secs(5);
const ADNL_ATTEMPTS: u32 = 50;
const TIMEOUT_DELTA: u64 = 50; // Milliseconds
const TIMEOUT_NO_NEIGHBOURS: u64 = 1000; // Milliseconds
const ACTIVE_PEERS_PRIME_PROBABILITY: f64 = 0.1;

// Decide whether to bypass the active_peers cache and pick a fresh neighbour
// instead. Without this, a single sticky peer can monopolize all queries until
// it fails.
pub(super) fn should_prime_active_peers() -> bool {
    rand::thread_rng().gen_bool(ACTIVE_PEERS_PRIME_PROBABILITY)
}

/// One warning about a kind of event a peer can cause at will, at most once per
/// `WarningBudget::PERIOD`; the events in between are counted for the next one.
#[derive(Default)]
struct WarningBudget {
    state: parking_lot::Mutex<(Option<Instant>, u64)>,
}

impl WarningBudget {
    const PERIOD: Duration = Duration::from_secs(60);

    /// The number of events not warned about since the last warning, if a
    /// warning may be written now.
    fn admit(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock();
        let (last, unreported) = &mut *state;
        if last.is_some_and(|last| now.saturating_duration_since(last) < Self::PERIOD) {
            *unreported = unreported.saturating_add(1);
            return None;
        }
        *last = Some(now);
        Some(std::mem::take(unreported))
    }
}

/// Whether a client is used, and how often that has changed: the number of changes is even while
/// it is active. So a timer can tell whether the client was inactive all the time.
#[derive(Default)]
struct Activity(AtomicU32);

impl Activity {
    fn is_active(&self) -> bool {
        self.0.load(Ordering::Relaxed).is_multiple_of(2)
    }

    /// Returns the number of this change, or nothing if there is no change.
    fn set(&self, active: bool) -> Option<u32> {
        let change =
            |changes: u32| (changes.is_multiple_of(2) != active).then(|| changes.wrapping_add(1));
        let old = self.0.fetch_update(Ordering::Relaxed, Ordering::Relaxed, change).ok()?;
        Some(old.wrapping_add(1))
    }

    fn is_last_change(&self, change: u32) -> bool {
        self.0.load(Ordering::Relaxed) == change
    }
}

struct OverlayClientContext {
    id: Arc<OverlayShortId>,
    id_full: OverlayId,
    neighbours_manager: Arc<Neighbours>,
    cancellation_token: tokio_util::sync::CancellationToken,
    activity: Activity,
    network_context: Arc<NetworkContext>,
    is_semiprivate: bool,
    undecodable_warnings: WarningBudget,
}

impl OverlayClientContext {
    fn dht_node(&self) -> &Arc<DhtNode> {
        &self.network_context.stack.dht
    }
    fn overlay_node(&self) -> &Arc<OverlayNode> {
        &self.network_context.stack.overlay
    }
    #[cfg(feature = "telemetry")]
    fn telemetry(&self) -> &FullNodeNetworkTelemetry {
        &self.network_context.telemetry
    }
}

// Covers the protocol registration before the first constructor await. No
// detached async cleanup is needed: workers are already owned by the router.
struct OverlayRegistration {
    network: Arc<NetworkContext>,
    id: Arc<OverlayShortId>,
    cancellation: tokio_util::sync::CancellationToken,
    committed: bool,
    deletion: Arc<std::sync::Mutex<bool>>,
    owner: Arc<OwnedTasks>,
}
impl OverlayRegistration {
    fn new(
        network: Arc<NetworkContext>,
        id: Arc<OverlayShortId>,
        cancellation: tokio_util::sync::CancellationToken,
        owner: Arc<OwnedTasks>,
    ) -> Self {
        Self {
            network,
            id,
            cancellation,
            committed: false,
            deletion: Arc::new(std::sync::Mutex::new(false)),
            owner,
        }
    }
}
impl Drop for OverlayRegistration {
    fn drop(&mut self) {
        if !self.committed {
            self.cancellation.cancel();
            let mut deleted = self.deletion.lock().unwrap();
            if *deleted {
                return;
            }
            *deleted = true;
            if let Err(error) = self.network.stack.overlay.delete_public_overlay(&self.id) {
                self.owner.record_error(format!("Partial overlay {} cleanup: {error}", self.id));
            }
        }
    }
}

pub struct OverlayClient {
    deletion: Arc<std::sync::Mutex<bool>>,
    ctx: Arc<OverlayClientContext>,
    tasks: Arc<OwnedTasks>,
    neighbours_rotation_handle: tokio::task::AbortHandle,
    ping_handle: Option<tokio::task::AbortHandle>,
    resolve_incoming_query_peers_handle: tokio::task::AbortHandle,
    saving_to_dht_handle: Option<tokio::task::AbortHandle>,
}

#[cfg(test)]
pub(crate) struct OverlayInitGate {
    pub entered: tokio::sync::Notify,
    pub release: tokio::sync::Semaphore,
    pub fail: bool,
}

impl OverlayClient {
    #[cfg(test)]
    pub(crate) fn cancellation_token(&self) -> &tokio_util::sync::CancellationToken {
        &self.ctx.cancellation_token
    }

    /// `rules` authorize received broadcasts from the first message on;
    /// without rules the overlay keeps no source authorization.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new_public(
        id: Arc<OverlayShortId>,
        id_full: OverlayId,
        network_context: Arc<NetworkContext>,
        cancellation_token: tokio_util::sync::CancellationToken,
        policy: DhtSearchPolicy,
        default_rldp_roundtrip: Option<u32>,
        owner: Arc<OwnedTasks>,
        rules: Option<OverlayPrivacyRules>,
        #[cfg(test)] gate: Option<Arc<OverlayInitGate>>,
    ) -> Result<Arc<Self>> {
        let _admission = owner.enter()?;
        // Add a new overlay to the protocol
        let params = OverlayParams {
            flags: 0,
            hops: network_context.broadcast_hops,
            overlay_id: &id,
            runtime: None,
        };
        match rules {
            Some(rules) => {
                network_context.stack.overlay.add_public_overlay_with_rules(params, rules)?
            }
            None => network_context.stack.overlay.add_local_workchain_overlay(params)?,
        };
        let mut registration = OverlayRegistration::new(
            network_context.clone(),
            id.clone(),
            cancellation_token.clone(),
            owner.clone(),
        );
        #[cfg(test)]
        if let Some(gate) = gate {
            gate.entered.notify_one();
            tokio::select! {
                biased;
                _ = cancellation_token.cancelled() => fail!("Overlay constructor stopped"),
                permit = gate.release.acquire() => { permit.unwrap().forget(); },
            }
            if gate.fail {
                fail!("Injected failure after protocol registration");
            }
        }

        // Find initial neighbors in the DHT and add them to the overlay protocol
        let mut search_ctx = OverlayNodesSearchContext::with_params(&id, policy.clone())?;
        let initial_peers = find_neighbors_in_dht(
            network_context.stack.dht.clone(),
            &network_context.stack.overlay,
            cancellation_token.clone(),
            &id,
            &mut search_ctx,
        )
        .await?;

        log::trace!("{}: found {} initial peers from DHT", id, initial_peers.len());

        let client = OverlayClient::init(
            id,
            id_full,
            network_context,
            cancellation_token,
            policy,
            default_rldp_roundtrip,
            false,
            initial_peers,
            Some(search_ctx),
            owner,
            registration.deletion.clone(),
        )?;
        registration.committed = true;
        Ok(client)
    }

    pub(crate) async fn new_semiprivate(
        id: Arc<OverlayShortId>,
        id_full: OverlayId,
        root_adnl_ids: Vec<Arc<KeyId>>,
        root_public_keys: Vec<Arc<KeyId>>,
        key: Option<&Arc<dyn KeyOption>>,
        certificate: Option<MemberCertificate>,
        network_context: Arc<NetworkContext>,
        cancellation_token: tokio_util::sync::CancellationToken,
        policy: DhtSearchPolicy,
        default_rldp_roundtrip: Option<u32>,
        max_clients: usize,
        use_quic: bool,
        owner: Arc<OwnedTasks>,
    ) -> Result<Arc<Self>> {
        let _admission = owner.enter()?;
        // Add a new overlay to the protocol
        let params = OverlayParams::with_id_only(&id);
        network_context.stack.overlay.add_semiprivate_overlay(
            params,
            key,
            &root_adnl_ids,
            &root_public_keys,
            certificate,
            max_clients,
            use_quic,
        )?;
        let mut registration = OverlayRegistration::new(
            network_context.clone(),
            id.clone(),
            cancellation_token.clone(),
            owner.clone(),
        );

        let client = OverlayClient::init(
            id,
            id_full,
            network_context,
            cancellation_token,
            policy,
            default_rldp_roundtrip,
            true,
            root_adnl_ids,
            None,
            owner,
            registration.deletion.clone(),
        )?;
        registration.committed = true;
        Ok(client)
    }

    fn init(
        id: Arc<OverlayShortId>,
        id_full: OverlayId,
        network_context: Arc<NetworkContext>,
        cancellation_token: tokio_util::sync::CancellationToken,
        policy: DhtSearchPolicy,
        default_rldp_roundtrip: Option<u32>,
        is_semiprivate: bool,
        initial_peers: Vec<Arc<KeyId>>,
        search_ctx: Option<OverlayNodesSearchContext>,
        owner: Arc<OwnedTasks>,
        deletion: Arc<std::sync::Mutex<bool>>,
    ) -> Result<Arc<Self>> {
        let tasks = Arc::new(OwnedTasks::child(owner, cancellation_token.clone()));
        // Create a neighbors manager
        let neighbours_manager = Arc::new(Neighbours::new(
            &initial_peers,
            &network_context.stack.overlay,
            id.clone(),
            &default_rldp_roundtrip,
            cancellation_token.clone(),
            tasks.clone(),
        )?);

        let ctx = Arc::new(OverlayClientContext {
            id: id.clone(),
            id_full,
            network_context,
            neighbours_manager,
            cancellation_token,
            activity: Activity::default(),
            is_semiprivate,
            undecodable_warnings: WarningBudget::default(),
        });

        let saving_to_dht_handle = if !is_semiprivate {
            Some(tasks.spawn_result("overlay DHT announcements", || {
                start_saving_to_dht_worker(ctx.clone(), OVERLAY_NODE_RENEWAL)
            })?)
        } else {
            None
        };

        // Start a worker that pings active neighbors
        let ping_handle = if !is_semiprivate {
            Some(tasks.spawn_handle("overlay neighbour ping loop", || {
                ctx.neighbours_manager.clone().start_ping_worker()
            })?)
        } else {
            None
        };

        // Get the neighbors list from the overlay protocol and replace bad active neighbors
        let neighbours_rotation_handle = tasks
            .spawn_handle("overlay neighbour rotation", || {
                ctx.neighbours_manager.clone().start_rotation_worker()
            })?;

        if let Some(search_ctx) = search_ctx {
            // The next worker calls add_neighbors_from_dht until found MAX_NEIGHBOURS
            tasks.spawn_handle("overlay initial DHT neighbours", || {
                start_find_neighbors_in_dht_worker(ctx.clone(), search_ctx)
            })?;
        }

        // The next worker:
        // - Gets peers from incoming GetRandomPeers queries of the overlay protocol
        // - Resolves them via DHT
        // - Adds resolved peers back to the overlay protocol
        // - Adds peers to the all-neighbors list
        let resolve_incoming_query_peers_handle = tasks
            .spawn_handle("overlay incoming peer resolution", || {
                start_resolve_incoming_query_peers_worker(ctx.clone(), policy)
            })?;

        Ok(Arc::new(Self {
            deletion,
            ctx,
            tasks,
            neighbours_rotation_handle,
            ping_handle,
            resolve_incoming_query_peers_handle,
            saving_to_dht_handle,
        }))
    }

    pub fn id(&self) -> &OverlayShortId {
        &self.ctx.id
    }

    #[allow(dead_code)]
    pub fn id_full(&self) -> &OverlayId {
        &self.ctx.id_full
    }

    pub fn network_context(&self) -> &Arc<NetworkContext> {
        &self.ctx.network_context
    }

    pub fn neighbours(&self) -> &Arc<Neighbours> {
        &self.ctx.neighbours_manager
    }

    pub fn add_consumer(&self, consumer: Arc<dyn Subscriber>) -> Result<()> {
        let _ = self.ctx.overlay_node().add_consumer(&self.ctx.id, consumer)?;
        Ok(())
    }

    pub fn deactivate(&self) {
        // Until others do not use our record from the DHT any more
        self.deactivate_for(OVERLAY_NODE_LIFETIME + Duration::from_secs(60))
    }

    /// Stop the client if it is not activated again within this time.
    fn deactivate_for(&self, time: Duration) {
        if self.is_died() {
            return;
        }
        if let Some(change) = self.ctx.activity.set(false) {
            let ctx = self.ctx.clone();
            let _ = self.tasks.spawn_cancelable("overlay delayed deactivation", async move {
                tokio::time::sleep(time).await;
                // If the client was used again since, a later timer counts
                if ctx.activity.is_last_change(change) {
                    ctx.cancellation_token.cancel();
                }
            });
        }
    }

    pub fn delete(&self) -> Result<bool> {
        self.tasks.stop();
        self.ctx.activity.set(false);
        let mut deleted = self.deletion.lock().unwrap();
        if *deleted {
            return Ok(false);
        }
        // Shared with the constructor guard; hold through protocol deletion so
        // a concurrent repeat cannot certify retirement before deletion finishes.
        *deleted = true;
        let result = self.ctx.overlay_node().delete_public_overlay(&self.ctx.id);
        if let Err(error) = &result {
            self.tasks.record_error(format!("Overlay {} deletion: {error}", self.id()));
        }
        result
    }

    pub async fn stop_and_wait(&self) -> Result<()> {
        let deletion = self.delete();
        let workers = self.tasks.wait().await;
        match (deletion, workers) {
            (Ok(_), Ok(())) => Ok(()),
            (a, b) => fail!("Overlay {} shutdown: deletion={a:?}; workers={b:?}", self.id()),
        }
    }

    pub fn is_active(&self) -> bool {
        !self.is_died() && self.ctx.activity.is_active()
    }

    pub fn activate(&self) -> Result<()> {
        self.ctx.activity.set(true);
        if self.is_died() {
            fail!("OverlayClient is already died. Need to recreate it");
        }
        Ok(())
    }

    pub fn is_died(&self) -> bool {
        self.neighbours_rotation_handle.is_finished()
            || self.ping_handle.as_ref().map_or(false, |h| h.is_finished())
            || self.resolve_incoming_query_peers_handle.is_finished()
            || self.saving_to_dht_handle.as_ref().map_or(false, |h| h.is_finished())
    }

    pub(crate) fn set_privacy_rules(&self, rules: OverlayPrivacyRules) -> Result<()> {
        self.ctx.overlay_node().set_public_privacy_rules(&self.ctx.id, rules)
    }

    pub(crate) fn set_broadcast_check(
        &self,
        check: Option<Arc<dyn PublicBroadcastCheck>>,
    ) -> Result<()> {
        self.ctx.overlay_node().set_public_broadcast_check(&self.ctx.id, check)
    }

    pub(crate) fn set_simple_broadcast_consumer(
        &self,
        consumer: Arc<dyn SimpleBroadcastConsumer>,
    ) -> Result<()> {
        self.ctx.overlay_node().set_simple_broadcast_consumer(&self.ctx.id, consumer)
    }

    /// Certificate attached when sending as `key`; `None` removes it.
    pub(crate) fn update_certificate(
        &self,
        key: &Arc<KeyId>,
        certificate: Option<OverlayCertificate>,
    ) -> Result<()> {
        self.ctx.overlay_node().update_certificate(&self.ctx.id, key, certificate)
    }

    pub(crate) fn configure_plumtree(&self, policy: adnl::PlumtreeConfig) -> Result<()> {
        self.ctx.overlay_node().configure_plumtree(
            &self.ctx.id,
            policy,
            &tokio::runtime::Handle::current(),
        )
    }

    pub(crate) async fn broadcast_plumtree(
        &self,
        signer: &Arc<dyn KeyOption>,
        simple_id: Option<[u8; 32]>,
        data: &[u8],
    ) -> Result<adnl::PlumtreePublication> {
        let _admission = self.tasks.enter()?;
        self.ctx
            .overlay_node()
            .broadcast_plumtree(
                &self.ctx.id,
                signer,
                rtos_api::ton::overlay::Certificate::Overlay_EmptyCertificate,
                OverlayNode::FLAG_BCAST_ANY_SENDER,
                simple_id,
                data,
            )
            .await
    }

    pub async fn broadcast(
        &self,
        data: &TaggedByteSlice<'_>,
        source: Option<&Arc<dyn KeyOption>>,
        flags: u32,
        method: AdnlSendMethod,
    ) -> Result<BroadcastSendInfo> {
        self.ctx.overlay_node().broadcast(&self.ctx.id, data, source, flags, method).await
    }

    /// The number of peers a broadcast could go to now.
    pub fn broadcast_neighbour_count(&self) -> Result<u32> {
        self.ctx.overlay_node().broadcast_neighbour_count(&self.ctx.id)
    }

    pub async fn broadcast_twostep(
        &self,
        data: &TaggedByteSlice<'_>,
        source: Option<&Arc<dyn KeyOption>>,
        flags: u32,
    ) -> Result<BroadcastSendInfo> {
        self.ctx
            .overlay_node()
            .broadcast_twostep(&self.ctx.id, data, source, flags, Vec::new())
            .await
    }

    pub async fn send_adnl_query_to_peer<D: rtos_api::AnyBoxedSerialize>(
        &self,
        peer: &Arc<Neighbour>,
        request: &TaggedTlObject,
        timeout: Option<u64>,
    ) -> Result<Option<D>> {
        let request_str = if log::log_enabled!(log::Level::Debug) || cfg!(feature = "telemetry") {
            format!("ADNL {:?}", request.object)
        } else {
            String::default()
        };
        log::debug!("send_adnl_query_to_peer sending {request_str} to {peer}");
        let now = Instant::now();
        let timeout = timeout.or(Some(AdnlNode::calc_timeout(peer.roundtrip_adnl())));
        let result = self.ctx.overlay_node().query(peer.id(), request, &self.ctx.id, timeout).await;
        log::debug!(
            "send_adnl_query_to_peer: got {}, peer: {peer}, request: {request_str}",
            if result.is_ok() { "OK" } else { "ERR" }
        );
        let answer = result?;
        let elapsed = now.elapsed();
        let roundtrip = elapsed.as_millis() as u64;
        let labels = [("peer", peer.id().to_string())];
        metrics::histogram!("rtos_node_network_adnl_roundtrip_seconds", &labels).record(elapsed);

        if let Some(answer) = answer {
            match answer.downcast::<D>() {
                Ok(answer) => {
                    peer.query_success(roundtrip, false);
                    #[cfg(feature = "telemetry")]
                    self.ctx.telemetry().consumed_query(request_str, true, now.elapsed(), 0); // TODO data size (need to patch overlay)
                    return Ok(Some(answer));
                }
                Err(obj) => {
                    #[cfg(feature = "telemetry")]
                    self.ctx.telemetry().consumed_query(request_str, false, now.elapsed(), 0);
                    log::warn!("Wrong answer {:?} to {:?} from {}", obj, request.object, peer.id())
                }
            }
        } else {
            #[cfg(feature = "telemetry")]
            self.ctx.telemetry().consumed_query(request_str, false, now.elapsed(), 0);
            log::warn!(
                "No reply to {:?} from {} in overlay {}",
                request.object,
                peer.id(),
                self.ctx.id
            )
        }

        self.ctx.neighbours_manager.update_neighbour_stats(
            peer,
            roundtrip,
            UPDATE_FLAG_IS_REGISTER | UPDATE_FLAG_IS_REG_IN_COMMON_STAT,
        );
        Ok(None)
    }

    // use this function if request size and answer size < 768 bytes (send query via ADNL)
    pub async fn send_adnl_query_to_peer_id<D: rtos_api::AnyBoxedSerialize>(
        &self,
        peer: &Arc<KeyId>,
        data: &TaggedTlObject,
        timeout: Option<u64>,
    ) -> Result<(D, Arc<Neighbour>)> {
        let peer = match self.ctx.neighbours_manager.peer(peer) {
            Some(peer) => peer,
            None => {
                if self.ctx.neighbours_manager.add_overlay_peer(peer.clone()) {
                    if let Some(peer) = self.ctx.neighbours_manager.peer(peer) {
                        // add_peer = Some(peer.clone());
                        peer
                    } else {
                        self.ctx.neighbours_manager.new_neighbour(peer.clone())
                    }
                } else {
                    self.ctx.neighbours_manager.new_neighbour(peer.clone())
                }
            }
        };
        match self.send_adnl_query_to_peer::<D>(&peer, data, timeout).await {
            Ok(Some(answer)) => Ok((answer, peer)),
            Ok(None) => {
                fail!("Cannot send query {:?} to peer {}: no reply", data.object, peer.id())
            }
            Err(e) => fail!("Cannot send query {:?} to peer {}: {}", data.object, peer.id(), e),
        }
    }

    // use this function if request size and answer size < 768 bytes (send query via ADNL)
    pub async fn send_adnl_query_to_all_peers<D: rtos_api::AnyBoxedSerialize>(
        &self,
        request: &TaggedTlObject,
        timeout: Option<u64>,
        active_peers: Option<&lockfree::set::Set<Arc<KeyId>>>,
        bad_peers: &lockfree::set::Set<Arc<KeyId>>,
        f: impl Fn(&D) -> bool,
    ) -> Result<(D, Arc<Neighbour>)> {
        // first use active peers and add them to neighbour cache
        if let Some(active_peers) = active_peers {
            let peers: Vec<Arc<KeyId>> = active_peers.iter().map(|peer| peer.clone()).collect();
            for peer in peers.iter() {
                match self.send_adnl_query_to_peer_id::<D>(peer, &request, timeout).await {
                    Ok((result, peer)) => {
                        if f(&result) {
                            return Ok((result, peer));
                        }
                    }
                    Err(e) => log::warn!("Bad active peer {} detected: {}", peer, e),
                }
                active_peers.remove(peer);
                bad_peers.insert(peer.clone()).ok();
            }
        }
        // next try to send to all peers
        let mut all_peers = self
            .ctx
            .neighbours_manager
            .all_peers()
            .iter()
            .map(|peer| peer.clone())
            .collect::<Vec<_>>();
        all_peers.shuffle(&mut rand::thread_rng());
        for peer in all_peers.iter() {
            if let Some(active_peers) = active_peers {
                if active_peers.contains(peer) {
                    continue;
                }
            }
            if bad_peers.contains(peer) {
                continue;
            }
            match self.send_adnl_query_to_peer_id::<D>(peer, &request, timeout).await {
                Ok((result, peer)) => {
                    if f(&result) {
                        if let Some(active_peers) = active_peers {
                            active_peers.insert(peer.id().clone()).ok();
                        }
                        return Ok((result, peer));
                    }
                }
                Err(e) => log::warn!("New bad peer {} detected: {}", peer, e),
            }
            bad_peers.insert(peer.clone()).ok();
        }
        fail!("Cannot send query {:?} to all peers", request.object)
    }

    // Pick a peer for an outgoing query: prefer a random one from active_peers
    // (the cache of recently good peers), occasionally bypass it via
    // should_prime_active_peers to rotate in fresh neighbours, and fall back to
    // choose_neighbour. The returned bool is `true` if the peer came from
    // active_peers — useful to avoid a redundant insert on success.
    pub async fn choose_peer(
        &self,
        active_peers: Option<&lockfree::set::Set<Arc<KeyId>>>,
    ) -> Result<(Arc<Neighbour>, bool)> {
        if let Some(ap) = active_peers {
            if !should_prime_active_peers() {
                if let Some(p) = ap.iter().choose(&mut rand::thread_rng()) {
                    if let Some(n) = self.ctx.neighbours_manager.peer(&p) {
                        return Ok((n, true));
                    }
                }
            }
        }
        if let Some(n) = self.ctx.neighbours_manager.choose_neighbour()? {
            Ok((n, false))
        } else {
            tokio::time::sleep(Duration::from_millis(TIMEOUT_NO_NEIGHBOURS)).await;
            fail!("Neighbour is not found ({} in list)", self.ctx.neighbours_manager.count())
        }
    }

    /// Pick a peer for an archive request for `shard` at `seqno`, as the
    /// reference picks an archive provider: a weighted random neighbour,
    /// leaving out those that recently reported no archive for that range
    /// while another neighbour remains.
    pub async fn choose_archive_peer(
        &self,
        shard: &rtos_block::ShardIdent,
        seqno: u32,
    ) -> Result<Arc<Neighbour>> {
        if let Some(n) = self.ctx.neighbours_manager.choose_archive_neighbour(shard, seqno) {
            Ok(n)
        } else {
            tokio::time::sleep(Duration::from_millis(TIMEOUT_NO_NEIGHBOURS)).await;
            fail!("Neighbour is not found ({} in list)", self.ctx.neighbours_manager.count())
        }
    }

    // use this function if request size and answer size < 768 bytes (send query via ADNL)
    pub async fn send_adnl_query<D: rtos_api::AnyBoxedSerialize>(
        &self,
        request: &TaggedTlObject,
        attempts: Option<u32>,
        timeout: Option<u64>,
        active_peers: Option<&lockfree::set::Set<Arc<KeyId>>>,
    ) -> Result<(D, Arc<Neighbour>)> {
        let attempts = attempts.unwrap_or(ADNL_ATTEMPTS);
        for _ in 0..attempts {
            let (peer, active) = self.choose_peer(active_peers).await?;
            match self.send_adnl_query_to_peer::<D>(&peer, request, timeout).await {
                Err(e) => {
                    if let Some(active_peers) = active_peers {
                        active_peers.remove(peer.id());
                    }
                    return Err(e);
                }
                Ok(Some(answer)) => {
                    if let Some(active_peers) = active_peers {
                        if !active {
                            active_peers.insert(peer.id().clone()).ok();
                        }
                    }
                    return Ok((answer, peer));
                }
                Ok(None) => {
                    if let Some(active_peers) = active_peers {
                        active_peers.remove(peer.id());
                    }
                }
            }
        }
        fail!("No reply to query {:?} in {} attempts", request.object, attempts)
    }

    // Send the same prepare-style ADNL query to up to `n_peers` random
    // neighbours concurrently and return the first response that `is_good`
    // accepts.
    pub async fn send_adnl_query_fan_out<D, F>(
        &self,
        request: &TaggedTlObject,
        n_peers: usize,
        timeout: Option<u64>,
        is_good: F,
        active_peers: &lockfree::set::Set<Arc<KeyId>>,
    ) -> Result<(D, Arc<Neighbour>)>
    where
        D: rtos_api::AnyBoxedSerialize,
        F: Fn(&D) -> bool,
    {
        // Build the peer set for fan-out:
        // - first slot via choose_peer to keep affinity with a recently good
        //   peer from active_peers (if any);
        // - remaining slots via choose_neighbour directly, bypassing the
        //   active_peers preference — otherwise, when active_peers is small,
        //   the sticky pick would dominate and fan-out would collapse to a
        //   single-peer query.
        // Retry budget guards against re-picking the same weighted-random
        // neighbour over and over when the pool is small.
        let mut peers: Vec<Arc<Neighbour>> = Vec::with_capacity(n_peers);
        if let Ok((p, _)) = self.choose_peer(Some(active_peers)).await {
            peers.push(p);
        }
        let extra_attempts = n_peers.saturating_mul(3);
        for _ in 0..extra_attempts {
            if peers.len() >= n_peers {
                break;
            }
            match self.ctx.neighbours_manager.choose_neighbour()? {
                Some(p) => {
                    if !peers.iter().any(|x| x.id() == p.id()) {
                        peers.push(p);
                    }
                }
                None => break,
            }
        }
        if peers.is_empty() {
            fail!("No neighbours for fan-out query {:?}", request.object)
        }

        use futures::stream::StreamExt;
        let mut tasks = futures::stream::FuturesUnordered::new();
        for peer in &peers {
            let peer = peer.clone();
            tasks.push(async move {
                let result = self.send_adnl_query_to_peer::<D>(&peer, request, timeout).await;
                (peer, result)
            });
        }

        // NOTE: we intentionally do not insert the winning peer into
        // active_peers here. Promotion is the caller's job after the full
        // operation succeeds (e.g. RLDP download + deserialization), so a peer
        // that ACKed prepare but fails the heavy part is not falsely promoted.
        let mut last_err = None;
        while let Some((peer, result)) = tasks.next().await {
            match result {
                Ok(Some(answer)) => {
                    if is_good(&answer) {
                        return Ok((answer, peer));
                    }
                    active_peers.remove(peer.id());
                }
                Ok(None) => {
                    active_peers.remove(peer.id());
                }
                Err(e) => {
                    active_peers.remove(peer.id());
                    last_err = Some(e);
                }
            }
        }

        if let Some(e) = last_err {
            return Err(e);
        }
        fail!("fan-out query {:?}: no good response from {} peers", request.object, peers.len())
    }

    pub async fn send_rldp_query_raw<T>(
        &self,
        request: &TaggedObject<T>,
        peer: &Arc<Neighbour>,
        attempt: u32,
        v2: bool,
    ) -> Result<Vec<u8>>
    where
        T: BoxedSerialize + std::fmt::Debug,
    {
        let (answer, roundtrip) = self.send_rldp_query(request, peer, attempt, v2).await?;
        peer.query_success(roundtrip, true);
        Ok(answer)
    }

    /// Bounded transport and transparent decompression; no legacy fallback.
    pub async fn send_rldp_query_raw_bounded<T>(
        &self,
        request: &TaggedObject<T>,
        peer: &Arc<Neighbour>,
        attempt: u32,
        v2: bool,
        limits: adnl::QueryResponseLimits,
    ) -> Result<Vec<u8>>
    where
        T: BoxedSerialize + std::fmt::Debug,
    {
        limits.validate()?;
        let mut query = self.ctx.overlay_node().get_query_prefix(&self.ctx.id)?;
        self.ctx.overlay_node().wire_profile().serialize_append(&mut query, &request.object)?;
        let (answer, roundtrip) = self
            .ctx
            .overlay_node()
            .query_via_rldp_bounded(
                peer.id(),
                &TaggedByteSlice {
                    object: &query,
                    #[cfg(feature = "telemetry")]
                    tag: request.tag,
                },
                &self.ctx.id,
                limits,
                v2,
                peer.roundtrip_rldp().map(|t| t + attempt as u64 * TIMEOUT_DELTA),
            )
            .await?;
        let answer = answer.ok_or_else(|| error!("No bounded RLDP answer from {}", peer.id()))?;
        peer.query_success(roundtrip, true);
        Ok(answer)
    }

    pub async fn send_rldp_query_typed<T, D>(
        &self,
        request: &TaggedObject<T>,
        peer: &Arc<Neighbour>,
        attempt: u32,
        v2: bool,
    ) -> Result<D>
    where
        T: BoxedSerialize + std::fmt::Debug,
        D: BoxedDeserialize,
    {
        let (answer, roundtrip) = self.send_rldp_query(request, peer, attempt, v2).await?;
        match self.ctx.overlay_node().wire_profile().deserialize_value(&answer) {
            Ok(data) => {
                peer.query_success(roundtrip, true);
                Ok(data)
            }
            Err(e) => {
                self.ctx.neighbours_manager.update_neighbour_stats(
                    peer,
                    roundtrip,
                    UPDATE_FLAG_IS_RLDP
                        | UPDATE_FLAG_IS_REGISTER
                        | UPDATE_FLAG_IS_REG_IN_COMMON_STAT,
                );
                fail!(e)
            }
        }
    }

    pub fn subscribe_broadcast(&self) -> Result<adnl::BroadcastSubscription> {
        self.ctx.overlay_node().subscribe_broadcast(&self.ctx.id)
    }

    pub async fn wait_broadcast(
        &self,
        subscription: &mut adnl::BroadcastSubscription,
    ) -> Result<Option<(Broadcast, Arc<KeyId>, usize)>> {
        if subscription.overlay_id() != &self.ctx.id {
            fail!("Broadcast subscription belongs to another overlay");
        }
        loop {
            match subscription.recv().await? {
                Some(info) => {
                    // A record is read only from a simple broadcast of the
                    // masterchain's public overlay, which never queues it here.
                    // Anywhere else it is ignored without a word: every
                    // validator may send one.
                    if has_record_shape(&info.data) {
                        continue;
                    }
                    if let Ok(answer) = self
                        .ctx
                        .overlay_node()
                        .wire_profile()
                        .deserialize_typed::<Broadcast>(&info.data)
                    {
                        return Ok(Some((answer, info.recv_from, info.data.len())));
                    } else if let Ok(_telemetry) = self
                        .ctx
                        .overlay_node()
                        .wire_profile()
                        .deserialize_typed::<Telemetry>(&info.data)
                    {
                        log::debug!(
                            "Telemetry received from {} in overlay {}, but not supported yet",
                            info.recv_from,
                            self.ctx.id
                        );
                        continue;
                    } else {
                        if let Some(unreported) =
                            self.ctx.undecodable_warnings.admit(Instant::now())
                        {
                            log::warn!(
                                "Cannot deserialize broadcast from {} in overlay {} \
                                 ({unreported} more since the last warning)",
                                info.recv_from,
                                self.ctx.id
                            );
                        }
                        continue;
                    }
                }
                None => return Ok(None),
            }
        }
    }

    async fn send_rldp_query<T>(
        &self,
        request: &TaggedObject<T>,
        peer: &Arc<Neighbour>,
        attempt: u32,
        v2: bool,
    ) -> Result<(Vec<u8>, u64)>
    where
        T: BoxedSerialize + std::fmt::Debug,
    {
        let mut query = self.ctx.overlay_node().get_query_prefix(&self.ctx.id)?;
        self.ctx.overlay_node().wire_profile().serialize_append(&mut query, &request.object)?;
        let request_str = if log::log_enabled!(log::Level::Debug) || cfg!(feature = "telemetry") {
            std::any::type_name::<T>().to_string()
        } else {
            String::default()
        };
        log::debug!("send_rldp_query: sending {request_str} to {peer}");
        #[cfg(feature = "telemetry")]
        let now = Instant::now();
        let result = self
            .ctx
            .overlay_node()
            .query_via_rldp(
                peer.id(),
                &TaggedByteSlice {
                    object: &query[..],
                    #[cfg(feature = "telemetry")]
                    tag: request.tag,
                },
                &self.ctx.id,
                Some(10 * 1024 * 1024),
                v2,
                peer.roundtrip_rldp().map(|t| t + attempt as u64 * TIMEOUT_DELTA),
            )
            .await;
        log::debug!(
            "send_rldp_query: got {}, peer: {peer}, request: {request_str}",
            if result.is_ok() { "OK" } else { "ERR" }
        );
        let (answer, roundtrip) = result?;
        if let Some(answer) = answer {
            #[cfg(feature = "telemetry")]
            self.ctx.telemetry().consumed_query(request_str, true, now.elapsed(), answer.len());
            Ok((answer, roundtrip))
        } else {
            #[cfg(feature = "telemetry")]
            self.ctx.telemetry().consumed_query(request_str, false, now.elapsed(), 0);
            self.ctx.neighbours_manager.update_neighbour_stats(
                peer,
                roundtrip,
                UPDATE_FLAG_IS_RLDP | UPDATE_FLAG_IS_REGISTER | UPDATE_FLAG_IS_REG_IN_COMMON_STAT,
            );
            fail!("No RLDP answer to {:?} from {}", request.object, peer.id())
        }
    }
}

fn sign_overlay_node(ctx: &OverlayClientContext) -> Result<OverlayNodeV1> {
    match ctx.overlay_node().get_signed_node(&ctx.id, ctx.is_semiprivate)? {
        OverlayNodeInfo::V1(node) => Ok(node),
        OverlayNodeInfo::V2(_) => fail!("Unexpected V2 overlay node in overlay client"),
    }
}

/// Keep our overlay record in the DHT. Each time it is signed again, because
/// other nodes refuse a record that was signed too long ago.
fn start_saving_to_dht_worker(
    ctx: Arc<OverlayClientContext>,
    renewal: Duration,
) -> Result<tokio::task::JoinHandle<()>> {
    // An overlay that cannot sign its record fails here and not in the worker
    sign_overlay_node(&ctx)?;
    let ret = spawn_cancelable(ctx.cancellation_token.clone(), async move {
        loop {
            // A client that is not used any more is not announced, so that its
            // record has expired by the time it stops
            if !ctx.activity.is_active() {
                tokio::time::sleep(TIMEOUT_LATENCY_SEC).await;
                continue;
            }
            let started = tokio::time::Instant::now();
            log::debug!("{}: saving_to_dht_worker: saving...", ctx.id);
            let result = match sign_overlay_node(&ctx) {
                Ok(node) => ctx.dht_node().store_overlay_node(&ctx.id_full, &node).await,
                Err(e) => Err(e),
            };
            match result {
                Ok(_res) => log::debug!("{}: saving_to_dht_worker: saved", ctx.id),
                Err(e) => {
                    log::warn!("{}: saving_to_dht_worker: error: {e}", ctx.id);
                    tokio::time::sleep(OVERLAY_NODE_RETRY.min(renewal)).await;
                    continue;
                }
            }
            // The time that storing took counts, it can be long
            tokio::time::sleep(renewal.saturating_sub(started.elapsed())).await;
        }
    });
    Ok(ret)
}

fn start_find_neighbors_in_dht_worker(
    ctx: Arc<OverlayClientContext>,
    mut ctx_search: OverlayNodesSearchContext,
) -> tokio::task::JoinHandle<()> {
    spawn_cancelable(ctx.cancellation_token.clone(), async move {
        loop {
            if let Err(e) = find_neighbors_in_dht_worker(ctx.clone(), &mut ctx_search).await {
                log::error!("{}: find_neighbors_in_dht_worker error: {e}", ctx.id);
                tokio::time::sleep(TIMEOUT_LATENCY_SEC).await;
            } else {
                break;
            }
        }
    })
}

fn start_resolve_incoming_query_peers_worker(
    ctx: Arc<OverlayClientContext>,
    policy: DhtSearchPolicy,
) -> tokio::task::JoinHandle<()> {
    spawn_cancelable(ctx.cancellation_token.clone(), async move {
        loop {
            if let Err(e) = resolve_incoming_query_peers_worker(ctx.clone(), policy.clone()).await {
                log::error!("{}: resolve_incoming_query_peers_worker error: {e}", ctx.id);
                tokio::time::sleep(TIMEOUT_LATENCY_SEC).await;
            }
        }
    })
}

async fn find_neighbors_in_dht_worker(
    ctx: Arc<OverlayClientContext>,
    ctx_search: &mut OverlayNodesSearchContext,
) -> Result<()> {
    loop {
        let peers = find_neighbors_in_dht(
            ctx.dht_node().clone(),
            ctx.overlay_node(),
            ctx.cancellation_token.clone(),
            &ctx.id,
            ctx_search,
        )
        .await?;
        for peer in peers {
            ctx.neighbours_manager.add(peer)?;
        }
        if ctx.neighbours_manager.count() >= MAX_NEIGHBOURS {
            log::trace!("{}: finish find overlay nodes", ctx.id);
            break;
        }
        tokio::time::sleep(TIMEOUT_LATENCY_SEC).await;
    }
    Ok(())
}

async fn resolve_incoming_query_peers_worker(
    ctx: Arc<OverlayClientContext>,
    policy: DhtSearchPolicy,
) -> Result<()> {
    let mut ctx_resolve = OverlayNodesResolveContext::with_params(policy);
    loop {
        log::trace!("{}: wait for incoming peers...", ctx.id);
        match ctx.overlay_node().wait_for_peers(&ctx.id).await? {
            None => {
                // No peers in queue - wait
                tokio::time::sleep(TIMEOUT_LATENCY_SEC).await;
            }
            Some(peers) => {
                log::trace!("{}: got {} incoming peers", ctx.id, peers.len());
                resolve_peer_ips(&ctx, &mut ctx_resolve, peers).await?;
                tokio::task::yield_now().await;
            }
        }
    }
}

async fn find_neighbors_in_dht(
    dht_node: Arc<DhtNode>,
    overlay_node: &OverlayNode,
    cancellation_token: tokio_util::sync::CancellationToken,
    id: &Arc<OverlayShortId>,
    ctx_search: &mut OverlayNodesSearchContext,
) -> Result<Vec<Arc<KeyId>>> {
    log::debug!("{id}: find_neighbors_in_dht: searching...");
    let peers = tokio::select! {
        peers = dht_node.find_overlay_nodes(ctx_search) => peers,
        _ = cancellation_token.cancelled() => fail!("Overlay {id} node search cancelled")
    }?;
    log::debug!("{id}: find_neighbors_in_dht: found {} peers", peers.len());
    let mut ret = Vec::new();
    for (ip, peer) in peers.iter() {
        if let Some(peer) = overlay_node.add_public_peer(ip, &peer, id)? {
            log::trace!("{id}: find_neighbors_in_dht: peer {peer}, IP {ip}");
            ret.push(peer);
        } else {
            log::trace!("{id}: find_neighbors_in_dht: peer {peer:?}, IP {ip} skipped");
        }
    }
    Ok(ret)
}

async fn resolve_peer_ips(
    ctx: &Arc<OverlayClientContext>,
    ctx_resolve: &mut OverlayNodesResolveContext,
    new_peers: Vec<OverlayNodeInfo<OverlayNodeV1, OverlayNodeV2>>,
) -> Result<()> {
    for peer in new_peers {
        let peer_key: Arc<dyn KeyOption> = peer.id().try_into()?;
        if ctx.neighbours_manager.contains_overlay_peer(peer_key.id()) {
            // As the reference updates a known peer from every node list it
            // receives, a newer signed advertisement replaces the stored one:
            // its flags and freshness decide whether the peer receives
            // Plumtree broadcasts. The ordinary admission checks still apply.
            if let Err(error) = ctx.overlay_node().add_public_peer_from_known_adnl(&peer, &ctx.id) {
                log::debug!(
                    "{}: advertisement refresh of known peer {} refused: {error}",
                    ctx.id,
                    peer_key.id()
                );
            }
            continue;
        }
        ctx_resolve.add_node(peer, peer_key, true)?;
    }
    let mut postponed = VecDeque::new();
    while let Some(mut peer) = ctx_resolve.next() {
        if ctx.neighbours_manager.contains_overlay_peer(peer.key_id()) {
            continue;
        }
        // Incoming peer advertisements may arrive over an authenticated ADNL
        // connection whose address is absent from DHT (notably certified
        // fast-sync receivers). Reuse that overlay-local connection first;
        // membership/signature checks remain identical to ordinary discovery.
        match ctx.overlay_node().add_public_peer_from_known_adnl(peer.node(), &ctx.id) {
            Ok(Some(key)) => {
                log::debug!(
                    "{}: resolve_peer_ips: reused known ADNL address for peer {key}",
                    ctx.id
                );
                ctx.neighbours_manager.add_overlay_peer(key);
                continue;
            }
            Ok(None) => {}
            Err(error) => {
                log::warn!(
                    "{}: known ADNL peer {} admission failed: {error}",
                    ctx.id,
                    peer.key_id()
                );
                continue;
            }
        }
        log::trace!("{}: resolve_peer_ips: searching IP for peer {}...", ctx.id, peer.key_id());
        if let Some(ip) = peer.resolve(ctx.dht_node()).await? {
            if let Err(e) = ctx.overlay_node().add_public_peer(&ip, peer.node(), &ctx.id) {
                log::warn!(
                    "{}: resolve_peer_ips: failed to add peer {}, IP {ip} to overlay: {e}",
                    ctx.id,
                    peer.key_id()
                );
                continue;
            }
            if ctx.neighbours_manager.add_overlay_peer(peer.key_id().clone()) {
                log::trace!("{}: resolve_peer_ips: added peer {}, IP {ip}", ctx.id, peer.key_id());
            } else {
                log::trace!(
                    "{}: resolve_peer_ips: peer {}, IP {ip} already stored",
                    ctx.id,
                    peer.key_id()
                );
            }
        } else {
            log::debug!("{}: resolve_peer_ips: peer {}, IP not found", ctx.id, peer.key_id());
            postponed.push_back(peer);
        }
    }
    ctx_resolve.postpone(&mut postponed);
    Ok(())
}

#[cfg(test)]
mod warning_budget_tests {
    use super::*;
    use crate::network::node_build_record::{CONSTRUCTOR, RECORD_SIZE};
    use futures::FutureExt;
    use std::panic::{resume_unwind, AssertUnwindSafe};

    #[test]
    fn a_flood_gives_one_warning_per_period_with_its_count() {
        let budget = WarningBudget::default();
        let start = Instant::now();
        assert_eq!(budget.admit(start), Some(0));
        for _ in 0..1000 {
            assert_eq!(budget.admit(start + Duration::from_secs(59)), None);
        }
        assert_eq!(budget.admit(start + WarningBudget::PERIOD), Some(1000));
        assert_eq!(budget.admit(start + WarningBudget::PERIOD * 2), Some(0));
    }
    /// Every validator may send a record on any overlay. Where nothing reads it,
    /// it is dropped without a warning, and without using up the one a minute
    /// that a broadcast nobody can decode is given.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_record_on_another_overlay_is_dropped_without_a_warning() {
        let network = crate::test_helper::create_network(
            None,
            Some("record_on_another_overlay"),
            "127.0.0.1:4007",
        )
        .await
        .unwrap();
        // The network is stopped on every path: one left running would hang the
        // test instead of letting it fail.
        let outcome = AssertUnwindSafe(async {
            network.start().await.unwrap();
            let context = network.context().clone();
            let (workchain, shard) = (0, 0x8000000000000000u64 as i64);
            let client = OverlayClient::new_public(
                context.stack.overlay.calc_overlay_short_id(workchain, shard).unwrap(),
                context.stack.overlay.calc_overlay_id(workchain, shard).unwrap(),
                context.clone(),
                network.cancellation_token().clone(),
                DhtSearchPolicy::default(),
                None,
                Arc::new(OwnedTasks::new(network.cancellation_token().child_token())),
                None,
                None,
            )
            .await
            .unwrap();
            let mut subscription = client.subscribe_broadcast().unwrap();
            // The overlay queues broadcasts from the first wait for them on.
            let _ = tokio::time::timeout(Duration::from_millis(1), subscription.recv()).await;
            let last = Broadcast::TonNode_ExternalMessageBroadcast(Default::default());
            let mut record = CONSTRUCTOR.to_le_bytes().to_vec();
            record.resize(RECORD_SIZE, 1);
            let mut encoded = Vec::new();
            context.stack.overlay.wire_profile().serialize_append(&mut encoded, &last).unwrap();
            for data in [record, vec![0xff; 64], encoded] {
                let data = TaggedByteSlice {
                    object: &data,
                    #[cfg(feature = "telemetry")]
                    tag: 0,
                };
                client.broadcast(&data, None, 0, AdnlSendMethod::Fast).await.unwrap();
            }
            // Returns with the last one, so the others were handled before it.
            tokio::time::timeout(Duration::from_secs(10), client.wait_broadcast(&mut subscription))
                .await
                .expect("the decodable broadcast arrives")
                .unwrap()
                .expect("a broadcast");
            let (warned, not_warned) = *client.ctx.undecodable_warnings.state.lock();
            (warned.is_some(), not_warned)
        })
        .catch_unwind()
        .await;
        network.stop_adnl().await.unwrap();
        // One warning for the undecodable one, and nothing counted besides it.
        assert_eq!(outcome.unwrap_or_else(|panic| resume_unwind(panic)), (true, 0));
    }
}

#[cfg(test)]
mod dht_record_tests {
    use super::*;
    use crate::network::node_network::NodeNetwork;
    use futures::FutureExt;
    use std::panic::{resume_unwind, AssertUnwindSafe};

    async fn started_network(tag: &str, address: &str) -> Arc<NodeNetwork> {
        let network = crate::test_helper::create_network(None, Some(tag), address).await.unwrap();
        network.start().await.unwrap();
        network
    }

    /// The time when the overlay record that another DHT node finds was signed.
    async fn found_version(dht: &Arc<DhtNode>, id: &Arc<OverlayShortId>) -> Option<i32> {
        let mut search =
            OverlayNodesSearchContext::with_params(id, DhtSearchPolicy::FastSearch(5)).unwrap();
        let found = dht.find_overlay_nodes(&mut search).await.unwrap();
        found.iter().map(|(_, node)| node.version()).max()
    }

    /// Wait until another DHT node finds a record that was signed after `version`.
    async fn wait_for_later(dht: &Arc<DhtNode>, id: &Arc<OverlayShortId>, version: i32) -> i32 {
        for _ in 0..100 {
            match found_version(dht, id).await {
                Some(found) if found > version => return found,
                _ => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        panic!("no overlay record signed after {version} was found")
    }

    async fn public_client(network: &NodeNetwork) -> (Arc<OverlayShortId>, Arc<OverlayClient>) {
        let context = network.context().clone();
        let (workchain, shard) = (0, 0x8000000000000000u64 as i64);
        let id = context.stack.overlay.calc_overlay_short_id(workchain, shard).unwrap();
        let client = OverlayClient::new_public(
            id.clone(),
            context.stack.overlay.calc_overlay_id(workchain, shard).unwrap(),
            context,
            network.cancellation_token().clone(),
            DhtSearchPolicy::default(),
            None,
            Arc::new(OwnedTasks::new(network.cancellation_token().child_token())),
            None,
            None,
        )
        .await
        .unwrap();
        (id, client)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_overlay_record_is_stored_soon_after_a_dht_node_is_known() {
        let ours = started_network("overlay_retry_ours", "127.0.0.1:4013").await;
        let other = started_network("overlay_retry_other", "127.0.0.1:4014").await;
        let observer = started_network("overlay_retry_observer", "127.0.0.1:4015").await;
        let outcome = AssertUnwindSafe(async {
            let (dht, other_dht) = (&ours.context().stack.dht, &other.context().stack.dht);
            let (id, _client) = public_client(&ours).await;
            // The first try finds no DHT node.
            tokio::time::sleep(Duration::from_secs(1)).await;
            dht.add_peer(&other_dht.get_signed_node().unwrap()).unwrap().unwrap();
            let key = ours.context().stack.adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY).unwrap();
            dht.store_ip_address(&key).await.unwrap();
            tokio::time::sleep(OVERLAY_NODE_RETRY * 2).await;
            // Our node has its own record too, so that it must be gone before anybody looks.
            ours.stop_adnl().await.unwrap();
            let observer_dht = &observer.context().stack.dht;
            observer_dht.add_peer(&other_dht.get_signed_node().unwrap()).unwrap().unwrap();
            wait_for_later(observer_dht, &id, 0).await;
        })
        .catch_unwind()
        .await;
        ours.stop_adnl().await.unwrap();
        observer.stop_adnl().await.unwrap();
        other.stop_adnl().await.unwrap();
        outcome.unwrap_or_else(|panic| resume_unwind(panic));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_stops_only_after_it_was_inactive_all_the_time() {
        let network = started_network("overlay_inactive", "127.0.0.1:4016").await;
        let outcome = AssertUnwindSafe(async {
            let (_, client) = public_client(&network).await;
            let after = |seconds: u64| tokio::time::sleep(Duration::from_secs(seconds));
            client.deactivate_for(Duration::from_secs(4));
            after(2).await;
            client.activate().unwrap();
            after(1).await;
            client.deactivate_for(Duration::from_secs(4));
            // Again without a change, which must start no other timer
            client.deactivate_for(Duration::ZERO);
            after(3).await;
            assert!(!client.is_died(), "the first timer stopped the client");
            assert!(!client.is_active());
            after(3).await;
            assert!(client.is_died() && client.activate().is_err());
        })
        .catch_unwind()
        .await;
        network.stop_adnl().await.unwrap();
        outcome.unwrap_or_else(|panic| resume_unwind(panic));
    }

    #[test]
    fn several_renewals_fit_into_the_lifetime() {
        assert!(OVERLAY_NODE_RENEWAL * 3 <= OVERLAY_NODE_LIFETIME);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_overlay_record_is_renewed_while_the_client_is_active() {
        let ours = started_network("overlay_record_ours", "127.0.0.1:4011").await;
        let other = started_network("overlay_record_other", "127.0.0.1:4012").await;
        // The networks are stopped on every path: one left running would hang
        // the test instead of letting it fail.
        let outcome = AssertUnwindSafe(async {
            let context = ours.context().clone();
            let (dht, other_dht) = (&context.stack.dht, &other.context().stack.dht);
            dht.add_peer(&other_dht.get_signed_node().unwrap()).unwrap().unwrap();
            other_dht.add_peer(&dht.get_signed_node().unwrap()).unwrap().unwrap();
            let key = context.stack.adnl.key_by_tag(NodeNetwork::TAG_OVERLAY_KEY).unwrap();
            dht.store_ip_address(&key).await.unwrap();

            let (id, client) = public_client(&ours).await;
            let _worker =
                start_saving_to_dht_worker(client.ctx.clone(), Duration::from_secs(1)).unwrap();
            let mut version = 0;
            for _ in 0..3 {
                version = wait_for_later(other_dht, &id, version).await;
            }

            // Not announced any more once it is not used, but again when it is
            client.deactivate();
            // A record that is being stored right now may still arrive
            tokio::time::sleep(Duration::from_secs(5)).await;
            let last = found_version(other_dht, &id).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert_eq!(found_version(other_dht, &id).await, Some(last));
            client.activate().unwrap();
            wait_for_later(other_dht, &id, last).await;
        })
        .catch_unwind()
        .await;
        ours.stop_adnl().await.unwrap();
        other.stop_adnl().await.unwrap();
        outcome.unwrap_or_else(|panic| resume_unwind(panic));
    }
}
