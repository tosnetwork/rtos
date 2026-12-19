// Copyright 2026 RTOS contributors. SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::{
    block::BlockStuff,
    block_proof::BlockProofStuff,
    internal_db::BlockResult,
    validator::accept_block::{create_new_proof_link, live_pq_tests::node_fixture},
};
use rtos_api::{
    pq_finality::{PqApproval, PqNetworkSignatureSet},
    IntoBoxed, WireProfile,
};
use rtos_block::BlockSignaturesSimplexPq;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use storage::block_handle_db::BlockHandle;

fn evidence(carrier: &BlockSignaturesSimplexPq) -> NetworkSignatureSet {
    NetworkSignatureSet::PostQuantum(PqNetworkSignatureSet::from_final_fields(carrier).unwrap())
}
fn peer(byte: u8) -> Arc<KeyId> {
    KeyId::from_data([byte; 32])
}

#[test]
fn pending_finality_capacity_matches_longest_parented_tl_carrier() {
    use rtos_api::ton::{
        consensus::{candidatehashdata, candidateid, candidateparent},
        ton_node::pqblocksignature::PqBlockSignature,
    };
    use rtos_block::{UInt256, MLDSA87_ALGORITHM_ID};

    let (block, _, _, _, carrier) = node_fixture("current", "finalize");
    let mut network = PqNetworkSignatureSet::from_final_fields(&carrier).unwrap().to_node();
    network.candidate = candidatehashdata::CandidateHashDataOrdinary {
        block: block.id().clone(),
        collated_file_hash: UInt256::default(),
        parent: candidateparent::CandidateParent {
            id: candidateid::CandidateId { slot: 1, hash: UInt256::default() }.into_boxed(),
        }
        .into_boxed(),
    }
    .into_boxed();
    network.signatures = (0..PQ_SIGNATURE_MAX_SIGNERS)
        .map(|index| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&index.to_le_bytes());
            PqBlockSignature {
                validator_id: id.into(),
                algorithm_id: i32::from(MLDSA87_ALGORITHM_ID),
                signature: vec![0; PQ_SIGNATURE_MAX_BYTES],
            }
        })
        .collect();
    let wire =
        BlockFinalityBroadcast { id: block.id().clone(), signature_set: network.into_boxed() };
    assert_eq!(WireProfile::T0.serialize(&wire.into_boxed()).unwrap().len(), CARRIER_BYTES);
}

#[test]
fn pending_finality_has_exact_sender_capacity_and_expiry_bounds() {
    let (block, _, _, _, carrier) = node_fixture("current", "finalize");
    let id = block.id().clone();
    let now = Instant::now();
    let mut store = PendingFinality::default();
    assert!(store.admit(id.clone(), peer(1), evidence(&carrier), 0, false, now).is_err());
    assert!(store
        .admit(id.clone(), peer(1), evidence(&carrier), CARRIER_BYTES + 1, false, now)
        .is_err());
    for n in 0..4 {
        let mut next = id.clone();
        next.seq_no += n;
        store.admit(next, peer(1), evidence(&carrier), CARRIER_BYTES, false, now).unwrap();
    }
    let mut next = id.clone();
    next.seq_no += 4;
    assert!(store.admit(next, peer(1), evidence(&carrier), 1, false, now).is_err());
    assert!(store.admit(id.clone(), peer(1), evidence(&carrier), 1, false, now).is_err());
    for byte in 2..=13 {
        store.admit(id.clone(), peer(byte), evidence(&carrier), CARRIER_BYTES, false, now).unwrap();
    }
    assert!(store.admit(id.clone(), peer(14), evidence(&carrier), 1, false, now).is_err());
    store.admit(id.clone(), peer(14), evidence(&carrier), CARRIER_BYTES, true, now).unwrap();
    store.expire(now + RETENTION - Duration::from_nanos(1));
    assert!(!store.entries.is_empty());
    store.expire(now + RETENTION);
    assert!(store.entries.is_empty());
    store.admit(id, peer(1), evidence(&carrier), 1, false, now + RETENTION).unwrap();
}

#[test]
fn pending_finality_reserved_capacity_uses_transport_identity_and_exact_coordinates() {
    let (block, state, _, set, carrier) = node_fixture("current", "finalize");
    let mut store = PendingFinality::default();
    let transport = set.list()[0].adnl_addr().unwrap();
    let stable = KeyId::from_data(*set.list()[0].validator_id().unwrap().as_array());
    assert_ne!(transport, stable);
    assert!(store.reserved(&state, block.id(), &carrier.validator_info, &transport).unwrap());
    assert!(!store.reserved(&state, block.id(), &carrier.validator_info, &stable).unwrap());
    let mut bad = carrier.validator_info.clone();
    bad.catchain_seqno += 2;
    assert!(!store.reserved(&state, block.id(), &bad, &transport).unwrap());
    let mut bad = carrier.validator_info.clone();
    bad.validator_list_hash_short ^= 1;
    assert!(!store.reserved(&state, block.id(), &bad, &transport).unwrap());
    assert_eq!(store.authorities.len(), 1, "claimed hashes must not create memo entries");
    let (child, _) = block.id().shard().split().unwrap();
    let mut child_id = block.id().clone();
    child_id.shard_id = child;
    assert!(!store.reserved(&state, &child_id, &carrier.validator_info, &transport).unwrap());
}

struct DownloadGate {
    entered: tokio::sync::mpsc::UnboundedSender<usize>,
    release: tokio::sync::Semaphore,
}

struct RecoveryEngine {
    state: Arc<ShardStateStuff>,
    block: BlockStuff,
    stopped: AtomicBool,
    downloads: AtomicUsize,
    gate: Option<DownloadGate>,
    stores: AtomicUsize,
    store_gate: Option<DownloadGate>,
    stores_completed: AtomicUsize,
    observed: tokio::sync::Notify,
    #[cfg(feature = "telemetry")]
    telemetry: crate::full_node::telemetry::FullNodeTelemetry,
}
#[async_trait::async_trait]
impl EngineOperations for RecoveryEngine {
    fn check_stop(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }
    async fn load_last_applied_mc_state(&self) -> Result<Arc<ShardStateStuff>> {
        Ok(self.state.clone())
    }
    async fn download_block(
        &self,
        id: &BlockIdExt,
        limit: Option<u32>,
    ) -> Result<(BlockStuff, BlockProofStuff)> {
        assert_eq!(id, self.block.id());
        assert_eq!(limit, Some(1));
        let attempt = self.downloads.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(gate) = &self.gate {
            gate.entered.send(attempt).unwrap();
            gate.release.acquire().await.unwrap().forget();
        }
        let block = BlockStuff::deserialize_block_checked(id.clone(), self.block.data_arc())?;
        let proof = create_new_proof_link(&block)?;
        self.observed.notify_one();
        Ok((block, proof))
    }
    fn load_block_handle(&self, _: &BlockIdExt) -> Result<Option<Arc<BlockHandle>>> {
        Ok(None)
    }
    async fn store_block(&self, block: &BlockStuff) -> Result<BlockResult> {
        assert_eq!(block.id(), self.block.id());
        assert_eq!(block.data(), self.block.data());
        let attempt = self.stores.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(gate) = &self.store_gate {
            gate.entered.send(attempt).unwrap();
            gate.release.acquire().await.unwrap().forget();
        }
        self.stores_completed.fetch_add(1, Ordering::SeqCst);
        self.observed.notify_one();
        fail!("authenticated storage boundary")
    }
    #[cfg(feature = "telemetry")]
    fn full_node_telemetry(&self) -> &crate::full_node::telemetry::FullNodeTelemetry {
        &self.telemetry
    }
}
fn engine() -> (Arc<RecoveryEngine>, BlockSignaturesSimplexPq) {
    let (block, state, _, _, carrier) = node_fixture("current", "finalize");
    (
        Arc::new(RecoveryEngine {
            state,
            block,
            stopped: AtomicBool::new(false),
            downloads: AtomicUsize::new(0),
            gate: None,
            stores: AtomicUsize::new(0),
            store_gate: None,
            stores_completed: AtomicUsize::new(0),
            observed: tokio::sync::Notify::new(),
            #[cfg(feature = "telemetry")]
            telemetry: Default::default(),
        }),
        carrier,
    )
}

#[tokio::test]
async fn pq_finality_regular_download_checks_before_storage() {
    let (engine, carrier) = engine();
    let ops: Arc<dyn EngineOperations> = engine.clone();
    let result = recover(&ops, engine.block.id(), &evidence(&carrier)).await.unwrap_err();
    assert_eq!(result.to_string(), "authenticated storage boundary");
    assert_eq!(engine.stores.load(Ordering::SeqCst), 1);
    let mut bad = carrier.clone();
    bad.signatures[0].signature[0] ^= 1;
    recover(&ops, engine.block.id(), &evidence(&bad)).await.unwrap();
    assert_eq!(
        engine.stores.load(Ordering::SeqCst),
        1,
        "bad evidence must be retired before any storage"
    );
    let (block, state, _, _, approve) = node_fixture("current", "notarize");
    let approval = PqNetworkSignatureSet::from_approval(
        &PqApproval::from_notarization_fields(approve).unwrap(),
    )
    .unwrap();
    let verified = super::super::shard_client::pq_broadcast_context(
        &state,
        block.id(),
        block.block().unwrap(),
    )
    .unwrap()
    .verify_network(&approval)
    .unwrap();
    assert!(!verified.is_final());
    assert!(verified.into_final().is_err());
}

#[tokio::test]
async fn finality_ingress_worker_uses_download_and_releases_on_stop() {
    let (engine, carrier) = engine();
    let pending: SharedPendingFinality = Default::default();
    let wire = BlockFinalityBroadcast {
        id: engine.block.id().clone(),
        signature_set: PqNetworkSignatureSet::from_final_fields(&carrier)
            .unwrap()
            .to_node()
            .into_boxed(),
    };
    let bytes = WireProfile::T0.serialize(&wire.clone().into_boxed()).unwrap();
    assert!(receive(engine.clone(), pending.clone(), wire.clone(), peer(80), 0).await.is_err());
    assert_eq!(engine.downloads.load(Ordering::SeqCst), 0);
    receive(engine.clone(), pending.clone(), wire, peer(80), bytes.len()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while engine.stores.load(Ordering::SeqCst) == 0 {
            engine.observed.notified().await;
        }
    })
    .await
    .unwrap();
    engine.stopped.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if pending.lock().workers == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(pending.lock().entries.is_empty());
}

#[tokio::test]
#[ignore = "requires isolated reproducible 400-key public capacity fixture"]
async fn authenticated_max_parented_finality_download_and_admission() {
    use rtos_block::*;
    let path = std::env::var("RTOS_CAPACITY_FIXTURE").unwrap();
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let row = &data["rows"][0];
    let bytes = |value: &serde_json::Value| hex::decode(value.as_str().unwrap()).unwrap();
    let candidate = bytes(&row["candidate"]);
    let parsed: rtos_api::ton::consensus::CandidateHashData =
        WireProfile::T0.deserialize_typed(&candidate).unwrap();
    let block = BlockStuff::deserialize_block_checked(
        parsed.block().clone(),
        Arc::new(bytes(&row["block_boc"])),
    )
    .unwrap();
    let state = ShardStateUnsplit::construct_from_bytes(&bytes(&data["state_boc"])).unwrap();
    let state = ShardStateStuff::from_state(
        BlockIdExt::with_params(
            ShardIdent::masterchain(),
            10,
            UInt256::from([10; 32]),
            UInt256::from([11; 32]),
        ),
        state,
        #[cfg(feature = "telemetry")]
        &crate::collator_test_bundle::create_engine_telemetry(),
        &crate::collator_test_bundle::create_engine_allocated(),
    )
    .unwrap();
    let signatures = row["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&(row["index"].as_u64().unwrap() as u32 + 1).to_le_bytes());
            PqBlockSignaturePair {
                validator_id: id.into(),
                algorithm_id: 1,
                signature: bytes(&row["signature"]),
            }
        })
        .collect();
    let carrier = BlockSignaturesSimplexPq {
        validator_info: ValidatorBaseInfo::with_params(
            row["subset_hash"].as_u64().unwrap() as u32,
            7,
        ),
        sig_count: 400,
        sig_weight: 400,
        signatures,
        session_id: UInt256::from_slice(&bytes(&row["session"])),
        slot: 99,
        candidate_data: BlockSignaturesSimplex::bytes_to_cell_tree(&candidate).unwrap(),
    };
    let engine = Arc::new(RecoveryEngine {
        state,
        block,
        stopped: AtomicBool::new(false),
        downloads: AtomicUsize::new(0),
        gate: None,
        stores: AtomicUsize::new(0),
        store_gate: None,
        stores_completed: AtomicUsize::new(0),
        observed: tokio::sync::Notify::new(),
        #[cfg(feature = "telemetry")]
        telemetry: Default::default(),
    });
    let ops: Arc<dyn EngineOperations> = engine.clone();
    let error = recover(&ops, engine.block.id(), &evidence(&carrier)).await.unwrap_err();
    assert_eq!(error.to_string(), "authenticated storage boundary");
    assert_eq!(engine.stores.load(Ordering::SeqCst), 1);
    let mut bad = carrier.clone();
    bad.signatures[399].signature[0] ^= 1;
    recover(&ops, engine.block.id(), &evidence(&bad)).await.unwrap();
    assert_eq!(engine.stores.load(Ordering::SeqCst), 1);
    let wire = BlockFinalityBroadcast {
        id: engine.block.id().clone(),
        signature_set: PqNetworkSignatureSet::from_final_fields(&carrier)
            .unwrap()
            .to_node()
            .into_boxed(),
    };
    let wire_bytes = WireProfile::T0.serialize(&wire.clone().into_boxed()).unwrap();
    assert_eq!(wire_bytes.len(), 984300);
    let pending: SharedPendingFinality = Default::default();
    receive(engine.clone(), pending.clone(), wire, peer(81), wire_bytes.len()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while engine.stores.load(Ordering::SeqCst) < 2 {
            engine.observed.notified().await;
        }
    })
    .await
    .unwrap();
    engine.stopped.store(true, Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if pending.lock().workers == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(pending.lock().entries.is_empty());
}

#[test]
fn pending_authenticated_strength_and_generation_completion() {
    let (block, _, _, _, carrier) = node_fixture("current", "finalize");
    let id = block.id().clone();
    let now = Instant::now();
    let mut store = PendingFinality::default();
    let first = store.admit(id.clone(), peer(1), evidence(&carrier), 4096, false, now).unwrap();
    let second = store.admit(id.clone(), peer(2), evidence(&carrier), 4096, false, now).unwrap();
    assert!(matches!(store.work(now), Work::Run(_, entry) if entry.generation == first));
    assert!(
        matches!(store.work(now), Work::Stop),
        "one block must have one signature verification in flight"
    );
    store.mark_verified(&id, first);
    assert!(store.admit(id.clone(), peer(3), evidence(&carrier), 4096, false, now).is_err());
    store.complete(&id, first, true);
    assert!(
        !store.entries.contains_key(&id),
        "authenticated final acceptance supersedes trailing candidates"
    );
    let replacement =
        store.admit(id.clone(), peer(2), evidence(&carrier), 4096, false, now).unwrap();
    assert!(replacement > second);
    store.complete(&id, first, true);
    assert_eq!(
        store.entries[&id][0].generation, replacement,
        "stale completion cannot erase a replacement"
    );
    store.complete(&id, replacement, false);
    assert!(store.entries.is_empty());
}

#[test]
fn pending_worker_drop_releases_only_owned_generation() {
    let (block, _, _, _, carrier) = node_fixture("current", "finalize");
    let id = block.id().clone();
    let now = Instant::now();
    let store: SharedPendingFinality = Default::default();
    let generation =
        store.lock().admit(id.clone(), peer(1), evidence(&carrier), 4096, false, now).unwrap();
    store.lock().workers = 1;
    let lease =
        WorkerLease { store: store.clone(), active: Some((id.clone(), generation)), counted: true };
    store.lock().remove(&id, generation);
    let next =
        store.lock().admit(id.clone(), peer(1), evidence(&carrier), 4096, false, now).unwrap();
    drop(lease);
    assert_eq!(store.lock().workers, 0);
    assert_eq!(store.lock().entries[&id][0].generation, next);
    store.lock().workers = 1;
    let lease = WorkerLease { store: store.clone(), active: Some((id, next)), counted: true };
    drop(lease);
    assert!(store.lock().entries.is_empty());
    assert_eq!(store.lock().workers, 0);
}

#[test]
fn pending_verified_upgrade_is_atomic_and_does_not_renew_equal_strength() {
    let (block, _, _, _, carrier) = node_fixture("current", "finalize");
    let id = block.id().clone();
    let now = Instant::now();
    // Policy-unit inputs: production admits Classical only after verification.
    let classical = |is_final| {
        NetworkSignatureSet::Classical(rtos_block::BlockSignaturesVariant::Simplex(
            rtos_block::BlockSignaturesSimplex { is_final, ..Default::default() },
        ))
    };
    let mut store = PendingFinality::default();
    let old = store.admit(id.clone(), peer(1), classical(false), 4096, false, now).unwrap();
    let expiry = store.entries[&id][0].expires;
    assert!(store
        .admit(id.clone(), peer(2), classical(false), 4096, false, now + Duration::from_secs(1))
        .is_err());
    assert_eq!(store.entries[&id][0].expires, expiry);
    let (_, _, _, _, notar) = node_fixture("current", "notarize");
    let notar = NetworkSignatureSet::PostQuantum(
        PqNetworkSignatureSet::from_approval(&PqApproval::from_notarization_fields(notar).unwrap())
            .unwrap(),
    );
    assert!(store.admit(id.clone(), peer(2), notar, 4096, false, now).is_err());
    store.admit(id.clone(), peer(2), evidence(&carrier), 4096, false, now).unwrap();
    assert_eq!(store.entries[&id].len(), 2);
    assert!(store
        .admit(id.clone(), peer(3), classical(true), CARRIER_BYTES + 1, false, now)
        .is_err());
    assert_eq!(store.entries[&id][0].generation, old);
    let new = store.admit(id.clone(), peer(3), classical(true), CARRIER_BYTES, false, now).unwrap();
    assert_eq!(store.entries[&id].len(), 1);
    assert_eq!(store.entries[&id][0].generation, new);
    store.complete(&id, old, true);
    assert_eq!(store.entries[&id][0].generation, new);
    assert!(store.admit(id, peer(4), classical(false), 4096, false, now).is_err());
}

/// Received Final and Approval carriers of one block, in either order, from
/// the same or different senders, on every overlay a carrier arrives on and
/// with every relay setting. The pending cache keeps one carrier of each role
/// while authentication waits, an accepted Final clears the block and an
/// accepted Approval leaves a pending Final in place. The receive relays
/// treat the two carriers as independent finality: each is relayed to custom
/// overlays at once and to public only after verification, once, and only
/// when it arrived on a fast-sync or custom overlay with public rebroadcast
/// on, whatever the pending cache holds.
#[test]
fn pending_carriers_and_receive_relays_cover_every_role_and_source() {
    use crate::network::overlay_relay::{finality_key, BroadcastSource, ReceiveRelays};
    let (block, _, _, _, final_carrier) = node_fixture("current", "finalize");
    let (_, _, _, _, notar) = node_fixture("current", "notarize");
    let id = block.id().clone();
    let final_set = evidence(&final_carrier);
    let approval = NetworkSignatureSet::PostQuantum(
        PqNetworkSignatureSet::from_approval(&PqApproval::from_notarization_fields(notar).unwrap())
            .unwrap(),
    );
    assert!(final_set.is_final() && !approval.is_final());
    let key = |set: &NetworkSignatureSet| {
        let bytes = match set {
            NetworkSignatureSet::PostQuantum(value) => {
                WireProfile::T0.serialize(&value.to_node().into_boxed()).unwrap()
            }
            NetworkSignatureSet::Classical(_) => panic!("fixture carriers are post-quantum"),
        };
        finality_key(&id, &bytes).unwrap()
    };
    let (final_key, approval_key) = (key(&final_set), key(&approval));
    assert_ne!(final_key, approval_key, "the two carriers are distinct finality");
    let carriers = [("final", &final_set, final_key), ("approval", &approval, approval_key)];
    let now = Instant::now();
    let mut cases = 0;
    for first_final in [true, false] {
        for same_peer in [true, false] {
            let (first, second) =
                if first_final { (carriers[0], carriers[1]) } else { (carriers[1], carriers[0]) };
            let second_peer = if same_peer { peer(1) } else { peer(2) };
            let mut store = PendingFinality::default();
            let a = store.admit(id.clone(), peer(1), first.1.clone(), 4096, false, now).unwrap();
            let b =
                store.admit(id.clone(), second_peer.clone(), second.1.clone(), 4096, false, now);
            let b = b.unwrap();
            assert_eq!(store.entries[&id].len(), 2, "one pending carrier of each role");
            // A second carrier of a role the sender already has pending is refused.
            assert!(store.admit(id.clone(), peer(1), first.1.clone(), 4096, false, now).is_err());
            let (final_generation, approval_generation) = if first_final { (a, b) } else { (b, a) };
            // The same admissions, with the approval accepted first.
            let mut approval_first = PendingFinality::default();
            let a2 = approval_first
                .admit(id.clone(), peer(1), first.1.clone(), 4096, false, now)
                .unwrap();
            let b2 = approval_first
                .admit(id.clone(), second_peer.clone(), second.1.clone(), 4096, false, now)
                .unwrap();
            assert_eq!((a2, b2), (a, b));
            approval_first.complete(&id, approval_generation, true);
            assert_eq!(
                approval_first.entries.get(&id).map(|items| items.len()),
                Some(1),
                "an accepted approval leaves the final pending"
            );
            assert!(approval_first.entries[&id][0].signatures.is_final());
            store.complete(&id, final_generation, true);
            assert!(!store.entries.contains_key(&id), "an accepted final clears the block");

            for (name, _, carrier_key) in carriers {
                for source in [
                    BroadcastSource::PublicOverlay,
                    BroadcastSource::FastSyncOverlay,
                    BroadcastSource::CustomOverlay,
                ] {
                    for to_custom in [true, false] {
                        for has_custom in [true, false] {
                            for rebroadcast in [true, false] {
                                let case = format!(
                                    "{name} first_final={first_final} same_peer={same_peer} \
                                     {source:?} to_custom={to_custom} has_custom={has_custom} \
                                     rebroadcast={rebroadcast}"
                                );
                                let mut relays = ReceiveRelays::default();
                                let offered = relays.offer_finality(
                                    rebroadcast,
                                    has_custom,
                                    source,
                                    to_custom,
                                    carrier_key,
                                );
                                assert!(!offered.public, "{case}: public before verification");
                                assert_eq!(offered.custom, to_custom && has_custom, "{case}");
                                let public = rebroadcast
                                    && matches!(
                                        source,
                                        BroadcastSource::FastSyncOverlay
                                            | BroadcastSource::CustomOverlay
                                    );
                                assert_eq!(
                                    relays.offer_verified_finality(rebroadcast, carrier_key),
                                    public,
                                    "{case}"
                                );
                                // Each relay takes one carrier once.
                                let again = relays.offer_finality(
                                    rebroadcast,
                                    has_custom,
                                    source,
                                    to_custom,
                                    carrier_key,
                                );
                                assert!(!again.custom, "{case}");
                                assert!(!relays.offer_verified_finality(rebroadcast, carrier_key));
                                // The other carrier is independent finality.
                                let other =
                                    if carrier_key == final_key { approval_key } else { final_key };
                                let independent = relays.offer_finality(
                                    rebroadcast,
                                    has_custom,
                                    source,
                                    to_custom,
                                    other,
                                );
                                assert_eq!(independent.custom, to_custom && has_custom, "{case}");
                                assert_eq!(
                                    relays.offer_verified_finality(rebroadcast, other),
                                    public,
                                    "{case}"
                                );
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 2 * 2 * 2 * 3 * 2 * 2 * 2);
}

fn wire(id: &BlockIdExt, signatures: &NetworkSignatureSet) -> BlockFinalityBroadcast {
    BlockFinalityBroadcast {
        id: id.clone(),
        signature_set: match signatures {
            NetworkSignatureSet::PostQuantum(value) => value.to_node().into_boxed(),
            NetworkSignatureSet::Classical(value) => {
                crate::network::pack_signature_set(value).unwrap()
            }
        },
    }
}

async fn deliver(
    engine: &Arc<RecoveryEngine>,
    pending: &SharedPendingFinality,
    signatures: &NetworkSignatureSet,
) -> Result<()> {
    let wire = wire(engine.block.id(), signatures);
    let size = WireProfile::T0.serialize(&wire.clone().into_boxed()).unwrap().len();
    receive(engine.clone(), pending.clone(), wire, peer(80), size).await
}

async fn wait_attempt(rx: &mut tokio::sync::mpsc::UnboundedReceiver<usize>, expected: usize) {
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap(),
        Some(expected)
    );
}

async fn stop_workers(engine: &Arc<RecoveryEngine>, pending: &SharedPendingFinality) {
    engine.stopped.store(true, Ordering::SeqCst);
    let tasks = pending.lock().tasks.clone();
    tokio::time::timeout(Duration::from_secs(3), tasks.wait()).await.unwrap().unwrap();
    assert_eq!(pending.lock().workers, 0);
    assert!(pending.lock().entries.is_empty());
    assert!(pending.lock().active.is_empty());
}

fn observe_verified(
    pending: &SharedPendingFinality,
) -> Arc<parking_lot::Mutex<Vec<(BlockIdExt, bool)>>> {
    let seen: Arc<parking_lot::Mutex<Vec<(BlockIdExt, bool)>>> = Default::default();
    let sink = seen.clone();
    pending.lock().on_verified = Some(Arc::new(move |id, signatures| {
        sink.lock().push((id.clone(), signatures.is_final()));
    }));
    seen
}

#[tokio::test]
async fn pq_same_sender_upgrade_waits_for_header_without_losing_finality() {
    let (mut engine, carrier) = engine();
    let (_, _, _, _, approval) = node_fixture("current", "notarize");
    let approval = NetworkSignatureSet::PostQuantum(
        PqNetworkSignatureSet::from_approval(
            &PqApproval::from_notarization_fields(approval).unwrap(),
        )
        .unwrap(),
    );
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    Arc::get_mut(&mut engine).unwrap().gate =
        Some(DownloadGate { entered: tx, release: tokio::sync::Semaphore::new(0) });
    let pending: SharedPendingFinality = Default::default();
    let verified = observe_verified(&pending);
    deliver(&engine, &pending, &approval).await.unwrap();
    wait_attempt(&mut rx, 1).await;
    let original_expiry = pending.lock().entries[engine.block.id()][0].expires;
    deliver(&engine, &pending, &evidence(&carrier)).await.unwrap();
    assert!(deliver(&engine, &pending, &evidence(&carrier)).await.is_err());
    {
        let mut store = pending.lock();
        assert_eq!(store.entries[engine.block.id()].len(), 2);
        assert_eq!(store.entries[engine.block.id()][0].expires, original_expiry);
        assert!(matches!(store.work(Instant::now()), Work::Stop));
    }
    // The first authenticated approval reaches the real storage boundary and
    // retries. The queued final gets the next attempt, without waiting 60 s.
    engine.gate.as_ref().unwrap().release.add_permits(1);
    wait_attempt(&mut rx, 2).await;
    assert_eq!(engine.stores.load(Ordering::SeqCst), 1);
    {
        let store = pending.lock();
        let active = store.active[engine.block.id()];
        assert!(store.entries[engine.block.id()]
            .iter()
            .any(|entry| entry.generation == active && entry.signatures.is_final()));
    }
    engine.gate.as_ref().unwrap().release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while engine.stores.load(Ordering::SeqCst) < 2 {
            engine.observed.notified().await;
        }
    })
    .await
    .unwrap();
    assert!(pending.lock().entries[engine.block.id()]
        .iter()
        .any(|entry| entry.verified && entry.signatures.is_final()));
    // The full node is told of each carrier once it is verified, the
    // approval and then the final set, which it may relay.
    assert_eq!(
        *verified.lock(),
        vec![(engine.block.id().clone(), false), (engine.block.id().clone(), true)]
    );
    stop_workers(&engine, &pending).await;
}

fn classical_fixture() -> (Arc<RecoveryEngine>, NetworkSignatureSet, NetworkSignatureSet) {
    use rtos_block::*;
    let (engine, carrier) = engine();
    let mut inner = Arc::try_unwrap(engine).ok().unwrap();
    let keys: Vec<_> = (1..=3)
        .map(|n| Ed25519KeyOption::<ZeroizingBytes>::from_private_key(&[n; 32]).unwrap())
        .collect();
    let validators: Vec<_> = keys
        .iter()
        .map(|key| {
            ValidatorDescr::with_params(
                SigPubKey::from_bytes(key.pub_key().unwrap()).unwrap(),
                1,
                None,
            )
        })
        .collect();
    let mut state = inner.state.state().unwrap().clone();
    let mut extra = state.read_custom().unwrap().unwrap();
    let set = ValidatorSet::new(0, u32::MAX, 3, validators).unwrap();
    extra
        .config
        .set_config(ConfigParamEnum::ConfigParam34(ConfigParam34 { cur_validators: set.clone() }))
        .unwrap();
    state.write_custom(Some(&extra)).unwrap();
    let (subset, subset_hash) = set
        .calc_subset(
            &extra.config.catchain_config().unwrap(),
            inner.block.id().shard().shard_prefix_with_tag(),
            0,
            7,
        )
        .unwrap();
    inner.state = ShardStateStuff::from_state(
        inner.state.block_id().clone(),
        state,
        #[cfg(feature = "telemetry")]
        &crate::collator_test_bundle::create_engine_telemetry(),
        &crate::collator_test_bundle::create_engine_allocated(),
    )
    .unwrap();
    let make = |is_final| {
        let mut value = BlockSignaturesSimplex::with_params(
            ValidatorBaseInfo::with_params(subset_hash, 7),
            BlockSignaturesPure::with_weight(subset.iter().map(|member| member.weight).sum()),
            carrier.session_id.clone(),
            carrier.slot,
            carrier.candidate_data.clone(),
            is_final,
        );
        let message = crate::validating_utils::build_checked_data(
            &BlockSignaturesVariant::Simplex(value.clone()),
            inner.block.id(),
        )
        .unwrap();
        for member in &subset {
            let identity = member.compute_node_id_short().unwrap();
            let key = keys.iter().find(|key| key.id().data() == identity.as_slice()).unwrap();
            value.pure_signatures.add_sigpair(CryptoSignaturePair::with_params(
                UInt256::from_slice(key.id().data()),
                CryptoSignature::from_bytes(&key.sign(&message).unwrap()).unwrap(),
            ));
        }
        NetworkSignatureSet::Classical(BlockSignaturesVariant::Simplex(value))
    };
    let approval = make(false);
    let finality = make(true);
    (Arc::new(inner), approval, finality)
}

#[tokio::test]
async fn authenticated_replacement_keeps_inflight_recovery_ownership() {
    let (mut engine, approval, finality) = classical_fixture();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    Arc::get_mut(&mut engine).unwrap().gate =
        Some(DownloadGate { entered: tx, release: tokio::sync::Semaphore::new(0) });
    let pending: SharedPendingFinality = Default::default();
    deliver(&engine, &pending, &approval).await.unwrap();
    wait_attempt(&mut rx, 1).await;
    let owner = pending.lock().active[engine.block.id()];
    deliver(&engine, &pending, &finality).await.unwrap();
    {
        let mut store = pending.lock();
        assert_eq!(store.active[engine.block.id()], owner);
        let replacement = &store.entries[engine.block.id()][0];
        assert!(replacement.verified && replacement.signatures.is_final());
        assert_ne!(replacement.generation, owner);
        assert!(
            matches!(store.work(Instant::now()), Work::Stop),
            "replacement cannot start before old recovery exits"
        );
    }
    engine.gate.as_ref().unwrap().release.add_permits(1);
    wait_attempt(&mut rx, 2).await;
    assert_eq!(engine.stores.load(Ordering::SeqCst), 1);
    assert_ne!(pending.lock().active[engine.block.id()], owner);
    engine.gate.as_ref().unwrap().release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), async {
        while engine.stores.load(Ordering::SeqCst) < 2 {
            engine.observed.notified().await;
        }
    })
    .await
    .unwrap();
    stop_workers(&engine, &pending).await;
}

#[tokio::test]
async fn invalid_final_upgrade_preserves_authenticated_approval() {
    let (mut engine, mut carrier) = engine();
    let (_, _, _, _, notar) = node_fixture("current", "notarize");
    let approval = NetworkSignatureSet::PostQuantum(
        PqNetworkSignatureSet::from_approval(&PqApproval::from_notarization_fields(notar).unwrap())
            .unwrap(),
    );
    carrier.signatures[0].signature[0] ^= 1;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    Arc::get_mut(&mut engine).unwrap().gate =
        Some(DownloadGate { entered: tx, release: tokio::sync::Semaphore::new(0) });
    let pending: SharedPendingFinality = Default::default();
    let verified = observe_verified(&pending);
    deliver(&engine, &pending, &approval).await.unwrap();
    wait_attempt(&mut rx, 1).await;
    deliver(&engine, &pending, &evidence(&carrier)).await.unwrap();
    let expiry = pending.lock().entries[engine.block.id()][0].expires;
    engine.gate.as_ref().unwrap().release.add_permits(1);
    wait_attempt(&mut rx, 2).await;
    assert_eq!(engine.stores.load(Ordering::SeqCst), 1);
    engine.gate.as_ref().unwrap().release.add_permits(1);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if pending.lock().entries[engine.block.id()].len() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    {
        let store = pending.lock();
        let retained = &store.entries[engine.block.id()][0];
        assert!(retained.verified && !retained.signatures.is_final());
        assert_eq!(retained.expires, expiry);
    }
    assert_eq!(engine.stores.load(Ordering::SeqCst), 1, "invalid final must not reach storage");
    assert_eq!(
        *verified.lock(),
        vec![(engine.block.id().clone(), false)],
        "an invalid final set is never reported as verified, so never relayed"
    );
    stop_workers(&engine, &pending).await;
}

#[tokio::test(start_paused = true)]
async fn finality_owned_drain_finishes_actual_store_after_stop_and_ttl() {
    let (mut engine, carrier) = engine();
    let (entered, mut attempts) = tokio::sync::mpsc::unbounded_channel();
    Arc::get_mut(&mut engine).unwrap().store_gate =
        Some(DownloadGate { entered, release: tokio::sync::Semaphore::new(0) });
    let pending: SharedPendingFinality = Default::default();
    deliver(&engine, &pending, &evidence(&carrier)).await.unwrap();
    wait_attempt(&mut attempts, 1).await;
    assert_eq!(engine.stores_completed.load(Ordering::SeqCst), 0);
    assert!(pending.lock().entries[engine.block.id()][0].verified);
    let tasks = pending.lock().tasks.clone();
    engine.stopped.store(true, Ordering::SeqCst);
    tasks.stop();
    tokio::time::advance(RETENTION + Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), tasks.wait()).await.is_err(),
        "stop/TTL discarded an already admitted store operation"
    );
    assert!(deliver(&engine, &pending, &evidence(&carrier)).await.is_err());
    engine.store_gate.as_ref().unwrap().release.add_permits(1);
    tasks.wait().await.unwrap();
    assert_eq!(engine.stores_completed.load(Ordering::SeqCst), 1);
    assert_eq!(pending.lock().workers, 0);
    assert!(pending.lock().active.is_empty());
    assert!(pending.lock().entries.is_empty());
}

#[tokio::test]
async fn finality_owned_drain_cancels_actual_download_without_storage() {
    let (mut engine, carrier) = engine();
    let (entered, mut attempts) = tokio::sync::mpsc::unbounded_channel();
    Arc::get_mut(&mut engine).unwrap().gate =
        Some(DownloadGate { entered, release: tokio::sync::Semaphore::new(0) });
    let pending: SharedPendingFinality = Default::default();
    deliver(&engine, &pending, &evidence(&carrier)).await.unwrap();
    wait_attempt(&mut attempts, 1).await;
    let tasks = pending.lock().tasks.clone();
    tasks.stop();
    tokio::time::timeout(Duration::from_secs(2), tasks.wait()).await.unwrap().unwrap();
    assert_eq!(engine.stores.load(Ordering::SeqCst), 0);
    assert_eq!(pending.lock().workers, 0);
    assert!(pending.lock().entries.is_empty());
    assert!(deliver(&engine, &pending, &evidence(&carrier)).await.is_err());
}
