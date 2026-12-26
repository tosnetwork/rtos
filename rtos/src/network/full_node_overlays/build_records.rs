// SPDX-License-Identifier: GPL-3.0-only

//! Where the node build records meet the masterchain's public overlay.
//!
//! Every error here ends in a log line at most: a record is a display, so no
//! overlay is refused and no configuration update fails because of one.

use super::*;
use crate::{
    network::node_build_record::{
        members::{LocalTransport, LocalValidator},
        sender::LocalBuild,
        service::{LocalNode, NodeBuildRecords, NodeClock, RecordOverlay},
        Id,
    },
    shard_state::ShardStateStuff,
};

/// What this node says about itself.
fn local_build() -> LocalBuild {
    LocalBuild::new(option_env!("BUILD_GIT_COMMIT"), rtos_block::SUPPORTED_VERSION)
}

/// One created overlay of the masterchain.
struct PublicMasterchainOverlay {
    network: std::sync::Weak<NodeNetwork>,
    client: std::sync::Weak<OverlayClient>,
    certificates: Arc<ShardOverlayCertificates>,
}

#[async_trait::async_trait]
impl RecordOverlay for PublicMasterchainOverlay {
    fn receives(&self) -> bool {
        self.client.upgrade().is_some_and(|client| client.is_active())
            && self.certificates.has_authority()
    }

    fn neighbours(&self) -> Option<u32> {
        self.client.upgrade().filter(|client| client.is_active())?.broadcast_neighbour_count().ok()
    }

    async fn send(&self, source: &Id, payload: &[u8]) -> Result<()> {
        let (Some(client), Some(network)) = (self.client.upgrade(), self.network.upgrade()) else {
            rtos_block::fail!("the masterchain overlay is gone");
        };
        let key = network.context().stack.adnl.key_by_id(&KeyId::from_data(*source))?;
        let data = TaggedByteSlice {
            object: payload,
            #[cfg(feature = "telemetry")]
            tag: crate::network::node_build_record::CONSTRUCTOR,
        };
        client.broadcast(&data, Some(&key), 0, AdnlSendMethod::Fast).await?;
        Ok(())
    }
}

/// The validator of this node, read from its custody and its transport keys.
struct LocalKeys {
    engine: std::sync::Weak<dyn EngineOperations>,
    network: std::sync::Weak<NodeNetwork>,
}

impl LocalNode for LocalKeys {
    fn validator(&self) -> Option<LocalValidator> {
        let (engine, network) = (self.engine.upgrade()?, self.network.upgrade()?);
        let custody = engine.pq_consensus_custody()?;
        let validator_id = custody.validator_id();
        let bindings = network.config_handler().consensus_transport_bindings().ok()?;
        let adnl = &network.context().stack.adnl;
        Some(LocalValidator {
            validator_id: *validator_id.as_array(),
            key_ids: custody.usable_key_ids(engine.pq_custody_now()),
            transports: bindings
                .iter()
                .filter(|binding| binding.validator_id == *validator_id)
                .map(|binding| LocalTransport {
                    adnl_id: *binding.adnl_key_id.data(),
                    registered: adnl.key_by_id(&binding.adnl_key_id).is_ok(),
                })
                .collect(),
        })
    }
}

impl FullNodeOverlaysRouter {
    /// The records of this node, made on first use because the network's zero
    /// state is not known before.
    pub(crate) fn node_build_records(&self) -> Result<Arc<NodeBuildRecords>> {
        let mut held = self.build_records.lock();
        if let Some(records) = held.as_ref() {
            return Ok(records.clone());
        }
        let network = *self.engine.zerostate_id()?.file_hash().as_array();
        let (records, pending) =
            NodeBuildRecords::new(network, local_build(), Arc::new(NodeClock::default()));
        self.tasks.spawn_cancelable("node build records", records.clone().work(pending))?;
        let node = LocalKeys {
            engine: Arc::downgrade(&self.engine),
            network: Arc::downgrade(&self.network),
        };
        self.tasks.spawn_cancelable("own node build records", records.clone().send(node))?;
        *held = Some(records.clone());
        Ok(records)
    }

    /// Read the records of a new masterchain overlay. Its other broadcasts, and
    /// all broadcasts of every other overlay, go the way they always went.
    pub(super) fn attach_build_records(&self, client: &FullNodeOverlayClient) {
        if !client.shard().is_masterchain() {
            return;
        }
        let attached = self.node_build_records().and_then(|records| {
            client.overlay_client().set_simple_broadcast_consumer(records.clone())?;
            records.set_overlay(Arc::new(PublicMasterchainOverlay {
                network: Arc::downgrade(&self.network),
                client: Arc::downgrade(client.overlay_client()),
                certificates: self.shard_certificates.clone(),
            }));
            Ok(())
        });
        if let Err(error) = attached {
            log::warn!("Node build records are not received: {error}");
        }
    }

    /// Take the seats of an applied masterchain state, the state whose
    /// configuration also gives the overlays their authorized keys.
    pub(super) fn update_build_record_seats(&self, state: &ShardStateStuff) {
        if !self.shard_authorization_enabled() {
            return;
        }
        let updated = self.node_build_records().and_then(|records| {
            let config = state.config_params()?;
            records.set_validator_sets(
                state.last_keyblock_id()?.seq_no(),
                &config.prev_validator_set()?,
                &config.validator_set()?,
                &config.next_validator_set()?,
            );
            Ok(())
        });
        if let Err(error) = updated {
            log::warn!("Node build records keep their former seats: {error}");
        }
    }
}
