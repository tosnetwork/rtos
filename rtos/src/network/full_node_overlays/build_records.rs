// SPDX-License-Identifier: GPL-3.0-only

//! Where the node build records meet the masterchain's public overlay.
//!
//! Every error here ends in a log line at most: a record is a display, so no
//! overlay is refused and no configuration update fails because of one.

use super::*;
use crate::{
    network::node_build_record::service::{NodeBuildRecords, NodeClock, RecordOverlay},
    shard_state::ShardStateStuff,
};

/// One created overlay of the masterchain.
struct PublicMasterchainOverlay {
    client: std::sync::Weak<OverlayClient>,
    certificates: Arc<ShardOverlayCertificates>,
}

impl RecordOverlay for PublicMasterchainOverlay {
    fn receives(&self) -> bool {
        self.client.upgrade().is_some_and(|client| client.is_active())
            && self.certificates.has_authority()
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
        let (records, pending) = NodeBuildRecords::new(network, Arc::new(NodeClock::default()));
        self.tasks.spawn_cancelable("node build records", records.clone().work(pending))?;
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
