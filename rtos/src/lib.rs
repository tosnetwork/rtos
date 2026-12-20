/*
 * Copyright (C) 2019-2024 EverX. All Rights Reserved.
 * Modifications Copyright (C) 2025-2026 RSquad Blockchain Lab.
 *
 * Licensed under the GNU General Public License v3.0.
 * See the LICENSE file in the root of this repository.
 *
 * This file has been modified from its original version.
 * This software is provided "AS IS", WITHOUT WARRANTY OF ANY KIND.
 */
pub mod archive_import;
mod archive_workspace;
pub(crate) mod auth_admission;
pub mod block;
pub mod block_proof;
pub mod boot;
pub mod collator_test_bundle;
pub mod config;
pub mod confirmed_blocks;
pub mod engine;
pub mod engine_operations;
pub mod engine_traits;
pub mod error;
pub mod ext_messages;
pub mod full_node;
pub(crate) mod historical_recovery;
pub mod internal_db;
pub mod macros;
pub mod network;
mod network_db;
pub(crate) mod retired_history;
pub mod served_masterchain;
#[cfg(feature = "isolated-consensus-signing")]
pub use network_db::DbNetworkBinding;
pub mod pq_consensus_config;
pub mod propagation_outbox;
pub(crate) mod propagation_outbox_auth;
pub(crate) mod publication_repair;
pub(crate) mod publication_worker;
pub mod rng;
pub mod rpc_server;
pub mod shard_state;
pub mod shard_states_keeper;
mod startup_sync;
pub mod sync;
pub mod types;
pub mod validating_utils;
pub mod validator;

#[cfg(not(feature = "xp25"))]
mod shard_blocks;
#[cfg(feature = "xp25")]
mod shard_blocks_intershard;
#[cfg(feature = "xp25")]
mod shard_blocks {
    pub use crate::shard_blocks_intershard::*;
}

include!("../../common/src/info.rs");

#[cfg(test)]
#[path = "tests/test_helper.rs"]
pub mod test_helper;

#[cfg(test)]
#[path = "tests/test_disk_full_validator_state.rs"]
mod disk_full_validator_state_tests;

#[cfg(test)]
#[path = "tests/test_sst_validator_lease.rs"]
mod sst_validator_lease_tests;

#[cfg(test)]
#[path = "tests/test_disk_full_persistent_files.rs"]
mod disk_full_persistent_files_tests;

#[cfg(test)]
#[path = "tests/test_merkle_consumer_ledger.rs"]
mod merkle_consumer_ledger_tests;

#[cfg(test)]
#[path = "tests/test_history_authority_ledger.rs"]
mod history_authority_ledger_tests;

#[cfg(test)]
#[path = "tests/test_history_no_signing_authority.rs"]
mod history_no_signing_authority_tests;

#[cfg(test)]
#[path = "tests/test_capability_source_ledger.rs"]
mod capability_source_ledger_tests;

#[cfg(test)]
#[path = "tests/test_authentication_level_ledger.rs"]
mod authentication_level_ledger_tests;

#[cfg(test)]
#[path = "tests/test_secret_io_guard.rs"]
mod secret_io_guard_tests;

#[cfg(test)]
#[path = "tests/test_panic_free_defaults.rs"]
mod panic_free_defaults_tests;

#[cfg(test)]
#[path = "tests/test_behavior_modifier_guard.rs"]
mod behavior_modifier_guard_tests;

#[cfg(test)]
#[path = "tests/test_control_interface_matrix.rs"]
mod control_interface_matrix_tests;

#[cfg(test)]
#[path = "tests/test_proof_consumer_no_downgrade.rs"]
mod proof_consumer_no_downgrade_tests;

#[cfg(test)]
#[path = "tests/test_boc_budget_ledger.rs"]
mod boc_budget_ledger_tests;

#[cfg(test)]
#[path = "tests/test_ext_msg_limits.rs"]
pub(crate) mod ext_msg_limits_tests;

pub(crate) mod history_read_budget;

mod repair_lease_binding;

mod repair_provenance;

mod publication_dependency_leases;

pub(crate) mod bounded_session_derivation;

#[cfg(all(target_os = "linux", feature = "isolated-consensus-signing"))]
pub(crate) mod publication_io_test_control;
