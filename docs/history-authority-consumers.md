# History authority consumers: sync, archive, boot and recovery

The node accepts a block, proof or state as part of its history only through
one authority: the history authenticator rooted at the node's local pin. The
pin is the configured zerostate or an explicitly trusted key-block checkpoint.
The authenticator is `BootstrapAuthority` in `rtos/src/block_proof.rs`, and
`MasterchainProofVerifier` caches the authorities it has already derived. A
masterchain proof is authentic only when its signatures check against the
validator set of the governing key block. That key block must itself be
reached from the pin by authenticated key-block proofs. A shard block is
authentic only when an authenticated masterchain block names it, directly or
through its exact predecessor chain.

The rule this ledger enforces: no sync, archive, boot or recovery consumer
may take history from an unauthenticated peer or RPC reply, or from a cache
entry or database flag, without passing it through that authority.

- **Peer and RPC replies are inputs, never authority.** A reply is written to
  the database, or moves a cursor, only after its proof authenticates.
- **Database flags and caches are locators.** An applied, proof or state flag
  may skip repeated work. It may not move the applied cursor or make a block
  authoritative unless the stored proof re-authenticates, or the entry was
  derived from an authenticated identity.

`rtos/src/tests/test_history_authority_ledger.rs` scans the workspace. It
fails when a production function calls an authentication primitive (first
table), or reads a handle flag in the sync, archive, boot or recovery modules
(second table), and has no row here. It also fails when a row names a function
that no longer does either, or names an enforcing test that does not exist.

## Authentication entries

| Entry | Input | Authority | Enforcing test |
|---|---|---|---|
| `rtos/src/block_proof.rs::from_zerostate` | The configured zerostate | The pin itself: the state must hash to the pinned identity and carry a matching Param19 | `test_bootstrap_authority_starts_from_pinned_zerostate` |
| `rtos/src/block_proof.rs::from_zerostate_with_budget` | As `from_zerostate`, within a history budget | As `from_zerostate` | `test_bootstrap_authority_starts_from_pinned_zerostate` |
| `rtos/src/block_proof.rs::from_checkpoint` | A key-block proof for the configured checkpoint | The explicit checkpoint pin; the proof must be that key block with a matching Param19 | `test_cold_boot_checkpoint_checks_cached_contents_against_local_pin` |
| `rtos/src/block_proof.rs::authenticate_current_state` | A state claimed for the authority's current block | The pinned zerostate, or the authenticated key block's state update | `test_warm_recovery_authenticates_history_before_saving_cursor` |
| `rtos/src/block_proof.rs::authenticate_block` | A full masterchain proof | Signatures against the current authority | `archive_authority_batches_authenticate_and_rollback` |
| `rtos/src/block_proof.rs::advance_key_block` | A key-block proof | Signatures against the current authority, then the key-block checkpoint rules | `test_bootstrap_authority_authenticates_successive_key_blocks` |
| `rtos/src/block_proof.rs::advance_key_block_with_budget` | As `advance_key_block`, within a history budget | As `advance_key_block` | `test_bootstrap_authority_authenticates_successive_key_blocks` |
| `rtos/src/block_proof.rs::verify_with_budget` | Any masterchain proof the node is asked to trust | The governing authority for the proof's `prev_key_block_seqno`, derived from the pin; a cache hit reuses only the authority, never a verdict | `test_live_proof_history_cache_never_caches_incoming_certificates` |
| `rtos/src/block_proof.rs::governing_authority_with_applied` | Key-block identities from the last applied state's history index; the same state then names the newest key block below the target, which refuses a superseded governing epoch | Each key block is authenticated forwards from the pin; the index only locates proofs and can only narrow acceptance | `test_pq_proof_refuses_later_governing_epoch_even_with_same_keys`, `superseded_committee_cannot_certify_beyond_a_known_rotation` |
| `rtos/src/block_proof.rs::governing_repair_closure` | Proofs captured for a bounded repair | Re-authenticated forwards from the pin, without caches | `mc_live_repair_rejects_unknown_unapplied_and_wrong_domain_without_network` |
| `rtos/src/block_proof.rs::check_proof` | A block proof | Masterchain: `MasterchainProofVerifier`. Shard: a structural proof-link check only, so the caller must bind the shard block to an authenticated masterchain block | `test_live_proof_history_cache_never_caches_incoming_certificates` |
| `rtos/src/block_proof.rs::check_applied_masterchain` | A masterchain identity whose handle is flagged applied | Zerostate pin, explicit checkpoint, or `check_proof` of the stored proof: the flag alone never authenticates | `test_live_proof_history_cache_never_caches_incoming_certificates` |
| `rtos/src/block_proof.rs::check_block_proof_pair` | A block body and proof from a peer, an archive or the database | The body must hash to the requested identity, and the proof must be for it and pass `check_proof` | `archive_drain_bad_proof_and_wrong_pin_do_not_write_first_block` |
| `rtos/src/sync.rs::save_block_owned` | Archive package entries downloaded from peers | `check_block_proof_pair` before any write | `archive_drain_bad_proof_and_wrong_pin_do_not_write_first_block` |
| `rtos/src/sync.rs::import_mc_blocks` | An archive block whose handle is flagged applied | `check_applied_masterchain` before the applied cursor moves | `archive_applied_flag_cannot_move_the_cursor_without_history_authority` |
| `rtos/src/sync.rs::import_startup_shard_zerostate` | A shard zerostate downloaded at startup | Root and file hash of the identity named by the authenticated masterchain block | `t0_zerostate_uses_direct_quic_and_binds_the_full_id` |
| `rtos/src/archive_import/validator.rs::new` | The local zerostate for offline import | `from_zerostate` at the configured pin | `archive_authority_native_import_and_resume` |
| `rtos/src/archive_import/validator.rs::authenticate_mc_proof` | An ordinary masterchain proof from a local package | Signatures against the current import authority | `archive_authority_batches_authenticate_and_rollback` |
| `rtos/src/archive_import/validator.rs::validate_mc_proof` | A masterchain proof from a local package | Key blocks advance the authority; other blocks authenticate against it | `archive_authority_rejects_skip_gaps_and_multiple_keys` |
| `rtos/src/archive_import/validator.rs::restore_to` | Proofs re-read from the importer's own store at resume | Re-authenticated forwards from the pin; the store's index only locates them | `archive_authority_resume_authenticates_boundary_history` |
| `rtos/src/archive_import/ingester.rs::parse_mc_entries` | A package group's masterchain entries | The group's key block advances a staged authority, which is committed only after every entry authenticates | `archive_authority_batches_authenticate_and_rollback` |
| `rtos/src/archive_import/ingester.rs::validate_mc_range` | The group's ordinary masterchain entries | Signatures against the staged authority | `archive_authority_batches_authenticate_and_rollback` |
| `rtos/src/archive_import/ingester.rs::deserialize_shard_entry` | A shard proof link from a local package | Structural check only; binding to authenticated masterchain shard tops is done by `validate_shard_and_assign_mc_refs` before any write | `archive_shard_blocks_bind_to_authenticated_masterchain_tops` |
| `rtos/src/boot.rs::run_cold` | The checkpoint proof, from the database or a peer | `check_trusted_checkpoint` against the configured pin | `test_cold_boot_checkpoint_checks_cached_contents_against_local_pin` |
| `rtos/src/boot.rs::get_key_blocks` | Key-block identities offered by peers | An authority started at the pin, advanced by each downloaded key proof | `test_bootstrap_authority_authenticates_successive_key_blocks` |
| `rtos/src/boot.rs::download_and_check_key_block_proof` | A key-block proof from the database or a peer | `advance_key_block` from the caller's authority, before it is stored | `test_bootstrap_authority_authenticates_successive_key_blocks` |
| `rtos/src/boot.rs::download_start_blocks_and_states` | Shard top blocks and proof links from peers at cold boot | Identities from the authenticated masterchain block's shard tops; `check_block_proof_pair` before each pair is stored | `test_snapshot_boot_rejects_unchecked_block_file_and_header` |
| `rtos/src/boot.rs::download_zerostate` | A zerostate from the database or a peer | Root and file hash of the pinned identity | `test_network_zerostate_requires_complete_masterchain_anchor` |
| `rtos/src/boot.rs::authenticate_recovered_state_inner` | A recovered masterchain state and its history proofs | Authority from the pin, advanced through every key block, then the state root against the authenticated block | `test_warm_recovery_authenticates_history_before_saving_cursor` |
| `rtos/src/boot.rs::store_recovery_download` | A block body and proof re-downloaded during warm boot | `check_block_proof_pair` before either is stored | `warm_recovery_download_is_stored_only_after_history_authentication` |
| `rtos/src/engine.rs::download_and_apply_block_worker` | A block flagged applied, or a downloaded or stored pair | `check_applied_masterchain` for a flagged masterchain block; `check_block_proof_pair` for every pair before apply | `test_live_proof_history_cache_never_caches_incoming_certificates` |
| `rtos/src/engine.rs::apply_block_worker` | A masterchain handle about to be applied or skipped | `check_applied_masterchain` | `test_live_proof_history_cache_never_caches_incoming_certificates` |
| `rtos/src/engine.rs::native_key_peek_setup` | The node's own known-key frontier and its stored proof | Local trust: the frontier is written only by `publish_key_peek` after each key proof authenticated, as the reference node trusts its own key-block database | `key_peek_keeps_the_verified_prefix` |
| `rtos/src/engine.rs::verify` | A key proof from the peer that offered its identity | `advance_key_block` from the previous key, before it is stored | `key_peek_keeps_the_verified_prefix` |
| `rtos/src/engine.rs::load_boot_zerostate` | A zerostate file named in the configuration | Root and file hash of the pinned identity | `test_zerostate_cache_is_bound_to_pinned_identity` |
| `rtos/src/engine_operations.rs::load_mc_zero_state` | The stored masterchain zerostate | Root hash of the pinned identity | `test_zerostate_cache_is_bound_to_pinned_identity` |
| `rtos/src/engine_operations.rs::ensure_publication_acceptance_durable` | The proof the node persisted for a block it accepted | `check_proof` of the persisted bytes before the state is published | `publication_reopen_repairs_lost_artifacts_for_completed_and_expired_ready` |
| `rtos/src/engine_traits.rs::load_mc_zero_state_bounded` | The stored masterchain zerostate, within a history budget | Root hash of the pinned identity | `bounded_state_actual_engine_cold_warm_and_budget_rejection` |
| `rtos/src/internal_db/mod.rs::ensure_publication_artifacts_observed` | A proof already on disk for a block being published | Structural check only, to decide whether the stored copy may be kept; the caller authenticates the result with `check_proof` | `publication_reopen_repairs_lost_artifacts_for_completed_and_expired_ready` |
| `rtos/src/internal_db/restore.rs::check_genesis_states` | Stored zerostates at a genesis recovery cursor | Root hash of the pinned and configured zerostate identities | `actual_node_restarts_with_legacy_zero_state_files` |
| `rtos/src/shard_states_keeper/zerostate.rs::read_input` | A persistent zerostate file | File hash of the pinned identity, checked before use | `test_zero_file_reader_rejects_identity_and_budget_mismatches` |
| `rtos/src/full_node/shard_client.rs::apply_next_master_block` | The next masterchain block from a peer | `check_block_proof_pair`, and the block must extend the requested predecessor | `native_next_masterchain_batch_keeps_the_applied_prefix_of_a_bad_suffix` |
| `rtos/src/full_node/shard_client.rs::process_block_broadcast_v2_inner` | A recovered V2 block (finality recovery) | Masterchain: `check_proof`. Shard: signatures against the last applied masterchain state, plus the proof-link check | `broadcast_proof_is_decoded_under_an_explicit_bounded_reader` |
| `rtos/src/network/full_node_overlays.rs::advance_monitor_history` | Key-block identities and proofs from peers | Authority started at the pin and advanced by each proof before it is stored | `test_monitor_history_rejects_untrusted_successors_before_storage` |
| `rtos/src/network/full_node_overlay_client.rs::verify_startup_successor` | A peer's full block for the next masterchain block at startup | Signatures against the node's applied masterchain state, which its startup path authenticated. The result only reports that a successor exists; the import authenticates again | `startup_successor_authenticates_native_full_proof_against_genesis` |
| `rtos/src/validator/accept_block.rs::accept_authenticated_mc_repair` | A repair pair for an already applied masterchain block | `check_masterchain_proof_bounded` and the PQ final certificate of the governing context | `mc_live_repair_rejects_unknown_unapplied_and_wrong_domain_without_network` |

## Cache and flag reads in sync, archive, boot and recovery

| Entry | Flag | Why it cannot bypass the authority | Enforcing test |
|---|---|---|---|
| `rtos/src/sync.rs::import_mc_blocks` | Applied | The skipped block's stored proof re-authenticates with `check_applied_masterchain` before the applied cursor moves | `archive_applied_flag_cannot_move_the_cursor_without_history_authority` |
| `rtos/src/sync.rs::import_shard_blocks` | Applied | The shard identity comes from an authenticated masterchain block's shard tops; the flag only skips applying it again | `archive_drain_shard_cancel_drains_apply_and_recovers_cursor` |
| `rtos/src/boot.rs::run_cold` | Proof, proof link | Locates a stored checkpoint proof, which is then checked against the configured pin | `test_cold_boot_checkpoint_checks_cached_contents_against_local_pin` |
| `rtos/src/boot.rs::retained_state` | State, persistent state | Skips a download whose file an earlier cold boot authenticated against its block's state update. The masterchain state is authenticated again before the cursor is saved | `test_cold_restart_keeps_the_authenticated_persistent_state_file` |
| `rtos/src/boot.rs::download_zerostate` | State, applied | The stored zerostate is verified against the pin before the applied flag is set | `test_network_zerostate_requires_complete_masterchain_anchor` |
| `rtos/src/boot.rs::find_warm_boot_replay_base` | Applied, state | Locates the replay base only; `advance_warm_boot_position` authenticates the final position before saving the cursor | `test_warm_recovery_authenticates_history_before_saving_cursor` |
| `rtos/src/boot.rs::advance_warm_boot_position` | Applied | As above: `authenticate_recovered_state` runs before `save_last_applied_mc_block_id` | `test_warm_recovery_authenticates_history_before_saving_cursor` |
| `rtos/src/boot.rs::ensure_block_chain_for_state` | Saved state, data | Locates missing bodies; a re-downloaded pair is stored only through `store_recovery_download` | `warm_recovery_download_is_stored_only_after_history_authentication` |
| `rtos/src/boot.rs::check_hardfork` | Applied | Applies an operator-configured hardfork block; the configured hardfork list is the authority, as in the reference node | `auth_admission_hardfork` |
| `rtos/src/historical_recovery.rs::pair` | Data, proof | Locates a local pair for bounded replay; the replayed target is authenticated from the pin before use | `historical_recovery_missing_intermediate_successor_refuses_replay` |

## Raw-anchor checks

`BlockProofStuff::check_with_master_state`, `check_with_master_state_bounded`
and `check_with_prev_key_block_proof` verify signatures against a state or key
proof that the caller supplies. They do not authenticate that anchor
themselves. The only production caller is `verify_startup_successor`, which
passes the node's applied masterchain state (row above). Any new caller
appears in the scan and needs a row that names its anchor's authority.
