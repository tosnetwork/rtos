# Capability sources of apply, sign and query entries

Every entry that changes the node's history (apply), produces a signature
(sign) or answers a client from chain state (query) acts only on a
capability. A capability is a value that only an authority function can
create, after it has checked its inputs. This ledger records two things:

- which capability each entry requires;
- where that capability comes from, so that a forged object, a cache entry
  or a raw RPC reply cannot stand in for it.

History authentication itself (proofs, zerostates, key-block chains) is
recorded in `docs/history-authority-consumers.md`. This ledger covers the
receipts that authentication and custody produce, and the entries that
consume them. The signing state machine itself belongs to the session code;
here only the source of the right to sign is recorded.

`rtos/src/tests/test_capability_source_ledger.rs` checks this ledger
against the workspace sources:

- **Capability types.** Every production struct literal of a capability type
  must be inside one of its listed mint functions. The fields must be private
  unless the row says otherwise. Code elsewhere therefore cannot assemble a
  capability from parsed peer data, a database record or a cache entry.
- **Typed entries.** The function's signature must name the capability type
  it requires.
- **Apply and sign entries.** Every production function that marks a block
  applied, or that calls a signing primitive, must have a row.
- **Tests.** Every named test must exist.

## Capability types

| Type | Minted only by | Proves | Fields | Forged-object test |
|---|---|---|---|---|
| `BootstrapAuthority` | `rtos/src/block_proof.rs::from_zerostate_with_budget`, `rtos/src/block_proof.rs::from_checkpoint_with_budget`, `rtos/src/block_proof.rs::advance_key_block_with_budget` | A governing key block reached from the local pin by authenticated proofs | Private | `test_monitor_history_rejects_foreign_cached_authority` |
| `VerifiedMasterchainProof` | `rtos/src/block_proof.rs::authenticate_block_with_budget` | A masterchain proof signed by the governing validator set of a `BootstrapAuthority` | Private | `real_target_chain_single_point_tamper_matrix_is_refused` |
| `VerifiedMasterchainState` | `rtos/src/block_proof.rs::authenticate_committed_state`, `rtos/src/block_proof.rs::authenticate_current_state` | A state whose root an authenticated masterchain block or the pin commits to | Private | `test_warm_recovery_accepts_pinned_states_only_with_matching_roots` |
| `PqPublicationContext` | `rtos/src/block_proof.rs::pq_publication_context_with_budget` | The PQ verifier, committee and dissemination policy of a block, derived from its governing authority and not from a stored record | Private | `governing_config_rotation_and_global_id_cannot_be_substituted` |
| `VerifiedPqApproval` | `tl/rtos_api/src/pq_finality.rs::verify_approval`, `tl/rtos_api/src/pq_finality/network.rs::verify_network_bounded` | A PQ approval quorum checked against a verification context | Private | `real_target_chain_single_point_tamper_matrix_is_refused` |
| `VerifiedPqSignatures` | `tl/rtos_api/src/pq_finality.rs::verify_final`, `tl/rtos_api/src/pq_finality.rs::verify_final_bounded` | A PQ final certificate checked against a verification context | Private | `real_target_chain_single_point_tamper_matrix_is_refused` |
| `VerifiedPqNetworkSignatures` | `tl/rtos_api/src/pq_finality/network.rs::verify_network`, `tl/rtos_api/src/pq_finality/network.rs::verify_network_bounded` | A network finality carrier checked against a verification context | Private | `outbox_auth_rejects_tampered_domains_body_carrier_and_pending` |
| `AuthenticatedPublication` | `rtos/src/propagation_outbox_auth.rs::authenticate_publication` | An outbox entry whose body, carrier and policy match the authenticated history | Private | `outbox_auth_ready_and_cached_metadata_cannot_replace_history` |
| `AcceptedSessionBlock` | `rtos/src/validator/accept_block.rs::persist_authenticated_pq_block`, `rtos/src/validator/accept_block.rs::accept_authenticated_mc_repair` | A block whose finality was verified under its governing context and whose artifacts were persisted | Private | `mc_live_repair_rejects_unknown_unapplied_and_wrong_domain_without_network` |
| `AuthenticatedRetiredSession` | `rtos/src/validator/retired_session_auth.rs::authenticate_retired_session_in_request` | A retired session runtime rebuilt from authenticated history, not from its stored record alone | Private | `historical_recovery_foreign_domain_response_cannot_replace_exact_target` |
| `CapsuleDurabilityReceipt` | `rtos/src/retired_history.rs::authenticate_capsule_for_request` | A retired-history capsule authenticated and made durable | Private | `historical_recovery_protected_capsule_cold_corruption_preserves_exact_custody` |
| `VerifiedPssSpool` | `rtos/src/shard_states_keeper/pss_spool.rs::read` | A persistent-state spool whose digest and records were read back and checked | Private | `test_zero_file_reader_rejects_identity_and_budget_mismatches` |
| `SessionSigner` | `rtos/simplex/src/signing_coordinator.rs::from_custody_match` | A consensus key store whose custodied key matches the exact validator descriptor of the session | Private | `production_signer_comes_only_from_the_exact_custody_match` |
| `AuthenticatedSessionRuntime` | `rtos/consensus-common/src/session_runtime.rs::from_authenticated_config`, `rtos/consensus-common/src/session_runtime_bounded.rs::from_decoded_config_bounded` | The committee, protocol and network pin of one session. The constructor is public and takes the governing configuration, so its callers are the authority: validator admission, candidate authentication and retired-session authentication pass configuration read from authenticated history | Private | `unauthenticated_v2_and_unknown_versions_never_select_a_runtime_directory` |
| `SigningBinding` | `rtos/simplex/src/signing_coordinator.rs::for_runtime` | The signing journal schema bound to one authenticated session runtime | Crate-visible record fields; only `for_runtime` builds one | `custody_binding_rejects_wrong_backend_before_journal_creation` |

## Typed entries

| Entry | Kind | Requires | Capability source |
|---|---|---|---|
| `rtos/src/validator/accept_block.rs::accept_authenticated_publication` | Apply | `AuthenticatedPublication` | Outbox authentication against the history authority |
| `rtos/src/validator/accept_block.rs::accept_authenticated_mc_repair` | Apply | `PqPublicationContext` | `MasterchainProofVerifier::pq_publication_context` |
| `rtos/src/engine_operations.rs::ensure_publication_acceptance_durable` | Apply | `AcceptedSessionBlock` | Accept-block verification and persistence |
| `rtos/src/engine_operations.rs::propagate_accepted_session_block` | Apply | `AcceptedSessionBlock` | As above |
| `rtos/src/publication_worker.rs::persist_accepted_publication` | Apply | `AuthenticatedPublication` | Outbox authentication |
| `rtos/src/publication_worker.rs::historical_sink` | Apply | `AuthenticatedRetiredSession` | Retired-session authentication |
| `rtos/src/historical_recovery.rs::from_source` | Apply | `AuthenticatedRetiredSession` | Retired-session authentication |
| `rtos/src/retired_history.rs::sync_authenticated_capsule` | Apply | `CapsuleDurabilityReceipt` | Capsule authentication |
| `rtos/src/validator/validator_manager.rs::admit_session_group` | Sign | `SessionSigner` | Custody match against the session's validator descriptor |
| `rtos/src/validator/consensus.rs::create_simplex_authenticated_session` | Sign | `SessionSigner` | As above |
| `rtos/simplex/src/lib.rs::create_authenticated_validator_session_checked` | Sign | `SessionSigner` | As above |
| `rtos/simplex/src/signing_coordinator.rs::open` | Sign | `AuthenticatedSessionRuntime` | Session admission; the coordinator binds its journal with `SigningBinding::for_runtime` |

## Apply entries

Every production function that marks a block applied.

| Entry | Capability source | Enforcing test |
|---|---|---|
| `rtos/src/engine.rs::apply_block_worker` | A masterchain block passes `check_applied_masterchain`; every block arrives through `check_block_proof_pair` or as an `AcceptedSessionBlock` (history ledger) | `archive_drain_bad_proof_and_wrong_pin_do_not_write_first_block` |
| `rtos/src/engine.rs::apply_hardfork_block` | The operator-configured hardfork list, admitted by the AUTH policy, as in the reference node | `auth_admission_hardfork` |
| `rtos/src/engine.rs::load_zero_state` | Zerostate verified against the pin | `test_zerostate_cache_is_bound_to_pinned_identity` |
| `rtos/src/engine_operations.rs::set_applied` | The engine's own apply path; it is the primitive the other rows call | `archive_applied_flag_cannot_move_the_cursor_without_history_authority` |
| `rtos/src/internal_db/mod.rs::store_block_applied` | Storage primitive behind `set_applied` | `archive_applied_flag_cannot_move_the_cursor_without_history_authority` |
| `rtos/src/internal_db/mod.rs::store_block_applied_durable` | Storage primitive for durable publication | `publication_reopen_repairs_lost_artifacts_for_completed_and_expired_ready` |
| `rtos/src/boot.rs::download_start_blocks_and_states` | Shard tops of the authenticated masterchain block; states checked against their blocks' state updates | `test_cold_restart_keeps_the_authenticated_persistent_state_file` |
| `rtos/src/boot.rs::download_zerostate` | Zerostate verified against the pin | `test_network_zerostate_requires_complete_masterchain_anchor` |
| `rtos/src/sync.rs::import_startup_shard_zerostate` | Zerostate identity from the authenticated masterchain block | `t0_zerostate_uses_direct_quic_and_binds_the_full_id` |
| `rtos/src/archive_import/mod.rs::process_zerostates` | Local zerostates verified against the pin and the configured workchains | `archive_authority_native_import_and_resume` |
| `rtos/src/archive_import/ingester.rs::update_block_handles` | Entries that passed the import authority and shard-top binding | `archive_shard_blocks_bind_to_authenticated_masterchain_tops` |
| `rtos/src/collator_test_bundle.rs::load_block_handle` | Offline collator test bundles only; never part of a node's database | `ledger_scan_skips_test_items_and_definitions` |
| `rtos/src/full_node/finality/native_gc_fixture.rs::pair_in` | Test fixture module, compiled only under the inclusion tests | `ledger_scan_skips_test_items_and_definitions` |

## Sign entries

Every production function that calls a signing primitive.

| Entry | Capability source | Enforcing test |
|---|---|---|
| `pq-consensus/src/store.rs::sign_consensus` | A `ConsensusKeyStore` opened from custody; refuses after the key's expiry | `deadline_crossed_inside_real_signing_discards_signature_and_retires_reload` |
| `pq-consensus/src/store.rs::sign_consensus_with` | As above | `deadline_crossed_inside_real_signing_discards_signature_and_retires_reload` |
| `pq-consensus/src/store.rs::sign_config_vote` | As above, under the configuration-vote domain | `governance_votes_bind_the_original_cp34_and_current_key` |
| `pq-consensus/src/store.rs::sign_election` | As above, under the election domain | `pq_stake_authorization_binds_the_applied_state_and_custody_schedule` |
| `rtos/simplex/src/signing_coordinator.rs::sign` | `SessionSigner` and the journal bound by `SigningBinding`; a decision is journaled before it is signed | `custody_randomized_signatures_require_exact_journal_replay` |
| `rtos/simplex/src/adversary_test_control.rs::sign_with` | Public deterministic test seeds named by an adversary test command; compiled only under `cfg(test)` or the `isolated-consensus-signing` test feature | `control_verifies_and_every_forgery_is_refused_by_the_session_check` |
| `rtos/simplex/src/adversary_test_control.rs::invalid_candidate` | The adversary test node's own public test seed, as above | `invalid_candidate_keeps_a_consistent_identity_and_leader_signature` |
| `rtos/simplex/src/adversary_test_control.rs::resign_own_vote` | The adversary test node's own public test seed, as above, re-signing a vote it already cast and verified, only after its key is checked against the session key at its own index | `a_resigned_own_vote_differs_only_in_its_valid_signature` |
| `rtos/simplex/src/adversary_test_control.rs::wire_fault` | The adversary test node's own signing store, as above, signing a defective candidate broadcast over a hash that names no real block; compiled only under `cfg(test)` or the `isolated-consensus-signing` test feature | `wire_faults_replace_own_slots_and_withhold_the_rest_of_the_window` |
| `rtos/src/network/control/governance.rs::authorize_governance_vote` | Control permission, then the custodied key's membership in the validator set of the last applied masterchain state | `governance_votes_bind_the_original_cp34_and_current_key` |
| `rtos/src/network/control.rs::authorize_pq_stake` | Control permission, the last applied masterchain state and the local custody schedule | `pq_stake_authorization_requires_an_applied_state_and_local_custody` |
| `rtos/src/network/control.rs::process_sign_data` | Control permission and a key held in the node's own key ring | `clients_without_permissions_are_forbidden` |
| `rtos/src/network/control.rs::dispatch` | Control permission checked before the query is decoded | `clients_without_permissions_are_forbidden` |
| `rtos/src/network/control.rs::sign_shard_overlay_certificate` | Control permission, then a monitored shard and the node's signing authority for it | `console_signing_needs_the_shard_then_signing_authority` |
| `rtos/src/network/full_node_overlays.rs::sign_shard_overlay_certificate_wire` | As above | `console_signing_needs_the_shard_then_signing_authority` |

## Query entries

Query entries read the node's own applied state and never act on a client's
or peer's object. Their trust sources are recorded in
`docs/rpc-consumer-trust.md` (answers and their consumers) and
`docs/merkle-proof-consumers.md` (the proofs the LiteServer builds). The
masterchain head they answer from is the applied head, which moves only
through the apply entries above.

| Entry | Capability source | Enforcing test |
|---|---|---|
| `rtos/src/network/liteserver.rs::process` | The last applied masterchain state and the node's own database; proofs are built, not relayed | `target_liteserver_consumer_ready_pending_and_wrong_domain` |
| `rtos/src/full_node/shard_client.rs::resolve_pq_broadcast_context` | `MasterchainProofVerifier::pq_broadcast_context` for the broadcast's governing epoch | `historical_broadcast_context_authenticates_old_epoch_after_rotation` |

## Negative tests by substitute

Each row names tests that offer a substitute in place of a capability and
check that it is refused.

| Substitute | What is offered instead of the capability | Enforcing test |
|---|---|---|
| `forged object` | A capability assembled outside its mint function, or a tampered signature, carrier or domain | `capability_scan_finds_forged_literals`, `real_target_chain_single_point_tamper_matrix_is_refused`, `outbox_auth_rejects_tampered_domains_body_carrier_and_pending`, `production_signer_comes_only_from_the_exact_custody_match` |
| `cache substitute` | A database flag, cached authority or stored metadata | `archive_applied_flag_cannot_move_the_cursor_without_history_authority`, `outbox_auth_ready_and_cached_metadata_cannot_replace_history`, `test_monitor_history_rejects_foreign_cached_authority`, `test_live_proof_history_cache_never_caches_incoming_certificates` |
| `raw RPC data` | An answer's own bytes without a proof bound to the requested block, or a peer reply before authentication | `account_bytes_other_than_the_proven_account_are_refused`, `only_a_proven_configuration_shows_a_parameter_absent`, `next_validator_set_is_read_only_from_a_proven_configuration`, `warm_recovery_download_is_stored_only_after_history_authentication` |
