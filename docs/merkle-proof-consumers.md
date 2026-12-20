# Merkle proof consumers: root source, pruning, bounds and use

This ledger lists every production function that opens a Merkle proof, that
is, every function that turns a pruned proof cell into readable data
(`MerkleProof::construct_from*`, `BlockProofStuff::virtualize_block`,
`BlockProofEnvelope::virtual_root`, `MerkleProof::virtualize` and the
`check_*_proof` library checks). For each one it records:

- **Root source**: where the hash that the proof must reproduce comes from,
  and what authenticates it.
- **Pruning**: which parts of the tree may be pruned.
- **Bound**: the transport that carries the bytes and the resource budget
  applied before and while the proof is decoded.
- **Use**: what the opened data decides downstream.

`rtos/src/tests/test_merkle_consumer_ledger.rs` scans the workspace sources
and fails when a production function opens a proof without a row here, or
when a row names a function that no longer opens one. Adding a proof consumer
therefore means adding its row.

A pruned branch reads as an error: a virtualized pruned cell cannot be
loaded, so a consumer that needs a pruned field fails and never sees a
default value. "Header only" means that the block info, the state update and
the fields the consumer reads must be present; everything else may be pruned.

## Ledger

| Entry | Root source | Pruning | Bound | Use |
|---|---|---|---|---|
| `rtos/src/block_proof.rs::virtualize_block` | The proof's own `proof_for` id, which must equal the id the caller requested: the virtual root hash must match both | Header only | Inherited from the caller that decoded the proof bytes (see the transport table) | Common opener of every `BlockProofStuff` |
| `rtos/src/block_proof.rs::get_config_params` | `virtualize_block`, so the requested key block id | Header plus the masterchain extra with the configuration | As `virtualize_block` | Validator sets and configuration of a key block |
| `rtos/src/block_proof.rs::transition_record` | A key-block proof the caller has already authenticated against the governing authority | Header, certificate and the key block's configuration (validator sets) | As `virtualize_block`; read only after authentication | Audit log line of each validator-set transition during a cold key-block walk |
| `rtos/src/block_proof.rs::pre_check_block_proof_with_budget` | The requested block id; signatures are then checked against the validator set of the previous authenticated key block or state | Header, `prev_key_block_seqno`, and the configuration for key blocks | `HistoryReadBudget` through `ProofBudget`: proof bytes, BOC cells, graph work and steps | History authentication: sync, boot and restart |
| `rtos/src/block_proof.rs::authenticate_committed_state` | An authenticated masterchain proof; the recovered state's root must equal its `state_update.new_hash` | Header and state update | Local recovered state; the proof was authenticated within budget | Binds a recovered masterchain state to its block at restart |
| `rtos/src/block_proof.rs::from_checkpoint_with_budget` | An explicit network pin, checked by `check_trusted_checkpoint_with_budget` | Header | `ProofBudget` | Starts the history authenticator at a trusted key block |
| `rtos/src/block_proof.rs::authenticate_block_with_budget` | The authenticator's anchor (zerostate or trusted key block); the successor must be a full masterchain proof of the same `global_id` | Header and configuration | `ProofBudget` | Advances authenticated history at boot |
| `rtos/src/block.rs::get_shard_block_proof` | Proofs from the node's own database, chained from a masterchain block it applied | Header | Local database | LiteServer `getShardBlockProof` answer |
| `rtos/src/block.rs::build_back_link` | Own database proof of an applied block | Header (a usage tree keeps only what was read) | Local database | LiteServer block-link answer |
| `rtos/src/block.rs::build_forward_proof` | Own database proofs of applied key blocks | Header | Local database | LiteServer forward block-link answer |
| `rtos/src/network/liteserver.rs::state_header_proof` | Own database proof or block of the requested id; the block is checked against that id | Header | Local database | Builds the state proof the LiteServer returns |
| `rtos/src/internal_db/mod.rs::store_block_proof` | The proof must be for the id being stored; the caller authenticated it | Header | Bytes already decoded by the caller | Creates the block handle from the proof's header |
| `rtos/src/full_node/shard_client.rs::process_block_broadcast_v2_inner` | The recovered block's id; signatures are checked against the last applied masterchain state before the block is accepted | Header | Finality recovery | Decides whether to accept a recovered block |
| `rtos/src/full_node/finality.rs::prepare_authenticated` | The requested block id, then the network signature set against the last applied masterchain state | Header | Proof download | Finality recovery of a block whose broadcast was missed |
| `rtos/src/network/full_node_overlay_client.rs::v2_predecessors_from_root` | The response's block id, which must equal the requested successor | Header and previous-block references | Bounded download | Checks that a compressed V2 successor links to the expected predecessor |
| `rtos/src/archive_import/ingester.rs::deserialize_mc_entry` | The archive entry's block id; the import validator authenticates it against the authority chain | Header | Local archive package | Reads whether an imported block is a key block |
| `rtos/src/archive_import/validator.rs::validate_mc_proof` | The authority chain from a trusted anchor (`advance_key_block`) | Header and configuration | Local archive package | Advances the archive import authority |
| `rtos/src/archive_import/validator.rs::restore_to` | Proofs of the requested sequence numbers read back from the importer's own store | Header | Local database | Resumes an interrupted import at a key-block epoch |
| `rtos/src/validator/accept_block.rs::validate_proof_link` | A proof link the node built itself for the block it accepts | Header and value flow | Built in process | Checks the masterchain reference of an accepted shard block |
| `rtos/src/types/top_block_descr.rs::read_one_proof` | Each link must prove the block named by the next one, and the head must be signed by the shard's validator set read from the masterchain state | Header | Shard block descriptor | Validates a new shard top block before it is registered |
| `rtos/src/types/top_block_descr.rs::top_block_mc_seqno_and_creator` | First link of a descriptor already validated by `read_one_proof` | Header | Shard block descriptor | Masterchain seqno and creator of a registered shard top |
| `rtos/src/types/top_block_descr.rs::get_prev_descr` | Links of a validated descriptor | Header | Shard block descriptor | Shard record for collation |
| `rtos/src/types/top_block_descr.rs::get_ref_shard_blocks` | First link of a validated descriptor | Header | Shard block descriptor | Shard blocks the descriptor references |
| `rtos/src/validator/out_msg_queue_manager.rs::check` | The neighbour's block id from the shard topology; its state update binds the queue root | Header, state update and the requested queue | Neighbour queue proof | Imports neighbour outbound queues |
| `rtos/src/validator/validate_query.rs::extract_collated_data_from_roots` | The candidate's previous state roots and the block's own state update | Only the cells the collator included; a missing cell fails validation | Candidate collated data | Validates a candidate against proved previous states |
| `rtos/src/shard_states_keeper.rs::read_split_state_header` | The expected state root from the authenticated block's state update | The account dictionary may be pruned; the parts come separately and the whole state root is checked after the merge | Persistent state | Restores a split persistent state |
| `rtos/src/collator_test_bundle.rs::deserialize_state` | The bundle file the operator wrote | Whatever the bundle recorded | Local file | Offline collator test bundles only |
| `rtos/src/collator_test_bundle.rs::load` | The bundle file the operator wrote | Whatever the bundle recorded | Local file | Offline collator test bundles only |
| `rtosctl/control-client/src/client_adnl.rs::proven_state_hash` | The masterchain block the client named, chosen from its own configured node | Header and state update | Control channel | Binds lite answers to the requested block (`docs/rpc-consumer-trust.md`) |
| `rtosctl/control-client/src/client_adnl.rs::proven_state` | The state hash from `proven_state_hash` | Only the account or configuration path | Control channel | Account and configuration reads of the elections runner |
| `rtosctl/control-client/src/client_adnl.rs::get_method_state_from_answers` | The state hash from `proven_state_hash` for the same block as the account answer | The whole configuration, the previous-block history and the libraries root (`getConfigAll` mode 642); every other subtree stays pruned and fails on access | Control or lite channel | Elector get-methods of the elections runner, run locally over the virtual state (`rtosctl/service/src/elections/providers/proven_elector.rs`) |
| `rtosctl/control-client/src/client_adnl.rs::transaction_from_proof` | The block the caller trusts and names; the virtual root hash must equal its root hash and the proven header must name its shard and sequence number | Header plus the account block path to the one transaction | Control or lite channel | Historical transaction reads of `rtosctl lite transaction` |
| `tl/rtos_api/src/proof_link.rs::verify_key_block_proof_link` | A source key block the caller holds as authenticated; the target is checked by a separate certificate | Header and configuration | Objects the caller decoded | Library check of a forward key-block link |
| `block/src/proof.rs::virtual_root` | None by itself: the caller compares the root with an authenticated id | Any | Objects the caller decoded | Library helper |
| `block/src/merkle_proof.rs::check_transaction_proof` | The caller's trusted block id; the proof root must equal it | Header, the account block and the transaction reference | Objects the caller decoded; no budget of its own | Library inclusion check; no production caller |
| `block/src/merkle_proof.rs::check_message_proof` | The caller's trusted block id | Header and the message's in or out descriptor | Objects the caller decoded | Library inclusion check; no production caller |
| `block/src/merkle_proof.rs::check_account_proof` | None: the caller must bind the state root first | The account path | Objects the caller decoded | Library account check; no production caller |
| `block-json/src/deserialize.rs::parse_block_proof` | The proof's root; the caller supplies the file hash | Header | Objects the caller decoded | JSON import helper; no production caller |
| `block-json/src/serialize.rs::db_serialize_block_proof_ex` | A proof the caller already holds | Header | Objects the caller decoded | JSON export helper |

## Budgets by transport

Every row names at least one test that enforces its bound;
`test_merkle_consumer_ledger.rs` fails when a named test no longer exists.

| Transport | Byte bound before decoding | Decoding bound | Enforcing tests |
|---|---|---|---|
| Proof download (`download_block_proof`, `native_key_peek_proof`, boot and engine downloads) over native QUIC. The node network always runs the T0 profile; the RLDP branch of `download_proof_bytes` serves only non-T0 overlays, which the node does not create | `PROOF_DOWNLOAD_BYTES` = 4 MiB, the reference node's `max_proof_size` | Default BOC decoding, depth `MAX_SAFE_DEPTH` | `proof_download_is_capped_at_the_reference_proof_size` |
| Bounded download (`download_block_proof_bounded`, `download_block_proof_history`, full-block and compressed V2 downloads) | `NetworkDownloadLimits` wire, response and proof bytes; proofs never above 4 MiB | `NetworkDownloadLimits::parse_boc` cells and depth, or the shared `HistoryReadBudget` | `bounded_download_e2e_declared_wire_and_graph_rejection`, `bounded_download_e2e_full_proof_and_compressed_exact_limits` |
| Overlay block broadcast | `MAX_FEC_BROADCAST_SIZE` = 16 MiB for block and proof together; the proof alone at most `PROOF_DOWNLOAD_BYTES` = 4 MiB | `BlockProofStuff::deserialize_broadcast`: a `HistoryReadBudget` of `broadcast_proof_limits` per broadcast, one proof, 1,000,000 cells, depth `BROADCAST_PROOF_MAX_DEPTH` = 1024, checked while the BOC is read | `broadcast_proof_is_decoded_under_an_explicit_bounded_reader`, `check_rules_matches_reference_matrix` |
| Shard block descriptor | Overlay broadcast size; the proof-chain codec admits at most 32 links | At most `UNREGISTERED_CHAIN_MAX_LEN` links, checked in `TopBlockDescrStuff::new` before any link is opened | `shard_descriptor_chain_is_bounded_before_links_are_read` |
| Candidate collated data | The candidate payload bound, `max_block_size + max_collated_data_size + 1024`, while decoding; then block data at most `max_block_size` and collated data at most `max_collated_data_size`, each on its own (`RawCandidate::check_body_limits`), at session ingress and at candidate relay authentication | Default BOC decoding of the size-checked bytes | `session_refuses_candidate_with_oversized_collated_data`, `candidate_relay_authentication_refuses_oversized_collated_data` |
| Persistent state | Native slices of at most 2 MiB (`checked_pss_slice`); the advertised size is checked before reservation | Cancellable BOC decoding | `bounded_pss_real_peer_rejects_wire_size_and_signed_length` |
| Neighbour queue proof | No network source: the reference node answers every `getOutMsgQueueProof` with "not supported yet", and `download_out_msg_queue_proof` returns the typed `UnsupportedEngineOperation` refusal, so only monitored neighbours, whose states are local, are imported | `ImportedMsgQueueLimits` on the rebuilt queue | `engine_operations_without_a_source_refuse_with_a_typed_error` |
| Local database and archive package | Data the node stored after authenticating it | `HistoryReadBudget` for local history reads | `history_budget_boc_preflight_and_failed_graph_stay_failed`, `history_budget_local_syntax_preserves_attempts_and_only_limits_poison` |
| Control channel (rtosctl to the operator's own node) | `ADNL_STREAM_MAX_PACKET_BYTES` = 16 MiB per ADNL stream packet, the reference `adnl_ext_max_packet_bytes`, checked on the length prefix before the body is read or allocated; the peer is the stated trust root (`docs/rpc-consumer-trust.md`) | Default BOC decoding | `adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` |

## Open items

None. Neighbour queue proofs stay without a network source by design, as in
the reference node; adding one requires a reference-compatible server first.
