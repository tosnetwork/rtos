# BOC decoding and decompression budgets

This ledger lists every production function that decodes a bag of cells
(`read_boc`, `read_single_root_boc`, `read_boc_root`, `BocReader`, the
`Deserializable::construct_from_*` helpers) or expands compressed bytes
(`lz4_decompress`, `boc_decompress*`, ADNL `decompress_raw*`). For each one it
records:

- **Input**: where the bytes come from.
- **Byte bound**: what limits the input, or the declared output of a
  decompressor, before any cell or output buffer is allocated.
- **Decoding bound**: the reader configuration and the cell, depth, root
  and output limits applied while decoding.
- **Enforcing test**: the test that shows the bound refuses, or why there is
  none.

`rtos/src/tests/test_boc_budget_ledger.rs` scans the workspace sources and
fails when a production function calls one of these decoders without a row
here, or when a row names a function that no longer calls one. Test code,
fuzz targets, and files a test module includes with `#[path]` are not
production. Adding a decoder therefore means adding its row.

The default reader refuses a BOC whose header is inconsistent with its byte
length before allocating cells, so its allocation is bounded by the bytes it
is given; the byte bound is therefore the budget of every row that uses it.

## Consensus cell depth limit

Every cell construction path refuses a cell whose depth at any level exceeds
`MAX_SAFE_DEPTH` (1024), exactly as the native reference refuses every data
cell it creates ("Depth is too big"). This covers bag decoding (`read`,
`stream_read`, `read_bounded`, `read_to_storage` and the helpers above),
builder finalization and storage loading. The depths stored in a pruned branch
and the stored depths of a cell that carries its hashes are held to the same
limit, so a Merkle proof over a pruned branch claiming depth 1025 is refused
even though the proof root itself has depth 1. A reader or budget configured
with a larger depth (`BocReader::set_max_cell_depth`, `HistoryReadLimits`,
`NetworkDownloadLimits`) is clamped to 1024; a smaller one still applies. No
path keeps a higher limit: the native reference has no exception for proofs or
Merkle updates. The refusal is the typed `CellDepthLimitExceeded`, which the
history budget treats as a limit rather than replaceable syntax.

Enforcing tests: `block/src/tests/test_boc.rs`
(`boc_chain_depth_limit_matches_native`,
`boc_pruned_branch_stored_depth_limit_matches_native`,
`boc_stored_hash_depth_limit_matches_native`,
`builder_finalize_cannot_widen_cell_depth_limit`),
`rtos/src/history_read_budget.rs::history_budget_depth_limit_matches_native_even_when_widened`,
and the native-verdict codec fixture family `boc-depth-limit`
(`ci/conformance/boc_depth_limit_reference.py`).

## Merkle children in serialized bags

Before a decoded proof or update reaches a callback or storage, each BOC
reader compares the embedded hash and depth of each child with its values
at level zero. The check covers at most two references and 68 payload
bytes per cell. For a leveled child the reader uses the resolved cell.
For all-level-zero storage input it reuses the hashes and depths already
read, so this check requires no further loads. A disagreement is a BOC
format error. Authentication of the root remains a consumer responsibility.

The tests `readers_match_merkle_commitments_to_level_zero` and
`storage_and_memory_readers_keep_merkle_child_order` exercise all four
readers over pruned and ordinary children.

## External message limits

External messages follow the reference node: their size and depth limits
are the `max_ext_msg_size` and `max_ext_msg_depth` fields of ConfigParam 43
of the last applied masterchain state, with the reference defaults (65535
bytes, depth 512) when the parameter is absent or does not parse, and no
admission at all before a masterchain state is applied. The message BOC is
read with at most one root (`BocReader::set_max_roots(1)`), so a BOC that
declares a second root is refused at its header, before the root list or any
cell is read. Every entry goes through `create_ext_message`: LiteServer
`sendMessage` and the JSON-RPC send methods through
`admit_and_redirect_external_message`, the shard overlay broadcast check
through `check_external_message`, and pool admission of a broadcast through
`admit_ext_msg_broadcast`.

## Library primitives (block crate)

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `block/src/boc.rs::read_boc` | Bytes the caller holds | The caller's | BocReader default: depth `MAX_SAFE_DEPTH` (1024), at most 16384 roots, header counts checked against the byte length | `block/src/tests/test_boc.rs` |
| `block/src/boc.rs::read_single_root_boc` | Bytes the caller holds | The caller's | BocReader default: depth `MAX_SAFE_DEPTH` (1024), at most 16384 roots, header counts checked against the byte length; exactly one root | `block/src/tests/test_boc.rs` |
| `block/src/boc.rs::read_boc_root` | Bytes the caller holds | The caller's | Header plus the root cell only; one root, no references | `block/src/tests/test_boc.rs` |
| `block/src/boc.rs::read_boc_file` | A local file | None (local file) | BocReader default: depth `MAX_SAFE_DEPTH` (1024), at most 16384 roots, header counts checked against the byte length | None dedicated: local input |
| `block/src/boc.rs::read_single_root_boc_file` | A local file | None (local file) | BocReader default: depth `MAX_SAFE_DEPTH` (1024), at most 16384 roots, header counts checked against the byte length; exactly one root | None dedicated: local input |
| `block/src/lib.rs::construct_from_bytes` | Bytes the caller holds | The caller's | As `read_single_root_boc` | As `read_single_root_boc` |
| `block/src/lib.rs::construct_from_base64` | A string the caller holds | The caller's | As `read_single_root_boc` | As `read_single_root_boc` |
| `block/src/lib.rs::construct_from_file` | A local file | None (local file) | As `read_single_root_boc` | None dedicated: local input |
| `block/src/messages.rs::read_header_fast` | Message bytes the caller holds | The caller's | Root cell only (`read_boc_root`) | None dedicated |
| `block/src/signature.rs::parse_pq_boc` | PQ block signature carrier | `PQ_SIGNATURE_BOC_MAX_BYTES` before decoding | As `read_single_root_boc` | `block/src/tests/test_pq_block_signature_vectors.rs::pq_carrier_count_is_bounded_before_dictionary_allocation` |
| `block/src/wrappers.rs::lz4_decompress` | Compressed bytes the caller holds | The caller's | The exact output length is read from the block's sequence headers (`lz4_block_output_len`) and checked against the caller's maximum or prepended size before anything is allocated; only that length is allocated, so a block costs its real expansion (at most about 255 times its length), never its claim | `adnl/tests/ingress_amplification.rs::compressed_messages_cost_their_real_expansion_not_their_claim` |
| `block/src/boc_compression.rs::boc_decompress` | Compressed BOC the caller holds | The caller's `max_size` | `BocDecompressionLimits::native(max_size)` | `block/src/tests/test_boc_compression.rs::test_decompress_size_exceeds_max` |
| `block/src/boc_compression.rs::boc_decompress_with_state` | Compressed BOC and predecessor state | The caller's `max_size` | `BocDecompressionLimits::native(max_size)` | As `boc_decompress` |
| `block/src/boc_compression.rs::boc_decompress_bounded` | Compressed BOC | `BocDecompressionLimits::bytes` on the declared output size | Cells, depth and node count of `BocDecompressionLimits`, checked from the header before decoding | `block/src/tests/test_boc_compression.rs::test_decompress_node_count_just_over_limit_fails` |
| `block/src/boc_compression.rs::boc_decompress_baseline_lz4` | Algorithm 0 payload | Declared size at most `max_size` before expansion | `lz4_decompress`: at most the declared size, allocated only as far as the block really expands | `block/src/tests/test_boc_compression.rs::test_decompress_size_exceeds_max` |
| `block/src/boc_compression.rs::decompress_improved_outer` | Improved-compression payload | Declared size at most `limits.bytes` before expansion | `lz4_decompress` output of exactly the declared size, allocated only as far as the block really expands | `block/src/tests/test_boc_compression.rs::test_decompress_size_exceeds_max` |

## External messages

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/src/ext_messages.rs::create_ext_message` | LiteServer `sendMessage`, JSON-RPC send methods, overlay external message broadcasts (all through `admit_and_redirect_external_message`, `check_external_message` and `admit_ext_msg_broadcast`) | `max_ext_msg_size` of ConfigParam 43 of the last applied masterchain state (default 65535 when absent or unreadable); no applied state refuses | At most one root, refused at the BOC header; depth below `max_ext_msg_depth` (default 512), reader depth capped at it | `rtos/src/tests/test_ext_msg_limits.rs`, `test_shard_ext_messages.rs::broadcast_admission_follows_the_last_applied_param43`, `test_liteserver.rs::send_message_admission_follows_the_last_applied_param43` |

## Overlay broadcasts

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/src/network/mod.rs::decompress_and_check_candidate_data` | Compressed block candidate broadcast | Compressed at most `MAX_COMPRESSED_SIZE`; output at most `MAX_BLOCK_SIZE` (4 MiB), read from the LZ4 headers before any output is allocated | Default reader, exactly one root, root hash must equal the broadcast id | `network/tests/test_ingress_attack_pack.rs::candidates_that_expand_past_the_block_limit_are_refused_before_expansion` |
| `rtos/src/network/mod.rs::decompress_and_check_candidate_data_v2` | Compressed V2 block candidate broadcast | Compressed at most `MAX_COMPRESSED_SIZE`; canonical output at most `MAX_BLOCK_SIZE` | `boc_decompress` native limits, exactly one root | None dedicated |
| `rtos/src/types/top_block_descr.rs::from_bytes` | Shard block descriptor (new shard block broadcast or local store) | Overlay broadcast size | Default stream reader, one root; at most `UNREGISTERED_CHAIN_MAX_LEN` links, refused before any link is opened | `types/tests/test_top_block_descr.rs::shard_descriptor_chain_is_bounded_before_links_are_read` |
| `rtos/src/shard_blocks.rs::process_shard_block_raw` | Stored shard block descriptor | Bytes the node stored after validation | Default reader, one root | None dedicated: local input |
| `rtos/src/shard_blocks_intershard.rs::process_shard_block_raw` | Stored shard block descriptor | Bytes the node stored after validation | Default reader, one root | None dedicated: local input |

## Downloads from peers

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/src/network/full_node_overlay_client.rs::parse_boc` | Bounded downloads (`NetworkDownloadLimits`) | `check_bytes` against the per-response byte limit | Header cells and depth against `NetworkDownloadLimits` before decoding | `bounded_download_tests` |
| `rtos/src/network/full_node_overlay_client.rs::decompress_pair_payload` | Compressed bounded download | `check_lz4_expansion` preflight and byte admission before expansion | LZ4 output at most the limit | `full_node_overlay_client.rs::bounded_download_tests::bounded_download_lz4_preflight_rejects_before_expansion` |
| `rtos/src/network/full_node_overlay_client.rs::expand_v2_block` | Compressed V2 full block download | `charge_v2_expansion` against the request budget | `v2_decompression_limits(NetworkDownloadLimits)` | `bounded_download_tests` |
| `rtos/src/network/full_node_overlay_client.rs::download_block_full` | Legacy full-block download (compressed) | Transport answer size; LZ4 output at most `MAX_COMPRESSED_SIZE` | Default reader, exactly two roots | None dedicated |
| `rtos/src/network/full_node_overlay_client.rs::decode_next_block` | Legacy next-block download (compressed) | Transport answer size; LZ4 output at most `MAX_COMPRESSED_SIZE` | Default reader, exactly two roots | None dedicated |
| `rtos/src/block.rs::deserialize_block` | Block bytes from a download, broadcast or the local database | The caller's transport bound | Default reader, one root, root hash must equal the id | Through its callers |
| `rtos/src/block_proof.rs::deserialize` | Proof bytes from a download or the local database | `PROOF_DOWNLOAD_BYTES` (4 MiB) for downloads | Default reader, one root | `test_full_node_protocol_wire::proof_download_is_capped_at_the_reference_proof_size` |
| `rtos/src/full_node/state_helper.rs::download_slices` | Persistent state slices | Native slices of at most 2 MiB; advertised size checked before reservation | Header only, to size the cell index | `bounded_pss_tests::bounded_pss_real_peer_rejects_wire_size_and_signed_length` |

## ADNL and RLDP transport

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `adnl/src/adnl/node.rs::decompress_raw` | Compressed ADNL payload | Prepended size at most `MAX_DECOMPRESSED_SIZE` (16 MiB) before expansion | `lz4_decompress`: LZ4 output of the declared size, allocated only as far as the block really expands | `adnl/tests/ingress_amplification.rs::compressed_messages_cost_their_real_expansion_not_their_claim` |
| `adnl/src/adnl/node.rs::decompress_raw_bounded` | Compressed RLDP answer with response limits | Declared size above the request's `decoded_bytes` refused before expansion | As `decompress_raw` | None dedicated |
| `adnl/src/rldp/mod.rs::decode_outbound_answer` | RLDP answer to an outbound query | The request's `decoded_bytes` when limits are set, else `MAX_DECOMPRESSED_SIZE` | As `decompress_raw_bounded` | None dedicated |
| `adnl/src/rldp/mod.rs::try_decompress` | Inbound RLDP transfer | RLDP transfer size; `MAX_DECOMPRESSED_SIZE` output | As `decompress_raw` | None dedicated |

## Consensus candidates

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/consensus-common/src/compression.rs::decompress_candidate_data` | Compressed candidate (Simplex and validator session) | Compressed size and declared size at most the caller's limits (`simplex/src/utils.rs::CandidateLimits`) before expansion | LZ4 output of exactly the declared size, or `boc_decompress`; default reader | None dedicated |
| `rtos/consensus-common/src/compression.rs::compress_candidate_data` | Own candidate block and collated data | Own collation output | Default reader | None dedicated: own data |
| `rtos/consensus-common/src/compression.rs::canonicalize_boc` | Own candidate block and collated data | Own collation output | Default reader | None dedicated: own data |
| `rtos/simplex/src/adversary_test_control.rs::invalid_candidate` | The adversary test node's own sealed candidate (`cfg(test)` or the `isolated-consensus-signing` test feature only) | The session's maximum block plus collated data size | Default reader, one root | `simplex/src/tests/test_adversary_test_control.rs::invalid_candidate_keeps_a_consistent_identity_and_leader_signature` |
| `rtos/simplex/src/adversary_wire_faults.rs::roots` | The adversary test node's own honest candidate, already decompressed under the session's per-part limits (`cfg(test)` or the `isolated-consensus-signing` test feature only) | The session's block and collated data limits | Default reader; one block root plus the collated roots | `simplex/src/tests/test_adversary_wire_faults.rs::the_controls_decode_to_the_honest_identity` |
| `rtos/simplex/src/utils.rs::extract_before_split_flag` | Candidate block bytes | Candidate size limit of the receiver | Default reader, one root | None dedicated |
| `rtos/simplex/src/utils.rs::extract_consensus_gen_utime_ms` | Candidate collated data | `max_collated_data_size` of the consensus configuration | Default reader | None dedicated |
| `rtos/simplex/src/finality_delivery.rs::validate` | Own finality record | Own stored data, file hash checked first | Default reader, one root, root hash must equal the id | None dedicated: local input |
| `rtos/src/validator/validate_query.rs::extract_collated_data` | Candidate collated data | `max_collated_data_size`, checked at session ingress and by candidate authentication | Default reader | `candidate_authentication.rs::candidate_relay_authentication_refuses_oversized_collated_data`, `simplex/src/tests/test_session_processor.rs::session_refuses_candidate_with_oversized_collated_data` |
| `rtos/src/validator/fabric.rs::run_validate_query_any_candidate` | Candidate block bytes | Candidate size limit | Default reader, one root | None dedicated |
| `rtos/src/validator/validator_group.rs::on_candidate` | Candidate block bytes | Candidate size limit | Default reader, one root | None dedicated |
| `rtos/src/validator/validator_group.rs::post_validation_actions` | Validated candidate block bytes | Candidate size limit | Default reader, one root | None dedicated |
| `rtos/src/validator/state_resolver_cache.rs::upsert_observed_candidate` | Observed candidate block bytes | Candidate size limit | Default reader, one root; failure ignored | None dedicated |
| `rtos/src/validator/out_msg_queue_manager.rs::check` | Neighbour queue proofs | No production transport (see `docs/merkle-proof-consumers.md`) | Default reader; `ImportedMsgQueueLimits` on the rebuilt queue | None (no transport) |

## Persistent and zero states

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/src/shard_states_keeper.rs::store_state_part` | Downloaded persistent state part | Slices of at most 2 MiB, advertised size checked | Cancellable reader into the fast cell storage | `bounded_pss_tests` |
| `rtos/src/shard_states_keeper.rs::check_and_store_state` | Downloaded persistent state | As above | Cancellable reader into the fast cell storage | `bounded_pss_tests` |
| `rtos/src/shard_states_keeper.rs::store_one_part_fast` | Downloaded persistent state part | As above | Cancellable reader with the cells arena | `bounded_pss_tests` |
| `rtos/src/shard_states_keeper.rs::read_split_state_header` | Split persistent state header | As above | Cancellable reader, one root | `bounded_pss_tests` |
| `rtos/src/shard_states_keeper/pss_spool.rs::read` | Spooled persistent state on local disk | The spooled size, checked when spooled | Cancellable reader with an index loader | None dedicated: local input |
| `rtos/src/shard_states_keeper/zerostate.rs::read_input` | Operator zerostate file | Local file; file hash pinned | `HistoryReadBudget` when given, else default reader | None dedicated: local input |
| `rtos/src/shard_state.rs::deserialize_zerostate` | Zerostate bytes | File hash checked against the pinned id before decoding | Default reader, one root, root hash checked | `rtos/src/tests/test_shard_state.rs` |
| `rtos/src/shard_state.rs::deserialize_state` | State bytes from the local database | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/internal_db/mod.rs::store_shard_state_persistent_raw` | Zerostate being stored | File hash checked against the handle before decoding | Default reader, one root, root hash checked | None dedicated |

## Local history and archives

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/src/history_read_budget.rs::parse_boc_roots_inner` | Local history artifacts, boot downloads and overlay block broadcast proofs | `HistoryReadBudget` bytes | `HistoryReadBudget` cells, depth and steps through a bounded reader | `rtos/src/history_read_budget.rs` tests, `test_block_proof.rs::broadcast_proof_is_decoded_under_an_explicit_bounded_reader` (overlay block broadcast proofs) |
| `rtos/src/history_read_budget.rs::parse_local_artifact` | Local history artifacts | `HistoryReadBudget` bytes | As above | `rtos/src/history_read_budget.rs` tests |
| `rtos/src/retired_history.rs::authenticate_capsule_for_request` | Retired history capsule state | `HistoryReadBudget` when given | `HistoryReadBudget` when given, else default reader | None dedicated |
| `rtos/src/archive_import/ingester.rs::parse_and_verify_block` | Archive package entry | Local archive package | Default reader, one root, hashes checked | None dedicated: local input |
| `rtos/src/block.rs::get_shard_block_proof` | Own database blocks | Local database | Default reader, one root | None dedicated: local input |

## LiteServer and JSON-RPC answers

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/src/network/liteserver.rs::spawn_and_read_boc` | Own database blocks | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/network/liteserver.rs::get_all_shards_info` | Own database block | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/network/liteserver.rs::get_config_params` | Own database key block | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/network/liteserver.rs::get_one_transaction` | Own database block | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/network/liteserver.rs::list_block_transactions_internal` | Own database block | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/network/liteserver.rs::lookup_block_with_proof` | Own database blocks | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/network/liteserver.rs::deserialize_vm_stack_boc` | Client `runSmcMethod` parameters | LiteServer query frame | Default reader, one root | None dedicated |
| `rtos/src/network/full_node_service.rs::serialize_block_full` | Own database block and proof | Local database | Default reader, one root each | None dedicated: local input |
| `rtos/src/rpc_server/handlers.rs::read_single_root_boc_with_bytes_from_base64` | JSON-RPC client BOC parameters | `MAX_BODY_SIZE` (16 MiB) request body | Default reader, one root | None dedicated |
| `rtos/src/rpc_server/handlers.rs::send_boc_return_hash` | JSON-RPC client BOC parameters | `MAX_BODY_SIZE` (16 MiB) request body | Default reader, one root | None dedicated |
| `rtos/src/rpc_server/handlers.rs::send_boc_return_hash_no_error` | JSON-RPC client BOC parameters | `MAX_BODY_SIZE` (16 MiB) request body | Default reader, one root | None dedicated |
| `rtos/src/rpc_server/handlers.rs::get_block_header` | Own database block | Local database | Default reader, one root | None dedicated: local input |
| `rtos/src/rpc_server/handlers.rs::get_block_transactions_ext` | Own lite-server transaction page | Own data | Default reader, every root | None dedicated: own data |
| `rtos/src/rpc_server/token.rs::parse_msg_address_from_stack_entry` | Own VM stack entries | Own data | Default reader, one root | None dedicated: own data |
| `rtos/src/rpc_server/token.rs::read_stack_cell_root` | Own VM stack entries | Own data | Default reader, one root | None dedicated: own data |
| `rtos/src/rpc_server/wallets.rs::new` | Built-in wallet code | Compiled-in constants | Default reader, one root | None dedicated: constants |
| `vm/src/smart_contract_info.rs::convert_ton_stack` | Stack entries of a method call | The caller's query frame | Default reader, one root | None dedicated |

## Operator tools, offline bundles and clients

| Entry | Input | Byte bound | Decoding bound | Enforcing test |
|---|---|---|---|---|
| `rtos/src/collator_test_bundle.rs::construct_from_file` | Operator test bundle | Local file | Default reader, one root | None dedicated: offline only |
| `rtos/src/collator_test_bundle.rs::deserialize_state` | Operator test bundle | Local file | Default reader | None dedicated: offline only |
| `rtos/src/collator_test_bundle.rs::get_shard_blocks` | Operator test bundle | Local file | Default reader | None dedicated: offline only |
| `rtos/src/collator_test_bundle.rs::load` | Operator test bundle | Local file | Default reader | None dedicated: offline only |
| `rtos/bin/benchmark.rs::apply_boc` | Benchmark input file | Local file | Default reader into a storage | None dedicated: offline only |
| `rtos/bin/interop_validator_prepare.rs::main` | Operator zerostate file | Local file; file hash checked after decoding | Default reader, one root | None dedicated: offline only |
| `rtos/bin/print.rs::main` | Operator BOC file | Local file | Default reader | None dedicated: offline only |
| `assembler/src/bin/disasm.rs::subcommand_dump` | Operator BOC file | Local file | Default reader | None dedicated: offline only |
| `assembler/src/bin/disasm.rs::subcommand_extract` | Operator BOC file | Local file | Default reader | None dedicated: offline only |
| `assembler/src/bin/disasm.rs::subcommand_text` | Operator BOC file | Local file | Default reader | None dedicated: offline only |
| `emulator/src/lib.rs::deserialize_boc` | Emulator library caller | The caller's | Default reader, one root | None dedicated: library |
| `emulator/src/sandbox.rs::decode_boc` | `rtos-sandbox` experiment profile | Local file of at most 64 MiB; each BoC at most 16 MiB after base64 decoding | Default reader, one root | `emulator/tests/sandbox.rs::sandbox_refuses_node_configuration_and_bad_profiles` |
| `block-json/src/deserialize.rs::parse_block_proof` | JSON the caller supplies | The caller's | Default reader, one root | None dedicated: library |
| `block-json/src/deserialize.rs::parse_config` | JSON the caller supplies | The caller's | Default reader, one root | None dedicated: library |
| `block-json/src/deserialize.rs::parse_state_unchecked` | JSON the caller supplies | The caller's | Default reader, one root | None dedicated: library |
| `block-json/src/serialize.rs::db_serialize_shard_state_ex` | State bytes the caller holds | The caller's | Default reader, one root | None dedicated: library |
| `rtosctl/common/src/tvm_stack_parser.rs::cell` | Stack entries from the operator's node | Control channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader, one root | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/common/src/tvm_stack_parser.rs::cell_opt` | Stack entries from the operator's node | Control channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader, one root | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/control-client/src/client_adnl.rs::account_from_lite_state` | Lite answer from the operator's node | Control channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader, one root | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/control-client/src/client_adnl.rs::config_params_from_proof` | Lite answer from the operator's node | Control channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader, one root | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/control-client/src/client_adnl.rs::transaction_from_proof` | Lite answer from the node the operator names | Control or lite channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader, one root each for the proof and the transaction | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/control-client/src/client_adnl.rs::transactions_from_chain` | Lite answer from the node the operator names | Control or lite channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader; as many roots as block ids, at most the requested count | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/control-client/src/client_adnl.rs::get_method_state_from_answers` | Lite answer from the operator's node, or the saved answers of one | Control or lite channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader, one root each for the state proof and the configuration proof | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/control-client/src/client_adnl.rs::proof_roots` | Lite answer from the operator's node | Control channel; ADNL stream packets at most `ADNL_STREAM_MAX_PACKET_BYTES` (16 MiB) | Default reader, exactly two roots | `adnl/src/adnl/stream_frame_cap_tests.rs::adnl_stream_refuses_a_packet_over_the_reference_limit_before_its_body` (frame cap) |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_config_param_cell` | JSON-RPC answer of the configured endpoint | HTTP response | Default reader, one root | None dedicated |
| `rtosctl/contracts/src/nominator/single_nominator.rs::build_state_init` | Built-in contract code | Compiled-in constants | Default reader, one root | None dedicated: constants |
| `rtosctl/contracts/src/nominator/ton_core_nominator.rs::toncore_pool_full_code_cell` | Built-in contract code | Compiled-in constants | Default reader, one root | None dedicated: constants |
| `rtosctl/contracts/src/wallet/wallet_contract.rs::build_state_init` | Built-in wallet code | Compiled-in constants | Default reader, one root | None dedicated: constants |
| `rtosctl/contracts/src/wallet/wallet_contract.rs::calculate_address` | Built-in wallet code | Compiled-in constants | Default reader, one root | None dedicated: constants |

## Open items

- Rows marked "None dedicated" have no test of their own that shows the
  bound refuses; inputs marked local, own data, constants or offline are
  trusted by origin.
- Legacy compressed full-block downloads (`download_block_full`,
  `decode_next_block`) and the compressed candidate broadcasts decode with
  the default reader after a 16 MiB LZ4 output cap instead of
  `NetworkDownloadLimits`.
