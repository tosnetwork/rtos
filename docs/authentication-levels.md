# Authentication levels of chain data and their failures

Every client entry that returns chain data returns the value together with
its authentication level. The level records what the client process itself
checked. It never comes from a field name, a type name or the answering
endpoint's description of itself. A caller can therefore tell a parsed value,
a downloaded answer, an executed result and a final-authenticated value
apart. When a proof is missing, the call reports explicitly that the value
cannot be authenticated. It never returns a best-effort answer in its place.

The types are in `rtosctl/common/src/auth_level.rs`.
`rtos/src/tests/test_authentication_level_ledger.rs` checks this document
against the sources:

- **Client entries.** Every public function of the control client and of the
  JSON-RPC client, and every method of the `ClientAPI` trait, must have a row
  below. If the row names a level, the return type must carry one
  (`Leveled<T>` or `LiteAnswer<T>`). If the row says `not chain data`, the
  return type must not.
- **Trust choices.** Every production call of `accept_unproven` must have a
  row that states the level it accepts and why.
- **Node answers.** Every query entry in `docs/capability-sources.md` must
  have a row.
- **Tests.** Every named test must exist.

## Levels

| Level | `AuthLevel` | Meaning |
|---|---|---|
| `parsed` | `Parsed` | Decoded and structurally valid. Nothing names its source, and nothing binds it to the chain. |
| `downloaded` | `Downloaded` | Parsed from a remote endpoint's answer to this query. The value is that endpoint's claim, and no proof binds it to a block. |
| `executed-by-endpoint` | `Executed { by: Endpoint }` | The endpoint ran the code, for example a get-method, over its own state. The result is the endpoint's claim. |
| `executed-locally` | `Executed { by: Local }` | This process ran the code over state it holds. The result is as trustworthy as that state. |
| `proven-to-caller-anchor` | `Proven { trust: CallerTrusted, .. }` | This process checked Merkle proofs, or a hash chain, that bind the value to an anchor the caller named. The value is as authentic as the caller's anchor. |
| `proven-to-endpoint-reported-anchor` | `Proven { trust: EndpointReported, .. }` | As above, but the anchor is the block the endpoint reported as its own newest block. Nothing in this process authenticated that block. |
| `final-authenticated` | `FinalAuthenticated` | The value is bound to a block whose finality this process verified from its local pin, through the history authenticator. |

The levels do not form an ordered scale. Only the two proven levels and
`final-authenticated` are bound to the chain by a proof.

## Failure semantics

A failure while reading chain data is one of four kinds. A caller tells
them apart with `AuthFailure::of(&error)`.

| Failure | `AuthFailure` | When | Never read as |
|---|---|---|---|
| Not authenticatable | `Unauthenticatable { missing }` | The answer lacks a proof that authentication needs: an empty proof, a missing state proof for a block that is not a zerostate, or an absence the node reports without proof. Also returned when a caller requires a proof of a value whose source cannot carry one (`require_proof`, `require_final` on a downloaded or executed value). | An absent account, an absent parameter, an empty list or a default |
| Rejected | `Rejected { reason }` | A proof is present but does not bind the value: a foreign block, a wrong root, a state of another block, or a value other than the proven one. | A missing value |
| Insufficient level | `InsufficientLevel { have }` | The value is proven, but `require_final` was called and the anchor is not final-authenticated. | Final authentication |
| Transport | none (`AuthFailure::of` is `None`) | The endpoint could not be reached or answered with an error. | Any of the above |

The caller states its requirement through the accessor it uses:

- `require_proof` returns the value only at a proven or final level.
- `require_final` returns it only at `final-authenticated`.
- `accept_unproven` returns it at any level. Every production call of
  `accept_unproven` is a trust choice and is listed under
  [Trust choices](#trust-choices).
- `value` lends the value for display next to its level.

## Client entries

The control client checks lite answers in
`rtosctl/control-client/src/client_adnl.rs`. A check that finds a missing
proof reports `Unauthenticatable`. Any other failed check of a present proof
is reported as `Rejected`, by `checked` at the entry boundary.

| Entry | Level | Missing proof or other failure | Tests |
|---|---|---|---|
| `rtosctl/control-client/src/client_adnl.rs::new` | `not chain data` | Builds a client | None |
| `rtosctl/control-client/src/client_adnl.rs::new_from_json` | `not chain data` | Builds a client from its configuration | None |
| `rtosctl/control-client/src/client_adnl.rs::connect` | `not chain data` | Opens the ADNL channel | `connect_to_unreachable_peer_does_not_starve_runtime` |
| `rtosctl/control-client/src/client_adnl.rs::shutdown` | `not chain data` | Closes the channel | None |
| `rtosctl/control-client/src/client_adnl.rs::ping` | `not chain data` | Round-trip time | None |
| `rtosctl/control-client/src/client_adnl.rs::reconnect` | `not chain data` | Reopens the channel | None |
| `rtosctl/control-client/src/client_adnl.rs::last_masterchain_block` | `downloaded` | The node's own claim of its newest block; nothing proves it, and `require_proof` is `Unauthenticatable` | `require_proof_accepts_only_proven_levels` |
| `rtosctl/control-client/src/client_adnl.rs::account_state_at` | `proven-to-caller-anchor` | Missing account, shard or state proof, or a proven account without its bytes: `Unauthenticatable`. A foreign block, a swapped state or other account bytes: `Rejected` | `proven_accounts_carry_their_anchor_and_trust`, `account_answers_tell_a_missing_proof_from_a_rejected_one`, `historical_queries_require_a_masterchain_reference` |
| `rtosctl/control-client/src/client_adnl.rs::config_params_at` | `proven-to-caller-anchor` | Missing configuration proof, or a missing state proof for a block that is not a zerostate: `Unauthenticatable`. A configuration of another state or block: `Rejected` | `config_answers_tell_a_missing_proof_from_a_rejected_one`, `several_config_params_come_from_one_proof_bound_to_the_reference` |
| `rtosctl/control-client/src/client_adnl.rs::transaction_at` | `proven-to-caller-anchor` | A missing block proof, or a node that reports no transaction: `Unauthenticatable`, since an absence is never proven. A transaction of another time, account or block: `Rejected` | `transaction_answers_carry_their_level_and_failure_kind` |
| `rtosctl/control-client/src/client_adnl.rs::transactions_from` | `proven-to-caller-anchor` | The list is proven by its hash chain to the caller's starting transaction. The block each entry names is `downloaded`, and `require_proof` on it is `Unauthenticatable`. A gap, a foreign start or a misplaced shard: `Rejected` | `a_chain_is_proven_to_its_start_but_its_block_ids_are_only_downloaded`, `a_chain_with_another_start_or_a_broken_link_is_refused` |
| `rtosctl/control-client/src/client_adnl.rs::get_method_state` | `proven-to-endpoint-reported-anchor` | The account and the masterchain state a get-method reads, both proven to the node's reported newest block. A missing proof: `Unauthenticatable`. A proven absent account, a configuration proof of another state or block, or other account bytes: `Rejected` | `proven_elector_reads_equal_the_reference_answers`, `a_tampered_account_answer_is_rejected` |
| `rtosctl/control-client/src/client_adnl.rs::get_method_state_at` | `proven-to-caller-anchor` | As `get_method_state`, against the caller's block, with the exact answers | `answers_for_another_block_are_rejected` |
| `rtosctl/control-client/src/client_adnl.rs::get_method_state_from_raw` | `proven-to-caller-anchor` | Checks saved answers as on receipt; the caller states its trust in the block | `proven_elector_reads_equal_the_reference_answers`, `a_state_without_previous_blocks_is_refused` |
| `rtosctl/control-client/src/client_api.rs::get_account_state` | `proven-to-endpoint-reported-anchor` | As `account_state_at`, against the node's reported newest block | `proven_accounts_carry_their_anchor_and_trust`, `account_answers_tell_a_missing_proof_from_a_rejected_one` |
| `rtosctl/control-client/src/client_api.rs::get_blockchain_config` | `downloaded` | Returns both raw proofs unchecked; nothing in the workspace calls it | None |
| `rtosctl/control-client/src/client_api.rs::get_validator_config` | `not chain data` | The node's own engine configuration | None |
| `rtosctl/control-client/src/client_api.rs::get_config_param` | `proven-to-endpoint-reported-anchor` | As `config_params_at`. A proven absence is an error | `only_a_proven_configuration_shows_a_parameter_absent` |
| `rtosctl/control-client/src/client_api.rs::get_config_param_opt` | `proven-to-endpoint-reported-anchor` | As `config_params_at`. `None` only for a proven absence | `next_validator_set_is_read_only_from_a_proven_configuration` |
| `rtosctl/control-client/src/client_api.rs::sign` | `not chain data` | A signature by a node key | None |
| `rtosctl/control-client/src/client_api.rs::generate_key_pair` | `not chain data` | A new key id | None |
| `rtosctl/control-client/src/client_api.rs::export_key_pub` | `not chain data` | A public key | None |
| `rtosctl/control-client/src/client_api.rs::add_validator_perm_key` | `not chain data` | Acknowledgement | None |
| `rtosctl/control-client/src/client_api.rs::add_validator_temp_key` | `not chain data` | Acknowledgement | None |
| `rtosctl/control-client/src/client_api.rs::add_adnl_address` | `not chain data` | Acknowledgement | None |
| `rtosctl/control-client/src/client_api.rs::add_validator_adnl_addr` | `not chain data` | Acknowledgement | None |
| `rtosctl/control-client/src/client_api.rs::send_boc` | `not chain data` | Acknowledgement of a sent message | None |
| `rtosctl/control-client/src/client_api.rs::sign_shard_overlay_certificate` | `not chain data` | A certificate the node signs | `certificate_requests_keep_wire_bit_patterns_and_bytes` |
| `rtosctl/control-client/src/client_api.rs::import_shard_overlay_certificate` | `not chain data` | Acknowledgement | None |
| `rtosctl/control-client/src/client_api.rs::set_ext_messages_broadcast_disabled` | `not chain data` | Acknowledgement | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::is_endpoints_unreachable` | `not chain data` | Classifies a transport error | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::is_endpoints_stale` | `not chain data` | Classifies a transport error | `all_endpoints_stale_returns_dedicated_error` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::connect` | `not chain data` | Builds a client | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::connect_many` | `not chain data` | Builds a client | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::api_key` | `not chain data` | Configuration | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::url` | `not chain data` | Configuration | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::urls` | `not chain data` | Configuration | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::send_boc` | `not chain data` | Acknowledgement of a sent message | None |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_config_param_cell` | `downloaded` | JSON-RPC answers carry no proof. `require_proof` is `Unauthenticatable` | `json_rpc_answers_are_never_proven` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_config_param` | `downloaded` | As `get_config_param_cell`, then parsed; parsing does not raise the level | `json_rpc_answers_are_never_proven` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::run_get_method` | `executed-by-endpoint` | The endpoint's execution. `require_proof` is `Unauthenticatable` | `json_rpc_answers_are_never_proven` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_extended_address_information` | `downloaded` | No proof | `json_rpc_answers_are_never_proven` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_address_information` | `downloaded` | No proof | `json_rpc_answers_are_never_proven` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_wallet_information` | `downloaded` | No proof | `json_rpc_answers_are_never_proven` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_masterchain_info` | `downloaded` | No proof | `json_rpc_answers_are_never_proven` |
| `rtosctl/rtos-http-api-client/src/v2/client_json_rpc.rs::get_block_header` | `downloaded` | No proof | `json_rpc_answers_are_never_proven` |

`rtosctl lite` prints each answer's level next to its value, and the
`downloaded` level of every block id in a transaction list.

## Consumers that require a proof

These consumers call `require_proof`. An unproven value is refused with
`Unauthenticatable`, and the elections runner then tries its next node, as
`docs/rpc-consumer-trust.md` records:

- the elections provider in `rtosctl/service/src/elections/providers/default.rs`,
  for parameters 15, 16, 17, 34 and 36 and for account state;
- the voting provider in `rtosctl/service/src/voting/voting_provider.rs`, for
  parameter 34;
- the check before a binding is removed in
  `rtosctl/service/src/elections/binding_check.rs`, for the elector account and
  the masterchain state that its get-methods and the validator sets are read
  from. It asks the configured nodes in turn itself;
- the proven elector provider in
  `rtosctl/service/src/elections/providers/proven_elector.rs`, for the elector
  account and the masterchain state its get-methods read. The elections runner
  reads `active_election_id`, `participant_list_extended`, `past_elections`
  and `compute_returned_stake` only through it, and runs them locally with
  `rtos_vm::run_smc_method_with_block_id` over the proven state. A proof that
  leaves out what the method reads (pruned history or libraries), a non-zero
  exit code or a pruned cell in the result is refused; there is no JSON-RPC
  fallback.

The guard also requires the elections runner's task and runner files
(`election_task`, `runner`) not to reach the JSON-RPC client, and the task to
build its elector over `ProvenContractProvider`.

`rtos/src/tests/test_proof_consumer_no_downgrade.rs` requires this list to be
exactly the production files that call `require_proof` or `require_final`.
Each call must propagate its failure with `?` at once, and none of these files
may reach the JSON-RPC client or accept an unproven value, so a missing proof
is never filled from an endpoint's bare answer.

## Trust choices

Each row is a production call that takes a value at whatever level it has.
The JSON-RPC rows are the T2 consumers of `docs/rpc-consumer-trust.md`. They
rely on the operator's configured endpoints, and moving them to proven
queries is the remaining work recorded there.

| Call site | Level accepted | Why |
|---|---|---|
| `rtosctl/control-client/src/client_adnl.rs::endpoint_reference` | `downloaded` | The node's reported newest block is used only as the anchor of a query. Every value read against it carries `proven-to-endpoint-reported-anchor`, never a stronger level |
| `rtosctl/service/src/runtime_config.rs::validate_max_factor` | `downloaded` | Parameter 17 caps `max_factor`. If reading it fails, the check is skipped and no value is guessed |
| `rtosctl/service/src/contracts/contracts_task.rs::account_info` | `downloaded` | Deploy and top-up decisions. A wrong state only makes a message fail on chain |
| `rtosctl/service/src/contracts/contracts_task.rs::ensure_pool_validator_sets_updated` | `downloaded` | The hash of parameter 34 only decides whether to send a rate-limited update |
| `rtosctl/service/src/http/config_handlers.rs::v1_wallets_handler` | `downloaded` | Display in the service API |
| `rtosctl/service/src/http/config_handlers.rs::v1_pools_handler` | `downloaded` | Display in the service API |
| `rtosctl/service/src/http/config_handlers.rs::fetch_toncore_slot_dto` | `downloaded` | Display in the service API |
| `rtosctl/service/src/http/config_handlers.rs::v1_master_wallet_handler` | `downloaded` | Display in the service API |
| `rtosctl/service/src/http/config_handlers.rs::v1_elections_settings_update_handler` | `downloaded` | The parameter 17 cap. If reading it fails, the check is skipped |
| `rtosctl/contracts/src/provider.rs::get_method` | `executed-by-endpoint` | Contract wrappers read seqno, and the wallet command reads elector state. The elections runner does not use it. The chain checks every message built from them again |
| `rtosctl/contracts/src/provider.rs::balance` | `downloaded` | Balance for building messages. The chain checks them again |
| `rtosctl/commands/src/commands/ton_http_api/get_config_param_cmd.rs::run` | `downloaded` | The command prints the endpoint's answer |
| `rtosctl/commands/src/commands/rtosctl/utils.rs::fetch_network_max_factor` | `downloaded` | The parameter 17 cap for a command |
| `rtosctl/commands/src/commands/rtosctl/utils.rs::wallet_info` | `downloaded` | Wallet seqno and balance for building a message |
| `rtosctl/commands/src/commands/rtosctl/utils.rs::wait_for_deploy` | `downloaded` | Polls for progress; a wrong answer only ends the wait early or late |
| `rtosctl/commands/src/commands/rtosctl/utils.rs::wait_for_seqno_change` | `downloaded` | As above |
| `rtosctl/commands/src/commands/rtosctl/deploy_cmd.rs::run_with_result` | `downloaded` | Pool state and wallet balance for a deploy. The chain checks the messages again |

## Node answers

The node answers from its own applied state. The applied head moves only
through the apply entries of `docs/capability-sources.md`, so the node holds
these values at `final-authenticated`. What a client receives depends on
whether the answer carries a proof.

| Entry | Level at the node | Level a client gets | Tests |
|---|---|---|---|
| `rtos/src/network/liteserver.rs::process` | `final-authenticated` | The lite server builds account, configuration and transaction proofs. A client that checks them gets `proven-to-caller-anchor` or `proven-to-endpoint-reported-anchor` | `target_liteserver_consumer_ready_pending_and_wrong_domain` |
| `rtos/src/full_node/shard_client.rs::resolve_pq_broadcast_context` | `final-authenticated` | In process only: the broadcast context comes from `MasterchainProofVerifier` for the broadcast's governing epoch | `historical_broadcast_context_authenticates_old_epoch_after_rotation` |
| `rtos/src/rpc_server/handlers.rs::register` | `final-authenticated` | JSON-RPC answers carry no proof, so a client gets `downloaded` | `json_rpc_answers_are_never_proven` |
| `rtos/src/rpc_server/handlers.rs::run_get_method_impl` | `executed-locally` | Executed over the applied state, so a client gets `executed-by-endpoint` | `run_get_method_uses_pinned_masterchain_identifier` |
