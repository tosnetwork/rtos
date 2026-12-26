# RPC consumers of chain state and their trust source

This audit covers every place in this repository that reads chain state
(accounts, get-method stacks, configuration parameters, block ids) from an RPC
answer. For each consumer it records whether the answer must carry a proof,
what that proof is checked against, and what happens when the proof is missing.

The rule: when a consumer needs authoritative state, a missing, foreign or
inconsistent proof is an error. The consumer must never fill the gap with the
answer's own unproven bytes, an empty answer, a default value or another
endpoint's unproven claim.

## Kinds of reader

- **Server.** The node answers from its own database:
  - LiteServer handlers in `rtos/src/network/liteserver.rs`;
  - JSON-RPC handlers in `rtos/src/rpc_server/handlers.rs`.

  Neither consumes another node's answer. The LiteServer always builds its
  account and configuration proofs.
- **In-process.** These read the node's own applied state, so they are trusted
  by construction:
  - `rtos/src/rpc_server/{wallets,token}.rs`;
  - getter and emulator execution;
  - the validator and collator.
- **Remote.** The rest of this document covers this kind. Remote consumers take
  answers over the network through one of two transports:
  - **T1, control-port lite queries** (`rtosctl/control-client`). This
    transport sends `liteServer.query` over the authenticated ADNL control
    channel to the operator's own configured node.
  - **T2, JSON-RPC** (`rtosctl/rtos-http-api-client`). This transport reads
    ton-http-api compatible endpoints. They return no proofs, and the client
    fails over across the configured endpoints in order.

Persistent-state download (`rtos/src/boot.rs`) is peer-to-peer and is not an
RPC. It checks the reassembled state root against the block's state update.

## T1: proven answers bound to the requested masterchain block

The client chooses the reference block with `getMasterchainInfo` from its
configured control node. This is the trust root of every T1 consumer: rtosctl
has no history authenticator of its own. Every value read below that block is
taken only from proofs bound to it, as checked by
`rtosctl/control-client/src/client_adnl.rs`.

**`getAccountState`.** The answer must be for the requested block, and it must
carry both proofs:

- **Shard block.** For a basechain account, the shard proof is a header proof
  of the reference block plus a proof of its masterchain state. That state must
  name the answer's shard block as the top block of its shard. For a
  masterchain account, the shard block is the reference block itself.
- **Account proof.** This is a header proof of the shard block plus a proof of
  the state it commits to.
- **Account present.** If the account exists in the proven state, the returned
  account bytes must be exactly the proven account cell.
- **Account absent.** An empty answer means "account does not exist" only when
  the proven state holds no account at the address.

A lite server may postpone a big account and return an empty default with no
proof. That answer is refused, not read as a missing account.

**`getConfigParams`.** The configuration proof must be a proof of the state
committed by the requested block. The state proof can be absent only for a
zerostate. A parameter counts as absent (`get_config_param_opt` returns `None`)
only when the proven configuration lacks it. `get_config_param` turns that
absence into an error.

| Consumer (call site) | Query | Behaviour on a missing or bad proof |
|---|---|---|
| Elections runner: stake and wallet balances (`rtosctl/service/src/elections/providers/default.rs`, `account`) | `getAccountState` | Error. The runner tries the next configured node. A balance above `u64::MAX` saturates; it no longer wraps. |
| Elections runner: parameters 15, 16, 17 and 34 (`default.rs`) | `getConfigParams` | Error. The runner tries the next node and otherwise stops this tick. |
| Elections runner: next set, parameter 36 (`default.rs`, `get_next_vset`) | `getConfigParams` | Error. The runner tries the next node. Only a proven configuration without parameter 36 means "no next set". When no node gives a proven answer, the next set is unknown: each node keeps its last proven "elected" state and reports the gap as its last error. Tests: `next_validator_set_is_read_only_from_a_proven_configuration` (control client) and `next_validator_set_failure_is_not_absence` (runner). |
| Voting task: parameter 34 (`rtosctl/service/src/voting/voting_provider.rs`) | `getConfigParams` | Error. The task tries the next node. |
| Elections runner: elector get-methods `active_election_id`, `participant_list_extended`, `past_elections`, `compute_returned_stake` (`rtosctl/service/src/elections/providers/proven_elector.rs`) | `getAccountState` and `getConfigAll` (mode 642: libraries root, previous blocks, capabilities) at the same block | Error. The elector account and the masterchain state are bound to one block, and the method runs in rtosctl over them. A proof that prunes what the method reads (history, libraries), a non-zero exit code or a pruned cell in the result is refused. The runner tries the next node and never asks a JSON-RPC endpoint. Live equality with the C++ node: `rtosctl lite get-method`. |
| `get_blockchain_config` | `getConfigAll` | Returns the raw proofs to its caller. Nothing in the workspace calls it. |

## T2: JSON-RPC readers trust their configured endpoints

T2 answers carry no proof: `runGetMethod`, `getAddressInformation`,
`getWalletInformation` and `getConfigParam` return bare values. Each consumer
below therefore trusts its configured endpoints, in the order the operator
lists them. This is a stated trust choice, not a proof.

These consumers do not meet the rule above. Moving them onto proven queries
(`runSmcMethod` with state proofs, executed against a proven account) is the
remaining work.

| Consumer | Calls | Effect of the trust |
|---|---|---|
| Elector wrapper over JSON-RPC, used only by the wallet command (`rtosctl/commands/src/commands/rtosctl/config_wallet_cmd.rs`) | `runGetMethod` | Display and a command's stake decision. The elections runner reads the elector through T1 instead. The elector contract checks every stake and recovery on chain. |
| Wallet, nominator, pool and config-contract wrappers (`rtosctl/contracts/src/**`) | `runGetMethod`, `getAddressInformation` | Seqno and balance for building messages. A wrong seqno only gets the message rejected. |
| Contracts task (`rtosctl/service/src/contracts/contracts_task.rs`) | `runGetMethod`, `getAddressInformation`, `getConfigParam` | Automatic deploy and top-up decisions. When reading parameter 34 fails, it sends a rate-limited update; it does not trust a value. |
| Service HTTP handlers, `runtime_config.rs`, rtosctl commands (`rtosctl/commands/src/commands/**`) | `getWalletInformation`, `getAddressInformation`, `getConfigParam` | Display, and the `max_factor` cap. If reading parameter 17 fails, the cap check is skipped. It does not use a guessed value. |

## Server note

The LiteServer postpones a big account by returning an empty answer with no
proof to the fast attempt. A slow re-run of the same request can coalesce with
a concurrent fast attempt and receive that empty answer. T1 now refuses such an
answer, so a missing proof can no longer read as a missing account. The server
side still costs the client a retry.

## Read-only operator RPC

The node serves these interfaces on its existing JSON-RPC HTTP listener.
`getVersion` describes the process answering the request. Its ordered result
has `client`, `commit`, `commit_date`, `rpc_api`, and `role`. The client is
`rtos` and the role is `node`. Missing or malformed build fields are null.
Build metadata is self-reported and cannot establish the integrity of a build.
`rpc_api` is 2 when the listener registers both `getBlockProduction` and
`getValidatorNodeInfos`, and null otherwise.

`getBlockProduction` fixes the block that `getMasterchainInfo` reports when
`seqno` is absent; it can be behind the applied head. For a given height it
uses the previous-block index of the last applied state to fix the full ID.
It reads only the retained state for that ID, without fetching, retrying, or
moving to a newer block. A given height never rebuilds a state. Without
`seqno`, finding the served block can restore its state from local blocks, as
`getMasterchainInfo` does. A state whose write is still queued is answered as
not ready, which can be retried.
The local state index is the trust boundary. The result is the node's
recorded counters for that block. It makes no claim about signing or
missed blocks.

The validator list comes from ConfigParam 34. The protocol validator-set
ceiling is checked before decoding members and after decoding. A set above
the ceiling receives `RESOURCE_LIMIT`. An empty set, a duplicate member,
or the zero ID in the set is invalid state. The zero statistics key is an
aggregate. Only the exact member key is read and an absent row yields
`stats: null`. A zero seqno is refused, a height above the applied head is
retryable, and a recycled state is unavailable.

The process admits up to four blocking reads without queueing another RPC
read behind them. Each read has a 20-second response deadline. The worker
keeps its slot and any state lease until it returns, including when a
caller disconnects or reaches its deadline. It performs a bounded lookup
in the historical and configuration dictionaries and one 256-bit point
lookup per validator. The verified local root loads cells lazily under a
deletion-coordinated state lease.

`getValidatorNodeInfos` lists, for each seat of the current and the next
validator set, the build record this node last received for it: the client, the
commit and the highest protocol version its validator says it supports. It is
the view of one node. A record is signed with the transport key of its seat, so
it comes from that validator, but nothing proves that the validator runs what it
states. A client must not decide anything about safety from it.

A seat is `fresh` while its record was issued at most 1800 seconds ago, `stale`
after that and `none` without a record. While `cache_warm` is false the node has
not received for 660 seconds without a break, and `none` means only that nothing
was heard yet. This node creates its public overlays anew when the set of
authorised validator keys changes, that is when the union of the previous, the
current and the next validator set does, and the 660 seconds begin again then:
`cache_warm` is false for that time after such a change as well as after a start,
although the records of the seats that remain are kept. `incomplete` says that
some members of the sets are in no list. The summary weighs the seats of one set;
its figures are never added across sets. The method ignores parameters, reads memory only, and refuses rather than
cuts: a set above the protocol ceiling or a sum that does not fit receives
`RESOURCE_LIMIT`, a node that is not in sync `UPSTREAM_UNAVAILABLE`.

`/readyz` uses the existing strict 60-second default and response fields.
Probes share one pending read and a one-second result cache. `/livez` is
an alias of the existing `/healthcheck` response and makes no state reads.
The routes inherit the listener's existing access controls.

### Reference lessons

1. The selected ID and returned ID are compared as full block IDs. The
   local storage index also checks the ID. This route has one result state
   and no downstream proof answers.
2. There is no block-production result cache. A repeated height is resolved
   anew. The separate readiness cache holds one small probe response.
3. The worker and the RPC check the deadline, including at completion.
4. There is no backend query fan-out. The local worker owns its permit
   until the read completes.
5. The implementation makes no string-capacity assumptions.
6. Local interop requires an explicit fixed height, two successful results,
   and equality of the result bytes. Missing data fails the check.
7. The machine-readable method inventory comes from the registry. The
   [operator schema](rpc-operator.schema.json) declares the member boundary
   and a test ties it to the protocol constant. The wire tests enforce the
   response types and field order.
