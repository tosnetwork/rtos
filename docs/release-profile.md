# Release profile and experimental entry points

This record states what the release build is, which build features and API
entry points can select experimental behaviour or an explicit protocol version,
and why none of them can change the default genesis configuration, gas and
price parameters, or what a release node accepts.
`rtos/tests/release_profile.rs` checks the feature table below against
`rtos/Cargo.toml` and the release Dockerfiles. `ci/audit_native_inputs.py`
refuses a binary that carries test-hook variables (see
[native-build-inputs.md](native-build-inputs.md)).

## The release build

`Dockerfile` and `Dockerfile.rtosctl` build with no feature flags:

```
cargo build --release --bin rtos --bin console --bin secrets-vault-cli
cargo build --release --package rtosctl --locked
```

so the `rtos` crate's `default` set applies: `telemetry`, `jemalloc`, and the
dependency feature `rtos_block/export_key`, which lets the node read private
key bytes out of its key ring for the vault and the key-export control queries.

`validator_session` no longer has an `export_key` feature. It used to make a
node logging at debug level write each validator session's expanded private
key to the log; the session key is now never logged in any build, and
`docs/key-material.md` records the guard that keeps it so.

## Features of the `rtos` crate

Every feature is compiled in or out; none can be switched on at run time.

<!-- rtos-features:begin -->
| Feature | Class | Effect | Genesis, gas, acceptance |
|---|---|---|---|
| `telemetry` | `release` | metrics collection and printing in the node and its network crates | unchanged |
| `jemalloc` | `release` | jemalloc as the global allocator | unchanged |
| `export_key` | `optional` | enables `catchain/export_key` and `rtos_block/export_key` | unchanged |
| `cell_counter` | `diagnostic` | counts live cells | unchanged |
| `trace_alloc` | `diagnostic` | wraps the allocator to trace allocations | unchanged |
| `trace_alloc_detail` | `diagnostic` | `trace_alloc` with per-call detail | unchanged |
| `ci_run` | `test` | read by no code in this crate; CI selects it workspace-wide so `rtos_vm` and `rtos_executor` deny warnings | unchanged |
| `only_sorted_clean` | `experimental` | out-message queue cleaner visits only lt-sorted children | changes which queue entries a collator cleans |
| `isolated-consensus-signing` | `test` | enables the isolated consensus-signing harness and its test-control hooks | not a release signer |
| `interop-publication-capture` | `test` | `isolated-consensus-signing` plus capture of published finality records for interop tests | not a release node |
| `wire-fault-injection` | `test` | `isolated-consensus-signing` plus crafted defective two-step FEC broadcasts for interop fault tests | not a release node |
| `slow-sync-injection` | `test` | `isolated-consensus-signing` plus a delay before each synchronization of the node database | not a release node |
| `mirrornet` | `experimental` | reads temporary validator sets (config params 33 and 37) first and adds a `--timeshift` clock offset | changes validator sets and time |
| `xp25` | `experimental` | inter-shard block references and longer unregistered chains | changes block contents and validation |
<!-- rtos-features:end -->

Only `release` features may appear in `default`, and no other feature may be
reachable from them. The test also requires the Dockerfiles to pass no
`--features`, `--all-features` or `--no-default-features`.

The `test` features compile in hooks that read `RTOS_*` environment variables
(for example `RTOS_TEST_PUBLICATION_CAPTURE`). A release binary contains none
of these names; the audit fails a binary that does.

## Explicit protocol versions

A release node takes the global version and capability mask only from
ConfigParam 8 of the authenticated masterchain state:

- transactions: the collator and the validator both build their rules with
  `ExecutionRules::from_chain` (`rtos/src/validator/transaction_config.rs`),
  whose `from_chain` passes `config.global_version()` and
  `config.capabilities()` to the executor;
- RPC emulation: `rtos/src/rpc_server/handlers.rs` and `emulator/src/lib.rs` use
  `BlockchainConfig::with_config` on the supplied configuration;
- the node has no command-line option, configuration field or environment
  variable that sets a version or capability mask.

The library entry points below accept an explicit version. Tools and isolated
tests use them; release code paths do not.

| Entry point | Scope of the explicit value |
|---|---|
| `BlockchainConfig::with_params`, `with_params_for_shard` (`executor`) | the returned configuration only |
| `Engine::with_capabilities`, `Engine::set_block_version` (`vm`) | that VM instance only |
| conformance and harness binaries under `examples/` and `tests/` | the harness process |

An explicit value is never stored in a global. Gas, forwarding, storage prices
and size limits come only from the configuration parameters, so an explicit
version or mask cannot change them. `BlockchainConfig::default()`, the standalone
default, stays version 16 with capabilities `0x1ee` whatever version a caller
selects elsewhere. The test
`explicit_version_selection_changes_neither_defaults_nor_prices`
(`executor/src/blockchain_config.rs`) checks this for versions 19, 18 and 1 and
masks `0` and all ones, and `authenticated_version_matches_native_transaction_boundary`
(`rtos/src/validator/transaction_config.rs`) checks that the node's
transaction rules follow ConfigParam 8.

## What a release node accepts

The node declares `SUPPORTED_VERSION` 17 (`block/src/config_params.rs`) and
the capability mask of `supported_capabilities()`
(`rtos/src/validating_utils.rs`). When the chain enables a higher version or
an unknown capability, the collator and validator log an error asking for a
software upgrade, as the reference node does; the block is still processed by
the chain's configuration. Features outside the release set are the only way to
change validation rules, and they are refused at build time by the checks
above.
