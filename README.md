# RTOS

[![Pull request CI](https://github.com/tosnetwork/rtos/actions/workflows/ci.yml/badge.svg?event=pull_request)](https://github.com/tosnetwork/rtos/actions/workflows/ci.yml?query=event%3Apull_request)
[![Conformance on main](https://github.com/tosnetwork/rtos/actions/workflows/conformance.yml/badge.svg?branch=main&event=push)](https://github.com/tosnetwork/rtos/actions/workflows/conformance.yml?query=branch%3Amain+event%3Apush)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)

RTOS is a Rust implementation of a [TOS](https://github.com/tosnetwork/tos)
full node and validator. It synchronizes the masterchain and workchains,
executes TVM contracts, verifies blocks and finality proofs, and serves
LiteServer and JSON-RPC queries. Run `rtos` as a non-signing observer with
`--shadow`, or configure a validator to produce blocks and sign consensus
messages. Use `rtosctl` to manage the node.

## Compatibility and validation

RTOS supports TOS protocol version 17. The repository pins the C++ reference
for shared test vectors in [VECTOR_REFERENCE](ci/conformance/VECTOR_REFERENCE).
The following results describe local interoperability testing against
[reference commit 59ee9e7ae](https://github.com/tosnetwork/tos/commit/59ee9e7ae46a555149181bd5edd7b6f3f1cb98c6),
the previous pin. The [equivalence record](ci/conformance/reference-equivalence.json)
lists what differs at the current pin and what was run again.

| Test | What was verified |
|---|---|
| Protocol conformance | All 11 shared suites passed on both implementations. |
| Mixed validators | Two C++ and two Rust validators produced masterchain and workchain blocks. All four agreed on the sampled states. |
| Observer sync | RTOS `ac559946` caught up from an empty database. During a 30-minute follow-up, 61 same-height samples matched the C++ node's block ID and masterchain state root. |
| Shielded pool | RTOS `97582118` and the C++ executor agreed on 16 transaction steps across v16 and v17. Isolated v17 mixed networks included deposits, a private transfer and a withdrawal. The recipient's inbound message matched the pool's payout. |

The shielded-pool runs used a development contract and a dedicated genesis.
Activation depends on the target network. For deployment decisions, check the
network's configuration, the [release build matrix](docs/release-build-matrix.md)
and the [validator operating requirements](docs/operations.md).

## Build

Run commands from the repository root. Rustup selects the compiler pinned in
[rust-toolchain.toml](rust-toolchain.toml). On Linux, install a C/C++ toolchain,
Make, Clang and libclang, pkg-config, Python 3, and the OpenSSL and zstd
development libraries. The [Dockerfile](Dockerfile) lists the build packages
used for the node image.

```sh
cargo build --release --locked --bin rtos --bin rtosctl
```

With Cargo's default target directory, the binaries are `target/release/rtos`
and `target/release/rtosctl`.

## Run a node

Use a dedicated configuration directory for each node. Set `CONFIGS` to its
path. Supply a global configuration from a trusted source for the target
network. In the node configuration, point `ton_global_config_name` at that
file and set `internal_db_path` to a dedicated database directory.

If you are starting with a `default_config.json` template, generate the node
configuration first. Review the resulting `config.json`, especially the
network, database path and listening addresses. On first creation the node
exits before configuration checks or synchronization begin.

```sh
target/release/rtos --configs "$CONFIGS" --process-conf-and-exit
```

### Observer

Omit the `pq_consensus` section. Shadow mode refuses a signing configuration.
Check the configuration while the node is stopped, then start it.

```sh
target/release/rtos --configs "$CONFIGS" --shadow --check-config &&
  target/release/rtos --configs "$CONFIGS" --shadow
```

During cold boot the node verifies the key-block chain and can load a
persistent state before applying subsequent blocks. Once JSON-RPC reports
the last applied block, compare `getMasterchainInfo` with a reference node.
For different head heights, use `lookupBlock` at a common height to compare
both the root hash and the file hash. Compare state roots at equal heights.

### Validator

Validator signing requires a release build on Linux x86-64 or arm64 and
consensus protocol 2 in ConfigParam 30. Configure `pq_consensus` and its key
files using the [operator guide](docs/operations.md). Before moving signing
authority, follow the guide's fencing procedure to prevent two instances
from signing for the same validator.

Run the check first and confirm that the output shows the intended validator
and the expected number of consensus keys. A configuration without `pq_consensus` also passes
the check and runs as a non-signing node.

```sh
target/release/rtos --configs "$CONFIGS" --check-config
```

Start the validator after reviewing the result.

```sh
target/release/rtos --configs "$CONFIGS"
```

The preflight check validates the configuration and signing material before
the engine opens the database. A running node holds `config.json.lock`, so a
second process cannot check or start from the same configuration directory.

## Storage and startup

### Database network binding

Start with an empty database directory. Before networking or database startup,
RTOS writes the complete masterchain zerostate identity to `rtos-network.bin`
and syncs the file and directory. The engine holds `rtos-network.lock` for
its lifetime. Subsequent starts require an exact identity match.

RTOS rejects an incomplete binding, a mismatched network, or a nonempty
database without a binding. Use a fresh directory for a legacy database.
The binding records local ownership. Copied snapshots still require
independent authentication and chain verification.

### Cold-boot trust anchors

By default, cold boot uses the global configuration's `validator.init_block`
when present. Otherwise it starts from the configured zerostate. Setting
`boot_from_zerostate` to `true` selects the zerostate even when a checkpoint
is configured.

A sequence-zero checkpoint must match the zerostate exactly. A nonzero
checkpoint must identify a complete masterchain key block. RTOS verifies
the proof against that identity before using the checkpoint configuration.
History before the checkpoint remains a trust assumption. A database resume
cursor cannot replace the configured anchor.

### Thread stacks and Linux memory accounting

The engine, validator and LiteServer each use a Tokio runtime with 32 MiB
stacks for worker and blocking threads. Dictionary operations are iterative,
but other paths, including dropping deep cell trees, can recurse. The
[stack regression tests](vm/tests/test_contract_execution_stack.rs) exercise
1023-bit dictionaries on a 256 KiB thread.

Tokio chooses the worker count from available parallelism unless
`TOKIO_WORKER_THREADS` overrides it. With 192 workers and up to 512 blocking
threads per runtime, the three runtimes could reserve about 66 GiB of virtual
stack space. Resident memory depends on the pages actually touched.
On Linux, RTOS refuses startup when it reads `vm.overcommit_memory = 2`.
Modes 0 and 1 pass this check.

## Testing

Run a focused release test or the package targets used by CI.

```sh
cargo test --release --locked -p rtos --lib -- --test-threads=8
NODE_SKIP_TEST_LOGS=yes bash ci/run_all_tests.sh
```

CI runs these targets in four groups on separate machines. Set `RTOS_TEST_GROUP`
to one of `test_groups` in the [Makefile](Makefile) to run one group.
The benches run every night, and on a pull request that changes a bench or the
Cargo files.

For shared conformance tests, set `TOS_REFERENCE` to a clean TOS checkout at
the pinned revision and choose a new output directory.

```sh
python3 ci/conformance/run.py --tos "$TOS_REFERENCE" --out target/conformance-run
```

This compares Rust results with frozen vectors. To execute both implementations,
add `--reference-binary "$CPP_REFERENCE"` pointing to the matching C++
`conformance-ref-cli`. The [conformance guide](ci/conformance/README.md)
explains suite selection and reports. The [interop guide](ci/interop/README.md)
covers isolated mixed networks, test signing, block production and state checks.

## Workspace

| Components | Responsibility |
|---|---|
| [rtos](rtos/) | Node startup, synchronization, block production, validation and RPC services |
| [simplex](rtos/simplex/), [consensus-common](rtos/consensus-common/), [catchain](rtos/catchain/), [validator_session](rtos/validator-session/) | Consensus protocols and validator sessions |
| [adnl](adnl/), [rtos_api and TL codegen](tl/) | ADNL, QUIC, RLDP, overlays, DHT, wire types and generated bindings |
| [storage](rtos/storage/), [rtos_block](block/), [rtos_block_json](block-json/) | Persistent storage, blockchain data types and JSON serialization |
| [rtos_vm](vm/), [rtos_executor](executor/), [rtos_assembler](assembler/), [emulator](emulator/) | TVM execution, transaction processing, assembly and emulation |
| [rtos_pq_crypto](pq-crypto/) | Bounded signature verification, including ML-DSA, Falcon-512 and SLH-DSA |
| [rtos_pq_consensus](pq-consensus/), [secrets-vault](secrets-vault/) | Consensus key custody, signing schedules and secret storage |
| [rtosctl](rtosctl/) | Node management CLI and clients |

## Further reading

- [Configuration, upgrades and signing authority](docs/operations.md)
- [Key material and custody](docs/key-material.md)
- [RPC trust assumptions](docs/rpc-consumer-trust.md)
- [Release profiles and experimental features](docs/release-profile.md)
- [Versioning and release process](RELEASE.md)
- [Source provenance](docs/upstream-baseline.md)

## License

RTOS is licensed under the [GNU General Public License v3.0](LICENSE).
Component licenses and the original copyright notices from RSquad, EverX
and other contributors are retained. See [Third-party notices](THIRD_PARTY_NOTICES.md).
