# RTOS

This checkout currently contains the upstream node with RTOS project, crate,
binary, and deployment names. TOS protocol adaptation and validator compatibility
have not yet been completed or validated. The inherited network examples and
fixtures describe the upstream network; they are not TOS deployment configurations.

## Source Code

The node source code is available under the [GNU General Public License v3.0](LICENSE). The Cargo workspace and build files are at the repository root.

## Crates

| Crate | Description |
|---|---|
| `rtos` | Node binary and library in `rtos/` |
| `adnl` | ADNL/RLDP/Overlay/DHT protocol stack |
| `rtos_block` | Blockchain data types in `block/` |
| `rtos_block_json` | JSON serialization in `block-json/` |
| `rtos_pq_crypto` | Bounded ML-DSA-44 verification in `pq-crypto/` |
| `rtos_vm` | TVM in `vm/` |
| `rtos_executor` | Transaction executor in `executor/` |
| `rtos_assembler` | TVM assembler/disassembler in `assembler/` |
| `rtos_api`, `rtos_tl_codegen` | TL schema types and codegen in `tl/` |
| `emulator` | TVM emulator C-compatible library |
| `rtosctl` | rtosctl — node management CLI |
| `secrets-vault` | Cryptographic key/secrets management |

## Building

Run from the repository root, using the pinned toolchain:

```bash
cargo build --release --locked --bin rtos --bin rtosctl
```

Executables are written to `target/release/rtos` and `target/release/rtosctl`.
Linux builds require a C/C++ toolchain, Clang/libclang, pkg-config, OpenSSL,
zstd, and the native dependencies used by RocksDB.

### Running tests

```
cargo test --release --package catchain -- --nocapture --test-threads=1
cargo test --release --package storage -- --nocapture --test-threads=1
cargo test --release --package validator_session -- --nocapture --test-threads=1
cargo test --release -- --nocapture --test-threads=1
```

## Database network binding

Use a separate, initially empty database directory for each network. Before
starting networking or opening the database, RTOS records the complete configured
masterchain zerostate identity in `rtos-network.bin` and syncs it to disk. A
subsequent start must match that identity. `rtos-network.lock` prevents concurrent
RTOS starts using the same directory while the engine is alive.

A nonempty directory without a binding record, or an incomplete or mismatched
record, is rejected. Automatic adoption of legacy databases is not supported;
use a fresh directory until an authenticated migration path is available. This
local binding does not authenticate copied snapshots or replace chain verification.

## Cold-boot trust anchors

The local global configuration's `init_block`, when present, is an explicit
trusted checkpoint for the selected network. Supply it only from an approved
source. A nonzero checkpoint must identify a complete masterchain key block;
a sequence-zero entry must exactly match the configured zerostate. RTOS verifies
the checkpoint proof against that exact identity before using its configuration;
this does not authenticate history preceding the checkpoint. Without an initial
checkpoint, cold boot starts from the configured zerostate. A saved database
resume cursor cannot replace the configured trust anchor.

## Thread stacks and memory overcommit

The dictionary instructions are iterative and fit a 256 KiB thread even on the
deepest 1023-bit dictionaries, but contract execution still recurses elsewhere
(dropping a cell tree recurses once per level of cell depth, and the rest of the
VM and executor has not been audited for depth-proportional recursion). Every
thread of the node's three tokio runtimes therefore keeps a 32 MiB stack. At the runtime limits (192
worker and 512 blocking threads each) that reserves about 66 GiB of virtual
address space, of which only the touched pages are committed. This works with
the kernel's default overcommit policy (`vm.overcommit_memory` 0) and with 1. Under
strict accounting (`vm.overcommit_memory = 2`) thread creation would fail during
operation, so RTOS refuses to start in that mode and names the setting.

## Documentation

- [Release guidelines](RELEASE.md) — versioning, branching, and release process
- [Naming and upstream provenance](https://github.com/tosnetwork/memo/blob/main/rtos/renaming.md) — package and path mapping

## License

This project is licensed under the [GNU General Public License v3.0](LICENSE).
Original RSquad, EverX, and other authors' copyright and component
license notices are retained. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
