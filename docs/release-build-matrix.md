# Release and optional-feature build matrix

This record lists the build combinations checked in a clean environment and
how that environment is made. Native inputs and runtime libraries of the
release build are in [native-build-inputs.md](native-build-inputs.md); feature
classes are in [release-profile.md](release-profile.md).

## Clean environment

Each combination builds in a fresh unprivileged `bubblewrap` sandbox:

- no network (`--unshare-all`) and a cleared environment;
- read-only: `/usr` of an Ubuntu 22.04 host (clang 21.1.8, GNU make, CMake,
  OpenSSL 3.0.2 headers), the Rust 1.100.0 toolchain, and the source tree
  exported with `git archive` from the commit under test;
- writable: a private copy of the Cargo registry cache (crates.io archives
  pinned by `Cargo.lock`, plus the one git dependency at its locked commit), an
  empty target directory and a private `/tmp`;
- no home directory, no sibling checkouts and no other repository is visible.
  Cargo runs with `--locked --offline`, so a missing input fails the build
  rather than being fetched.

`aarch64-unknown-linux-gnu` is cross-compiled in the same sandbox with clang
and lld against a read-only sysroot extracted from Ubuntu 22.04 arm64 packages
(`libc6-dev`, `linux-libc-dev`, `libgcc-11-dev`, `libstdc++-11-dev`,
`libssl-dev` and their runtime libraries), each checked against the archive's
SHA-256 index. The build sets only the target compiler, archiver and OpenSSL
directories, all pointing into that sysroot. Running on ARM64 hardware is a
separate acceptance item; the cross-built binaries were only started with
`--version` under QEMU user mode.

## Combinations

| Target | Combination | Command arguments |
|---|---|---|
| x86_64, aarch64 | release binaries | `--bin rtos --bin console --bin secrets-vault-cli -p rtos -p secrets-vault` |
| x86_64, aarch64 | release `rtosctl` | `-p rtosctl` |
| x86_64, aarch64 | every supported feature of every workspace crate together | `--workspace --bins --lib --features <list>`, the list as described below |
| x86_64 | node without default features | `-p rtos --no-default-features --bins` |
| x86_64 | node with telemetry only | `-p rtos --no-default-features --features telemetry --bins` |
| x86_64 | test signing harness | `-p rtos --features isolated-consensus-signing --bins` |
| x86_64 | interop capture | `-p rtos --features interop-publication-capture --bins` |
| x86_64 | inter-shard references | `-p rtos --features xp25 --bins` |
| x86_64 | mirror network | `-p rtos --features mirrornet --bins` |
| x86_64 | diagnostics | `-p rtos --features export_key,cell_counter,trace_alloc_detail,only_sorted_clean,ci_run --bins` |
| x86_64 | vault, file storage only | `-p secrets-vault --no-default-features --features file-storage-json,crypto-default` |
| x86_64 | vault, HashiCorp storage only | `-p secrets-vault --no-default-features --features hashicorp-storage,crypto-default` |
| x86_64 | vault CLI, file storage only | `-p secrets-vault --no-default-features --features secrets-vault-cli,file-storage-json,crypto-default --bins` |
| x86_64 | vault CLI, HashiCorp storage only | `-p secrets-vault --no-default-features --features secrets-vault-cli,hashicorp-storage,crypto-default --bins` |
| x86_64 | ADNL optional features | `-p adnl --features client,server,debug,dump,tokio-monitor,telemetry` |
| x86_64 | block optional features | `-p rtos_block --features groth,cell_counter,mirrornet,xp25` |
| x86_64 | VM and executor optional features | `-p rtos_vm -p rtos_executor --features rtos_vm/fift_check,rtos_vm/log_file,rtos_vm/verbose,rtos_executor/cross_check,rtos_executor/timings` |
| x86_64 | RaptorQ supported optional features | `-p raptorq --features benchmarking,serde_support` |

All combinations build. Two did not before this record and were fixed with it:

- the node without the `telemetry` feature: `catchain` and `consensus-common`
  turned their own `telemetry` default on for `adnl` and `storage` while the
  node compiled its non-telemetry code against them. The node now takes both
  crates without their defaults and forwards its own `telemetry` feature, so the
  feature set is the same in the release build and consistent without it;
- the vault CLI without HashiCorp storage referred to the copy-to-HashiCorp
  command, whose module is compiled only with that storage.

The workspace row enables every feature that `cargo metadata` lists for a
workspace crate, at once, except four:

- `adnl/debug` and `adnl/dump` add parameters to the `AdnlNode::with_config`
  and `RldpNode::with_params` constructors (a packet-loss hook, a minimum
  timeout and a dump directory). They are diagnostics of the network crate
  alone and are built in the ADNL row; a crate that calls those constructors,
  the node among them, does not build with them, so they are not supported
  under the node;
- `raptorq/python` and `raptorq/wasm` (with the optional `pyo3`, `js-sys` and
  `wasm-bindgen` dependencies they enable) are bindings of the vendored RaptorQ
  crate for other runtimes. No product builds them and they do not build
  against the pinned `pyo3`; they are not supported.

For the release combinations, `ci/audit_native_inputs.py` passes on both
targets: every native library is built in the target directory from a recorded
package, no consulted build variable is set except the declared cross
toolchain ones, and the binaries need only the recorded system libraries with
no RPATH, RUNPATH or test-hook variables. The aarch64 binaries load
`/lib/ld-linux-aarch64.so.1` and need the same libraries as on x86_64 except
`libm.so.6`.
