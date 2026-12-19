# Native build inputs and runtime load paths

This record lists every native (C, C++ or assembly) input of the production
build, where each comes from, and every shared object the binaries load at run
time. `ci/audit_native_inputs.py` checks a `cargo build -vv` log and the built
binaries against the same lists; `ci/test_audit_native_inputs.py` exercises the
checker.

The production build is the one in `Dockerfile` and `Dockerfile.rtosctl`:

```
cargo build --release --locked --bin rtos --bin console --bin secrets-vault-cli
cargo build --release --locked -p rtosctl
```

with default features, for `x86_64-unknown-linux-gnu` (the same libraries apply
to `aarch64-unknown-linux-gnu`, see
[release-build-matrix.md](release-build-matrix.md)).

## Build scripts in the workspace

| Crate | Build script | What it does | Inputs |
|---|---|---|---|
| `rtos_pq_crypto` | `pq-crypto/build.rs` | compiles the ML-DSA-44/65/87, Falcon-512 and SLH-DSA-SHA2-128s verifiers with the `cc` crate | `pq-crypto/native/**` only |
| `rtos_pq_consensus` | `pq-consensus/build.rs` | compiles the ML-DSA consensus signer for three parameter sets | `pq-consensus/native/*` and `pq-crypto/native/mldsa-native/mldsa/**` |
| `rtos_block` | `block/build.rs` | sets the `std` cfg, then the build identity below | none |
| `rtos_api` | `tl/rtos_api/build.rs` | generates Rust from the TL schemas | `tl/rtos_api/tl/{lite_api,ton_api,tonlib_api}.tl`, `tl/rtos_tl_codegen` |
| `rtos_assembler` | `assembler/build.rs` | build identity | none |
| `adnl`, `rtos`, `secrets-vault`, `rtos_vm`, `rtos_executor`, `emulator`, `block-json`, `catchain`, `consensus-common`, `validator-session`, `rtosctl` | `common/build/build.rs` | build identity | none |

The build identity scripts embed `GIT_BRANCH`, `GIT_COMMIT` and
`GIT_COMMIT_DATE` when set, otherwise ask `git`; they embed the build time and
`rustc --version`. They read no file content and link nothing.

Every header the workspace C sources include, found with `cc -M` using the
build scripts' include paths and defines, is either one of 66 tracked files
under `pq-crypto/native` and `pq-consensus/native`, or a libc or compiler
header under `/usr/include` and the compiler's own include directory. No header
comes from outside the repository or the system toolchain.
`pq-crypto/native/falcon-reference/SHA256SUMS` pins the Falcon subset; the
other native subtrees are pinned by the commit that contains them.

`pq-consensus` reaches `../pq-crypto/native`, so that crate builds only inside
the workspace, not as a standalone package.

## Registry crates that build native code

All are crates.io packages whose `.crate` checksum is pinned in `Cargo.lock`.
Each compiles the native sources bundled in its own package into the target
directory and links the result statically. None downloads anything at build
time, and none was redirected to a system copy in the audited build.

| Package | Version | Static libraries | Why it is in the build |
|---|---|---|---|
| `aws-lc-sys` | 0.39.0 | `aws_lc_0_39_0_crypto` | `rustls` through `aws-lc-rs` (HTTP clients) |
| `blst` | 0.3.16 | `blst` | BLS12-381 arithmetic in `rtos_block` |
| `bzip2-sys` | 0.1.13+1.0.8 | `bz2` | RocksDB compression |
| `librocksdb-sys` | 0.17.3+10.4.2 | `rocksdb`, `snappy` | storage |
| `libz-sys` | 1.1.25 | `z` | RocksDB compression |
| `lz4-sys` | 1.11.1+lz4-1.10.0 | `lz4` | RocksDB compression |
| `ring` | 0.17.14 | `ring_core_0_17_14_`, `ring_core_0_17_14__test` | `adnl` and TLS dependencies |
| `secp256k1-sys` | 0.10.1 | `secp256k1` | secp256k1 in `rtos_block` |
| `tikv-jemalloc-sys` | 0.6.1+5.3.0 | `jemalloc_pic` (link argument `-pthread`) | allocator of `rtos` (feature `jemalloc`, default) |
| `zstd-sys` | 2.0.16+zstd.1.5.7 | `zstd` | RocksDB compression |

`librocksdb-sys` runs `bindgen`, which loads the host `libclang` at build time
through `clang-sys`. The generated bindings are compiled in; `libclang` is not
needed at run time.

## System libraries

| Library | Requested by | Located by |
|---|---|---|
| `libssl.so.3`, `libcrypto.so.3` | `openssl-sys` 0.9.112 (`openssl` crate, used by `rtos` and the tools) | `pkg-config`, default system paths; OpenSSL 3.0 headers from `/usr/include` |
| `libstdc++.so.6` | `librocksdb-sys` (RocksDB and Snappy are C++) | default system paths |
| `libc.so.6`, `libm.so.6`, `libgcc_s.so.1`, dynamic loader | Rust standard library | default system paths |

## Build-time environment that can change the inputs

These variables would redirect a build to other sources, libraries or flags.
A production build runs with all of them unset; the audit fails when a build
log shows any consulted variable with a value.

- compiler and flags read by the `cc` crate: `CC`, `CXX`, `AR`, `CFLAGS`,
  `CXXFLAGS`, `CRATE_CC_NO_DEFAULTS` and their `HOST_`, `TARGET_` and
  per-target forms;
- OpenSSL: `OPENSSL_DIR`, `OPENSSL_LIB_DIR`, `OPENSSL_INCLUDE_DIR`,
  `OPENSSL_STATIC` and per-target forms, `PKG_CONFIG_PATH`;
- RocksDB: `ROCKSDB_LIB_DIR`, `ROCKSDB_STATIC`, `ROCKSDB_COMPILE`,
  `SNAPPY_LIB_DIR`, `SNAPPY_STATIC`, `SNAPPY_COMPILE`;
- `aws-lc-sys`: `AWS_LC_SYS_*`;
- `bindgen`: `LIBCLANG_PATH`, `LLVM_CONFIG_PATH`, `BINDGEN_EXTRA_CLANG_ARGS`;
- `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` (the `Dockerfile` passes an empty
  `RUSTFLAGS` by default).

## Runtime load paths

| Binary | Needs | RPATH / RUNPATH | Dynamic loading |
|---|---|---|---|
| `rtos` | `libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` | none | imports `dlopen`, `dlclose`, `dlerror` |
| `console` | same as `rtos` | none | imports `dlopen`, `dlclose`, `dlerror` |
| `secrets-vault-cli` | `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `ld-linux-x86-64.so.2` | none | `dlsym` only |
| `rtosctl` | same as `secrets-vault-cli` | none | `dlsym` only |

All shared objects resolve through the system dynamic loader and its default
search path; no binary carries a search path of its own. `rtos` is linked with
`BIND_NOW` and as a position-independent executable.

`dlopen`, `dlclose` and `dlerror` come from RocksDB's `Env::LoadLibrary`
(`env_posix.o`), which loads a plugin only when a caller asks for one; RTOS
never calls it. `dlsym` is used by the Rust standard library and jemalloc to
look up optional libc functions. OpenSSL may load its own configuration and
providers from the system OpenSSL directory, as it does for any program linked
against the system library.

The runtime image in `Dockerfile` also installs `libzstd1` and
`libgoogle-perftools4t64`. No binary needs them: zstd is linked statically and
nothing links tcmalloc.
