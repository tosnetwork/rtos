# Hardware SHA-256 transform import

Copied unchanged from the TOS reference node at
`298be03e35034100f0fa155f99f80365347f639b`, `third-party/bitcoin-sha256`, which
imports them from https://github.com/bitcoin/bitcoin at revision
`a773e1e33b349dc819b5a0edc1c7a4839dc73b48`. License: MIT (see COPYING).
`SHA256SUMS` records the import boundary and is the reference's file.

| File | Upstream path |
|---|---|
| `sha256_x86_shani.cpp` | `src/crypto/sha256_x86_shani.cpp` |
| `sha256_arm_shani.cpp` | `src/crypto/sha256_arm_shani.cpp` |
| `attributes.h` | `src/attributes.h` |
| `COPYING` | `COPYING` |

Why: the SLH-DSA verifier spends nearly all of its time in SHA-256 compressions;
the reference node reaches these transforms on x86-64 and aarch64, and the
portable compression alone made verification about 2.5 times slower than the
reference.

How they are built (`pq-crypto/build.rs`): on x86-64, `sha256_x86_shani.cpp` as
C++17 with the definitions `ENABLE_SSE41` and `ENABLE_X86_SHANI` and the per-file
flags `-msse4.1 -msse4 -msha`; on little-endian aarch64 Linux,
`sha256_arm_shani.cpp` with `ENABLE_ARM_SHANI` and `-march=armv8-a+crypto`. No
other file gets those flags. The reference adapters `slhdsa-sha256-shani.cpp`,
`slhdsa-sha256-armv8.cpp` and `slhdsa-sha256.h` in `pq-crypto/native` are copied
unchanged; they convert the SLH state layout (chaining value as big-endian words)
to the host-order words the transforms take. `slhdsa128s-sha256.c` ports the
reference's `crypto/pq/slhdsa-sha256.c` to this crate's single translation unit:
it calls the transform only after the run-time CPU probe accepts every extension
it is compiled for (SSSE3, SSE4.1, SSE4.2 and SHA; or AES, PMULL, SHA1 and SHA2)
and otherwise uses the unmodified portable compression of `slhdsa-c/sha2_256.c`.

Verification: `slhdsa128s::tests` compares the selected path with the portable
path on the same inputs and checks a FIPS 180-4 example, and the SLH-DSA vector
suites of this crate run through the selected path.
