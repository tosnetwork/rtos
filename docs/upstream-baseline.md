# Upstream baseline and toolchain upgrade

This record holds the build and test results of the untouched upstream tree U0
(tag `upstream/u0`, commit `60298de36047b21b5cdaed7e4998aa6d579f661d`). It
separates failures that already exist in U0 from changes made in this
repository, and it measures the effect of the toolchain upgrade alone.

## Method

U0 is exported with `git archive` and built unchanged, once with its original
toolchain (Rust 1.91.1, LLVM 21.1.2) and once with the current toolchain (Rust
1.100.0, LLVM 23.1.5). The toolchain is the only difference between the two
runs. Both runs use the clean sandbox described in
[release-build-matrix.md](release-build-matrix.md), with the following setup:

- no network access beyond loopback;
- the host's `/etc/hosts` mounted read-only, so `localhost` resolves;
- the source writable, because U0's code generator and tests write into the tree;
- the build directory at the tree's default `target/` location, where the U0
  tests look for their output folders;
- all crates from the locked registry cache, offline.

Each run executes:

1. `cargo build --release --locked --workspace`;
2. `cargo test --release --locked --workspace --no-run`;
3. `cargo test --release --locked --workspace --no-fail-fast -- --test-threads=8`.

The two runs execute at the same time on one host. A test binary that runs
longer than 15 minutes is stopped and counted as failed. The test binaries
whose results differ between the two toolchains are then run three more times
each, with the workspace feature set, one binary at a time.

An earlier pair of runs had no `/etc/hosts` and a build directory outside the
tree. It failed 39 and 40 tests, nearly all for those two reasons; its results
are kept with the evidence but are not used below.

## U0 results

| | Rust 1.91.1 | Rust 1.100.0 |
|---|---|---|
| release build | passes | passes |
| test build | passes | passes |
| test binaries with a result | 141 | 141 |
| passed | 5546 | 5548 |
| failed | 17 | 15 |
| ignored | 70 | 70 |
| stopped after 15 minutes | `adnl` `test_udp` | `adnl` `test_udp` |

Every failure is present on both toolchains, or alternates between tests of one
binary on both toolchains. All of them are pre-existing failures of U0 in an
environment without external network access:

| Binary | Failing tests | Cause |
|---|---|---|
| `adnl` `test_dht` | `adnl_reset_channel`, `dht_compatibility`, `dht_multitask`, `dht_response_mainnet`, `dht_store_testnet`, `find_overlay_nodes_mainnet`, `find_overlay_nodes_testnet` | need the node's external IP address and public network nodes |
| `adnl` `test_overlay` | `test_compatibility_overlay`, `test_search_overlay_nodes`, `test_stop` | the same |
| `adnl` `test_rldp` | `rldp_compatibility` | the same |
| `common` lib | `socket_utils::tests::resolves_real_domain_google_com` | resolves a public domain name |
| `adnl` `test_tcp` | `tcp_no_server`, plus one of `tcp_no_client` and `tcp_session` | the three tests run in parallel on one fixed port (4924); whichever binds second fails with "address in use", and `tcp_no_server` reaches another test's server |
| `consensus-common` `test_adnl_overlay` | `test_adnl_overlay_quic_delivery`, then in some orders `test_adnl_overlay_delivery`, `test_adnl_overlay_network_disable_toggle` or `test_adnl_overlay_performance` | the QUIC broadcast times out while holding the shared test mutex; the tests that run after it find the mutex poisoned |
| `adnl` `test_udp` | `node_async_query` fails; two of `node_address_change`, `node_loopback` and `node_options` never finish | the binary is stopped after 15 minutes in every run |

## Toolchain upgrade

The toolchain changes no U0 result.

- The 1.91.1 run fails `tcp_no_client`, `test_adnl_overlay_network_disable_toggle`
  and `test_adnl_overlay_performance`. The 1.100.0 run fails `tcp_session` instead.
- In three reruns per toolchain, both toolchains fail `tcp_no_server`, together
  with `tcp_no_client` in some rounds and `tcp_session` in others. Both fail
  `test_adnl_overlay_quic_delivery` in every round; in one 1.91.1 round,
  `test_adnl_overlay_performance` then also fails on the poisoned mutex. Both
  fail `node_async_query`, and both stop `test_udp` at the time limit.
- In the first pair of runs, the 1.91.1 run reported `simplex`
  `test_consensus` as failed after all 13 of its tests passed. The process
  aborted at exit with `pthread lock: Invalid argument`. That binary passed on
  both toolchains in the runs used here.

The differences between the toolchain runs therefore come from test order and
from the shared port and mutex, which differ from run to run on either
toolchain.

The upgrade needed no change to the U0 source. It also needed no link or build
fix: both toolchains build the release binaries and all test binaries of the
unchanged tree. Changes in this repository are judged against U0 on Rust 1.100.0.

## Current tree against U0

The current tree (`d21d4aae`) was run with the same method, on Rust 1.100.0.

- First run, with the build directory linked into the tree as for U0: the node
  refuses its archive path because a parent directory is a symbolic link
  ("Symlink in archive path"). About a hundred database, archive and
  liteserver tests fail on that refusal.
- Second run, with no link: those tests pass. But the network tests that look
  for a `target/` folder beside the sources then fail ("no target folder
  exists"), just as U0 does without the link.

A test that fails in only one of the two runs fails because of that layout,
not because of the code. In the second run, 8555 tests passed, 36 failed and
425 were ignored, over 209 test binaries. `simplex` `test_consensus` was stopped
after 15 minutes in both runs, and `adnl` `test_udp` in the first.

Twenty-six tests fail in both runs:

| Class | Tests | Reading |
|---|---|---|
| Pre-existing in U0 | the 7 `test_dht` tests, the 3 `test_overlay` tests and `rldp_compatibility` listed above; `resolves_real_domain_google_com`; `tcp_no_server`; `tcp_session` | same tests and same causes as U0: no external network, and the shared TCP port |
| Changed since U0, test harness | `simplex` `test_consensus` (`basic`, `adnl_overlay`, `adnl_net_gremlin`, `candidate_chaining`), `test_collation` `test_single_node_collation`, `test_validation` `test_two_node_validation`, `test_restart` `..._first_commit_after_finalized` | the in-process harness never finalizes. Its finality sink does not implement acceptance ("Direct finality acceptance is unsupported"), so the sessions log errors and time out. `test_simplex_consensus_basic` fails in the same way on an untouched `main` (`79b239e7`), in this sandbox and in a plain network namespace. These tests are not part of the merge gate. |
| Changed since U0, fixed on `main` | `adnl` `test_overlay` `test_twostep_fec_encoder_large_symbols` | the test asked for repair symbols with the id of the last source symbol, which the encoder rightly refuses; `main` has since changed the test to per-neighbour ids |
| Sandbox only | `rtos_pq_consensus` `protected_seed_rejects_actual_wrong_owner`, `rtos` `configured_custody_file_binds_its_key_to_the_runtime_identity_and_fails_closed`, `rtos` `wire_batch_replies_and_admission_refusals` | the first needs a file owned by another user, which the sandbox does not have, and says so in its message. The second reads a host file outside the sandbox. All three pass in the merge-gate runs, which use a network namespace on the host file system. |

U0 failed two tests that now pass: `test_adnl_overlay_quic_delivery`, and
`node_async_query` in the first run.

No failure in the current tree comes from the toolchain, and none of the
changed failures touches the protocol rules. The protocol migration's own
conclusions rest on the conformance suites, which are recorded separately.

## Attributing later failures

`ci/failure_attribution.py` keeps this separation going for every later run.
Give it cargo test or build logs:

```sh
python3 ci/failure_attribution.py --base <merge base> <log> [<log> ...]
```

It prints one record per failing test and per compiler error location:

- the source file that defines the test, or the file the error points at;
- whether that test or file exists in U0 under the naming-migration path rules;
- the commit that introduced it, and the pull request and plan task ids
  (`Pn-nn.nn`) that commit names. When the introducing commit names none, the
  record uses the newest commit to the file that does;
- the responsibility group of the path, from the table below;
- whether the U0 results above already list the test as failing;
- with `--base`, the files changed since the merge base that the failure
  output names. A ledger or guard test usually names the file that broke it.

`python3 ci/failure_attribution.py --coverage` checks that every Rust source
file added since U0 resolves to an introducing commit, a later commit naming a
pull request or task, or at least a responsibility group. It exits 1 if any
file resolves to none of these.

<!-- attribution-groups:begin -->
| Path prefix | Group |
|---|---|
| `adnl/` | net-sync |
| `assembler/` | vm-exec |
| `block-json/` | codec |
| `block/` | codec |
| `common/` | build-libs |
| `emulator/` | vm-exec |
| `executor/` | vm-exec |
| `lockfree/` | build-libs |
| `pq-consensus/` | signer-durability |
| `pq-crypto/` | build-libs |
| `rtos/catchain/` | consensus-admission |
| `rtos/consensus-common/` | consensus-admission |
| `rtos/simplex/` | consensus-admission |
| `rtos/validator-session/` | consensus-admission |
| `rtos/tests/compat_test/` | consensus-admission |
| `rtos/storage/` | storage-recovery |
| `rtos/` | node-integration |
| `rtosctl/` | production-ops |
| `secrets-vault/` | signer-durability |
| `tl/` | codec |
| `vm/` | vm-exec |
<!-- attribution-groups:end -->

The groups are those of the workspace inventory. A group names who answers
for a failure in that path when no commit names a task.
