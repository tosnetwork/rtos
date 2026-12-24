# Local C++ / Rust interop runners

## Fixed scenario inventory and serial execution

`scenario_catalog.json` records named scenarios, assertion scope and native
control dependencies. Inspect with `python3 ci/interop/scenarios.py list`, or
expand a selection with `python3 ci/interop/scenarios.py plan necessary-low-weight-mixed`.
The planner orders controls before mixed cases and refuses unknown selections,
cycles, missing drivers and additions/removals in the fixture-source inventory.
This inventory does not prove every parameter combination is represented.

The `rotation_v1` adapter runs rotation, exact-weight, necessary-low-weight
control/mixed pairs and member2/member5 original-database restart. The `matrix_v1` adapter adds all five four-member compositions, three/six-member
healthy and threshold control/mixed cases, and six-member low-weight-majority
cases. The observer-budget control/mixed pair pauses two active successor
members while both retired observers remain responsive; it requires a bounded
stall, same-PID recovery, and native/Rust successor role evidence. It shares the
original240-second rotation deadline and requires all four authenticated signers
in both epochs. This does not inject invalid old-group votes. Eight packet cases cover partition,
loss, reorder and duplicate for retained2/joining5; each uses12 seconds of declared
impairment and the existing180-second recovery budget after rotation. Supply
`--socket-mark-library` and `--socket-mark-build-record` for packet selections.
The build JSON names `source`, `library`, and `source_meta`/`library_meta` objects
with `bytes` and `sha256`; both paths and content must match the current fixture
source and supplied library before any suite directory is created. The suite
hashes that C source, library and record along with its other inputs.

Three partitioned restart cases use the same native library provenance:
`partition-restart-member2`, `partition-restart-member5`, and
`below-quorum-restart`. They keep isolation through SIGKILL and original-database
restart, with12-second holds before survivor sampling and after restart within
the existing180-second recovery budget. The new process must remain isolated,
increase native drop counters, and recover its own vote and MC/WC creators with
matching full states after restoration. Below-quorum restart gives member2
weight30 and each other active member10: survivors have30 of60, below quorum40.
It requires4 seconds settling and12 seconds of responsive stalled finality,
then recovery without changing the original committee. A historical certificate
is not counted as new finality during the stall. Generic rotation dependencies
remain controls for rotation, not native controls for each injected restart.

Source ACK cases `source-ack-sync-eio` and `source-ack-write-enospc` target one
owned authenticated current-masterchain source store. Supply
`--source-ack-fault-library` and `--source-ack-fault-build-record`; the build record
uses the same source/library path, size and SHA256 checks described above.
The native syscall refusal must leave the original source pending across SIGKILL,
then recover its ACK after reopening the original database without injection.
Acceptance binds the retained source bytes, recovered ACK/reference, native error
marker, process identities and fresh vote/MC/WC participation, within the original
180-second recovery budget. These are syscall interposition tests, not physical
media failures. Combined cases `source-ack-partition-sync-eio` and
`source-ack-partition-write-enospc` additionally require both packet-library
arguments. They bind the ACK refusal and partition to the same original
180-second budget, process and checkpoints, and retain both native counter
samples. The source IO fault is removed before restart while packet isolation
continues through the restarted-process hold.

The `source-ack-intent-before-write`, `source-ack-intent-after-partial-write`
and `source-ack-intent-after-fsync` selections add an explicit intent cut to the
ACK sync-EIO and partition recovery scenario. They retain the empty file, exact
half-written prefix or complete synced record respectively, and require normal
replay to complete the original certificate after restart. The original record,
completed proof, stopped-process marker and disarmed injection are checked
against the same session, slot and candidate. Supply both ACK and packet library
arguments. All stages share the original180-second recovery budget.

Source retention cases `source-retention-before-write`,
`source-retention-after-partial-write` and `source-retention-after-fsync` stop
one owned source write before its commit rename. Supply
`--source-retention-cut-library` and `--source-retention-cut-build-record` with
verified native source/library provenance. The adapter checks the interrupted
prefix, original source identity, recovered ACK/reference and fresh participation
after reopening the original database. Only the existing three replay hints may
be reconstructed for writes that had not completed; the source body and certificate
remain exact. Recovery retains the original180-second budget.

Packet completion additionally requires native netem counters demonstrating
traffic effects (drops for partition/loss, traffic with zero drops for reorder),
a fresh surviving quorum, restored own vote and both chain creators, unchanged
process identity, and retained queue removal in a fresh namespace. The saved
statistics must match the semantic receipt. Native driver checks still verify
actual block/state/certificate content. The generic rotation control dependency
is not a native run of every individual packet impairment. Other entries
remain `unintegrated`; selecting any of them refuses the entire suite before
creating runtime directories. An omitted selection means the entire catalog,
so `run` currently requires an explicit supported selection.

```sh
"$CPP_PYTHON" ci/interop/scenarios.py run necessary-low-weight-mixed \
  --cpp-python "$CPP_PYTHON" --snapshot "$CPP_SNAPSHOT" \
  --profile-template "$EXPLICIT_BASELINE_PROFILE" \
  --rust-node "$RUST_NODE" --rust-revision "$RUST_REVISION" \
  --validator-preparer "$VALIDATOR_PREPARER" --block-checker "$BLOCK_CHECKER" \
  --output "$FRESH_SUITE_OUTPUT"
```

The template supplies schema, C++ revision, global version, consensus options
and AUTH network tag. The adapter rebuilds scenario weights and membership,
uses a fresh timestamp, freezes complete MC/WC Genesis identities before startup,
and gives each invocation a fresh user/network namespace. Scenarios run serially;
control failure prevents the dependent mixed run. The original rotation240s,
activation120s and recovery180s budgets are fixed for rotation. Matrices retain
their original180-second total deadline, including threshold pause/observation/
recovery. Four-member matrices with a C++ source enable WC creator history;
three/six-member and all-Rust matrices retain their supported direct sampling.
No arbitrary extra flags,
existing runtime-directory reuse or automatic retries are accepted.

`suite.json` retains source/binary/profile hashes and completed scenario result
hashes; each invocation retains its command, exit and log. Existing native driver
checks still authenticate certificates, bodies and states. The adapter additionally
requires successful exit and scenario-specific semantic receipts. It does not
accept externally supplied result files. `selected_scenarios_passed` applies only
to that selection; missing adapters and the separate replay, seven-day follower,
fuzz, review and release gates remain open. `plan` is always `not_executed`.

## Baseline and bootstrap

The active C++ reference and default version-16 profile are pinned to `ed8e0a80bdafede324d97b041fa4174e0a5dce33`. The frozen profile retains the native-generated masterchain/workchain Genesis identities from `5af405d`; the newer reference has identical production and genesis sources, with documentation-only changes. Previous `5af405d`, `8812403` and `8f083dc` snapshots require explicit matching historical profiles; their results do not qualify the current reference. The baseline selection establishes test inputs; full runtime and release qualification remain separate.

The snapshot pins the executable's reported commit, copies the C++ programs,
checks their SHA-256 values, and exports the matching test sources. Supply a
clean C++ checkout at the requested revision and its existing build directory:

```sh
python3 ci/interop/cpp_snapshot.py \
  --cpp-source "$CPP_SOURCE" --cpp-build "$CPP_BUILD" \
  --revision "$CPP_REVISION" --output "$CPP_SNAPSHOT"
```

The snapshot's detached Git reference uses the input checkout's object store.
Keep that checkout available while running the existing C++ control runner.
Use the C++ test environment's Python (3.14 or later) with its dependencies:

```sh
"$CPP_PYTHON" ci/interop/cpp_control.py \
  --snapshot "$CPP_SNAPSHOT" --output "$CONTROL_OUTPUT" --base-port 55300
"$CPP_PYTHON" ci/interop/mixed_bootstrap.py \
  --snapshot "$CPP_SNAPSHOT" --rust-node "$RUST_NODE" \
  --output "$MIXED_OUTPUT" --base-port 55400
```

Each output directory must be new. The runners generate independent test
Genesis states and public deterministic PQ test identities through the existing
C++ harness. They do not load an existing validator identity or reset an
existing node. The bootstrap stage runs three C++ validators, reserves the
fourth identity without starting its C++ process, and starts Rust with signing
disabled. It requires Rust to serve a native masterchain state at or beyond the
minimum height whose block identity and state root match all C++ observers,
with every observer pinned to the generated Genesis. A bounded history of C++
checkpoints permits a lagging Rust observer. This does not prove Rust signed,
validated every candidate, or produced a block; bootstrap does not close the
mixed-validator gate.

To exercise active signing, build both programs with the explicit isolated
signing feature and use the default TOSed8e0a80 C++ snapshot. The same
reference can also be selected explicitly with `--cpp-revision ed8e0a80bdafede324d97b041fa4174e0a5dce33`:

```sh
cargo +1.100.0 build -p rtos --bin rtos --bin interop_validator_prepare \
  --features isolated-consensus-signing --locked
"$CPP_PYTHON" ci/interop/mixed_bootstrap.py \
  --snapshot "$CPP_SNAPSHOT" --rust-node "$RUST_NODE" \
  --validator-preparer "$VALIDATOR_PREPARER" \
  --output "$ACTIVE_OUTPUT" --base-port 55600 --timeout 180
```

This mode starts two C++ validators and Rust in a four-member committee. The
remaining C++ identities never start, so C++ alone cannot form a quorum. Fresh
public deterministic transport/PQ identities are bound to the generated
Genesis; offline preparation creates the matching MC and shard session journals
before Rust starts. Existing configurations/databases are refused. Independent
test shards use separate explicit journal owner directories. This isolated
provisioning is not an operator custody or committee-rotation implementation.
The native Param29 carrier version 5 is admitted with T0 wire format; it remains
distinct from the Param30 Simplex protocol version 2.

An active result requires both C++ nodes and the Rust native served state to
match the same block identity and state root at or beyond the minimum height.
This measures required Rust participation in chain progress. It does
not close the full mixed-validator gate or prove every transaction/state profile
and every Rust leadership case.

The original bounded MC4 result demonstrated required Rust voting participation.
The preparer now includes enabled workchains whose first shard descriptor is
not yet in Genesis, and explicitly provisions current and immediate-successor
sessions of the initial set. It refuses a separate next validator set; this is
not live key rotation. RTOS advertises software version 17, matching TOS
`5e1418b6` in `common/global-version.h`. The historical native pin `ae2f4f74`
advertised version 16. Unknown capability bits or an above-ceiling version
produce an upgrade diagnostic while collation continues. The optional block
`gen_software` stamp remains diagnostic under native validation.
Both collation and validation construct transaction execution rules from the
same authenticated chain configuration (version and capabilities), including
versions below the local software ceiling. The software stamp does not select
transaction execution rules.
`above-ceiling-v17-template.json` exercises admission against the historical
native `ae2f4f74` version-16 ceiling. Its test scope is admission behavior.
Use it as `scenarios.py run matrix4-cpp2 --profile-template <template>` with the
usual explicit binaries/snapshot/output; the adapter first runs native control,
creates fresh Genesis and requires every declared MC/WC creator and full states.

To require a Rust-created block with matching applied-state checkpoints:

```sh
"$CPP_PYTHON" ci/interop/mixed_bootstrap.py \
  --snapshot "$CPP_SNAPSHOT" --rust-node "$RUST_NODE" \
  --validator-preparer "$VALIDATOR_PREPARER" --block-checker "$BLOCK_CHECKER" \
  --require-leadership --min-height 4 --cpp-count 3 \
  --output "$LEADERSHIP_OUTPUT" --base-port 55600 --timeout 180
```

All three native RPCs must report the same produced masterchain block and
applied state. The independent BOC checker authenticates file/cell/header/state
update hashes and reads `BlockExtra.created_by` from the body. Acceptance also
requires the creator to equal Rust's authenticated validator ID and the
corresponding local collation success log. With `--cpp-count 3`, C++ alone has
quorum, so height progress is insufficient; leadership verification is mandatory.
With the default two C++ nodes, Rust is also necessary for quorum. Complete
transaction profiles, both mixed directions, workchain leadership and rotation
remain separate acceptance requirements. Preserve shutdown receipts: a forced
process stop is not an orderly-shutdown or recovery qualification.

`overlay-node-vector.cpp` uses the production C++ TL serializer to generate
the two wire fixtures in `adnl/src/overlay/testdata/`. The adjacent JSON pins
the reference revision. Run it against that revision's generated TL headers,
`tl-utils`, `tl_api`, and `tdutils` libraries when updating the fixtures; retain
the exact compiler command and library hashes with the run evidence.

## Private observer and Plumtree follower

`testnet-v17-private-observer.json` declares four members with three
workchain validators and Simplex protocol version 2. Each workchain session
therefore has one total-set member outside its committee, which joins the
session's private overlay as an observer. The frozen Genesis selects member 1
as the observer of the first workchain session, so `--cpp-count 1` makes that
observer a Rust node and `--cpp-count 2` makes it the native node (control).
The driver also starts one Rust full node that is in no validator set. A
validator advertises that it does not receive Plumtree broadcasts, as the
reference original sender does, so without such a node public and fast-sync
Plumtree carriers have no receiver.

```sh
"$CPP_PYTHON" ci/interop/mixed_matrix.py \
  --snapshot "$CPP_SNAPSHOT" --genesis-profile ci/interop/testnet-v17-private-observer.json \
  --cpp-count 1 --rust-node "$RUST_NODE" --validator-preparer "$VALIDATOR_PREPARER" \
  --block-checker "$BLOCK_CHECKER" --rust-revision "$RUST_REVISION" \
  --verify-certificates --verify-workchain --masterchain-creator-history \
  --output "$FRESH_OUTPUT" --timeout 240
```

Besides all four masterchain creators and matching masterchain and workchain
states on every endpoint, the run requires `private-observer.json` to show:

- a Rust member that created an observer group for a workchain session it was
  not provisioned to sign;
- candidates received from the private overlay in that session;
- at least two natively checked workchain blocks that the observer group
  accepted as final (`state_resolver_cache.prune_finalized`); none of them
  created by the observer;
- Plumtree carriers published by that member;
- Plumtree deliveries on the follower, which also reached a masterchain block
  that every validator endpoint reported. Each delivery is attributed to its
  signer: no delivery may be unattributed, some must be Rust-signed and, with
  native validators, some must be native-signed.

With `--cpp-count 2` the observer is native. Its receipt in
`private-observer.json` comes from its consensus directory, which the native
node names `...<cc>.<session>.observer.<key>`, and from its session-logs: each
accepted block's slot gives its leader, and each Rust committee member logs
its own index in the session. The receipt is complete when the native
observer accepted at least two blocks led by Rust members.

`testnet-v17-private-observer-rotation.json` is the same network with a
60 s shard catchain lifetime, so workchain sessions rotate during the run and
each one has its own observer. Besides everything above, the run (same
command, `--cpp-count 1`, a longer `--timeout`) requires
`observer-rotation.json` to show:

- Rust observers that closed the loop in at least two distinct workchain
  sessions;
- a Rust member that closed an observer loop in session cc, logged that
  observer's retirement, and accepted natively checked blocks of a later
  session that it started as a validator or observer;
- a Rust observer that the driver stopped by the stop signal right after it
  first closed a loop and started again on the same database, which closed
  an observer loop again after the restart (the driver writes a restart mark
  into its log, and the receipt reads only the log after it).

The node log keeps Plumtree deliveries, sends and local publications at debug
level under the `plumtree` target. A delivery and a publication name the same
source. A source that a Rust node published is Rust; the only other publishers
are the native validators, which sign with one source per public overlay, so
any other source is native unless there are more of them than that, or the
follower published it itself.

## Two-implementation network peers

`net_peer/net-peer.cpp` runs the reference node's production ADNL, DHT, QUIC
sender, overlay manager (with the validator engine's buffer limits) and RLDP2
in one process. `adnl/examples/interop_net_peer.rs` composes the Rust ADNL
node, DHT, T0 overlay node, QUIC transport and RLDP node the way the node
network does, including its DHT discovery and address republication. Both take
the same command line and only record observations as JSON lines; the drivers
below compare them. Build the native peer against the pinned reference build
(the checkout must be clean and at `ci/conformance/VECTOR_REFERENCE`):

```sh
python3 ci/interop/net_peer/build_net_peer.py \
  --cpp-build "$CPP_BUILD" --out "$NET_PEER_BUILD"
cargo build --release -p adnl --example interop_net_peer
```

The build writes `manifest.json` with every compiler command and the hashes of
the peer source, the linked libraries and the executable. The reference node
does not link RLDP2, so its sources are compiled from the same checkout.

`net_peer_matrix.py` runs a native member, a Rust member, a Rust intruder that
probes the native member and a native intruder that probes the Rust member, once
with the native member and once with the Rust member as the only static DHT
node. It requires, in both directions: the other implementation's ADNL address
resolved from the DHT; its node found among the DHT-published nodes of the
shard public overlay; `overlay.ping` over that overlay and over the fixed-member
overlay answered; and pings over an overlay the target does not have, and from
the intruder over the fixed-member overlay, never answered, each started only
after the same target answered that sender over the public overlay. With
`--controls`, each topology is rerun with the members admitting the intruders
and with both members creating the same "wrong" overlay; a control passes only
if exactly the checks of the violated rule fail.

```sh
python3 ci/interop/run_network_namespace.py python3 ci/interop/net_peer_matrix.py \
  --cpp-peer "$NET_PEER_BUILD/net-peer" --rust-peer "$RUST_NET_PEER" \
  --out "$OUT/dht-overlay" --scratch "$SCRATCH/dht-overlay" --controls
```

`rldp_cross_matrix.py` makes both peers query each other over RLDP2 after DHT
discovery: answers from empty to 4 MiB at their exact answer limit (the
`rldp.answer` envelope included) and one byte below it for both TL byte forms;
a server delay inside the ten-second query deadline and one beyond it; the
answer cases again under 10% loss and 5 ms delay on loopback; and a Rust RLDP v1
query to the native peer. The reference removed RLDP v1, so that query must stay
unanswered: v1 has no cross-implementation counterpart.

```sh
python3 ci/interop/run_network_namespace.py python3 ci/interop/rldp_cross_matrix.py \
  --cpp-peer "$NET_PEER_BUILD/net-peer" --rust-peer "$RUST_NET_PEER" \
  --out "$OUT/rldp" --scratch "$SCRATCH/rldp"
```

The T0 node network itself downloads over QUIC; its RLDP branches serve only
non-T0 overlays, and the reference validator engine does not start RLDP2. These
matrices therefore qualify the RLDP2 transport between implementations, not a
T0 node path that uses it. `--scratch` holds the peers' databases and can be
deleted after the run.

## Compare operator RPCs at one block

Run the following check inside the same local network namespace as two
already running nodes. Both must serve the same chain on loopback with the
default readiness threshold. The test chain must record creator statistics.
Select a positive masterchain height applied by both nodes, preferably one
below the lower ready head. Supply each binary's actual build values from
`--version` independently of the HTTP replies. The C++ program prints
`Commit` and `Date`. Rust prints `COMMIT_ID` and `COMMIT_DATE`. Pass the
literal `null` for an individual field only if that build recorded no value
of the specified shape.

```sh
python3 ci/interop/operator_readonly.py \
  --cpp "http://127.0.0.1:$CPP_PORT" --cpp-commit "$CPP_COMMIT" --cpp-date "$CPP_DATE" \
  --rust "http://127.0.0.1:$RUST_PORT" --rust-commit "$RUST_COMMIT" --rust-date "$RUST_DATE" \
  --seqno "$MC_HEIGHT" --out "$NEW_OUTPUT"
```

The driver issues read-only requests to distinct loopback ports. It checks
`/healthcheck` and `/readyz` on both nodes and the Rust alias `/livez`.
Each `getVersion` must report the expected ordered fields, client, build,
role `node` and integer `rpc_api` 1. Both `lookupBlock` results must identify
the same complete masterchain block. The driver sends the same fixed
`getBlockProduction` request once to each node, extracts the original
top-level `result` bytes and compares them before checking the ordered
schema, validator order, member limit and decimal counters. A missing row
is allowed as `null`. This live check needs at least one populated row.

Use a new output directory. The per-node directories retain HTTP status,
media type, bodies, JSON-RPC requests and raw result files. Success writes
`summary.json` with the matched block and result digest. Missing services,
an unavailable height, a protocol error or a mismatch fail the run. There
is no retry at a different height.

Run the local two-server tests with
`python3 -B ci/interop/test_operator_readonly.py`. They exercise the byte
comparison with the TOS production vector for a new validator without a
row, plus mismatched builds, raw whitespace, wrong block identities,
incomplete samples and unavailable services.

## Compare existing local nodes

`local_compare.py` uses a public global network configuration and at least two
existing C++ observer RPC endpoints. It creates a fresh Rust directory and
enables its RPC server on an allocated loopback port. It starts and stops only
that Rust process. Node initialization remains the operator's responsibility.

Build the node and the independent BOC checker first:

```sh
cargo +1.100.0 build -p rtos --bin rtos --locked
cargo +1.100.0 build -p rtos_api --example interop_block_check --locked
python3 ci/interop/local_compare.py \
  --global-config /data/tos-global.json \
  --cpp-rpc http://127.0.0.1:8015/jsonRPC \
  --cpp-rpc http://127.0.0.1:8016/jsonRPC \
  --rust-node "$RUST_NODE" --block-checker "$BLOCK_CHECKER" \
  --output "$COMPARISON_OUTPUT"
```

Use `--prepare-only` to validate the reference chain and write configuration
without starting Rust. Every invocation needs a new output directory. A change
to the source global configuration invalidates a running comparison.

The actual run captures matching C++ block/state observations, requires Rust to
advance at least two blocks beyond the initial checkpoint, and finds a common
height. It obtains Rust's applied state root and full block through RPC. The
independent checker verifies the full BOC file hash, cell hash, block header,
canonical block ID labels and the state update's new root against both clients'
reported applied states. The C++ observers must still agree on the matched block
ID after Rust stops. Logs and `status.json` preserve terminal success or failure;
`sample.json` retains the exact public sample locally.

This establishes a block/state checkpoint comparison. It does not qualify
active Rust voting, candidate production, quorum behavior, transactions across
all profiles or the complete mixed-validator gate. The public synchronization
configuration contains fresh transport identities and no signing profile.

## Frozen four-member matrix

`mixed_matrix.py` starts all four validators and requires each one's own
masterchain block to be accepted with matching native applied-state checkpoints
at every endpoint. Rust creators additionally require the corresponding local
collation success log. Every owned Rust process must exit normally. The node,
preparer, checker, C++ snapshot and Genesis profile hashes remain pinned during
the run. Supply the exact Rust executable revision, independently of the runner
revision.

```sh
"$CPP_PYTHON" ci/interop/mixed_matrix.py \
  --snapshot "$CPP_SNAPSHOT" --rust-node "$RUST_NODE" \
  --validator-preparer "$VALIDATOR_PREPARER" --block-checker "$BLOCK_CHECKER" \
  --rust-revision "$RUST_REVISION" --cpp-count 1 \
  --output "$MATRIX_OUTPUT" --base-port 55700
```

Use `--cpp-count 1`, `2`, or `3` for the reverse, symmetric and forward
four-member topologies; `0` and `4` run all-Rust and all-C++ validator controls.
The bootstrap DHT and Genesis generator remain C++ harness services in both
controls. An all-C++ run uses the offline Rust test-identity preparer to inspect its
committee, plus the offline BOC checker. The resulting unused journal is never
started as a Rust validator process. It downloads native block bytes through
the pinned C++ LiteServer/client, since the baseline has no `getBlock` JSON-RPC.
Run them sequentially: these deliberately public test
identities must not be active in concurrent duplicate networks. The checked-in
`testnet-v16.json` fixes time, public wallet-seed derivation, initial-set lifetime,
version, equal membership, test economics, Simplex parameters and complete MC/WC
Genesis identities. The transport, validator-ID and PQ seeds use the fixed public
`n6-validator-{transport,id,seed}-{index}` SHA-256 derivations. Each deployment
uses ML-DSA-44 consensus keys (algorithm ID 1), Ed25519 transport keys, the T0
wire profile, Param29 carrier 5 and Param30 Simplex protocol 2. The immutable
Genesis body pins the full public key descriptors as well as their identities.
Each deployment
regenerates Genesis with the frozen C++ programs and rejects a different full
identity before starting validators. `--prepare-genesis-only` performs generation
without running validator processes; it is not consensus acceptance.

The long initial-set lifetime is solely for reproducible isolated fixtures.
This profile does not qualify deployment fee schedules, version 17–19,
elections or validator-set rotation. Do not use its public
identities or wallet for a shared deployment.

Add `--verify-certificates` to require independent finality checks at every
sampled checkpoint. Rust validators expose their stored PQ proof through native
RPC. The C++ baseline's JSON-RPC does not export PQ signature sets, so its
existing `saveblkproofchain` command retains raw LiteServer responses instead.
The checker authenticates the supplied governing Genesis body against the
frozen root/file identity, derives the expected committee/session from its
configuration and the signed block header, and verifies the native ML-DSA-44
FinalCert and strict quorum. This is currently limited to the Genesis key-block
epoch; later governing epochs are refused. It checks the target certificate,
not every intermediate proof-link in an exported chain.

Requests use `reference` and `comparison` for two named native endpoints; the
older `rust` comparison field remains accepted for archived samples. Even in
single-language controls, the independent checker compares distinct endpoints,
and the runner requires matching applied states at all four endpoints.

Add `--verify-workchain --verify-certificates` to extend the same deployment
to workchain production and full-state comparison. The checker extracts shard
top block identities from the authenticated masterchain block body. For each
new workchain-0 anchor the runner obtains the full block and downloads full
states from all four validators through the pinned C++ LiteServer client,
including when the server is Rust. The checker verifies the block file/cell
hashes and header, its exact inclusion in the checked masterchain shard table,
and all four state cell roots and headers against the workchain block's state
update. State BOC serialization may differ; equality is required for cell roots.
Every member must create an anchored workchain block as well as a masterchain
block, and Rust creators need the matching local collation log. Each sample
retains native client logs and state bodies. This proves state availability and
masterchain inclusion in the initial frozen epoch, with the containing
masterchain FinalCert checked. It does not independently export a workchain
FinalCert, prove a workchain database applied cursor, or qualify set rotation.

For four-member matrices with at least one C++ process, add
`--workchain-creator-history --verify-workchain --verify-certificates` to recover
creators missed between sampled shard tops. The existing rotation collector
fetches full parent bodies and full states from all four endpoints; the checker
validates the ancestry back to the certified masterchain anchor. Rust creators
still require their local successful collation record. Historical evidence keeps
its original sample path and anchor, and uses the original run deadline and
64-link ancestry bound. This does not infer acceptance from candidate logs or
extend the timeout. All-Rust matrices currently require direct tip coverage.

## Predeclared successor rotation

`rotation_fixture.py` deploys six public fixture identities with initial members
`[0,1,2,3]` and successor members `[0,2,4,5]`. The pinned C++ Fift generator
places the declared successor in Genesis Param36 before creating the production
configuration account. The account's ordinary tock activates that set, moves the
previous set to Param32 and emits the real key-block transition. This exercises
committee replacement; it does not exercise an elector or stake application.

Supply a schema-1 profile with global ID 4, version 16, explicit Genesis time,
wallet seed label, activation delay, successor lifetime, the two member lists,
the Simplex options, the pinned C++ revision and nullable complete MC/WC Genesis
IDs. First run `--prepare-genesis-only` and then pass its `frozen-profile.json`
to the live invocation while the declared activation remains in the future.
Each output directory must be new. The original `testnet-v16.json` stays fixed.

On the current baseline, the fixture prepares signing ledgers for C++
successors declared in the frozen Genesis before any validator starts. It uses
the pinned key tool and only accepts never-started directories containing the
fixture keyring and seed. Existing state or ledgers are refused; the ceremony
receipt is retained. This is fresh fixture provisioning, not recovery of unknown
signing history.

Without Rust arguments all six processes use C++. Adding `--rust-node` and
`--validator-preparer` uses Rust members 2, 3 and 5: each active committee then
contains two C++ and two Rust members. Both epochs require all four members'
MC and WC production, six matching native applied-MC checkpoints, four complete
WC states, authenticated MC anchors and Rust creators' local collation logs.
Retired members continue observing. Every owned Rust process must exit normally.

The checker authenticates successor FinalCerts through the actual governing key
block's own certificate and complete resulting state, recursively anchored to
Genesis. Historical governing witnesses do not claim that RPC endpoints observed
that past block as their head. Both block/state bodies are independently checked;
a supplied validator list or configuration hash grants no authority.

The offline preparer requires `--include-genesis-successor` for these fixtures.
It binds only the Genesis-declared successor committees, profile, local identity,
shard/catchain coordinates and database, with expiry 600 seconds after activation.
The isolated build can then create a fresh exact session after its authenticated
key-block height becomes known. Existing or partial namespaces are refused.
The default build does not enable this fixture signing policy. This is separate
from production custody, operator key rotation and full election qualification.

Add `--interrupt-rust-member 2` (retained member) or `5` (joining member) to
continue that same network through an actual process interruption after both
creator epochs pass. The runner sends SIGKILL only to that owned Rust process,
reaps it, and requires the five survivors to agree on a newer certified MC block
whose generation time is after the interruption. It then starts the same binary
with the same configuration and database directory, without running the preparer
or repairing data. Fresh RPC observations from all six processes must agree;
the restarted member must create both a new certified MC block and a newly
anchored WC block, with matching post-restart collation logs and full WC states
from all four active members. Recovery observations and both process identities
are retained in `recovery/recovery.json`; the restarted process has a separate
`node-restart.log`. `--recovery-timeout` bounds this combined recovery phase
(default 180 seconds). The final normal shutdown limit remains 20 seconds per
Rust process. A process interruption does not simulate a power failure.

Native C++ proof capture must retain its exact-target `finality.complete`
receipt as well as all numbered responses. A zero client exit code alone is
insufficient: the pinned client can log a capture rejection and still exit zero.
The rotation runner stops collecting the initial phase once its required MC/WC
creators are certified, and stops downloading redundant WC states once that
phase has all four WC creators. Every counted creator still needs the same
independent certificate, body and state checks. Both runner sources are retained
with hashes in each new rotation output directory.

Recovery also requires the restarted member's own validator ID in a native
FinalCert for a block generated after restart. The runner fetches that member's
stored target and governing-key certificates and verifies both with the same
independent checker. The receipt records the voting block alongside MC/WC
leadership; observing other validators' signatures alone cannot satisfy it.

Nonuniform rotation and exact weighted quorum use the same pinned six-node
rotation fixture. Optional `initial_weights` and `successor_weights` objects map
physical member indices (JSON strings) to positive integer weights; omitted
objects retain the original weight 17. Both the native PQ descriptor and its
Fift registration use the explicit weight. Every observed authenticated current
committee must match the frozen weights exactly.

The predeclared `weighted_quorum_pause: [0, 2]` case requires successor members
4 and 5 to hold exactly the pinned C++ quorum, ceil(2W/3). One useful profile is
initial {0:30, 1:10, 2:11, 3:9}, successor {0:9, 2:11, 4:10, 5:30}:
W=60 and quorum=40, rather than the strict-greater comparator 41. After all four
members in each epoch have authenticated MC signatures and MC/WC creator
receipts, the fixture pauses only its own members 0 and 2 in a fresh namespace.
A fresh MC FinalCert must contain exactly members 4 and 5, with weight 40 under
the unchanged full four-member committee. It then resumes both original PIDs
and requires new authenticated votes, accepted MC/WC creators and matching full
six-node MC / four-active-node anchored WC states within the original 180-second
fault budget. All processes are resumed in the failure path; the normal Rust
exit limit remains 20 seconds. This scenario cannot combine with packet faults
or process-restart flags. Run a native all-C++ control before its mixed variant.

This is a nonuniform four-active-member rotation on six physical nodes. It does
not qualify three- or six-active-member threshold networks, arbitrary Byzantine
faults, actual elections, or a weighted WC certificate independent of its
verified MC anchor. Old-group observers remain outside successor certificate
membership. No production signing or quorum rule is changed.

To make low-weight participation necessary, the optional initial probe uses
`initial_probe_pause: [1]` with initial weights {0:29, 1:11, 2:10, 3:10}.
After all initial MC/WC creators have been observed it pauses its own member 1.
The remaining active members 0/2/3 have weight 49; any two have at most 39,
below the unchanged quorum 40. A fresh independently authenticated certificate
must contain exactly all three. It then resumes member 1's original PID and
requires its fresh vote/MC/WC creators plus matching full states. The original
all-four-signer gate is filled only from verified probe certificates. Both this
probe and its restoration must finish before the predeclared initial epoch
ends and within the original rotation deadline. The normal successor exact
40/60 pause remains mandatory afterward. This changes the availability input
of the experiment, not quorum assembly or signature verification.

For full active committee size checks, `mixed_matrix.py` accepts a frozen
profile with `validator_count` equal to 3 or 6 and the same `shard_validators`.
`--masterchain-creator-history` also recovers missed MC creators in matrices
with a native body source. The predecessor ID comes from the authenticated block
header. Already admitted creators are traversed using hash-bound parent headers
descending from a verified Final, without claiming their finality or applied states.
Only missing creators trigger full Final/state exports; header-only cached entries
must be upgraded before admission. Each historical creator admitted needs an exact native Final proof and full state
copies from every declared endpoint. The existing `finality-witness` mode
explicitly reports `rpc_heads_checked=false`; a separate `state-copies` check
binds all endpoint bodies to that block's state update. Historical evidence is
labelled separately and never increments the common live-head checkpoint count.
The original deadline and 64-parent bound apply. Missing certificate/full-state
checks or frozen Genesis inputs are still refused; Rust creator admission also
requires its original node's exact-height successful collation log.

Three-, four- and six-member matrices with a C++ body source enable authenticated
workchain ancestry sampling. A missed creator is counted only after the native
checker verifies the exact parent body, its chain back to the authenticated MC
anchor and full states from every declared endpoint. Native receipts must report
`all_declared_states_match_block_update` and the exact committee size, including
when reusing cached evidence. The 64-link bound and original 180-second matrix
deadline remain in force; an ancestry observation alone is insufficient.

The default remains four. `--cpp-count` must fit that declared committee.
Prepare with `--prepare-genesis-only`, then use its `frozen-profile.json` for
the namespace run; both complete MC/WC Genesis identities are mandatory before
starting a non-default committee. Each declared identity must be observed as
an accepted MC creator and, with `--verify-workchain`, an anchored WC creator;
`--verify-certificates` also checks all authenticated current committee weights
against the generated 17-unit weights. Three members therefore require 34/51,
and six require 68/102 under the pinned C++ inclusive quorum rule. A healthy
full-committee result alone does not close threshold fault-budget acceptance.

A full active 3/6 profile may predeclare `threshold_fault` with
`pause_at_quorum`, `pause_below_quorum`, `settle_seconds: 4` and
`observe_seconds: 12`. The fixed three-member case pauses member2, then member1;
the six-member case pauses members1/5, then member3. Member0 remains the native
C++ proof anchor. Only the fixture's own validators in its fresh user/network
namespace receive SIGSTOP/SIGCONT. A fresh exact-threshold FinalCert must name
exactly the surviving members under the unchanged full committee. After the
additional pause, the declared four-second settling period precedes a complete
twelve-second responsive RPC observation with no finalized MC identity/state
advance; this is bounded observational evidence. All paused original PIDs then
resume and must appear in fresh authenticated votes and accepted MC/WC creator
evidence, with every active endpoint's MC/WC state checked. The entire sequence
shares the existing 180-second matrix deadline; it does not get a new recovery
deadline. A finally block resumes owned paused processes on failure. No DB or
production consensus change is made by the fixture.

The nonuniform full-six profile may declare `validator_weights` with members0–4
at6 each and member5 at30, and `threshold_fault.kind: low_weight_majority`.
Its fixed plan has `pause_at_quorum: []`, `pause_below_quorum: [5]`, and the
same4-second settling /12-second observation. Native PQ descriptors and Fift
registrations share these frozen weights. The full current total remains60
and the C++ quorum40; five low-weight members together have only30. The
fresh healthy baseline certificate must include member5 and pass the actual
weighted quorum; it is not called an exact40 certificate (the least reachable
sufficient sum here is42). Only member5 is paused and restored, and its fresh
authenticated vote, MC/WC creator evidence and every endpoint's complete states
are required after resume. CPP control precedes mixed3CPP3Rust, where member5
is Rust. Existing equal-weight plans retain their original exact-boundary gates.

A rotation profile may separately declare `observer_budget` with
`pause_at_quorum: []`, `pause_below_quorum: [0,2]`, `settle_seconds: 4` and
`observe_seconds: 12`. Both frozen committees use17-unit weights. The runner
requires all four authenticated MC signers and MC/WC creators in both epochs.
After rotation, current members are0/2/4/5 (68 total, quorum46); retired1/3
remain running observers. Pausing only0/2 leaves active4/5 at34/68 while both
observers still serve RPC and independently authenticated current-group proofs.
All four responsive endpoints must show no finalized MC identity/state advance
for the full declared window. Original0/2 then resume and must supply fresh
votes, accepted MC/WC creators, six matching applied MC states and complete WC
states on all four active members. The same original240-second rotation deadline
covers this sequence. Rust MC runtime roles are bound to the exact authenticated
certificate session; retired3 must be observer with no validator index, while
retained2/new5 are validators. CPP retired members require corresponding MC
observer startup logs. This legitimate availability/role observation does not
replace acceptance for invalid old-group votes submitted to a new group.

The `expired-member-restart` entry no longer uses its former oracle, which
required unchanged, entirely expired signing configuration to restart as a full
node. That contradicts the reference: TOS `ed8e0a80`
`crypto/pq/consensus-key-schedule.h:128–153` refuses a load plan with no unexpired
keys, and `validator-engine/validator-engine.cpp:2553–2573` treats that refusal as
a startup error. RTOS `pq-consensus/src/schedule.rs` and
`rtos/src/pq_consensus_config.rs` implement the same rule. Do not renew keys or
silently disable the validator configuration to make the old oracle pass.

Explicitly switching a stopped node to unsigned configuration is a separate
recovery case. Record the configuration change; preserve the original database,
network transport identity, captured intent/output bytes and original recovery
budget. Transport-only private keys may still be required by explicit ADNL
bindings and do not grant consensus membership. Full-state synchronization,
complete authenticated original-output recovery and absence of signing all need
runtime evidence; deleting pending files or removing the signing configuration
alone proves none of them.

The rotation driver now exposes this separate case with
`--unsigned-original-recovery --intent-cleanup-library <owned-test-library>`,
alongside member5 expiry, member5 interruption, `--expired-member-restart` and
`--partition-restart`. It records byte-exact before/after configuration, preserves
transport-only keys, checks the pre-expiry capture against the stopped node, and
executes native historical proof/full-state checks for every captured MC Final.
It rechecks the original DB directory, unsigned configuration and pending/output
path removal after those proofs. WC/Approval obligations fail closed. This is a
new explicit conversion, not automatic startup fallback.

The isolated `intent_cleanup_fault.c` library can return EIO for deletion of one
exact accepted output map while preserving its matching intent. It copies the
map and intent before the failed deletion and lets the original process continue
running to natural expiry. The driver must validate complete snapshots and
identity bindings, not just the existence of `captured`. This cut covers
accepted-but-not-cleaned work, not an unfinished pre-acceptance walk. The
`expired-member-restart` catalog entry uses it.

The catalog entry `expired-member-restart` (`rotation_v1`) runs exactly this
explicit conversion. Supply `--intent-cleanup-library` and
`--intent-cleanup-build-record` (the same source/library path, size and SHA256
record as the packet library, naming `rtos/src/tests/intent_cleanup_fault.c`)
alongside the packet-library arguments, and a node built with
`interop-publication-capture`. The fixed arguments are member5 expiry and
interruption, `--partition-restart`, `--unsigned-original-recovery`,
`--unsigned-workchain-originals` and `--require-workchain-approval`; no source
ACK fault is injected. Before SIGKILL the driver freezes the original process
with SIGSTOP and kills it only where every pending intent already has its sealed
output set. An unsealed intent is an unfinished pre-acceptance walk that this
path cannot authenticate, so the driver resumes the process and retries within a
bounded ten-second window inside the original budget; it never edits or skips
an intent. The adapter requires: the expiry and restart sharing one 180-second
budget; the cleanup capture before natural expiry; the frozen frontier equal to
the captured original obligations; a retained Approval obligation; native WC
proofs for every output of every retained set; the byte-exact configuration
conversion removing only `pq_consensus` and `validator_keys`, with prepared
authority and key files unchanged; survivor-only (0/2/4, weight 51) certificates
and creators in at least three progressing samples over 12 seconds after restart,
with all six endpoints, including retired observers 1/3, at the same applied
state; and no collation in the restarted member's log.

The distinct `signer-expiry` below-quorum scenario is integrated: an expired
member remains in its original process while another member is restarted. Its
successful observations do not establish expired-only custody cold startup.


For development of WC output evidence, the default-off
`interop-publication-capture` feature can export original carrier/body bytes after successful
live acceptance. Set `RTOS_TEST_PUBLICATION_CAPTURE` to an
owned evidence directory; arm its `selector` with the exact process PID and WC
session on separate lines. `publication_capture_arm.py` selects a session by an
already checked block's exact callback observation and runtime binding. Capture
is limited to 128 unique rows, 16 MiB per row and 64 MiB total per process.
A `failed` marker invalidates the capture. The schema-5 decoder preserves the
original body and carrier bytes and rejects altered checksums/source receipts.
The schema envelope uses synthetic record ID 1 and is never inserted into the
outbox; its receipt says `after_live_acceptance`, not database sync. The callback
is an observation, not independent proof: capturing or decoding does not prove
Final/Approval validity, complete original obligations, state equality or recovery.
Those require the native checker and original-frontier checks separately.

`sealed_workchain_outputs` validates the complete captured WC0 full-shard output
list without dropping Approval entries; `verify_sealed_workchain_requests` then
runs the existing native request verifier for every declared obligation and the
exact Final trigger. The sealed digest binds intent metadata, not the output list:
callers must first bind the original file bytes to the stopped node's capture.
`workchain_original_evidence.verify_workchain_intent` constructs exact parent
chains from captures, fetches fresh states from every declared source, and runs
the native checker under the original deadline. `complete_unsigned_originals`
accepts explicit WC inputs and retains its common original-DB/config/cleanup
checks. The default mode supplies MC evidence. Explicit
`--unsigned-workchain-originals` selects bound captures, a historical checkpoint
and the complete successor state-source mapping, then supplies WC evidence.
Neither a planned request nor a standalone carrier proof qualifies recovery.

`workchain_recovery_inputs.select_workchain_inputs` selects a checkpoint for the
complete original frontier with an exact original-PID/session capture binding.
It bounds checkpoint candidates and bytes, preserves the caller's deadline, and
can require an original Approval obligation. Its exclusive selection receipt
records provenance only; it does not grant native proof or recovery qualification.
The CLI option requires `--unsigned-original-recovery` and its existing member5
expiry, cleanup-library and partition-restart prerequisites. The node must be
built with the default-off `interop-publication-capture` test feature. It arms the
exact checked WC session before expiry, targets that session's cleanup output,
and disarms capture when an original obligation has been retained. MC refusal
observation and the original recovery deadline remain bound to the original
process. Every capture/proof helper is hashed and frozen with run sources.

`--require-workchain-approval` (only with `--unsigned-workchain-originals`)
arms the cleanup library's Approval retention: the selector's third line
`approval` makes it retain only an output set that carries an Approval
(non-final) obligation and delete Final-only sets normally, and the input
selection then requires that Approval. A run that never retains such a set
fails closed; nothing is relaxed. This selection is not itself a live recovery
qualification. The finite
93dce run covers one original WC Final on retained ecb Rust/TOS ed8; it does not
grant current-TOS or all-Approval-set recovery qualification.

### Mixed leader and vote-role matrix

`testnet-v17-role-matrix.json` (and the same frozen Genesis pinned to TOS
`5e1418b6` in `testnet-v17-role-matrix-5e1418b6.json`) runs `mixed_matrix.py
--cpp-count 2` with members 0/1 native and 2/3 Rust at weights 20/30/25/15
(quorum 60 of 90; neither implementation finalizes alone). After the usual
creator phase, `role_matrix_fixture.py`:

- checks every authenticated final certificate against the leader schedule
  `order[slot / slots_per_leader_window % n]`, where the block checker reports
  the verified session order; an empty candidate is checked at its parent slot;
- requires every verified final weight to be the session-weighted sum of
  distinct signers, at or above the weighted quorum;
- stalls native member 1 (live weight exactly 60) and then Rust member 2 (65)
  with SIGSTOP: both native logs must skip-certify every slot of a whole window
  led by the stalled member, without its signature, the live Rust members must
  broadcast Skip for those slots, and a later window must finalize; the member
  must then sign and lead again;
- pauses members 1 and 2 (35 of 90 live) for 12 seconds of held finality, then
  requires fresh authenticated blocks from all four leaders after resume;
- applies whole-loopback 300 ms delay, 100% duplication and reordering, each for
  12 seconds: blocks finalized meanwhile pass the native checks, duplication and
  reordering keep finality, and full rotation resumes after each;
- joins every native `Obtained certificate` line and every Rust
  `broadcast_vote` trace to the verified order: each member must appear as leader
  and as Notarize, Finalize and Skip signer in both native views, and each Rust
  member must broadcast all three vote kinds.

A served final certificate may carry another valid quorum than the one the
native pool logged first; the receipt records each such case. This scenario
does not inject an invalid candidate or a slow signature verification; the
adversary matrix below does.

### Leader-window performance window

`testnet-v17-role-matrix-perf.json` uses the same Genesis as the role matrix.
It replaces the role phases with a fixed performance plan and runs with
`--cpp-count 2`, or `--cpp-count 4` for the all-native baseline. It requires
`--verify-certificates --verify-workchain --deploy-roundtrip`, and a fixed
`--roundtrip-traffic` load gives every leader cross-workchain candidates.
`traffic.json` records the load's start and end times.

After the creator phase, `leader_window_perf.py` copies each native log, then
does 8 pairs of restarts. Each pair restarts native member 1 and Rust member 2,
in alternating order. A restart is timed from the new process start to the
first certificate in native member 0's log that carries the member's
signature. The result is `performance/restart-recovery.json`.

`leader_window_perf.py sample --run DIR --output FILE` polls `/proc` for each
member's RSS and CPU time while the run is alive.

`leader_window_perf.py analyze` measures, inside the traffic window:

- finalize intervals and skip rates for each leader's language, with the
  leader taken from the verified session order;
- the candidate time after the parent and the notarize time after the
  candidate;
- MC collation time: the native collator's start-to-candidate span against the
  Rust `ASYNC COLLATED ... TIME`;
- with `--resources`, peak RSS and CPU per member.

The window is split into 3 time groups (collation uses seqno thirds). A metric
fails only when at least 2 of the 3 groups exceed its threshold:

| Metric | Threshold |
|---|---|
| Rust-leader finalize interval | at most 110% of the native one |
| Skip rate | at most 2 percentage points above native |
| Collation | median ratio at most 1.25 and p95 ratio at most 1.50 |
| Peak RSS | at most 1.5× |
| Restart recovery | at most 2× native and at most 120 s |

### Malicious member and network fault matrix

`testnet-v17-adversary-matrix.json` (and `testnet-v17-adversary-matrix-5e1418b6.json`
for the TOS `5e1418b6` reference build) uses the same frozen Genesis, committee
and weights as the role matrix. It is the network fault matrix of the mixed
harness: the success bar is interoperation of the Rust node with the local TOS
nodes (the operator build `298be03e` and the `5e1418b6` reference), not the
earlier frozen-product workflow.

Rust member 3 runs the node built with `isolated-consensus-signing` and
`RTOS_TEST_ADVERSARY_CONTROL` (`rtos/simplex/src/adversary_test_control.rs`,
absent from production builds). It reads numbered commands from its control
directory, signs with the public deterministic seeds every fixture member
uses, sends on its own authenticated overlay and writes one receipt per command.
Each command names the session it targets (the masterchain session unless a
step says otherwise); when the catchain rotates before a command runs, the
fixture issues it again in the new session. `adversary_fixture.py` then:

- sends forged certificates, one per native ban period: below the weighted
  quorum, a repeated signer, an impersonated signer, swapped signers, an
  outsider key, a quorum signed over another session, another session
  completing a short local set, and another slot. Each native node must log one
  `Dropping bad certificate` and the honest Rust member one `on_certificate:
  REJECTED` per forgery. A valid skip certificate sent the same way is the
  control and must be obtained by both native nodes and refused by nobody;
- re-signs the same events with fresh randomized ML-DSA bytes
  (`resigned_signature.py`), in the current masterchain session and then in the
  workchain session the adversary last voted in: its next own notarize and
  finalize vote are broadcast a second time with a new valid signature, and one
  valid skip certificate is sent twice, the second copy with every signature
  made again. Receipts record both signatures and the differing byte count.
  Within the log window of this step no native node may log `MISBEHAVIOR
  DETECTED`, a conflicting vote, a ban, `Dropping bad vote` or `Dropping bad
  certificate`, and none may obtain a second certificate for a re-signed event;
  each native node obtains the skip certificate exactly once, and the honest
  Rust member receives both copies, stores it once and rejects nothing, without
  `MISBEHAVIOR` or `FSM rejected vote`. Meanwhile Rust member 2 captures the
  workchain finality carriers it publishes (`RTOS_TEST_PUBLICATION_CAPTURE`, armed
  only for that session): every carrier must name each signer once and only
  committee members. Every authenticated masterchain final certificate of the
  run must name each signer once as well;
- delivers a valid notarization certificate of the adversary's own block before
  the block (300 ms early, then never broadcast and only served on request).
  Both native nodes must obtain it, resolve the same candidate and finalize it;
- slows every signature check of Rust member 2 by 15 ms for 30 seconds while
  the adversary withholds its leader window and, 900 ms and 1600 ms later, sends
  a block with a changed `gen_utime` under a valid leader signature. Native
  nodes must log `is rejected` for it, nobody may certify it, the window must be
  skip-certified, and finality must continue during and after the slowdown;
- partitions native member 1 with a port filter, then applies whole-loopback
  10% loss, 100% duplication and reordering, each for 12 seconds, with full
  leader rotation after each;
- stops the adversary for good: survivors keep authenticated finality and both
  native logs skip-certify a whole window it leads.

The native nodes ban a source for five seconds after a bad certificate and drop
all its traffic meanwhile, including valid votes and certificates. Native and
Rust members can therefore see different certificates for the adversary's own
window and skip it, and the network recovers through standstill resolution.
Neither forged nor invalid hashes may appear in any authenticated final
certificate.

### Defective FEC and compressed-candidate broadcasts

`testnet-v17-wire-fault-matrix.json` is the adversary-matrix Genesis with the
declared `wire_faults` case (`wire_fault_fixture.py`) in place of the full
matrix. Rust member 3 runs a node built with `wire-fault-injection` (which
implies `isolated-consensus-signing`; never a release node). One `wire_faults`
command withholds its next leader windows; each own slot carries one defective
broadcast instead, so each receiver meets each defect in a slot whose leader
it is, before any honest broadcast for that slot:

- crafted two-step FEC broadcasts of the honest candidate, signed by the
  adversary's overlay key: every symbol corrupted, a part as large as the
  data, empty parts, symbol ids from the member count up, a declared size one
  byte short, 56,404 one-byte source symbols, a declared size one byte over
  the authorized broadcast size (block plus collated data plus 1 MiB), and a
  negative declared size;
- candidate broadcasts whose compressed `validatorSession.Candidate` declares
  a size over the decompression limit (block plus collated data plus 1 KiB) or
  a negative one, expands to 64 times the limit (with the honest declared size
  and with the limit), declares one byte more than it expands to, is cut in
  half, is not a BOC, is longer than the limit, uses the second compressed
  carrier over the limit, as a bomb or with an unknown algorithm, or is not
  compressed at all.

Every window opens with a control sent the same ways intact: the honest
candidate as a crafted FEC broadcast, through the raw candidate path, and
re-compressed with the second carrier. Within the log window of the phase each
native node must log one `Failed to process broadcast` (FEC) or `MISBEHAVIOR:
Failed to deserialize block candidate broadcast` (payload) refusal per defect
with the reference reason (`too big part size`, `too big seqno`, `invalid FEC
parameters`, `broadcast data hash mismatch`, `invalid decompressed candidate
size`, `lz4 decompression failed`, ...); the two declared sizes no sender is
authorized for are refused silently by the source check. The honest Rust member
must refuse each defect with the same check (`Refused two-step datagram FEC
broadcast`, a data hash mismatch, or `failed to extract block info from
candidate`), and no member may refuse anything beyond the defects. No block
may be certified in a defective slot except the adversary's withheld honest
one, which it still votes for and serves to repair. Every control must reach
both native nodes through the consensus overlay broadcast and be stored by the
honest Rust member; its notarization is recorded, not required, since a
control that arrives after the first-block deadline is skipped.
All original processes must stay alive, and the peak resident memory
(`VmHWM`) of every member may grow over the phase by at most half of what one
expanded bomb would take (32 times the decompression limit, about 268 MB with
the 4 MiB block and collated limits; the case refuses to judge below 192 MiB),
and authenticated finality must resume with every leader.

### Isolated-profile signer admission

`testnet-v17-isolated-admission.json` is the role-matrix Genesis with the
`isolated_admission` case in place of the role matrix. It needs
`--production-rust-node`, a node built with default features beside the
`isolated-consensus-signing` build given as `--rust-node`. After the creator
phase, `isolated_admission_fixture.py` takes Rust member 3 (weight 15; the other
three hold 75 of a 60 quorum) through:

- baseline: it signs authenticated final certificates with custody only;
- a stop by signal, `isolated-signing-schedule.json` planted beside its session
  namespaces, and a restart of the same isolated binary on the same database.
  The node must log `refusing to choose between them`, stay up, and appear in
  no final certificate of a head produced after 4 s of settling, while at least
  three fresh heads finalize over 12 s;
- the profile moved away (into the evidence directory, never deleted): the same
  process must sign again;
- the same planted profile under the production binary: the same refusal and
  the same held-out window;
- the production binary with custody only: it must sign again.

Signers are read only from heads proven final by the native lite client and
verified by the block checker against each session's validator set, so every
judgement names validator identities. The unit test
`an_isolated_signing_profile_never_chooses_the_signer` covers what the live case
cannot reach: in a build without the isolated capability, an observer profile
and a signer-less validator beside a schedule are refused outright.

### Unequal weights, a high-weight minority and empty candidate chains

`testnet-v17-weighted-group.json` (and `testnet-v17-weighted-group-5e1418b6.json`
for the TOS `5e1418b6` reference build, same frozen Genesis) runs
`mixed_matrix.py --cpp-count 3` with members 0/1/2 native and 3/4/5 Rust at
weights 8/6/6/6/4/30: total 60, weighted quorum 40. Rust member 5 alone holds
half the weight, so no quorum exists without it. After the usual creator phase,
`weighted_group_fixture.py`:

- pauses members 2, 3 and 4 with SIGSTOP. Members 0, 1 and 5 hold 44 of 60
  with three of six signers, fewer than two thirds by count, and no two of
  them hold a quorum. Every fresh authenticated final certificate, served both
  by native member 0 and by Rust member 5, must name exactly 0, 1 and 5 at
  weight 44. The paused members must then sign fresh certificates again;
- pauses member 5 alone. The five live members are a majority by count but
  hold 30 of 60: after 4 seconds of settling, the finalized head of every
  live endpoint must hold for 12 seconds, and member 5 must sign again after
  it resumes, past the held slots;
- delays every loopback packet by 150 ms for 30 seconds, so finalization
  trails each leader's next slot and leaders propose empty candidates, then
  requires every member to lead a fresh block after the delay is removed.

The log analysis joins each native node's `CandidateReceived` events (slot,
hash, parent, leader and the referenced block of an empty candidate), its
`Obtained certificate` lines and each Rust member's own Notarize votes to the
verified session orders. Native nodes must agree on every candidate, every
candidate must come from its scheduled leader, and every empty candidate must
reference the block its parent resolves to. An ordinary candidate built on an
empty parent must continue from that block's seqno. Native nodes must notarize an
empty candidate proposed by a Rust leader, every Rust member must notarize one
proposed by a native leader, an empty candidate must have an empty parent, and
an ordinary candidate on an empty parent must be finalized. Every verified
final weight is the sum of distinct signers' session weights and includes
member 5; every native certificate (Notarize, Finalize, Skip) must hold the
weighted quorum, and every native node must have formed certificates with
fewer than two thirds of the signers by count. Each Rust member's own logged
masterchain empty candidates are recorded with how many the native nodes
received.

The scenario does not exercise a validator-set change; old-group and observer
permissions across a rotation use the rotation fixture.

### Two-way candidate validation matrix

The role matrix also admits `--deploy-roundtrip` (the only version 17 Genesis
that does). `--roundtrip-traffic N` then repeats both transfers of the
roundtrip N times after its proof, one confirmed send at a time: an external
message to the MC wallet that pays the WC wallet, and an external message to
the WC wallet that pays the MC wallet. Spread over many slots, every leader of
both implementations includes externals and cross-workchain messages.

```sh
"$CPP_PYTHON" ci/interop/run_network_namespace.py "$CPP_PYTHON" ci/interop/mixed_matrix.py \
  --snapshot "$CPP_SNAPSHOT" --genesis-profile ci/interop/testnet-v17-role-matrix.json \
  --cpp-count 2 --rust-node "$RUST_NODE" --validator-preparer "$VALIDATOR_PREPARER" \
  --block-checker "$BLOCK_CHECKER" --rust-revision "$RUST_REVISION" \
  --verify-certificates --verify-workchain --masterchain-creator-history \
  --deploy-roundtrip --roundtrip-traffic 12 --output "$RUN" --timeout 360
python3 ci/interop/cross_validation_matrix.py --run "$RUN" \
  --exporter "$CPP_BUILD/test/conformance/conformance-validate-export" \
  --cpp-validator "$CPP_BUILD/test/conformance/conformance-ref-cli" \
  --rust-validator target/release/examples/validate_conformance \
  --printer target/release/print --output "$MATRIX" \
  --require-kind rust/workchain/external --require-kind rust/masterchain/cross_workchain
```

`cross_validation_matrix.py` replays the finished run offline. The reference
exporter rebuilds every finalized MC and WC candidate's validation context
from a native member's archive packages; the reference and the Rust
`ValidateQuery` validate the same context lines and must print identical
verdicts. The contexts rebuilt from a Rust member's archive must name the
same candidates and inputs; only the collated data may differ (shard top
descriptions come from each archive's own proof links), and those contexts
must be accepted by both as well. Each block is attributed to the
implementation of its creator and classified as empty, with transactions,
externals, internal or cross-workchain messages. For each producer and chain,
two genuine candidates (messages first) are corrupted with every applicable
defect of the exporter's table; both validators must refuse each one with the
same reason class. `--require-kind IMPLEMENTATION/CHAIN/KIND` makes a block
kind mandatory. The exporter and reference validator must be built from the
run's C++ revision.

Corrupted contexts carry Merkle proofs of only what the reference read
before it refused. A validator that checks in another order meets a pruned
cell instead, so the matrix also compares the order of the checks; the
`mixed-v17-cross-validation` validate family keeps those rows.

### The local network's own configuration

`testnet-v17-local-network.json` reproduces the configuration of the local TOS
network. It names the `local-network-v17` Genesis economics (the native
validator-economics Stage A profile with a 600 s elected set opened 300 s
early, deployment gas and forwarding prices and a 10^9 TOS masterchain
wallet), the network's Genesis time 1796804463 and its AUTH network tag. The
native generator then produces the network's own workchain zero state, so
ConfigParam 12 is byte-identical. Every other parameter that the live
configuration and this Genesis both carry is byte-identical too, except the
validator set (ConfigParam 34). `test_local_descriptor.rs` checks this
against the configuration of a real key block of the network.
`testnet-v17-local-network-governance.json` adds the one-round voting setup,
which changes only ConfigParams 9, 10 and 11, so `--config-change` can switch
ConfigParam 25 under the network's own prices. Both profiles admit
`--deploy-roundtrip` and run the two-way candidate validation matrix above.

`--config-change capabilities` switches the network's version profile itself.
It makes a critical proposal, because ConfigParam 8 is listed in ConfigParam
10. The proposal keeps global version 17 and clears the version-reporting
capability (0x1ee becomes 0x1e6). Both native members vote for it.

After the follow-up traffic, the fixture reads every masterchain header from
the proposal onwards. Each header up to the key block that installs the value
must carry the creator's software version, and every later header must omit
it. The fixture refuses the run otherwise, so an implementation that keeps
reporting, or stops early, fails the run. Plain `--config-change` is the
ConfigParam 25 change, as before.

### Target-contract corpus

The local network deploys none of the pool, Agent Account, Task Escrow or
operator wallet contracts that the target contract list (the epoch-8 zero
state plus the contracts of the tos-ops #97 profile) names. `--contract-corpus`
(with `--deploy-roundtrip`) deploys them on the same-Genesis mixed run after
the roundtrip traffic and drives each through its operation set, one
confirmed send at a time (`contract_corpus_fixture.py`):

- wallet v3 and the Genesis simple wallet: self-deployment by an external
  StateInit after a credit-only funding, deployment by an internal StateInit,
  send modes 0, 1, 2, 3, 16, 64, 128 and 160, four messages in one external,
  action-phase failures, bounces from a missing account and credit-only
  account creation;
- the single-nominator pool and its validator controller: deployment by the
  operator wallet, deposits, withdrawals (also by the `w` comment), new-stake
  and recover-stake forwarded to the elector and the elector's answers,
  controller rotation after which the old controller is ignored, raw sends,
  code upgrade and every owner and controller refusal;
- the Agent Account: deployment, controller native send, task send, deploy
  send, checked contract call, sequence cancel, owner policy update and
  controller rotation, the owner-path refusals and a failure after
  acceptance;
- the Task Escrow: claim, accept, result, settle with and without an attestor
  signature, cancel, reject, dispute, resolve, timeout of an open and an
  accepted task, attestor rotation and revocation and every refusal the
  internal path reaches.

The codes are the reference SDK's frozen constants
(`contract-corpus-codes.json`); `ci/conformance/target-contract-sources.json`
binds each to the FunC source that rebuilds it. Every send is recorded in
`contract-corpus/steps.json`. The fixture then captures the masterchain window
that carries the corpus from a native liteserver with
`ci/conformance/local_network_txn_capture.py`. Offline,
`local_network_txn_replay` requires every Rust transaction to equal the block's,
`local_network_txn_reference.py --family contract-corpus` requires identical
native effects and writes the `contract-corpus` txn family, and the two-way
candidate validation matrix validates every block of the run.
`ci/conformance/contract_corpus_report.py` maps every recorded send to the
transactions it caused and fails when a required outcome of a contract kind
(each refusal exit code, deletion, bounces, the post-acceptance failure) is
absent. External messages refused before acceptance never reach a block; the
executor variant families cover them. Three paths stay outside a live run: a
successful election stake (it needs a validator key's election signature, so
the elector's refusal and return are what the pool receives), and the escrow's
dispute timeout and submitted-result timeout (seven days and at least an
hour of review).

```sh
"$CPP_PYTHON" ci/interop/run_network_namespace.py "$CPP_PYTHON" ci/interop/mixed_matrix.py \
  --snapshot "$CPP_SNAPSHOT" --genesis-profile ci/interop/testnet-v17-local-network.json \
  --cpp-count 2 --rust-node "$RUST_NODE" --validator-preparer "$VALIDATOR_PREPARER" \
  --block-checker "$BLOCK_CHECKER" --rust-revision "$RUST_REVISION" \
  --verify-certificates --verify-workchain --masterchain-creator-history \
  --deploy-roundtrip --roundtrip-traffic 6 --contract-corpus --output "$RUN" --timeout 420
```

### External message sizes across QUIC neighbours

`--ext-sizes 1024,1946,2765,4000,4088` (with `--deploy-roundtrip`) runs
`ext_size_fixture.py` after the roundtrip. It starts a native full node and
a Rust full node outside every validator set. Then it submits, one at a time,
a signed external message to the workchain roundtrip wallet whose bag of cells
has each listed size. Each message goes through the native full node, the Rust
full node, native member 0 and the first Rust member, with JSON-RPC
`sendBocReturnHash`. The message is padded inside the forwarded internal body.
4088 bytes is the largest bag whose `externalMessageBroadcast` (4096 bytes)
still travels as one simple overlay broadcast.

For each message the fixture records:

- whether the wallet executed it;
- whether each Rust validator pooled it, from the `ext_messages` debug line
  that names its hash;
- for each native validator, from its log during that message's window:
  - the external message broadcasts it pooled;
  - the QUIC streams it reset as oversized, with the limit in force.

The native validators need `--cpp-verbosity 4` for the pool line. A neighbour
accepts a simple broadcast only within the default QUIC allowance it grants a
peer that raised none. That allowance was 2048 bytes in older references
and is 5120 bytes once the reference sizes it for the largest simple
broadcast. On an older reference, native validators reset every broadcast
from 1946 bytes up, whichever node kind sent it, and such a message reaches a
block only through a Rust collator. Results are written to
`ext-sizes/result.json`.

`--plumtree-diagnostics` makes every Rust node log at debug level, under
the `plumtree` target:

- each full Plumtree payload it pushes, with the destination;
- each part it accepts, with the path (`push` or `repair`), the sender, and
  the age of the signed payload.

With the native full node of `--ext-sizes` and `--cpp-verbosity 4`, these
lines measure the pushes a native neighbour resets as oversized, and the
delivery latency of the eager path against the lazy (IHAVE and repair) path.

### Funded workchain deployment matrix

`matrix4-deployment-mixed` depends on `matrix4-deployment-control`. Both require
one real local genesis-wallet deployment of 1 TOS into workchain 0, in addition
to all four MC/WC creators and authenticated full states. The mixed case reuses
the completed control's frozen MC/WC Genesis identities, time and wallet seed
label; a changed control profile or different regenerated Genesis is refused.
The existing 180-second observation budget also covers the deployment.

The adapter enables `mixed_matrix.py --deploy-workchain-account`, restricted to
four-member local version-16/global-id-3 fixtures with a C++ endpoint and
Final/full-state checks. It broadcasts once and waits for the actual funded
account, expected code/data and its transaction. A timeout never retries the
transfer. This is not an operational-wallet or public-network payment tool.

The current `interop_block_check` is required: `workchain.required_transaction`
binds the account, LT and transaction hash to the authenticated WC block body.
The collector traces that exact block back from the checked MC anchor, requires
its full state from every declared endpoint and retains the Final witness.
Rust members additionally need exact root/file validation logs, or local
collation evidence for the producer bound to the authenticated block. A
broadcast, a matching height or an RPC transaction echo is insufficient.

The final receipt is still a bounded scenario result, not general mixed-validator,
queue, split/merge, recovery or release qualification. Native and Rust program
revisions remain separate from the driver revision when only fixture tools have
changed; all executables and fixture sources are fingerprinted in the receipts.

### Masterchain transaction and full-state requirements

Full MC requests may add top-level `required_transaction` with base64 32-byte
`account`/`hash` and integer `lt`, using the same native account/transaction
dictionary membership check as WC requests. The enclosing MC file, cell, header,
state update and any requested Final proofs are checked before membership.
The checked transaction is returned as `transaction` with
`block_membership_checked: true`.

`masterchain_states` optionally supplies full native state objects from every
named fixture endpoint. The existing state-copy parser checks each complete
state against the exact MC block and its state-update root, including file and
header identity. Names must equal the `references` keys, with exactly the
supported fixture count (3/4/6, default 4) and the same number of members in the
MC state's authenticated configuration. This requires `masterchain_state` for
that configuration. The result is `masterchain_states_check`; its
`all_declared_states_match_block_update` flag concerns the supplied state data.
Collection from independent physical endpoints remains the caller's duty.

These requirements are accepted for full requests and `finality-witness`, and
rejected in lightweight header/state-copy/carrier modes. Historical witnesses
keep `rpc_heads_checked: false` and do not claim that historical states were
observed as current heads. A nested state-copy result keeps
`finality_checked: false`; transaction membership and equal state copies alone
do not establish Final. A workload must separately require nonempty verified
Final certificates and every expected endpoint. No active-signing or mixed
roundtrip qualification follows from these parser fields alone.

The native MC16 recipient fixture tests exact MC membership. The MC state-copy
unit fixture intentionally labels one retained native MC1 state four times to
test parsing and name/count guards; it is not evidence of four independent
transport reads or a fresh live run.

### Same-Genesis two-leg roundtrip

`matrix4-roundtrip-control` and its dependent `matrix4-roundtrip-mixed` use the
same frozen Genesis and the existing per-case 180-second budget. The local
Genesis wallet can submit its transfer once MC1 is ready: WC0 is already
installed by the frozen Genesis, so submission does not wait for WC1. Only
explicit SDK `500 LITE_SERVER_NOTREADY` account reads retry within the same
deadline; broadcasts are never retried and other errors propagate. It funds
one WC wallet with 1 TOS; that wallet deploys one MC wallet
with 0.1 TOS. The first leg must pass the existing authenticated WC
deployment collector, including all endpoint states and every Rust member's
execution evidence, before the second send is allowed. Its proof and matching
receipt are retained in the final result. Collection can start directly from
the authenticated MC state's WC top; it still fetches the exact WC body and
every endpoint state and runs the full checker, without waiting for the general
WC history collector. Each leg is broadcast once. The receiving MC block is verified as
an historical Final witness, with actual full MC and WC states from every
endpoint. The receipt selects the exact historical target, and state collection
can start before a common RPC head reaches that target. The source WC
transaction is anchored by that MC block through actual WC predecessor bodies.

The optional full-checker `required_roundtrip: {"amount_nanotos": 100000000}`
requires both exact transaction requirements and the WC proof. It checks that
the one raw source output cell and target input cell have the same hash and
that the internal message names those WC/MC accounts, with exactly that native
coin amount and no extra currencies. Merely reserializing similar messages or
observing two positive balances cannot satisfy this link. Lightweight modes
reject a requested roundtrip proof.

The result gate requires original MC/WC creator and state progress plus the
joint proof and both-chain execution logs from every Rust member. Exact
root/file validation is preferred; an authenticated creator's collation is
explicitly labeled if its cached result bypasses that log. State retries,
ancestry, log scans and subprocess/task cancellation stay bounded by the shared
deadline. These two catalog entries increase executable inventory to 48 of 61;
that count is not a claim that every entry has passed. No whole queue,
split/merge, fault or release qualification follows from this finite workload.

## Client switch drill

`client_switch_drill.py` moves one validator from the C++ node to RTOS and
back in the middle of a running network. The validator's signing safety
state is carried by the signing fence (`docs/operations.md`, section 5),
never by a copied journal.

The committee has four equally weighted members: 0 and 1 on C++, 2 and 3 on
RTOS. With one member stopped, the other three keep more than two thirds of
the weight. The workchain catchain lifetime is shortened (`--shard-lifetime`,
60 s), so workchain sessions rotate during the drill. Masterchain sessions
keep the Genesis default lifetime and do not rotate, so member K stays
fenced on the masterchain for the whole drill and signs on the workchain.

```sh
PYTHONPATH="$RUNTIME/site-packages" "$CPP_PYTHON" ci/interop/client_switch_drill.py \
  --snapshot "$CPP_SNAPSHOT" --rust-node "$RUST_NODE" \
  --validator-preparer "$VALIDATOR_PREPARER" --member 1 \
  --output "$DRILL_OUTPUT" --base-port 56900
```

The drill stops C++ member K and reads every shard's catchain from an RTOS
peer. It then prepares member K on a fresh RTOS node, checks the node with
`--check-config`, writes the fence with `ops/signing_fence.py write`, and
starts the node. It requires all of the following:

- RTOS member K refuses every session at or below the fence;
- it opens no journal for a session at or below the observed catchain;
- it signs in a later session (a signing anchor advances);
- the masterchain keeps advancing.

The drill then stops RTOS member K, and `prove-stopped` must report that no
process holds its configs directory. It moves the C++ member's signing
ledgers aside and restarts the C++ member on its old database. That member
must fix its unknown-history fence and then sign again (its new ledger
records grow). No node may log misbehavior during the drill.

`--no-fence` is the red control. It starts RTOS member K without the fence
and records that member K opened a signing journal for a session in which the
C++ member may already have signed. The report is `drill.json` in the output
directory.
