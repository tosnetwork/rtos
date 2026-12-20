# Operating a validator: configuration, migration and signing authority

This document covers:

- which configurations and platforms the node supports;
- how to check a configuration before a start;
- how to move between node versions;
- how to stop a validator signing and prove that it stopped;
- how to move signing authority to another host or another client without
  ever signing twice.

Every step names a command. Every unsupported path is refused by the node or
by the tool, with the message given here.

The operator tool is `ops/signing_fence.py`. It needs Python 3.10 or later
and only the standard library. It reads and writes nothing outside the
configs directory, except the log file you pass to `from-log`.

## 1. Supported platforms and profiles

| Item | Supported | Otherwise |
|---|---|---|
| Platform for a signing validator | Linux x86-64 and Linux arm64 | The start is refused: `validator signing is supported on Linux x86-64 and arm64 only, not <os>/<arch>; remove the pq_consensus section to run a non-signing node here` |
| Build profile | `release` (see `docs/release-profile.md`) and the release build matrix (`docs/release-build-matrix.md`) | Not supported for validators |
| Consensus protocol | ConfigParam 30 protocol 2 | A session of protocol 0 or 1 is refused before any signer is touched |
| Shadow node (`--shadow`) | Never signs | A `pq_consensus` section beside `--shadow` is refused before any key file is opened |
| Key file filesystems | ext4, xfs, btrfs, tmpfs, ramfs, overlayfs, f2fs | Loading a key from any other filesystem is refused: the key file lock cannot be trusted there |

## 2. Configuration schema

The node reads `<configs>/config.json`. On the first run it generates that
file from `<configs>/default_config.json` and exits so that you can review
it.

- Signing is configured only by the top-level `pq_consensus` section:
  - `@type`: `engine.validator.pqConsensus`;
  - `validator_id`: base64;
  - `consensus_key_file`;
  - `keys`: entries with `@type` `engine.validator.pqConsensusKey`,
    `consensus_key_file`, `valid_from` and `expire_at`.

  Any other field in this section is refused.
- Signing state lives in two places:
  - the session databases under `internal_db_path` hold the signing journals;
  - `<configs>/pq-signing-anchors/` holds the rollback anchors and the
    optional signing fence. The node creates this directory owner-only.
- `<configs>/config.json.lock` is held by the running node. A second node
  process on the same configs directory is refused.

### Check a configuration

```sh
rtos --configs <configs> --zerostate <zerostate> --check-config
```

The check parses every section a start parses. With a `pq_consensus` section
it also:

- loads the custody: key files, key windows, and the key file lock;
- prepares the anchor directory;
- validates the signing fence.

It never opens the engine or the database.

- Exit 0 prints, for example: `configuration accepted: platform
  linux/x86_64; validator <hex>; 1 consensus keys; signing anchors <dir>;
  signing fence: none`.
- Exit 2 prints `Configuration refused: <reason>`.

The configuration lock is taken first, so a check against the configs
directory of a running node is refused as well.

## 3. Moving between node versions

- **One node version to another with the same signing journal schema
  (production schema 4).**
  1. Stop the node.
  2. Run `--check-config` with the new binary.
  3. Start the new binary on the same configs and database.

  Journals and anchors carry over unchanged.
- **A journal of another schema.** The node refuses it: `signing journal
  schema <n> is not the production schema; it is not migrated`. There is no
  in-place journal migration. Move signing authority with the fence
  procedure in section 5, so the new node starts with fresh journals only for
  sessions the old one never entered.
- **The configuration has no version field.** A field the new version
  rejects is reported by `--check-config` before the start.
- **Forbidden in every case:**
  - deleting, emptying or editing a signing journal or an anchor;
  - restoring a database, a journal or an anchor from a backup or a snapshot;
  - running an older binary that does not record the journal.

  A restored database is refused at its next open, because the anchor is
  newer than the journal. A restored anchor fences the coordinator that holds
  it. Neither restores signing authority (see `docs/key-material.md`).

## 4. Stopping signing, and proving it stopped

### Stop while the node keeps running (it stays a full node)

```sh
python3 ops/signing_fence.py stop --configs <configs> --validator <validator hex>
```

This writes a stop fence, atomically and owner-only.

- Every session refuses its next new signing decision: `signing is stopped by
  the operator signing fence`. No intent is written and no signature is made.
  That session's coordinator then stays stopped until the node restarts.
- Signed bytes already in the journal are still released as stored. They are
  not new signatures.
- A restart while the fence stands opens no signing journal.

Prove it:

```sh
python3 ops/signing_fence.py prove-stopped --configs <configs> --window 60
```

The verdict `stopped: a stop fence stands and no signing intent was recorded
during the window` means the stop fence was in place and no signing anchor
advanced for 60 seconds. Every signature is preceded by its intent, and every
intent by an anchor update. The tool exits 1 with `NOT PROVEN` otherwise.

To lift the stop, run `python3 ops/signing_fence.py resume --configs
<configs>`. Any shard entries of the fence stay in force.

### Stop the process

Stop the service, or send the node SIGTERM. Then run `prove-stopped`. With no
process holding `config.json.lock`, the verdict is `stopped: no node process
holds this configs directory`.

## 5. Moving signing authority to another host or another client

The rule: **the new signer signs only in sessions the old signer cannot have
entered, and only after the old signer has verifiably stopped.**

On the new node, the signing fence lists, for each shard, the highest
catchain sequence number the old signer may have entered. A session at or
below that number on an overlapping shard gets no validator group at all,
so nothing of it is created (no journal, anchor, database or overlay). The
node logs `refusing to create validator group for <shard> catchain <n>:
signing fence: session <shard> catchain <n> is not after the fenced catchain
<m>` and keeps following the chain as a full node. A shard the fence does not
list is refused the same way, because its history is unknown. The session
signer checks the fence again when it opens a journal, and before every new
intent.

A shard whose catchain rotates rarely keeps the new node fenced until its
next session. With the masterchain session lifetime set long, the new node
signs workchain sessions first and joins the masterchain at its next
session.

The signing journals of the two clients share no format, and nothing converts
one into the other. Nothing is copied between them. The fence makes copying
unnecessary.

### Refusals

| Path | Result |
|---|---|
| A fence that does not parse, has an unknown field, a bad shard or validator, lists nothing without `stop`, or is not a regular file | Refused at start (`--check-config` and the custody load) and by every session that would sign |
| A fence for another validator | Refused at start: `signing fence ... names validator ..., not this node's ...` |
| Lowering a fence entry, or replacing a fence of another validator | Refused by the tool: `refusing to lower the fence ...` |
| A session at or below the fence | No validator group is created for it, so no journal, anchor or database exists |
| A second node process on the same configs directory or key file | Refused by `config.json.lock` and the key file lock |
| Copying a journal or anchor directory to another host | Not supported. The copy is either refused as a restore or gives no authority; use the fence |

### Procedure: C++ validator to RTOS

1. **Stop the C++ validator**, for example with `systemctl stop`. Confirm the
   process has exited.
2. **Read the current catchain of every shard** from a live peer, after the
   stop. On an RTOS peer, run `python3 ops/signing_fence.py from-log
   <peer>/node.log`, which prints `WC:SHARD:CC` from the `SESSION_LIFECYCLE:
   created` lines.
3. **Install the identity on the RTOS node.**
   - Configure the same consensus key and validator id in `pq_consensus`.
   - Prepare the configs directory with `rtos --configs <configs> ...
     --check-config`, which also creates `pq-signing-anchors/`.
4. **Write the fence:** `python3 ops/signing_fence.py write --configs
   <configs> --validator <hex> --observed WC:SHARD:CC ...`.
   - The default margin of 2 matches the reference node's own unknown-history
     fence (`c <= cc + 2`).
   - Run `--check-config` again; it prints the fence.
5. **Start the RTOS node.** It syncs and joins its sessions. It signs only in
   sessions after the fence: about three catchain rotations after the stop.
6. **Leave the C++ database in place but unused.** If it is ever started
   again, follow the next procedure.

### Procedure: RTOS validator to C++

1. **Stop the RTOS node.** Run `prove-stopped` and expect the verdict
   `stopped: no node process holds this configs directory`.
2. **Move the old signing ledgers aside on the C++ host.** With the node
   stopped, move every `consensus/signing-ledger/` and
   `consensus/signing-ledger.*` directory out of its database directory
   (outside `consensus/`). Never delete them.

   This step is required. A ledger left from an earlier C++ run is still
   trusted, but it lacks every decision RTOS made. The reference node's own
   procedure for a rollback or a downgrade gives the same step.
3. **Start the C++ validator.** With no trusted ledger, it starts a pending
   ledger and signs nothing until its fence block M, then only in sessions with
   `c > cc + 2`. Its log shows `signing ledger: this node's earlier signing is
   unknown`, then `signing ledger: unknown history fenced at <block>`.
4. **Leave the RTOS configs and database in place but unused.** If RTOS ever
   signs for this identity again, follow the previous procedure. Its new
   fence covers what C++ signed in between.

### Procedure: RTOS host A to RTOS host B (same key)

1. **On A**, write a stop fence, or stop the process. Then run
   `prove-stopped`.
2. **On B**, after A is proven stopped, read the catchains and write the fence
   as in the C++ to RTOS procedure (steps 2 to 4). Then start B.
3. **Never run A again for this identity without a new fence** written after
   B has stopped.

If A cannot be reached to prove it stopped, a fence on B is not enough: A may
still be signing in later sessions. Rotate the identity to a new consensus key
at an election instead, so that A's key leaves the validator set.

The drill evidence is listed in section 6.

## 6. Evidence

- Unit tests:
  - `simplex::signing_coordinator::fence_tests` covers two hosts with one
    key, a fence written while running, and refusal of an invalid fence;
  - `custody_manager::a_fenced_session_gets_no_group_until_the_fence_is_lifted`
    covers the validator manager's refusal;
  - `rtos/tests/exit_codes.rs` covers `--check-config`;
  - `ops/test_signing_fence.py` covers the tool.
- The live client-switch drill is `ci/interop/client_switch_drill.py`. It
  switches one validator of a running mixed network from C++ 298be03e to
  RTOS and back. Its README section gives the command and what each phase
  checks. In a run:
  - RTOS refused every session at or below the fence and signed only in the
    workchain sessions after it;
  - the returned C++ node fenced its unknown history and signed again only
    in a later session;
  - no node logged misbehavior.
  Without the fence (`--no-fence`), RTOS signed in sessions the C++ node had
  entered.
