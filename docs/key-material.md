# Key material: LMS state, mnemonic tooling and key import sources

This record states which key formats the node and its tools read, where private
key material enters a process, and why the source tree carries no real secret.
`secrets-vault/tests/tree_key_material.rs` checks the tree against the two
tables at the end of this file; a new private key literal or key-bearing fixture
fails that test until it is recorded here with its public origin.

## LMS: verification only, no signer state

RTOS verifies one fixed LMS profile and never signs with LMS.

| Item | RTOS |
|---|---|
| Profile | one-level HSS, `LMS_SHA256_M32_H20`, `LMOTS_SHA256_N32_W4` (RFC 8554) |
| Code | `pq-crypto/src/lms_fee.rs` (verifier), `vm/src/executor/lms_fee.rs` (VM instruction) |
| Public key | 60 bytes: levels `u32 = 1`, LMS type `u32 = 8`, LM-OTS type `u32 = 3`, identifier `I` (16 bytes), root `T[1]` (32 bytes) |
| Signature | 2,832 bytes: levels-minus-one `u32 = 0`, leaf `q` (`u32`, below 2^20), LM-OTS signature (type, `C`, 67 chains of 32 bytes), LMS type, 20 authentication path nodes of 32 bytes |
| Private seed, tree cache, leaf counter | none: no code path creates, reads or stores them |

The reference client also has a wallet-side LMS signer. It is not imported. Its
state, recorded here so that a later import can be checked against it, is:

- a 48-byte private seed: 32 secret bytes followed by the 16-byte identifier `I`,
  which must equal bytes 12..28 of the public key;
- a leaf index below 2^20 that the caller reserves durably before signing. The
  signing primitive neither owns nor persists that reservation, so the leaf
  journal is the only state that prevents one-time key reuse;
- a 640-byte authentication path (20 nodes) per leaf, derived from the seed.

Because the leaf reservation is what makes LMS safe, any future import of LMS
signing must bring the journal and its custody rules with it. Until then the tree
refuses the signer, tree builder and seed-derivation entry points
(`tree_key_material.rs`, `refused_markers`).

## Mnemonics: none

RTOS has no mnemonic phrase support: no word list, no phrase-to-seed
derivation and no phrase import. The reference wallet library derives an Ed25519
key from a 24-word phrase with PBKDF2-SHA512 and fixed salt strings; neither the
word list nor those salts are in the tree, and the test refuses both. The word
"mnemonic" elsewhere in the tree means an assembler instruction name.

## Where private key material enters a process

Every entry point below takes key material from the operator at run time. None
reads a key from the source tree or the build.

| Entry point | Format accepted | Stored as |
|---|---|---|
| Node configuration `adnl_node.keys[].data`, `control_server.server_key`, `lite_server.server_key` (`rtos/src/config.rs`) | `{"type_id": 1209251014, "pvt_key": "<base64 Ed25519 seed>"}` | the configuration file, or the vault when one is configured |
| Node secrets vault (`VAULT_URL`, `secrets-vault/src/vault_block.rs`, `rtos/src/config.rs`) | vault secrets under `private_keys` and `validator_keys` | `file://` AES-256-GCM JSON (format v2) or `hashicorp://` Transit and KV v2 |
| Control query `engine.validator.importPrivateKey` (`rtos/src/network/control.rs`) | TL `pk.ed25519` 32-byte seed from an authorised control client | the node's key ring and vault |
| Post-quantum consensus key files (`pq-consensus/src/key_file.rs`) | 32-byte ML-DSA-44 seed, or `TOSPQ\x02\x05\x00` / `TOSPQ\x02\x06\x00` header plus 32-byte seed for ML-DSA-65/87; owner-only file in a directory not writable by group or others | the file itself; never an ADNL or wallet key-ring entry |
| `rtosctl key import --private-key-file <path or ->` (`rtosctl/commands/src/commands/rtosctl/key_cmd.rs`) | 32-byte Ed25519 seed, base64 | the rtosctl vault |
| `secrets-vault-cli import --data-file <path or ->` (`secrets-vault/cli/import.rs`) | 32-byte Ed25519 seed, or raw bytes for algorithm `none`, hex | the selected vault |
| `crypto gen dht --key-file`, `crypto get adnl-id --secret-file` (`rtos/bin/crypto.rs`) | 32-byte Ed25519 seed, base64 | nowhere; the key is used once |
| `console --key <file>`, console `importpk <file>` (`rtos/bin/console.rs`) | TL `pk.ed25519` key file | nowhere, or the node through `engine.validator.importPrivateKey` |
| Generation: `secrets-vault-cli generate`, control `engine.validator.generateKeyPair`, `generate_consensus_key_file` | operating-system randomness | as above |

Vault file migration (`FileJsonStorage::migrate`, `secrets-vault-cli migrate`)
rewrites a version-1 file to version 2. It copies the file to
`<file>.backup_v1_<time>` first, then truncates Ed25519 secrets stored in the old
64-byte form (seed followed by public key) to the 32-byte seed. It neither adds
nor drops secrets, and writes no plaintext. The test
`test_migration_carries_exactly_the_public_fixture_secrets`
(`secrets-vault/src/tests/storage/file_json_migration.rs`) checks this with
seeds that are hashes of fixed public labels.

Private keys leave a process only through the explicit export paths
(`engine.validator.exportPrivateKey` and
`engine.validator.exportAllPrivateKeys` for authorised control clients, and vault
reads).
The `validator_session/export_key` feature, which wrote each validator
session's expanded private key to the debug log, is gone; no build logs a
session key. See [release-profile.md](release-profile.md).

## Secrets on the command line, in logs and in formatted output

`rtos/src/tests/test_secret_io_guard.rs` checks the tables below against the
workspace sources.

**Command line.** No program accepts a private key, seed, vault secret, API
token or API key as an argument, where every local user can read it from the
process table. Each takes a file instead, with `-` for standard input:

| Program | Argument |
|---|---|
| `crypto gen dht` | `--key-file` |
| `crypto get adnl-id` | `--secret-file` |
| `rtosctl key import` | `--private-key-file` |
| `rtosctl config`, `automation`, `api`, `vote` | `--token-file`, or the `RTOSCTL_API_TOKEN` environment variable |
| `rtosctl config ton-http-api set`, `add` | `--api-key-file` |
| `secrets-vault-cli import` | `--data-file` |

The vault URL, which holds the file vault's master key or the HashiCorp
token, is read from `VAULT_URL` (and `FROM_VAULT_URL` for copies) or from a
configuration file, never from an argument. Passwords are read from a prompt
or with `--password-stdin`. The arguments that used to carry a secret
(`crypto --key`, `crypto --secret`, `rtosctl --private-key`, `--token` and
`--api-key`) stay refused by name.

Every argument whose name contains a secret word (private, secret, seed, key,
token, password, master, mnemonic, API key) is listed here with what it
actually carries:

<!-- secret-args:begin -->
| Source | Argument | Carries |
|---|---|---|
| `rtos/bin/console.rs` | `key` | path of the client's private key file |
| `rtos/bin/crypto.rs` | `key-file` | path of the private key, or `-` |
| `rtos/bin/crypto.rs` | `secret-file` | path of the private key, or `-` |
| `rtosctl/commands/src/commands/rtosctl/auth_cmd.rs` | `password-stdin` | flag: read the password from standard input |
| `rtosctl/commands/src/commands/rtosctl/automation_cmd.rs` | `token-file` | path of the API token, or `-` |
| `rtosctl/commands/src/commands/rtosctl/config_cmd.rs` | `token-file` | path of the API token, or `-` |
| `rtosctl/commands/src/commands/rtosctl/config_node_cmd.rs` | `control-client-secret-name` | name of a vault entry |
| `rtosctl/commands/src/commands/rtosctl/config_ton_http_api_cmd.rs` | `api-key-file` | path of the API key, or `-` |
| `rtosctl/commands/src/commands/rtosctl/config_wallet_cmd.rs` | `secret-name` | name of a vault entry |
| `rtosctl/commands/src/commands/rtosctl/key_cmd.rs` | `private-key-file` | path of the private key, or `-` |
| `rtosctl/commands/src/commands/rtosctl/service_api_cmd.rs` | `password-stdin` | flag: read the password from standard input |
| `rtosctl/commands/src/commands/rtosctl/service_api_cmd.rs` | `token-file` | path of the API token, or `-` |
| `rtosctl/commands/src/commands/rtosctl/vote_cmd.rs` | `token-file` | path of the API token, or `-` |
| `secrets-vault/cli/main.rs` | `secret-id` | name of a vault entry |
| `secrets-vault/cli/main.rs` | `secret_ids` | names of vault entries |
| `secrets-vault/cli/main.rs` | `show-private` | flag: print extractable private keys (an explicit output, below) |
<!-- secret-args:end -->

Programs that read `std::env::args` themselves take no secret:

<!-- argv-parsers:begin -->
| Source | Arguments |
|---|---|
| `emulator/src/bin/rtos-sandbox.rs` | the `run` subcommand and an experiment profile path; the profile holds no secret |
| `rtos/bin/adnl_ping.rs` | public key, address, global configuration path, local configuration path |
| `rtos/bin/adnl_resolve.rs` | ADNL id, global configuration path |
| `rtos/bin/archive_recovery_check.rs` | paths and flags |
| `rtos/bin/benchmark.rs` | paths and counts |
| `rtos/bin/dhtscan.rs` | flags, bind address, global configuration path |
<!-- argv-parsers:end -->

**Key-loading call sites.** Every production file that builds a key from
private bytes, a seed or a key file:

<!-- key-loaders:begin -->
| Source | Key material |
|---|---|
| `adnl/src/adnl/client.rs` | client key from an ADNL client configuration |
| `adnl/src/adnl/node.rs` | node ADNL keys from the node configuration |
| `adnl/src/adnl/server.rs` | control and lite server keys from the node configuration |
| `adnl/src/adnl/wire_keys.rs` | a TL private key received by an authorised control query |
| `block/src/crypto.rs` | Ed25519 key constructors (primitive) |
| `pq-consensus/src/custody.rs` | consensus key files named by the node configuration |
| `pq-consensus/src/key_file.rs` | consensus key file reader and writer |
| `pq-consensus/src/store.rs` | ML-DSA store from a seed (primitive) |
| `rtos/bin/console.rs` | client key file and `importpk` key file |
| `rtos/bin/crypto.rs` | `--key-file` and `--secret-file` |
| `rtos/bin/interop_validator_prepare.rs` | public test seeds derived from fixed labels (interop test tool) |
| `rtos/catchain/src/utils.rs` | hex keys from a session replay log; no build writes one |
| `rtos/consensus-common/src/utils.rs` | hex keys from a session replay log; no build writes one |
| `rtos/simplex/src/adversary_test_control.rs` | public test seeds named by an adversary command (test feature only) |
| `rtos/simplex/src/isolated_signing.rs` | consensus key files of the isolated signing test feature |
| `rtos/simplex/src/isolated_signing/schedule.rs` | consensus key files of the isolated signing test feature |
| `rtos/src/config.rs` | node configuration keys, the node vault and `engine.validator.importPrivateKey` |
| `rtos/src/pq_consensus_config.rs` | consensus key files named by the node configuration |
| `rtosctl/commands/src/commands/rtosctl/key_cmd.rs` | `rtosctl key import --private-key-file` |
| `rtosctl/common/src/app_config.rs` | control client key from the rtosctl vault |
| `rtosctl/service/src/auth/user_store.rs` | Argon2 password hashes stored in the rtosctl vault |
| `secrets-vault/cli/import.rs` | `secrets-vault-cli import --data-file` |
| `secrets-vault/cli/migrate.rs` | master key from `VAULT_URL` |
| `secrets-vault/src/crypto/key_material.rs` | symmetric key constructor (primitive) |
| `secrets-vault/src/crypto/master_key.rs` | master key constructor (primitive) |
| `secrets-vault/src/types/secret.rs` | vault secret constructors (primitive) |
| `secrets-vault/src/vault_block.rs` | vault secret to key ring key (primitive) |
| `secrets-vault/src/vault_builder.rs` | master key and HashiCorp token from `VAULT_URL` |
<!-- key-loaders:end -->

**Explicit outputs.** A production line that reads private key bytes and
prints or encodes them within a few lines is one of these:

<!-- secret-outputs:begin -->
| Source | Output |
|---|---|
| `rtos/consensus-common/src/adnl_overlay.rs` | none: registers the key with QUIC and logs only its id |
| `rtos/src/network/full_node_overlays.rs` | none: registers fast-sync keys with QUIC and logs only the key id and the error |
| `secrets-vault/cli/utils.rs` | `secrets-vault-cli list --full --show-private`, on request |
<!-- secret-outputs:end -->

`crypto gen key` prints the key it generates; the control queries
`engine.validator.exportPrivateKey` and `exportAllPrivateKeys` answer
authorised clients. Neither writes to a log.

**Formatted output.** The TL constructors `pk.ed25519`, `pk.aes`, `pk.unenc`,
`adnl.proxy.fast` and `adnl.proxyToFastHash` print only their name under
`Debug` (`tl/rtos_api/tl/codegen.json`, `redacted_debug`), so logging a
control query such as `engine.validator.importPrivateKey`, which the control
server does at debug level, prints no key. Consensus key stores, custody,
session signers, network private keys and vault key containers implement
neither `Debug` nor `Display`. Vault secrets, protected memory, key ring keys
and exported keys print only their kind or id. A derived `Debug` on a struct
with a secret-named field is listed with the reason it prints no secret:

<!-- debug-secret-fields:begin -->
| Type | Source | Why nothing secret is printed |
|---|---|---|
| `SecretNode` | `secrets-vault/src/storage/file_json.rs` | holds AES-256-GCM ciphertext only |
| `VaultKeyOption` | `secrets-vault/src/vault_block.rs` | `Secret` prints its variant, `ProtectedMemory` prints `[PROTECTED]` |
<!-- debug-secret-fields:end -->

## Private key literals in the tree

Every literal below is a test or example key. Each was already published in the
public upstream tree `upstream/u0` (60298de36047) or is a test-only value, so
none can be the key of a deployed node.

<!-- key-literals:begin -->
| Kind | Value | Origin |
|---|---|---|
| `pvt_key` | `cJIxGZviebMQWL726DRejqVzRTSXPv/1sO/ab6XOZXk=` | `upstream/u0` `src/adnl/tests/test_adnl.rs`, `src/node/bin/console.rs` |
| `pvt_key` | `oEivbTDjSOSCgooUM0DAS2z2hIdnLw/PT82A/OFLDmA=` | `upstream/u0` `src/docs/console.md`, `src/node/bin/console.rs` |
| `pvt_key` | `x3osWUUfcdybRLcmH7mJer4S0NM7TDpEw4SCftKD7bY=` | `upstream/u0` `src/node/bin/console.rs` |
| `pvt_key` | `K56upUuRmuZrXhuExmmgr3DQt5Ae12XXQDXUXeGCQxg=` | `upstream/u0` `src/node/bin/console.rs` |
| `pvt_key` | `3CFeiTSlGkJf3D8w3ZXS4QS+6/0p+MFZGuv0XYMvMRo=` | `upstream/u0` `src/adnl/tests/test_tcp.rs` |
| `pvt_key` | `5UqVPHm/95e70Q4juONPpBfKmOWM63/zQ4hhnJ86Jwo=` | `upstream/u0` `src/node/src/tests/test_control.rs` |
| `pvt_key` | `cyO76Whw2CKnSbEftGllH53Ph29SHdqzGra9Wb93bOE=` | `upstream/u0` `src/node/src/tests/test_control.rs` |
| `pvt_key` | `TcbLvGlM7Dk/F+nHyd4MYwG2ys14YPxgGIdf0xh+Tr8=` | `upstream/u0` `src/node/src/tests/test_control.rs` |
| `master_key` | `abcdef00000000000011223344556677889900112233445566778899001122ff` | `upstream/u0` `src/secrets-vault/src/tests/fixture.rs` |
| `master_key` | `aca0c994447b9cf66b875dd94a239da69fdd6e9de5144ef88ae5edb96f17841e` | `upstream/u0` `src/node/tests/test_run_net_py/nodectl_blank.json` |
<!-- key-literals:end -->

## Fixtures holding seeds or private keys

<!-- key-fixtures:begin -->
| File | Origin |
|---|---|
| `adnl/tests/data/conformance/net/fixtures/key-agreement.jsonl` | reference-client conformance vectors; every private key is the fixed pattern `0x07` repeated after the TL key prefix |
| `adnl/tests/data/conformance/net/fixtures/public-key-domain-matrix.jsonl` | authored TL key-domain vectors from `ci/conformance/tl_domain_matrix.py`; each private key is SHA-256 of a public label (`<constructor>/<index>`), the fixed patterns zero and all-ones, or a malformed length; no network uses them |
| `pq-consensus/src/testdata/keygen.json` | FIPS 204 public ML-DSA-44 key-generation test vector, as embedded in the reference signer test |
| `rtos/src/full_node/finality/testdata/v2-publication-spool.json` | `public_custody` seeds of a local test validator set, generated for this fixture and recorded in it; no network uses them |
<!-- key-fixtures:end -->

## Consensus signing after a restore or a fault

The consensus signer writes each decision to the signing journal in the
session database before it signs (`rtos/simplex/src/signing_coordinator.rs`).
Restoring an old copy of that database, from a backup, a snapshot or a copied
directory, brings back a journal without the decisions made after the copy,
and such a journal would sign a decision that conflicts with one already
released.

Each production journal therefore has a rollback anchor outside the database,
in `<configs>/pq-signing-anchors/<binding>.anchor`
(`rtos/simplex/src/signing_anchor.rs`). The node creates the directory, owner
only, when it loads its consensus key custody. The anchor records the highest
journal sequence whose intent was durable before it was signed, and a fencing
epoch: a counter plus a random token, replaced each time a coordinator opens
the journal. The order of every decision is intent, anchor, signature.

| State found at open or before a signature | Result |
|---|---|
| Journal older than the anchor (restored database) | The journal does not open; nothing signs |
| Anchor more than one decision behind the journal, or missing beside more than one decision (restored or deleted anchor, an expired fencing epoch) | The journal does not open |
| Anchor rewritten with another epoch or token, or replaced by a copy, while a coordinator holds it | That coordinator is poisoned before it signs again |
| A second holder of the same anchor on the host | Refused by the anchor's advisory lock |
| No randomness for the fencing token | The journal does not open |

A refused journal stays refused: deleting the session database is a restore
to an empty journal and is refused the same way. The validator signs again in
the next session, whose journal has a new binding and a new anchor.

This detects local restores. Restoring the journal and its anchor together,
or running a copy on another host, is cross-host fencing and is not detected
here. Test stores built from a seed have no anchor directory.

The faults a signature can meet are covered at two layers:

| Fault | Store (`pq-consensus/src/signer_fault_tests.rs`) | Coordinator (`rtos/simplex/src/tests/test_signer_faults.rs`) |
|---|---|---|
| Entropy failure | Every purpose: no bytes, backend not entered, nothing counted; the key then signs correctly | Any custody error is a refusal: one decision dropped, not poisoned |
| Signer refusal | Every purpose and several backend codes: no partial bytes | Retired key: refusal, no signature, committed bytes still released as stored |
| Cancellation | Unwinding out of the backend: no output; the key stays correct | A cut at each of the six signing boundaries: no bytes released, poisoned, one verifying signature after reopen, conflicting decision refused |
| Deadline or clock lost mid-sign | The computed signature is withheld and the key retired | |
| Destruction | The secret buffer is wiped before the allocator frees it, whether the store ended unused, after signing, after a fault, retired, or removed from custody | A fenced anchor poisons before any signature |
| Use after destruction | A retired key signs no purpose, cannot be loaded again, cannot be installed; a removed key is not selected | A retired key yields no signer for a new session |

## Cross-purpose replay

One validator signs for seven purposes with two keys: its ML-DSA consensus
key for candidates, votes, finality, election stakes and configuration votes,
and an Ed25519 key for its wallet and transport. A signature made for one
purpose is refused by every other purpose's production verifier
(`rtos/simplex/src/tests/test_cross_purpose_matrix.rs`), which also proves
the separation that refuses each cell. The test uses one Ed25519 key for both
wallet and transport, the worst reuse an operator could make.

| Signed \ verifier | candidate | vote | finality | election | config-vote | wallet | transport |
|---|---|---|---|---|---|---|---|
| candidate | accepted | TL constructor | TL constructor | ML-DSA context | ML-DSA context | key type | key type |
| vote | TL constructor | accepted | TL constructor | ML-DSA context | ML-DSA context | key type | key type |
| finality | TL constructor | TL constructor | accepted | ML-DSA context | ML-DSA context | key type | key type |
| election | ML-DSA context | ML-DSA context | ML-DSA context | accepted | ML-DSA context | key type | key type |
| config-vote | ML-DSA context | ML-DSA context | ML-DSA context | ML-DSA context | accepted | key type | key type |
| wallet | key type | key type | key type | key type | key type | accepted | message structure |
| transport | key type | key type | key type | key type | key type | message structure | accepted |

The candidate, vote and finality signatures share the Simplex context and are
told apart only by the TL constructor inside `consensus.dataToSign`
(`consensus.candidateId`, a notarize or skip vote, a finalize vote). A
finalize vote is the finality evidence itself, so the vote verifier reads it
as a finalize vote, never as a notarization. Election and configuration votes
are verified on chain by `PQCHECKSIG_MLDSA44` with the contract's context, and
the wallet by `CHKSIGNU` over the body's cell hash.
