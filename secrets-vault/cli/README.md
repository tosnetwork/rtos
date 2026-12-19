# Secrets-Vault CLI

A command-line interface for managing encrypted secrets in a vault.

## Usage

All commands read the vault URL from the `VAULT_URL` environment variable.
The URL carries the vault's master key or access token, so it is never
passed on the command line, where any local user can read it from the
process table. Keep it in an owner-only file and export it:

```bash
export VAULT_URL="$(cat /path/to/owner-only/vault-url)"
secrets-vault-cli <command> [options]
```

Secret material for `import` is read from a file, or from standard input
with `--data-file -`; it is never accepted as an argument.

## Supported Backends

### File Backend

```
file://<path_to_vault>?master_key=<64_character_hex_key>
```

- **path**: Location of the vault file (e.g., `vault.json`)
- **master_key**: 256-bit key in hexadecimal (64 characters)

### HashiCorp Vault Backend

```
hashicorp://<vault_address>?api_key=<token>&namespace=<namespace>
```

- **vault_address**: HashiCorp Vault server URL (e.g., `https://vault.example.com:8200`)
- **api_key**: Authentication token
- **namespace**: Vault namespace (optional)

## Commands

| Command    | Description                              |
|------------|------------------------------------------|
| `init`     | Create a new empty vault                 |
| `list`     | List all secrets in the vault            |
| `get`      | Get details of a specific secret         |
| `import`   | Add a new secret to the vault            |
| `generate` | Generate a new cryptographic key pair    |
| `delete`   | Delete one or more secrets               |
| `sign`     | Sign data using a stored key             |
| `verify`   | Verify a signature against stored key    |
| `copy-file-to-hashicorp` | Copy all secrets from a file vault to a HashiCorp Vault (see [COPY_FILE_TO_HASHICORP.md](./COPY_FILE_TO_HASHICORP.md) for the runbook) |

## Examples

### Initialize a New Vault

```bash
secrets-vault-cli init
```

### Generate a Key Pair

```bash
# File backend
secrets-vault-cli generate \
  --secret-id secret_01 \
  --algorithm Ed25519
```

```bash
# HashiCorp Vault backend (extractable)
secrets-vault-cli generate \
  --secret-id test_01 \
  --algorithm Ed25519 \
  --extractable
```

### Import a Secret

```bash
# Import an Ed25519 key pair
secrets-vault-cli import \
  --algorithm ed25519 \
  --secret-id secret_03 \
  --extractable \
  --data-file key.hex
```

### Get Secret Details

```bash
secrets-vault-cli get \
  --secret-id test_02
```

### List All Secrets

```bash
secrets-vault-cli list
```

### Sign Data

```bash
secrets-vault-cli sign \
  --secret-id secret_01 \
  --data <DATA_HEX>
```

### Verify a Signature

```bash
secrets-vault-cli verify \
  --secret-id secret_01 \
  --data <DATA_HEX> \
  --signature <SIGNATURE_HEX>
```

### Delete Secrets

```bash
secrets-vault-cli delete secret_01
```

### Copy Secrets From a File Vault to HashiCorp Vault

Copies every secret from a file-backed source vault to a HashiCorp Vault
destination. Source URL is read from `FROM_VAULT_URL`, destination from
`VAULT_URL`. Each secret is loaded from the source, its metadata is logged, and
it is written to the destination.

```bash
export FROM_VAULT_URL='file:///etc/ton/vault.json?master_key=<KEY_HEX>'
export VAULT_URL='hashicorp://https://vault.example.com:8200?api_key=<API_KEY>&kv_mount=ton&kv_prefix=mainnet&transit_mount=ton-transit'

secrets-vault-cli copy-file-to-hashicorp
```

Inspect the plan first without writing:

```bash
secrets-vault-cli copy-file-to-hashicorp --dry-run
```

Overwrite existing entries on the destination and keep going on per-secret
errors:

```bash
secrets-vault-cli copy-file-to-hashicorp --on-conflict overwrite --continue-on-error
```

Notes:
- Non-extractable source keys (e.g. HashiCorp Transit keys without
  `exportable=true`) cannot be loaded and are skipped.
- The destination is flushed once at the end if anything was written.
- Identical source and destination URLs are rejected.
- `api_key`, `master_key`, and `token` query parameters are redacted in the
  log banner.

For the operational procedure of migrating a running TOS Node from file
storage to HashiCorp Vault (timing relative to elections, StatefulSet update,
Pod restart, rollback), see
[COPY_FILE_TO_HASHICORP.md](./COPY_FILE_TO_HASHICORP.md).

## Command Reference

### `generate`

Generate a new cryptographic key pair.

| Option               | Required | Description                              |
|----------------------|----------|------------------------------------------|
| `--secret-id <ID>`   | Yes      | Unique identifier for the secret         |
| `--algorithm <ALG>`  | Yes      | Cryptographic algorithm (e.g., `Ed25519`)|
| `--extractable`      | No       | Allow secret to be exported              |

### `get`

Get details of a specific secret.

| Option               | Required | Description                              |
|----------------------|----------|------------------------------------------|
| `--secret-id <ID>`   | Yes      | ID of the secret to retrieve             |

### `sign`

Sign data using a stored key.

| Option               | Required | Description                              |
|----------------------|----------|------------------------------------------|
| `--secret-id <ID>`   | Yes      | ID of the signing key                    |
| `--data <HEX>`       | Yes      | Data to sign (hexadecimal)               |

### `verify`

Verify a signature.

| Option               | Required | Description                              |
|----------------------|----------|------------------------------------------|
| `--secret-id <ID>`   | Yes      | ID of the verification key               |
| `--data <HEX>`       | Yes      | Original data (hexadecimal)              |
| `--signature <HEX>`  | Yes      | Signature to verify (hexadecimal)        |

### `import`

Import an existing secret.

| Option               | Required | Description                              |
|----------------------|----------|------------------------------------------|
| `--secret-id <ID>`   | Yes      | Unique identifier for the secret         |
| `--data-file <PATH>` | Yes      | File holding the secret as hex, or `-` for standard input |
| `--algorithm <ALG>`  | No       | Algorithm type (default: `None`)         |
| `--extractable`      | No       | Allow secret to be exported              |

### `delete`

Delete one or more secrets.

```bash
secrets-vault-cli delete <secret_id> [<secret_id>...]
```

### `copy-file-to-hashicorp`

Copy all secrets from a file vault at `FROM_VAULT_URL` to a HashiCorp Vault at
`VAULT_URL`. Both must be set in the environment; passing the same URL for both
is rejected.

| Option                  | Required | Description                                                                 |
|-------------------------|----------|-----------------------------------------------------------------------------|
| `--on-conflict <MODE>`  | No       | When destination already has the same id: `fail` (default), `skip`, `overwrite` |
| `--dry-run`             | No       | Print the plan without writing to destination                               |
| `--continue-on-error`   | No       | Keep going on per-secret errors instead of aborting                         |

Exit status is non-zero if any secret failed to copy.

## Secret Properties

| Property    | Description                                      |
|-------------|--------------------------------------------------|
| ID          | Unique identifier for the secret                 |
| Algorithm   | Cryptographic algorithm (`None`, `Ed25519`)      |
| Payload     | Data type stored (`Blob`, `KeyPair`)             |
| Extractable | Whether the secret can be exported (`Yes`/`No`)  |
| Created     | Timestamp when the secret was added              |
| Pub Key     | Public key (for key pairs)                       |

## Supported Algorithms

| Algorithm | Key Size | Payload Type | Operations   |
|-----------|----------|--------------|--------------|
| None      | Any      | Blob         | Store only   |
| Ed25519   | 32 bytes | KeyPair      | Sign, Verify |
