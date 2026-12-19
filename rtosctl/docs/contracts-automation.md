# Contracts automation (auto-deploy / auto-topup)

The **contracts task** (part of the rtosctl service) periodically:

- Deploys the **master** wallet if it is still uninitialized (uses the same deploy path as for validator wallets; minimum balance is tied to the configured wallet deploy value).
- When **auto-deploy** is enabled: deploys **validator wallets** and **nominator pool** contracts (SNP and TOSCore use separate deploy amounts) from the **master** wallet.
- When **auto-topup** is enabled: tops up **active** validator wallets when their balance is below a **threshold**, sending a fixed **top-up** amount from the master.
- For **TOSCore** pools, may send `update_validator_set` when needed (independent of the `auto_deploy` flag).

Monetary fields in the config file and API are **nanotons** (field names do not repeat the unit); the CLI accepts **TOS** and converts to nanotons. Service defaults (if you omit the `automation` block) match the previous hardcoded behaviour: ~1.1 TOS deploy, 5 TOS threshold, 10 TOS top-up, 40 s tick, auto-deploy and auto-topup on.

## Configuration file (`automation`)

Optional block in the root of `rtosctl-config.json` / YAML:

```json
"automation": {
  "tick_interval_sec": 40,
  "auto_deploy": true,
  "auto_topup": true,
  "wallet": {
    "deploy": 1100000000,
    "topup": 10000000000,
    "threshold": 5000000000
  },
  "pool": {
    "snp": 1100000000,
    "ton_core": 1100000000
  }
}
```

| Field | Meaning |
|-------|--------|
| `tick_interval_sec` | How often the contracts task runs its loop (1…86400). |
| `auto_deploy` | If `false`, skip deploying validator wallets and pool contracts (master self-deploy is still attempted when needed). |
| `auto_topup` | If `false`, skip topping up validator wallets. |
| `wallet.deploy` | Value (plus fees) sent when deploying a validator wallet; also used for master balance checks before self-deploy. |
| `pool.snp` | Deploy value for a Single Nominator pool contract. |
| `pool.ton_core` | Deploy value for a TOSCore pool contract. |
| `wallet.topup` | Amount sent from master when a funded wallet is below the threshold. |
| `wallet.threshold` | Wallets with balance **below** this get a top-up (when `auto_topup` is on). |

Changes applied via REST/CLI are written to the config file on disk and picked up on the next contracts task tick (no service restart required).

## REST API

| Method | Path | Role | Description |
|--------|------|------|-------------|
| `GET` | `/v1/automation/settings` | N (nominator or operator) | Read current settings. |
| `POST` | `/v1/automation/settings` | O (operator only) | Partial update: include only fields to change. |

`POST` body: JSON object with any subset of: `tick_interval_sec`, `auto_deploy`, `auto_topup`, nested `wallet` with `deploy` / `topup` / `threshold`, and nested `pool` with `snp` / `ton_core` (amounts in nanotons). At least one field is required per request.

**Example (curl) — set tick interval and disable auto-topup**

```bash
curl -s -X POST "http://127.0.0.1:8080/v1/automation/settings" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"tick_interval_sec": 60, "auto_topup": false}'
```

**Example — set pool deploy for TOSCore only (SNP unchanged)**

```bash
curl -s -X POST "http://127.0.0.1:8080/v1/automation/settings" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"pool": {"ton_core": 2000000000}}'
```

## CLI (requires a running service)

Uses **`rtosctl automation`** with the same service URL and JWT flags as `rtosctl config …` REST clients: `--url` / `-u`, `--token-file` (or `RTOSCTL_API_TOKEN`), `--config` (see the main [README](../README.md#automation-command)).

**List current settings (table or JSON)**

```bash
rtosctl automation ls
rtosctl automation ls --format json
```

**Updates (operator JWT if auth is enabled)** — amounts below are in **TOS** (not nanotons); each subcommand sends one partial update to the API.

```bash
rtosctl automation tick 60

rtosctl automation wallet --deploy 1.1 --topup 10 --threshold 5

# Same deploy value for both pool kinds
rtosctl automation pool --deploy 1.5

# Shared default with TOSCore override
rtosctl automation pool --deploy 1.5 --ton-core 2

# Explicit per-kind amounts
rtosctl automation pool --snp 1.1 --ton-core 2

rtosctl automation enable deploy
rtosctl automation enable topup
rtosctl automation disable deploy
rtosctl automation disable topup
```

Use `rtosctl automation <subcommand> --help` for details (`wallet` requires at least one of `--deploy` / `--topup` / `--threshold`; `pool` requires at least one of `--deploy` / `--snp` / `--ton-core`).

## See also

- [Node Control Service Setup](./rtosctl-setup.md) — when the service starts and what background tasks do.
- [Security Guide](./rtosctl-security.md) — JWT roles (`operator` required to change settings via API / `rtosctl automation`).
