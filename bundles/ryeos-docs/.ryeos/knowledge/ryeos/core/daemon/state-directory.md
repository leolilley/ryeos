<!-- ryeos:signed:2026-12-05T06:29:52Z:cf582a572081717351b86e9fe5dbc3e5c6417ca00fe5402fc0723a8009cefcc3:hrSx5R4wJS6lS8m0qzrXFNl3mBHJFk6D88vdTpI6UC5cZfesjpv6mRBooS2tZ8Ot9Yrr5XWIsxXckTYnGOxCCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/daemon
tags: [daemon, state, cas, sqlite, vault, locks, ownership]
version: "2.1.1"
description: >
  Daemon state directory layout, file ownership, lifecycle locks, and what
  persists across restarts.
---

# Daemon State Directory

Daemon-owned state and operator-owned state both live under the
configured system space (the app root), not inside ephemeral execution
working directories.

## Ownership split

Operator artifacts owned by `ryeos init`:

- `<system>/.ryeos/node/operator/signing/private_key.pem` — operator/CLI key,
  a key file the CLI opens through the wallet agent or a password prompt. The
  daemon never reads it and holds no person key.
- `<system>/.ryeos/node/trust/signers/<fp>.yaml` — node-signed signer
  records (publisher, operator, project author).
- `<system>/.ryeos/node/trust/events/` — node-signed hash-chained key events.
- `<system>/.ryeos/node/authoring/signing/private_key.pem` — authoring key, the
  key `runtime.author_item` signs with. Under the live-execution floor.
- `<system>/.ryeos/node/operator/genesis.json` — operator-signed genesis record.

Operator artifacts owned by `ryeos remote configure`:

- `<system>/.ryeos/node/remotes/<name>.yaml` — one node-signed pin record per
  remote (schema `ryeos/remote-pin/v1`): the remote's pinned node key, URL,
  site and vault identity, ingest-ignore rules, project bindings, how the key
  was pinned and when. Only the configured local operator can write one.

Operator artifacts owned by `ryeos project register`:

- `<system>/.ryeos/node/projects/<owner-hex>/<name>.yaml` — one node-signed
  registration per owner and project name (schema 1): the canonical live
  checkout paths the owner registered under that name. Only the configured
  local operator can write one. Inert until the owner+name trust cut.

System-space artifacts installed or registered by `ryeos init`:

- `<system>/.ryeos/bundles/<name>/.ryeos/` — installed bundle content.
- `<system>/.ryeos/node/bundles/<name>.yaml` — signed registrations.
- `<system>/.ryeos/node/identity/private_key.pem` — node key.
- `<system>/.ryeos/node/vault/private_key.pem` — vault X25519 key.
- `<system>/.ryeos/node/policies/` — one complete node-signed semantic policy
  generation, seeded from the selected init profile on first publication.

Daemon-local artifacts `ryeosd` may repair after init verification:

- `<system>/.ryeos/node/config.yaml`
- `<system>/.ryeos/node/identity/public-identity.json`
- `<system>/.ryeos/node/vault/public_key.pem`
- `<system>/.ryeos/node/auth/authorized_keys/<user-fp>.toml`
- daemon-local layout directories

The daemon must not write signer records or regenerate the node key.

## Major directories

- `.ryeos/bundles/` — installed bundles.
- `.ryeos/node/config.yaml` — daemon config.
- `.ryeos/node/policies/` — atomic node-owned policy generation, including
  isolation, execution, ingest, retention, maintenance, and hosted authority.
- `.ryeos/node/identity/` — node key and public identity.
- `.ryeos/node/auth/authorized_keys/` — node-signed authorized callers.
- `.ryeos/node/vault/` — vault key material.
- `.ryeos/node/bundles/` — signed bundle registrations.
- `.ryeos/state/runtime.sqlite3` — exact-current execution/session state and the
  live credential-profile lease projection.
- `.ryeos/state/operational.sqlite3` — retained source-of-truth operational state,
  including provider-neutral credential-profile lifecycle authority.
- `.ryeos/state/private-artifact-homes/` — daemon-owned opaque workload homes;
  credential bytes remain here and are never copied into profile metadata.
- `.ryeos/state/scheduler.sqlite3` — scheduler database.
- `.ryeos/state/objects/` and `.ryeos/state/refs/` — CAS.
- `.ryeos/state/cache/executions/` — request-owned pushed-head and no-project
  workspaces; guards remove them when their request/cache ownership ends.
- `.ryeos/state/secrets/` — sealed vault data.
- `.ryeos/state/audit/` — append-only audit trail.
- `.ryeos/state/schedules/` — scheduler state.
- `.ryeos/state/daemon/` — daemon-process-local state, including the default
  app-root-scoped `ryeosd.sock` control endpoint, its callback-only `ryeosd-runtime.sock` sibling, and the distinct `lifecycle/`
  operation-lock inode. The live StateStore retains `.ryeos/state` itself, so the
  lifecycle controller must never reuse that parent lock.

## Locks and metadata

- `.ryeos/state/operator.lock` — daemon/standalone state lock, opened with
  `truncate(false)`, flocked first, then populated with holder PID.
- `.ryeos/state/lifecycle-start.lock` — `ryeos start` coordination lock;
  flock-backed and self-clearing on process exit.
- `<system>/daemon.json` — daemon metadata hint written after listeners
  bind and removed best-effort on shutdown. It is not liveness truth.

## Execution state

Per-thread state directories are daemon-owned so checkpoints survive
working-directory cleanup and daemon restart.
