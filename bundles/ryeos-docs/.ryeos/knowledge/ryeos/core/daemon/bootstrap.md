<!-- ryeos:signed:2026-12-18T16:24:57Z:60395d2deb2dcf3128e946f049774573e5fa7a6ced489690029ef3b01de6429f:ed25519.wXh+AkSfbDlQkzm6uhMKe4f5ezgRzSYSviELPRnFaM9zt39jkATtpYD1k9HcTiHMuE+uLJo62xr1ow6rQyBYCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/daemon
tags: [daemon, bootstrap, bundles, section-table, repair, init]
version: "2.1.0"
description: >
  Daemon bootstrap order, operator-init vs daemon-repair boundaries,
  raw YAML loading, and section table assembly.
---

# Daemon Bootstrap

Invariant: `ryeos init` is authoritative for operator-owned setup;
`ryeosd` verifies that setup before writing runtime state, then repairs
only daemon-local artifacts.

## Operator init vs daemon repair

`ryeos init` owns user signing key, node signing key, the operator
signer record, publisher trust pinning, bundle discovery/planning,
install, signed registrations, vault key creation, and post-init trust
verification. On first publication it selects one explicit signed init profile
and publishes that profile's complete policy set under `.ryeos/node/policies/`,
re-signed by the node. Runtime startup never fills omitted policy with defaults.

`bootstrap::repair_daemon_local` owns only daemon-local repair after
init-state verification. It first checks that the node signing key and the
signer registry exist. Missing artifacts fail with `Run: ryeos init` guidance.
The daemon never holds the operator private key: wherever it needs the
operator's fingerprint or public key (grant classification, local-operator
checks, the sealed-vault operator) it reads the operator-signed genesis under
`.ryeos/node/operator/` and the node-signed operator record in the signer
registry, and verifies the genesis signature under that key. Operator
signatures (qualification testimony, `ryeos sign`, `ryeos content pin`) are
made by the CLI, which holds the key. The daemon never writes
to the signer registry and never regenerates the node key, because the
node key is the root that signs every signer record.

Daemon-local artifacts repaired by startup include layout dirs, default
daemon bootstrap config, public identity derived from node key, vault public/key
files, and the node-signed authorized-key entry for the local user key.
The signer registry is read from `<system>/.ryeos/node/trust/signers/`. Semantic authentication, execution,
accounting, isolation, retention, and hosted-session settings live only in the
complete node-policy generation, never in daemon `config.yaml`.

## Startup gate

`bootstrap::verify_initialized` uses `ryeos-node::require_initialized`.
Initialization requires at least one signed bundle registration in
`.ryeos/node/bundles/`; bundle names are not hardcoded. Direct `ryeosd`
startup on a fresh machine fails closed before tracing, socket cleanup,
runtime directory creation, or engine bootstrap. The removed `--init-only`
daemon path is not part of the system anymore.

Before runtime composition, the daemon strictly loads one complete atomic
node-policy generation. Missing, extra, malformed, or mixed-generation policy
fails startup. The compiled isolation member is passed into runtime resolution;
the engine never reopens a second raw policy path. Disabled mode does not inspect
a backend; enforced mode resolves the selected backend and resource limits before
listeners accept execution. Startup never rewrites policy authority.
See [Execution Isolation](../node/execution-isolation.md).

## Two-layer engine bootstrap

- **Layer 1 raw descriptors** — kind schemas, handler descriptors,
  parser descriptors, protocol descriptors, services, routes, verbs,
  aliases, and bundle registrations are read as signed YAML records.
- **Layer 2 engine items** — once registries exist, normal engine
  resolution can parse, compose, verify, and execute items by kind.

This split breaks the chicken-and-egg problem of parsers/handlers being
items needed to read other items.

## Section tables

The node loader merges `node/` sections from installed bundles and
daemon state. Section paths are meaningful: `.ryeos/node/commands/sign.yaml`
must declare `commands`, and route/command descriptors are registered
into separate section tables. Installed bundles are signed system-space
contributors.
