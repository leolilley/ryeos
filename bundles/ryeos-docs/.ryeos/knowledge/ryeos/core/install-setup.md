<!-- ryeos:signed:2026-12-22T06:34:29Z:b1e094dfd740eb0002a48e8ed1874304ebe61f4f8a87f3ca67b3f5eb9b8d65d4:ed25519.sH63sZBQXva8oOFa4c0IANSgJA2iUsOOV5KxgJ6ZK/f2DKYOh+TzzPEIKYbMCm7En72TVYHU79zYkocVpfc8AQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core
tags: [fundamentals, install, setup, init, bundles, getting-started]
version: "3.3.1"
description: >
  How to install and set up ryEOS from package to initialized local node.
  Covers ryeos-node init, bundle discovery, trust pinning, identity, and
  runtime startup.
---

# Installation and Setup

## Quick Start

```bash
# Install package (published with the first 0.6 release), then initialize
# packaged bundles from /usr/share/ryeos
yay -S ryeos
ryeos init --node-profile standard --host-class local
# Once: a standard node on a bare machine runs under a host service
ryeos node host setup --confirm --node-memory-bytes <size> --node-processes <count> \
  --controller-reserve-bytes <size> --controller-oom-score-adj -500
ryeos start
ryeos node status
```

Off Arch, the release installer `deploy/install/ryeos-install.sh` places the
same binaries and bundles under a prefix and prints the `ryeos init` line. Host
setup is described in [Operator Init](node/operator-init.md): it needs the
binaries under a root-owned prefix.

For packaged installs, `ryeos init --node-profile standard --host-class local` is the required
setup command. It
reads the bundle tree beside the running binary (`<prefix>/share/ryeos` for
`<prefix>/bin/ryeos`, so `/usr/share/ryeos` for the package) unless `--source`
names another. Package install
hooks validate `/usr/share/ryeos/*/.ryeos` and print `Initialize with:
ryeos init --node-profile standard --host-class local`.

A first initialization shows its plan before it writes anything: the profile,
the host class and how start and stop will supervise the node, each with where
it came from (the init item, the profile file and the key that signed each),
and a sentence when the node will run its jobs without the process sandbox.
On a terminal it then asks for a yes. Without one (`--non-interactive`,
`--json`, or no terminal) it is refused `init_plan_unconfirmed` unless the
command names `--confirm-plan`. An existing node is never asked.

## Lifecycle surface

The user lifecycle surface is exactly `ryeos init`, `ryeos start`,
`ryeos stop`, and `ryeos node status`, with the one-time
`ryeos node host setup` (and `ryeos node host retire`) that hands start, stop
and status to a native host service: runit where a root runsvdir supervises the host, systemd (254 or newer) where it is PID 1, chosen by probing and shown by `ryeos node doctor`; a host with neither is refused with its reason. Both run their own administrator step: it never uses an administrator credential cached by an earlier command. At a terminal it may ask for the administrator password once, for this command; without a terminal (a script, a service, a worker) it never asks, and runs only if the host's rules allow the exact command without a password, otherwise failing at once with "a password is required". There is no restart, enable/disable, or
separate probe command. Lifecycle commands
are local-node operations and ignore `RYEOSD_URL`.

## What `ryeos init` does

`ryeos init` is implemented by `ryeos-node` and is authoritative for
operator-owned setup. It creates layout, user key, node key, operator signer record,
official/additional publisher trust, discovers and plans bundles,
installs and registers bundles, creates vault key material, materializes the
selected complete policy generation, writes its read-only derived sync view,
and commits a signed whole-init fence over registrations and policy generation
before startup may proceed. The prior fence is durably invalidated before the
first mutation. Every distribution explicitly selects one complete
publisher-signed source-root init profile with `--node-profile <name>` and
one of its declared host classes with `--host-class <class>`.
Selection verifies the profile's exact bundle inventory, then materializes the
complete generation beneath `.ryeos/node/policies/` under the node's own signer.
Bundle presence never selects policy implicitly, and fresh init refuses an
absent selection rather than inventing defaults.

Package reinstall and image restart use the mapped init profile only when
`.ryeos/node/policies/` is absent. Any present generation occupant causes
packaging to omit the selector and lets RyeOS validate and preserve the exact
node-signed generation. A partial, malformed, or unsafe occupant fails; it is
never replaced by the distribution profile.

Daemon bootstrap can repair daemon-local artifacts after init, but it
cannot install bundles or create operator trust artifacts and is not a
substitute for `ryeos init`.

## Bundle discovery

Source layout:

```text
source/
├── core/.ryeos/
├── graph/.ryeos/
└── not-a-bundle/
```

Immediate children containing `.ryeos/` are bundles. Hidden directories and
invalid names are skipped; bundle names are not hardcoded.

## Development setup

```bash
cargo build
./scripts/populate-bundles.sh --key .dev-keys/PUBLISHER_DEV.pem \
  --owner "RyeOS Development" --bundle-set standard --all
ryeos init --source bundles --node-profile standard --host-class local --trust-file .dev-keys/PUBLISHER_DEV_TRUST.toml
ryeos start
```

### A development node beside a real install

`scripts/pkg/install-local-direct.sh --prefix DIR` installs the packaged layout
under a separate root-owned prefix instead of `/usr`: binaries in `DIR/bin`,
bundle sources in `DIR/share/ryeos`. A prefix install must name its own node
with `--app-root` and refuses the default node at `~/.local/share/ryeos`, so
the real install and its node are never touched.

```bash
scripts/pkg/install-local-direct.sh --prefix /opt/ryeos-dev \
  --app-root "$HOME/.local/share/ryeos-dev" --trust-source-publishers
/opt/ryeos-dev/bin/ryeos node status --app-root "$HOME/.local/share/ryeos-dev"
```

- The prefix is off `PATH` by design. Call `DIR/bin/ryeos` by its absolute
  path; `ryeos start` finds its `ryeosd` beside it. The installer does not move
  `PATH` shadows or check `PATH` for a prefix install.
- Every existing directory from `/` down to the prefix must be owned by root
  and not writable by group or others. The installer creates `DIR` and
  `DIR/share` as root when they are missing, and refuses otherwise.
- `/usr/local` is refused because `/usr/local/bin` shadows `/usr/bin` on `PATH`.
- Init uses `DIR/share/ryeos` as its `--source`. Installs into the same prefix
  serialise on its package lock; different prefixes do not share a lock.

## Directory layout after init/start

```text
<system-space>/.ryeos/node/operator/signing/private_key.pem
<system-space>/.ryeos/node/trust/signers/<fp>.yaml     # node-signed signer records
<system-space>/.ryeos/node/trust/events/               # node-signed hash-chained key events

<system-space>/.ryeos/bundles/<name>/.ryeos/
<system-space>/.ryeos/node/identity/private_key.pem
<system-space>/.ryeos/node/identity/public-identity.json
<system-space>/.ryeos/node/vault/{private_key.pem,public_key.pem}
<system-space>/.ryeos/node/auth/authorized_keys/<user>.toml
<system-space>/.ryeos/node/config.yaml
<system-space>/.ryeos/node/bundles/<name>.yaml
<system-space>/.ryeos/node/policies/<section>.yaml       # complete node-signed generation
<system-space>/.ryeos/node/sync/policy.yaml              # read-only derived view
<system-space>/.ryeos/state/{operator.lock,lifecycle-start.lock,runtime.sqlite3,scheduler.sqlite3,objects,refs}
<system-space>/daemon.json       # hint only while running
```

After `ryeos init`, `ryeos start` spawns `ryeosd`. The daemon verifies
initialization before writing runtime state, acquires the state lock
before unlinking sockets, repairs only daemon-local artifacts, then loads
registered bundles and starts listeners.

Bundle presence never selects an isolation backend. To enforce isolation,
install an independently authored backend bundle, apply a complete isolation
section through `ryeos node policy-apply isolation <source.yaml>` while the
daemon is stopped, validate with `ryeos node doctor`, and restart. See [Execution
Isolation](node/execution-isolation.md).

Remote CAS traversal and transfer capacity is likewise node-owned. The
mandatory `.ryeos/node/policies/object_closure.yaml` member supplies the exact
receive/serve ceilings used by handoff, federation, remote import, and local
admission. Callers may narrow those ceilings but cannot widen them; see
[Object Closure Policy](node/object-closure-policy.md).

For details, see [Local Node Lifecycle](node/lifecycle.md), [Operator
Init](node/operator-init.md), [Identity Model](identity-model.md), and
[Isolation and Recording Depth](isolation-and-recording-depth.md) for what
enclosed and recorded a run.
