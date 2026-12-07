<!-- ryeos:signed:2026-12-07T16:35:40Z:6343aaf3b38e3e28771657a3b7228d0403a379cdcced606b587e9a38d4ef2206:R5zsQyD7eH2T43rTf6sZsoBcHagCBbdg4s0I33tXtrwUx7pmClpK71k+nL5kID2LCrnOFpRAiOhMkzanm9a2Dg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, lifecycle, init, start, stop, status]
version: "1.0.0"
description: >
  CLI reference: init, start, stop, host setup and retire, node status.
---

# Lifecycle verbs

Part of the [CLI reference](../cli-reference.md).

## Minimal lifecycle surface

Signed command project bindings distinguish selection from service parameters:
`no_project_flag` permits the CLI selector, `bind_parameter` projects a selected
path, and `bind_no_project_parameter` explicitly projects a projectless selection
as `true` into the named service argument. It does not emit an implicit `false`.
`request_project_path` separately supplies execution-envelope context. Both live
and offline binding use the same rules. Remote execute/status/list declare the
boolean projection; doctor, fetch, verification, binding and UI commands do not
acquire an undeclared service argument merely because they accept `--no-project`.

For direct `execute <item-ref>`, argv `--project` / `--no-project` select the
execution context separately from the item's structured parameters. JSON
`project`, `no_project`, and `project_path` fields supplied through `--input`
or the single-JSON-argument form remain item data; they neither select local
project authority nor disappear during CLI binding. A remote operation may
therefore carry its own project parameter while the outer call is projectless.
Signed command aliases still use their declared selector-to-service mappings.

### `ryeos init`

```bash
ryeos init [--node-profile <name> --host-class <class>] [--source <dir>] [--app-root <dir>] [--trust-file <file>]... [--invalidate-binding <section>/<id>]... [--node-key-password-file <path>]
```

Without `--source`, init reads the bundle tree beside the running binary
(`<prefix>/share/ryeos` for `<prefix>/bin/ryeos`; `/usr/share/ryeos` for the
package) and refuses, naming the path, when it is absent. The standard package selects
its exact complete seed explicitly:

```bash
ryeos init --node-profile standard --host-class local
```

Fresh init refuses an absent selector; bundle presence never implies one.
`--host-class` is given exactly when `--node-profile` is, and names one of the
profile's declared host classes (`standard` declares `hosted`, `local`
and `local_unconfined`). `local` enforces the sandbox lane: init refuses when the
host's sandbox probe cannot prove it, and the refusal names
`--host-class local_unconfined`, the explicit opt-out that runs jobs as the
daemon user. Init never selects the opt-out for you, and `ryeos node doctor`
warns while a node runs it.
Development usage:

```bash
ryeos init --source bundles --node-profile standard --host-class local --trust-file .dev-keys/PUBLISHER_DEV_TRUST.toml
```

`--node-key-password-file <path>` is opt-in: the node's identity, authoring
and vault keys are also sealed under that password, in a password slot beside
their platform slot, both written when init creates each key. The platform
source still opens them, so unattended starts keep working; the password lets
`ryeos node unlock` open a node started without its platform source. The file
is read exactly as a `--platform-unlock-file` is: an absolute path to a
regular file you own, mode exactly 0600, not a link, outside the app root,
read once and never copied into the node (`node_key_password_file_refused`
with the same reason word otherwise). The password must have at least 12
characters (`node_key_password_too_short`) and must not be the operator key's
password (`node_key_password_reuses_operator`); both are checked before any key
is written. An interactive init offers the same option explicitly (no
default) and asks for the password twice at the terminal. The operator key is
unchanged. The init output says that a node that loses both its platform
source and this password cannot be recovered. Only keys init creates get the
slot: an existing key cannot gain it (`node_key_password_existing_key`).

### `ryeos start`

```bash
ryeos start [--app-root <dir>] [--bind <addr>] [--uds-path <path>]
```

Starts the local daemon. Fails if not initialized, succeeds immediately
if already running, and uses the lifecycle start flock. A node with no host
association starts directly. A node explicitly configured with host supervision
requests the installed service through Lillux; missing or unhealthy supervision
is an error and never falls back to direct spawning. The readiness timeout is
15 minutes so verified projection recovery can finish. Interactive terminals
show the daemon's typed startup phases and counters in one redrawn boot line;
redirected output remains plain and deterministic.

A stopped node whose native-capacity epoch has no incarnation left is refused
before launch with `native_capacity_exhausted`, naming the epoch; no restart
inhibition is recorded. The cure is the one `ryeos node doctor` names:
`ryeos node capacity reissue --reason "..."`, then `ryeos start` (or, where the
signed policy forbids re-issuance, re-provisioning). A start that uses the
epoch's last incarnation warns that the next start will be refused.

Endpoint arguments are durable stopped-node configuration, not transient
process overrides. A differing value is published under the same lifecycle and
state locks as the launch request; a running or starting node must be stopped
before its endpoints can change. Direct and supervised launches then consume
the same persisted configuration.

### `ryeos stop`

```bash
ryeos stop [--force] [--timeout-secs <n>] [--app-root <dir>]
```

Connects to a configured live UDS and captures the kernel-authenticated peer
with a pidfd (`SO_PEERPIDFD`; on a kernel before 6.5, `pidfd_open` on the
`SO_PEERCRED` pid fenced by a process start-time check). The daemon clears its
dumpable flag at start, so stop cannot read its executable from `/proc`.
Instead stop sends a fresh random 32-byte challenge and the daemon answers
with its node-key signature over the challenge, its pid, stop's own pid and
uid, the node fingerprint and the SHA-256 of its own executable. Stop verifies
that signature against the node's public identity and requires the pid to be
the pinned one, then sends `SIGTERM` through the pidfd. A daemon that holds no
usable node key answers unsigned (`unproven-locked`); stop accepts that only
when the pinned process's boot, pid and start time equal those the daemon
recorded in its lifecycle marker, and reports `identity=unproven-locked`.
The default graceful wait is 10 seconds; `--timeout-secs <n>` sets it (1 to 600).
`--force` takes a fresh socket peer pidfd before escalating to `SIGKILL` and
waiting two more seconds. Neither mode signals a PID from `daemon.json` or an
RPC response.

For a configured supervised node, stop first publishes native down intent and
then terminates the exact pinned daemon. The daemon disappearing is not worker
scope-settlement evidence; normal restart recovery retains any remaining worker
cleanup obligations.

If the node's bootstrap configuration is malformed, stop cannot safely invent
a direct-daemon endpoint. It may still publish Down through an exact protected
host-service association; a direct node must have its bootstrap configuration
repaired before authenticated shutdown can proceed.

### `ryeos node host setup`

```bash
ryeos node host setup --confirm --node-memory-bytes <size> --node-processes <count> --controller-reserve-bytes <size> --controller-oom-score-adj <score> [--app-root <dir>] [--bind <addr>] [--uds-path <path>]
```

All four values are required; none has a default.
- `--node-memory-bytes` and `--node-processes` are the node's enclosing ceilings, shared by the daemon and every job. The memory value takes bytes or a whole number with a unit (`8GiB`, `512 MiB`, `2GB`).
- `--controller-reserve-bytes` is memory kept for the daemon inside that ceiling, with the same units. It must be positive and below the memory ceiling. No job is given more than the ceiling less the reserve.
- `--controller-oom-score-adj` is the daemon's `oom_score_adj`, from -999 to -1, set while the service start is still privileged. Jobs start at +1000 and can lower themselves no further than this value, so a job can at most tie the daemon. At a tie the kernel chooses by memory use. -1000 is refused: jobs inherit the floor, so it would let a job make itself unkillable. The install recipes use -500.

Out-of-range values are refused, typed (`node_resources_reserve_outside_envelope`, `node_resources_oom_score_outside_range`), both by this command and by the administrator step.

One-time administrator-maintenance setup for an existing initialized node that
will host dedicated workers requiring an OS delegation. It records an exact
account, app-root identity, node identity and installed daemon image in
administrator-owned host configuration, then leaves the new service down.
Optional endpoint arguments replace the stopped node's ordinary persisted
bootstrap configuration before the privileged host association is created.
Lillux chooses and provisions the supported native service-manager and scope
delegation; these are not node-policy or project settings. Afterwards the
ordinary `ryeos start`, `ryeos stop` and `ryeos node status` commands operate
the configured service without granting any host authority to workers.
The installed daemon starts with an empty environment and resolves the node's
persisted bootstrap configuration only after entering the selected account.

The administrator step runs the installed daemon as root through the host's
administrator utility (on Linux, `sudo -k`, which discards any credential an
earlier command cached). At a terminal it may ask for the administrator
password once, for this command. Without a terminal it adds `-n` and closes
stdin, so it never asks: it runs only if the host's rules allow the exact
command without a password, and otherwise fails at once with "a password is
required". For an unattended setup the operator provides that rule, for the
root-owned `ryeosd` beside `ryeos` with the arguments setup passes:
`host-provision --app-root <root> --controller-account-json <json>
--node-resources-json <json>`.

Setup also creates the service's log directories itself: the log root
`/var/log/lillux-host-service` (root, mode 0755) and the service's own
directory under it (the node's account and group, mode 0750). It works through
descriptors only, with no external directory tool, so it behaves the same where
`/usr/bin/install` is a multi-call link (Ubuntu 26.04). `/var/log` must be a
directory owned by root and not writable by others; a group-writable one, as
Ubuntu and Debian ship (root:syslog 0775), is accepted. An existing log
directory is used only if it already has exactly that owner and mode. Anything
else is refused with `host_service_log_directory_refused`, naming the path,
what was found and the remedy. Setup never changes an existing directory's
owner or mode. `ryeos node doctor` reports a missing or wrong log directory in
its `host_services` row.

A host set up by an earlier release records an earlier host association. `ryeos start` and `ryeos node host setup` refuse it: an association of an earlier schema (one without the daemon reserve and OOM score, or one that recorded its platform unlock file outside its runtime binding) is refused as `host_service_binding_stale`, and the refusal prints the three commands to run, with the node's own app root.
1. `ryeos stop --app-root <app>`
2. `ryeos node host retire --confirm --app-root <app>`
3. `ryeos node host setup --confirm --app-root <app>` with all four values, and `--platform-unlock-file <path>` on a node whose key files are platform held.

The association's runtime binding records the platform unlock file setup was
given (`platform_unlock_file`), or null when none was given; the supervised
daemon is started with `--platform-unlock-file <path>` only when one is
recorded, and without one a platform-held node starts locked.

#### Nodes started by an external host runtime

A node started by an external supervisor instead of host setup (`ryeosd
host-runtime --binding <path>`: the image entrypoint's
`RYEOS_HOST_RUNTIME_BINDING` route, and the contained-workflow image) takes
its platform secret from that protected binding. The binding's
`platform_unlock_file` is required: the absolute path of the node's platform
unlock file, which the root bootstrap passes to the daemon as
`--platform-unlock-file`, or an explicit null for a node that starts locked.
The daemon checks the file at start as it checks any named source (absolute,
mode 0600, owned by the node's account, outside the app root, at least 32
bytes), and a named file that does not exist leaves the node locked. The
controller launch clears the environment, so `RYEOS_PLATFORM_UNLOCK_FILE` never
reaches the daemon on this route. A binding without the field is refused
`host_runtime_binding_platform_unlock_missing`, and a binding written for an
earlier schema is refused, never read: write it again with the field. The
contained-workflow image's binding, written by its OCI hook, names
`/run/secrets/ryeos-unlock`, where its node setup mounts the node account's
platform secret read-only; the node's keys are sealed under that secret at
init, so it starts unattended.

Before it does anything else, `ryeos start` runs the same read-only check as `ryeos node upgrade --app-root <app> --dry-run`. A node whose plan would change it (host association, bundles, policy generation, substrate identity or runtime epoch) or holds a blocker is refused with `node_upgrade_required`, naming the first finding; the cure is that dry run, so the stale-association refusal above is normally reached through it first. A restart inhibition alone is not an upgrade. The two comparisons with the new bundle tree (installed bundles against the shipped ones, and the node profile's shipped content against the digest `ryeos init` records beside the policy generation in `.ryeos/node/policy-profile-identity.json`, signed by the node key) run in the dry run and in `ryeos node doctor`, never in this start check: a node whose bundles or policy are older than the new tree but still valid starts as it is.

Setup intentionally leaves the native service inert across host boot. Running
the node remains an explicit `ryeos start` decision, rather than an implicit
host reboot side effect.

Nodes without this explicit association remain supported direct nodes. If an
association exists but its native service is absent, unhealthy or mismatched,
lifecycle commands fail closed rather than start an un-supervised replacement.
Package upgrades likewise require the association's pinned daemon executable
to equal the package-owned daemon path before creating an upgrade journal or
stopping the node. A service intentionally pinned to another prefix must be
upgraded by that prefix's owning installation mechanism; the ordinary package
installer never writes there or silently changes the association.

### `ryeos node host retire`

```bash
ryeos node host retire --confirm [--app-root <dir>]
ryeos node host retire --orphaned --confirm
```

Retires the native service that `ryeos node host setup` provisioned, through
the installed daemon as administrator, like setup, and asks for root the same
way: never on a cached credential, a password at most once at a terminal, and
without a terminal only under a rule that allows the exact command. The service is brought down,
deactivated, and its service definition and logs are removed. Every form
requires `--confirm`.

With `--app-root` (or the default node), the node must be stopped: retirement
takes the node's existing lifecycle and state locks and refuses while either is
held. It creates and writes nothing in the app root, and the node remains a
usable direct node. A service whose recorded launch is not a RyeOS node
service for exactly that app root is refused.

With `--orphaned`, the CLI first lists every RyeOS node service whose recorded
app root no longer exists, then the administrator step re-checks each root and
retires only those still missing. A service whose app root exists is never
touched by the sweep. `ryeos node doctor` reports such services in its
`host_services` row.

Retirement needs root and a live service manager. CI's dispatch-only
`host_service_setup` job runs setup, a standard node start, doctor and retire
on ubuntu-24.04 and ubuntu-26.04 runners. A manual check on a runit host: set
up a throwaway node with
`ryeos node host setup --confirm --app-root <dir>`, confirm
`/etc/runit/runsvdir/default/ryeos-<digest>` exists, run
`ryeos node host retire --confirm --app-root <dir>`, and confirm the link, the
`/etc/runit/sv/ryeos-<digest>` directory and
`/var/log/lillux-host-service/ryeos-<digest>` are gone.

### `ryeos node unlock`

```bash
ryeos node unlock [--app-root <dir>]
```

A node whose identity key opens only with a password (a key imported with
`--slot password`), or whose platform secret was not supplied or not yet
delivered (`--platform-unlock-file` naming a file that does not exist), starts
**locked**. A password opens it only when its identity key has a password
slot: a key imported with `--slot password`, or a node initialised with
`ryeos init --node-key-password-file` (or the interactive offer), whose
identity, authoring and vault keys carry the password slot beside the
platform slot. `ryeos node doctor` shows `person_unlock: available` for such a
key. For a node whose identity key has no password slot
(`person_unlock: absent`) the locked status, the `node_locked` refusals and
the doctor say to restart the node with its platform unlock source supplied,
not to run `ryeos node unlock`; `node.unlock` on such a node is refused
`node_unlock_no_password_slot` before any password is checked, and that
refusal never counts toward the wait. The daemon is up on its local control socket and answers
`lifecycle.status` (the startup message reads `node_locked`),
`lifecycle.identity_proof` (the unsigned `locked` form, so `ryeos stop` still
stops it) and `node.unlock`. Every other method, on either local socket, is
refused `node_locked`; it signs and runs nothing, and nothing else is opened
before the unlock.

`ryeos node unlock` asks for the password at your terminal (the hidden-input
prompt; never standard input, an argument or the environment) and sends it over
the control socket. The daemon admits only a peer whose account is the node's
own or the account that owns the app root (the account that initialised it),
read from the kernel's peer credentials (`node_unlock_peer_refused`). A wrong
password is refused `node_unlock_wrong`; the next attempt waits 1 s, then 2 s,
4 s and so on up to five minutes (`node_unlock_rate_limited`, with
`retry_after_ms`), and every attempt (time, account, process, outcome; never
the password) is written to the node's standard error. A correct password
unlocks the node, which then finishes starting.

At every start, and when an unlock completes one, the daemon checks that the
key it opened, the public key in the key file's header and the node's public
identity (whose self-signature must verify) name one key, and refuses the
start `node_identity_mismatch` otherwise; offline operations waiting for a
locked node are applied once the unlock completes the start. Stopped-node
checks (`ryeos start`'s pre-launch check, `ryeos node doctor`) read the header
without opening the key, cross-checked only with the public identity, so a
full substitution of a stopped node's key file and public identity is caught
only when the key is opened, or by peers that pinned the node.

A locked daemon stays up and answers status for as long as it is locked, and never exits on its own, so a supervisor sees an active service. The unlock lives only in the daemon's memory, so the daemon relocks whenever it restarts and `ryeos node unlock` reopens it (keys sealed under a platform secret are re-read from their source at each start, so only password-only keys relock). A restart starts locked again: a
kernel keyring cannot keep it across a restart, because a restarted daemon and
a same-account process the daemon launched look the same to the keyring. On a
supervised host service, the service starts locked and `ryeos node unlock`
unlocks it. A node whose keys are sealed under a platform secret needs no
unlock when the secret is supplied; with the secret missing it stays locked
until it is restarted with the secret.

### `ryeos node status`

```bash
ryeos node status [--json] [--app-root <dir>]
```

Read-only lifecycle status. Treats `daemon.json` as a hint and trusts
only a `lifecycle.status` response reporting `status: "running"`. If complete
bootstrap configuration cannot be decoded, status may report retained terminal
startup-failure testimony for the selected app root, but it does not infer a
TCP or UDS endpoint from defaults or stale process metadata.

A running node on a native-capacity issuance also reports its **service
window**: what remains of this incarnation before its planned rollover. The
rollover is an orderly stop that begins at whichever comes first: the signed
`rollover_drain_margin_ms` ahead of the service edge (the edge itself is
`maximum_occupancy_ms − cleanup_occupancy_ms` after the window opened, on
`CLOCK_BOOTTIME`), or the signed `rollover_work_margin_steps` before the
prepaid service work runs out. The JSON report carries it as
`Running.service_window`:

| Field | Meaning |
|---|---|
| `seconds_until_rollover` | seconds until the drain margin is reached |
| `work_steps_until_rollover` | native work (SQL VM steps) left before the work margin |
| `rolls_at` | wall-clock (UTC) estimate of `seconds_until_rollover`; the daemon schedules on `CLOCK_BOOTTIME`, not on this |

The text report shows one row, for example `service window: 73 min / 61000000
work steps until rollover (about 2026-11-13T02:05:00Z)`. A script that is about
to run a chain of placements compares these numbers with the sum of the chain's
declared needs (each placement's `timeout_seconds + cleanup_timeout_seconds`
and `native_work_steps`), and waits for the rollover when they do not fit. Do
not derive the window from `daemon.json` `started_at`: that is wall-clock time
and ignores both margins. The node admits each fresh external placement against
the same numbers and refuses one that does not fit with
`native_headroom_insufficient`, carrying `dimension` (`service_seconds` or
`work_steps`), `declared` and `remaining`. To open a fresh window on purpose,
`ryeos stop && ryeos start`; that costs one incarnation of the epoch, while an
orderly rollover renews it.

