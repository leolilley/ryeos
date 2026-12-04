<!-- ryeos:signed:2026-12-04T08:34:09Z:5b7046c2d2e4c072163187460e30d63dddfad5110da1b8b3bc20ee46cfcf2599:BeuWdcjcRazinjy2wiVTsfCuRpVGmW6n+yC5lBn1CQFIcillNcammq5oQAdrJHnXzyy4DIFpvnDkLTKGo3JcBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node
tags: [reference, cli, verbs, aliases, lifecycle]
version: "3.9.0"
description: >
  Complete reference for the ryeos CLI: local lifecycle verbs, local
  operator verbs, daemon-backed verbs, aliases, and arguments.
---

# CLI Reference

The `ryeos` CLI has two execution paths:

1. Verbs the CLI handles itself, not dispatched to the daemon:
   <!-- local-verbs -->`init`, `start`, `stop`, `identity`, `node status`,
   `node doctor`, `node reset ...`, `node offline-operation sign`,
   `node offline-operation facts`, `node offline-operation list`,
   `node offline-operation submit`, `node external-execution ...`,
   `trust pin`, `trust scope`, `trust retire`, `trust revoke`,
   `trust succeed`, `publish`<!-- /local-verbs -->.
   They are built into the CLI, or are bundle commands whose handler runs in
   the CLI or whose availability is `local` or `stopped_node`. Some of them
   still need a running node: `publish` calls the node's publication service,
   `node offline-operation submit` posts to the running node's
   offline-operations endpoint, and `node offline-operation facts` and `list`
   do the same with `--remote` or `--url`.
2. Daemon-backed verbs declared by signed bundle YAML and dispatched over
   HTTP to a running daemon, such as `authorize-key` and `commit`. With the
   node stopped, `authorize-key` refuses "initialized but not running".
   `ryeos help <verb>` prints each verb's dispatch mode.

A daemon-backed verb takes the node app root only from `RYEOS_APP_ROOT`; a
trailing `--app-root` is passed to the service as a parameter, not used to
locate the node.

Daemon-backed dispatch is preflighted with local lifecycle status unless
`RYEOSD_URL` is set. Lifecycle verbs ignore `RYEOSD_URL`.

Command metadata and bundle verification use registered definition admission:
the same signed policy, adapter checks, trust and bundle-generation fencing,
but no supervised process-scope acquisition. Direct executable dispatch
re-admits execution under the retained generation guard; it does not fall back
to definition admission if execution is refused. An `auto` command whose
resolved service declares `availability: both` uses the live daemon when that
node is running. Otherwise, its standalone service must prove stopped-node
ownership and independently admit the service. Standalone services do not
acquire the supervised worker controller's scope authority.

## Exit statuses

A program that runs `ryeos` can tell these apart without reading the message.

| Status | Meaning |
|---|---|
| 0 | Success. |
| 1 | A failure with no more specific status. |
| 64 | Usage: the project could not be resolved, or the command requires one. |
| 69 | The node is initialized and not running (stopped, stale lifecycle metadata, or a failed startup). Run `ryeos start`. |
| 70 | Internal: local input or output failed, or a response could not be decoded. |
| 75 | Try again: the node is starting or not answering, it could not be reached, a key it needs is not there yet, or it answered HTTP 429, 502, 503 or 504. |
| 77 | The node refused the caller (HTTP 401 or 403). |
| 78 | Configuration: the node is not initialized, or a file or key the CLI reads is malformed. |

The node-state statuses are those of daemon-backed commands. The local node's
state is checked first: when it is not running, nothing is sent and the status
is the node state's, whatever might answer at its address. With `RYEOSD_URL`
set there is no local check, and the HTTP status decides.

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
ryeos init [--node-profile <name> --host-class <class>] [--source <dir>] [--app-root <dir>] [--trust-file <file>]... [--invalidate-binding <section>/<id>]...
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
ryeos stop [--force] [--app-root <dir>]
```

Connects to a configured live UDS, captures the kernel-authenticated peer with
`SO_PEERCRED` and `SO_PEERPIDFD`, verifies the peer names `ryeosd`, and sends
`SIGTERM` through that pidfd. The default graceful wait is 10 seconds.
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

A host set up by an earlier release records an earlier host association. `ryeos start` and `ryeos node host setup` refuse it: an association without the daemon reserve and OOM score is refused as `host_service_binding_stale`. With the node stopped, run `ryeos node host retire --confirm`, then `ryeos node host setup --confirm` with all four values.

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

### `ryeos node doctor`

```bash
ryeos node doctor [--json] [--no-bundles] [--app-root <dir>]
```

Runs the offline node checklist. Its isolation row uses the production strict
loader: disabled is a warning (runs are unconfined; re-init or cut a policy
with an enforce lane), while enforced mode resolves
and inspects the selected signed backend bundle and validates resource limits.
Policy edits require a daemon restart; see
[Execution Isolation](execution-isolation.md). Its `process_quarantine` row
warns about threads whose attached process group recovery cannot prove gone,
from the report the daemon writes after each recovery pass. Its
`sync_apply_quarantine` row warns about project snapshot applies that startup
recovery could not resolve and kept quarantined: it names each apply's full
transaction directory, which may hold originals that were never restored (see
[Execution Isolation](execution-isolation.md)). Its
`stale_publication` row lists `publish_ready` hosted candidates whose base HEAD
has moved (session, candidate, base and current HEAD); each settles to
`base_superseded` on its owner's next publish.

The `service_window` row reports the running node's service window (see
`ryeos node status`) as read for this doctor run: `ok` with
`seconds_until_rollover`, `work_steps_until_rollover` and `rolls_at` while the
node runs, and `n/a` while it is stopped or reports no window. It judges
nothing; the caller compares it with what it is about to run.

The `key_age` row lists the node, operator, authoring and publisher keys with
when each entered service and its age in days. It reports age only and warns
when the node has no active operator or authoring key (`ryeos init` creates
both). Node key rotation is not offered.

The `authorized_keys` row reads every node-signed grant without starting the
node. It fails for a grant of a retired schema or class (`grant_schema_stale`,
`grant_class_stale`, which also stop the daemon from starting) or one that
cannot be read, and warns for a grant that has expired or will within the
policy's `warn_before_secs`. Each entry names the grant and its cure: renew a
lapsed grant with `ryeos renew-key --fingerprint <fp>` (the principal that
granted it, or the node operator); re-issue a stale one. The row also
verifies the revocation ledger (`.ryeos/node/auth/revoked/`): it fails for a
tombstone that is unsigned, tampered or signed by another key, and warns for a
grant file that a tombstone already refuses but that is still on disk.

It also lists every readable grant under `inventory` (principal as `fp:<hex>@site:<origin>` when the grant has an origin, class, origin site, label, scope count and `authorized_by`), and warns when a key other than the configured operator holds a wildcard scope (`wildcard_holders`, each with its cure).

Revoke a grant on a running node with `ryeos revoke-key --fingerprint <fp>
--reason <text> [--leave-running] [--keep-delegates]` (the principal that
granted it, or the node operator), or on a remote with `ryeos remote revoke
--fingerprint <fp> --reason <text> [--remote <name>]`. On a stopped node,
`ryeos node authorization revoke --fingerprint <fp> --reason <text>
[--keep-delegates]` does the same offline and is the only way to revoke the
configured operator's own grant. See [Identity model](../identity-model.md#revocation).

The `project_registrations` row verifies every node-signed project
registration under `.ryeos/node/projects/` and warns when one name lists more
than one checkout (names are free text, so unrelated checkouts registered
under one name would share its trust at the cut). It fails, naming the cure,
for an unsigned, edited or stray entry. The `project_registration_declarations`
row warns for each registered checkout that is gone or whose `.ryeos/manifest.yaml`
`name:` is no longer the registered name; the fix restores the name or
unregisters the checkout. The `project_manifest_name_drift` row warns when a
registered checkout's `.ryeos/manifest.source.yaml` names a different project
than its `.ryeos/manifest.yaml`; re-populate the manifest (`ryeos manifest
build`/`sign`) before registering.

The `remote_pins` row verifies every node-signed remote pin record under
`.ryeos/node/remotes/` and reports each remote's pin source. It fails, naming the
cure, for a record that is unsigned (`remote_pin_unsigned`), signed by a key
other than the node key (`remote_pin_wrong_signer`), edited after signing
(`remote_pin_tampered`) or otherwise unusable (`remote_pin_invalid`): re-pin
the remote with
`ryeos remote configure <name> --url <url> --expect-fingerprint <fingerprint>`.

The `registry_pins` row verifies every node-signed registry pin record under
`.ryeos/node/registries/` and lists each registry's URL and pinned node key. It
fails for a record that does not verify under the node key
(`registry_pin_invalid`) or a file there that is not a pin
(`registry_name_invalid`): remove the file and pin the registry again with
`ryeos registry add <name> <url> --node fp:<key>`.

The `external_bindings` row compares every pin of every installed
`external_execution`, `runtime_snapshot_production` and
`runtime_snapshot_qualification` binding with the installed signed bundles and
the node vault, read only: no adapter runs and the vault is opened without
rewrap recovery. It fails for each pin the next fresh operation through that
binding would refuse, and warns when it cannot decide one. Each finding names
the binding (section, id, digest), the field, the pinned value, what is
installed in that role, and the fix:

| Code | Meaning |
|---|---|
| `binding_adapter_not_installed` | a pinned lifecycle adapter, supervisor, launcher, provider configuration adapter or connector is not installed |
| `binding_restoration_verifier_not_installed` | the qualification's restoration verifier is not the one the producer's adapter ships |
| `binding_provider_spec_differs` | the qualification's provider spec is not the one the producer's adapter declares |
| `binding_snapshot_spec_differs` | the producer's snapshot production spec is not the one its adapter declares |
| `binding_producer_digest_stale` | the qualification names a production binding that is absent or was recomposed |
| `binding_consumer_verifier_not_installed` | a selected consumer verifier is not shipped by any installed bundle |
| `binding_credential_absent` | the vault holds no credential for the binding's generation |
| `binding_credential_unverified` (warn) | the vault could not be read without writing it, for example a pending rewrap |

Pins the offline row cannot decide are listed under `not_checked`: a consumer
selection's `scenario_source_digest` needs the running node's derive (a launch
with a stale one is refused), and snapshots recorded in the runtime database
are not read. A binding file in a schema the node no longer admits fails the
`node_config` row with code `binding_schema_unsupported`, naming the file, the
schema and protocol seen and those admitted. At run time, an operation through
a production binding whose pinned adapter generation is not installed is
refused with HTTP 409 `binding_artifact_not_installed`, naming the same pin.

A binding file signed under a schema number the node has retired (a closed
list: when a document shape changes, the old number moves there) is not
decoded and is not admitted. Its signature is still verified, so a tampered or
corrupt file stays a fatal load error. The node starts and offline commands run
with it present. The `external_bindings` row fails and lists each one under
`stale_bindings` with code `binding_retired_schema`, the file, the schema seen
and the fix; the daemon logs a warning at startup, and the external-execution
status lists them too. A launch that no current binding admits while retired
bindings are installed is refused with `binding_retired_schema`, naming them.
The fix, named exactly in each row and refusal, is
`ryeos node external-execution retire <section>/<id>` on the stopped node, then
compose the binding again. Recompose skips and lists each stale id with this
cure; see [`retire`](#ryeos-node-external-execution-retire).

Operator note for the session spend cut, epoch 151.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 150 --schema-cut-to 151` on its next upgrade. A detached child's link no longer records any spend: the unused draw, release and session-key columns are gone, and the link keeps only its settlement time. No node policy changes in this cut.

Operator note for the approval replies cut, epoch 152.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 151 --schema-cut-to 152` on its next upgrade. Each pending worker approval now records, when the request arrives, the worker's three fixed replies (accept, decline and expire) as a reply digest and the worker's own name for each option, and the digest over all three. An owner's decision must name that option-set digest, and the worker is sent only the reply recorded for the chosen option; a decision naming another option set is refused with `approval_option_set_mismatch`. Stored pending worker approvals are a clean cut: approval rows from epoch 151 carry no recorded replies, so they are discarded with the execution history and are not migrated.

Operator note for the live root identity cut, epoch 149.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 148 --schema-cut-to 149` on its next upgrade. Launch metadata schema 42 records, for every live-project run, the device, inode and boot of the project directory as the launch admitted it, and a detached child that cannot be born at restart because its project root is no longer admitted keeps its reservation with a stored `resume_project_not_admitted` refusal, which the parent's operation result and `ryeos doctor` show. A resumed live-root run compares the recorded directory with the re-admitted one only within the same boot, where a replaced directory ends the run `resume_project_not_admitted`; after a reboot the recorded numbers prove nothing, so nothing is compared, the run continues, and its thread records a `live_root_identity_unchecked` event naming `different_boot` or `boot_id_unavailable`. The node capability report states which check this host supports as `resume_root_identity`: `same_boot` where a boot identity is readable, `absent` where not.

Operator note for the detached workspace input cut, epoch 146.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 145 --schema-cut-to 146` on its next upgrade; a node still on 144 goes straight to 146 with `--schema-cut-from 144 --schema-cut-to 146`. Admitted launch capsule schema 41 and launch metadata schema 40 seal two required-nullable fields for every launch: the parent workspace generation a detached child reads as data, and the chain the launch originated from. The child's process receives that generation as a private read-only-by-discard copy materialized by hash, and the generation stays reachable for garbage collection exactly while the child is live. A launch carrying a workspace input is never eligible for product-build reuse. A detached link from a grant-bearing parent also records a cancel-on-parent-end flag in a new `thread_child_link` column; nothing acts on it yet. Dispatch-effect replay moves to operational replay-index epoch 20 with the same capsule schema. Nothing in this cut makes a detached child reachable from a worker session; a node that has not enabled detached children sees no behaviour change.

Operator note for the thread workload ceiling cut, epoch 145.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 144 --schema-cut-to 145` on its next upgrade. Admitted launch capsule schema 40 and launch metadata schema 39 seal a required thread workload ceiling for every launch: `unbounded` for a root launch, otherwise the narrower of the parent thread's ceiling and anything derived at the spawn. The reset discards launch rows written without it, and dispatch-effect replay moves to operational replay-index epoch 19 with the same capsule schema. Nothing in this cut yet creates a bounded ceiling; a node that has not enabled detached children from a worker session sees no behaviour change.

Operator note for the owner+name project identity cut, epoch 144.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 143 --schema-cut-to 144 --include-project-heads --confirm-project-heads` on its next upgrade. Project heads are reset too, because their keys change shape. The reset discards all thread history, so the head refs threads sealed for fold-back (pending head advances, keyed by the old shape) go with it and no resumed run meets a pre-cut ref; `--include-project-heads` removes the head directories, with their head-advance records.

A node still on epoch 142 goes straight to 144 with one reset, in place of the 143 reset and this one: `ryeos node reset execution-history --confirm --schema-cut-from 142 --schema-cut-to 144 --include-project-heads --confirm-project-heads`. The reset accepts any earlier stored epoch named exactly as `--schema-cut-from`, and clears that store without reading it, so no 143 build is needed in between. Such a node still carries the 143 cut's own ordering, described in the epoch 143 note below:
- Drain before stopping: settle or terminate every lease, qualification occurrence and termination in flight.
- After starting, recompose each binding `ryeos node doctor` names as stranded.
- Run the rig preflight before any live spend.

Everything else below applies to both paths.

What a project is now:
- **project**: `pid:v1:<owner>/<name>`.
  - The owner is a principal: the sha256 of the key's inception record, for example `fp:000…0` → `pid:v1:62089d38725f465fca99bab850bf34953900e105670ca36f65f09e264d3dd6e5`.
  - The name is the top-level `name:` of the project's `.ryeos/manifest.yaml`, the same name its items are namespaced under.
  - The manifest's signature plays no part in identity.
  - The name must match `[a-z0-9][a-z0-9._-]{0,63}`, written as a plain value. Values YAML reads as other types (`true`, `1.0`, `null`) are refused as `project_manifest_name_invalid`.
- **checkout**: a registered live folder.
- **snapshot** / **head**: a pushed copy, and the ref that points at it, now `projects/pid-v1-<hex>/<sha256(name)>/head`.

Rotation and keys:
- A key rotated with `ryeos node operator rotate` keeps its projects on the node where the rotation was recorded. Remotes see it only once they record it.
- Retired and revoked keys own nothing. Revocation is per key.
- Per-key state (principal space, schedules, the UI project list) does not move on rotation.
- A second key acts for the same owner only through a key link; without one it
  is a second owner. Build the link with `ryeos key link-body`, sign it with
  `ryeos key link-sign` twice (once by the owner's active key, once by the added
  key, each where its private half is), and apply it on a stopped node with
  `ryeos key link`. A link carries ownership only: the linked key still needs
  its own grant, which is what carries scope. Every link expires (`not_after`,
  at most 365 days; a link into the operator's owner defaults to 90), an
  expired link owns nothing, and `ryeos node doctor` warns 30 days before.
  To renew a link, make a new one before the old one ends: the same
  `link-body` (its `--days` counted from now), `link-sign` twice and
  `key link`, with the owner's own active key as the linking key. While both
  are live the key keeps the same owner; the old link then lapses at its
  `not_after`, or `ryeos key unlink --link-id <old id>` withdraws it at once.
  A key whose link has already lapsed is its own owner until a new link is
  applied.
  `ryeos key unlink` withdraws a link by id, or every link one key signed.

Before installing, on the old binary: run `ryeos trust list` and re-scope every signer record that lists project paths (a v1 record with paths is refused by name). On the release authority, take the public dev key out of project space with `--space bundle --any-project`.

After the reset:
1. Register each checkout that needs live trust: `ryeos project register <checkout>`. The name comes from the manifest.
2. On every remote node, add `ryeos.execute.service.project/owner` to each principal grant that pushes or executes there. A remote on a pre-cut build refuses the new `expected_owner` field, so upgrade remotes first.
3. Re-bind remote projects. Pre-cut binding records fail to load, and bind records the owner the remote reports (`remote_owner`).
4. Re-push heads.
5. Re-make standing endorsements, which now name `pid:v1:<owner>/<name>`.

ryeos-next's identity becomes `pid:v1:<operator>/ryeos`, its manifest name. Its registration, bindings and endorsements are re-created under `ryeos`, and the old ones fail closed.

Doctor rows to check:
- `signer_records_refused`, `owner_chains_corrupt` and `succession_from_public_key` should each be 0.
- `project_owners` lists each owner with its root and current keys.
- `signer_records_v1` counts records still at v1. The v1 reader goes at the next signer-record schema change.
- `project_registrations_pre_cut` lists registrations to re-make.
- `project_manifest_name_drift` flags a checkout whose two manifests disagree.

Known issue: older code and text outside this cut still says "live project root" for what is now a **checkout**. These are renamed as they are touched.

Operator note for the runtime schema cut to epoch 143: every node must run
`ryeos node reset execution-history --confirm --schema-cut-from 142 --schema-cut-to 143`
on its next upgrade; no project heads are involved, so it is the heads-free form.
The cut carries the stored external terminal observation's required `basis`
field (how the lifecycle adapter settled a termination: it states the basis it
relied on), which a store written at epoch 142 lacks. The same epoch also
carries the turn marker's required `purpose` field (a stored-shape change: a
marker without it is refused on resume with `resume_marker_without_purpose`) and the
compaction record's required `guard_carry` field (recent loop-guard digests, wrap-up
flags and warned ages; null when loop guards are off; a record without the field is
refused on resume). It also moves the provider retry policy digest to v3
(`retry_after_max_ms`): the reset clears in-flight threads whose retry decisions
sealed a v2 digest, and recovery refuses one it still meets. The cut ships together with
lifecycle adapter protocol v4, so the order on a node is: drain (settle or
terminate every lease, qualification occurrence and termination in flight),
stop the daemon gracefully, install the re-signed bundles, run the reset above,
start, run `ryeos node doctor`, recompose each binding it names as stranded
(`ryeos node external-execution recompose`, plus `compose` for production and
qualification bindings, provisioning credentials again where compose names a new
generation), then run the rig preflight before any live spend.

Operator note for the runtime schema cut to epoch 142: every node must run
`ryeos node reset execution-history --confirm --schema-cut-from 141 --schema-cut-to 142`
on its next upgrade, because retained binding generations in the runtime
database embed the binding document and earlier schemas no longer validate.
The same cut changes the retained execution realization's `isolation_policy_digest`
property from the digest of the whole node-policy generation to the digest of the
isolation policy's own section, so a recovered session now survives edits to
other policy sections; a session retained before the cut would contradict its
realization on recovery, and the reset clears it.
The same value is the `policy_digest` of the isolation launch provenance stored
in each thread's runtime launch metadata (a runtime database row); the live
node compares it with its current admission class when it prepares a machine
successor. Rows written before the cut carry the generation digest and would no
longer match, and the reset clears them with the rest of the runtime database.
Scoped-child grants carry the class too, but only in live callback capabilities,
which are compared when issued and never stored.
The digest is not stored in the init completion, the bundle-root admission
(`admit_node_bundle_roots` returns a validation-only runtime), a registered
definition record or any signed document: those compositions only compare live
values, so nothing outside the runtime database holds the old meaning.
This is the command the daemon's start refusal names, with the stored and
current epochs filled in. It does not retire project HEADs, so candidates
retained against them keep their base fences; no epoch cut needs
`--include-project-heads`. The epoch pair is optional for the reset to cross
the cut: it makes the authorization exact and a repeat idempotent. The reset
covers the runtime database only. Node-config items live outside it and the
reset does not touch them: installed `external_execution` bindings,
`runtime_snapshot_production` and `runtime_snapshot_qualification` documents
signed under a retired schema stay on disk and are reported as stale by
`ryeos node doctor` until you run `ryeos node external-execution retire
<section>/<id>` for each and compose them again. Retire reports the secret
handle each carried; compose names a fresh credential generation, so provision
what compose reports missing.

The `external_capacity` and `credential_profiles` rows ask the running daemon
(`service:external-execution/status`, a 10 s deadline) what still holds
external capacity or a credential-profile lock. With the node stopped both are
`n/a` with `state: not_checked`; a daemon that does not answer makes them warn
`not_checked` with the error. `external_capacity` covers unsettled
allocations, open Q local starts and `retained_generations` (runtime snapshot
binding generations a recompose superseded while a qualification occurrence or
bootstrap source made under them is still open, each with the operations that
reference it), `credential_profiles` every held profile lock with the session,
Q start or continuation reservation that holds it.
Every listed row carries an `attention` and a `fix`:

| Attention | Meaning | Row status |
|---|---|---|
| `in_use` | a live owner of this daemon generation holds it and releases it when its work ends | ok |
| `settling` | the daemon's own recovery owns it and retries it (a row a previous daemon generation left) | warning |
| `operator` | nothing on the node releases it without the operator: an unknown provider outcome, a Q start whose cleanup is unproved, a session whose outcome is unknown after a restart, a lock no owner names | fail |

`ryeos external-execution status` prints the same view as JSON.

The bundle state rows read the node-owned homes under
`.ryeos/state/bundle-state` without writing: `bundle_state_homes` inventories each
home (namespaces, bytes) and fails when a `.home.json` is missing, foreign or
tampered, a namespace name is invalid, or a directory is wider than 0700;
`bundle_state_orphaned` warns about homes whose bundle is not installed (removing
a bundle keeps its state); `bundle_state_home_unenforced` warns while homes exist
and isolation is not enforced, because then a home is a convention rather than a
boundary.

The `remote_content_testimonies` row reads this node's accepted remote
qualification testimonies from its signed heads, offline and without
resolving bundles. For each content-lane acceptance it checks whether this
node holds an activation of exactly the content the origin qualified (same
activation program digest, consumer and declaration). It is advisory: it
warns but never fails the doctor, and is `n/a` when nothing is accepted.

| Code | Meaning |
|---|---|
| `ok` | this node activated the qualified release; launch can use the testimony |
| `no_local_activation` (warn) | this node has not activated it; the fix names `ryeos external-content activate` |
| `local_activation_differs` (warn) | this node activated the same activation ref as another program; both digests are listed, and the fix is the origin's release or a re-qualification against this node's |
| `acceptance_superseded` (warn) | an acceptance of either lane was recorded under an earlier acceptance evidence schema; export the testimony again from the origin |

See [Retained products](../execution/retained-products.md) for the content
testimony workflow.

The host-wide `host_services` row reads the administrator-owned native service
records without root. It warns when a RyeOS node service records an app root
that no longer exists, and names the fix,
`ryeos node host retire --orphaned --confirm`. It reports `n/a` where no native
service directory is readable without root.

Its `vault_names_without_ceiling` row lists the sealed vault names that the
signed `sealed_vault_names` policy does not list. Such a name is operator-only,
so it warns and names the fix, `ryeos node policy-apply sealed_vault_names
<source.yaml>`. It reads names only, through the read-only vault open, and
reports a vault it cannot read (a pending rewrap) as a warning.

Its `ui_browser_sessions` row checks that the signed browser-session policy is
present and valid (schema 5: session lifetime, idle timeout, launch-token
lifetime and the `session_scopes` ceiling). The live session count needs the
running node, so the row reports it as not available offline.

### `ryeos node capacity repair-account`

```
ryeos node capacity repair-account --reason "<why>" [--app-root <dir>] [--json]
```

Re-derives a stopped node's native-capacity account from its redo anchor.
The capacity directory holds two files. The anchor is published first and
names the image the account must hold; the account is then overwritten in
place. A host crash or a failing device can leave the account in bytes no
interrupted write produces (for example a mixture of sectors of the old and
new image). A start refuses such an account and names this command as the
cure, as `ryeos node doctor` does; the typed refusal reads "capacity account
is torn (...)". The command overwrites exactly those bytes with the anchor's
target image, fsyncs and reads back, and appends one line to the
`native-capacity-repairs.jsonl` evidence log under the node's `.ryeos/state`
(the anchor digest, the digest of the torn bytes, the digest of the image
written, the reason and the acting account). The line is written before the
account, so an interrupted run converges on rerun with one line per torn
state.

It acts only under the operator's own signed request (it is local-signer
only and is never delegable) and only with the node stopped: it refuses while
a daemon holds the state lock. It refuses, writing nothing:

- when the anchor is itself torn (the refusal names `ryeos node capacity
  reissue`, which can open the next epoch from the account record when the
  signed policy pre-authorises operator re-issuance, and otherwise says to
  hold the node stopped and restore it or re-provision it);
- when the account already verifies as the anchor's image (reported as
  already current, nothing written);
- when the account is within the anchor's own write model, the unapplied redo
  or a prefix of the target (the next start applies it and charges the
  recovery attempt it owes);
- when the account is a whole, verifiable record that is neither image of the
  redo (a replaced or restored file is never rewritten silently);
- when the account is the pre-cut shape the execution-history schema cut
  re-records (the refusal names the cut).

It settles no incarnation debit and renews nothing: an outstanding debit is
classified by the next start, or by `ryeos node capacity reissue`, under the
state lock. Restart inhibition is not cleared.

When only the anchor is torn (a wrong size, a foreign marker or a failed
checksum) and the account verifies for this issuance, `ryeos node capacity
reissue --reason "..."` opens the next epoch from the account record instead
of from the anchor, under the same signed document, epoch bound, liveness
proof and evidence as an ordinary re-issuance. The torn epoch is never
rebuilt: its recovery counter and authorisation are not in the account, so
the rest of its allowance is forgiven. The torn anchor may have led the
account by one debit, so the new epoch's debit sequence skips two numbers and
never reuses one. The report says `from_account_record`.
When both files are torn, or the policy forbids re-issuance, nothing renews
the node and the refusal says to hold it stopped.

### `ryeos node bundle-release abandon-record`

`ryeos node bundle-release abandon-record <operation id or path> --reason "..."`
applies the signed local-operator-only offline operation
`node.bundle-release.abandon-record` on a stopped node. A bundle release run
and each of its steps write an operation record under
`.ryeos/state/bundle-release/operations`. GC keeps every object or blob a record
names until its run reaches a terminal state, so a run that never ends holds
its objects. A record GC cannot read or parse stops every GC pass with
`bundle_release_record_unreadable` (HTTP 409) until it is abandoned. The verb
moves the record to `.ryeos/state/bundle-release/abandoned`. The record is kept
and never deleted, and works on a record that cannot be parsed. It prints which
objects the record named that are no longer rooted and may be collected by the
next GC. A rerun after the move reports the record as already abandoned. The
doctor row `bundle_release_records` gives the record count, the rooted
objects, blobs and bytes, and names each unreadable record with this command.

### `ryeos node reset execution-history`

```bash
ryeos node reset execution-history [--dry-run | --confirm] [--include-project-heads --confirm-project-heads] [--schema-cut-from <epoch> --schema-cut-to <epoch>] [--json] [--app-root <dir>]
```

Runs the explicit offline execution-history epoch retirement while the daemon
is stopped. It is a destructive schema/authority reset, not storage garbage
collection. Mutation requires `--confirm`; principal and deployed project HEADs
are included only with both project-head flags. Interactive terminals show
typed reset phases and exact retired-head counts; `--json` and redirected calls
emit no terminal control sequences. Restart the daemon and use ordinary
`ryeos maintenance gc` later to reclaim newly unreachable storage. See
[Maintenance GC](../services/maintenance-gc.md).

Persisted container upgrades may bind destructive authorization to one exact
predecessor/current epoch pair with `--schema-cut-from` and `--schema-cut-to`.
The command refuses a different predecessor or a future runtime. Repeating it
after the named cut returns `already_current` without retiring new work. This
allows platform restarts to redrive one authorized cut without turning later
schema changes into implicit authorization. An already-current cut changes
nothing, so it inspects no execution history: its counts are zero and rows it
would never touch cannot refuse it. The scheduler namespace check still runs.

A reset that would retire history refuses with
`execution_history_scopes_unretired` while process-scope obligations remain
that no daemon recovery has retired (a Q session that ended by disconnect
leaves one). The refusal names how many it saw. Start the node once so its
recovery retires them, stop it, then rerun the reset.

The other clean-cut reset scopes share the same namespace and require the
daemon to be stopped:

```bash
ryeos node reset authorization --confirm
ryeos node reset replay-indexes --confirm
ryeos node reset external-content-bindings [--dry-run | --confirm]
ryeos node reset policy-generation --node-profile <name> --host-class <class> --confirm [--source <dir>] [--trust-file <file>]... [--keep-section <section>]... [--reset-section <section>]... [--invalidate-binding <section>/<id>]...
```

Each reset names one authority/schema epoch. None is a storage-reclamation
shortcut, and none broadens into another reset scope implicitly.

A `policy-generation` reset on a node whose policy generation no longer loads
takes `--substrate-image-digest` from you. The refusal prints the identity the
node recorded, labelled unverified, and `ryeos node doctor` shows it the same
way: compare it with the digest of the release image you are installing, and
pass that digest. The reset never reads the node's record as the digest.

A bundle's node-owned state (see `ryeos/standard/bundle-state-home`) moves
and is deleted only through three signed offline operations, local operator
only, with the daemon stopped:

```bash
ryeos node bundle-state export --bundle <id> [--namespace <ns>] --output <abs path> [--json]
ryeos node bundle-state import --archive <file> [--replace-namespace <ns>]... [--json]
ryeos node bundle-state remove --bundle <id> [--namespace <ns>] --confirm [--json]
```

`export` writes a tar with a node-signed manifest and refuses an existing output
path. `import` verifies the manifest under this node's key or a pinned peer node
key, requires the bundle to be installed with a state home backing each
namespace, and replaces an existing different namespace only under
`--replace-namespace`. `remove` appends a ledger receipt naming the digest of
the listing before it deletes. Removing a bundle never deletes its state.

Large objects that `ryeos external-content scrub` quarantined for byte damage
stay on disk as evidence, counted against the large-object budget, until an
operator discards them with the daemon stopped:

```bash
ryeos node large-objects purge-quarantine [--dry-run | --confirm]
```

An object held in place by reference is quarantined by name: scrub writes a
marker that condemns the exact reference record it read, and nothing is moved,
because the file belongs to its import root. The marker holds no bytes and
counts nothing against the budget; the same purge removes it, and the file in
the root is never touched. Re-registering the object after its root's file is
repaired writes a new record that the marker no longer condemns.

An import root declared `in_place` in node policy holds large files by
reference instead of copying them, once the node proves it cannot alter the
bytes under the root (`ryeos node doctor` reports each such root). Only whole
files are held in place: a tree import from such a root is refused, and
`ryeos external-content import ... --hold owned` copies instead. A reference
leaves the store only through:

```bash
ryeos external-content unregister <file-sha256>
```

which removes the record and never the file. If a later node start cannot
prove the root, or the root or file identity changed, launches that need the
object refuse by name (`reference_root_unproven`, `reference_root_changed`,
`reference_file_changed`, `reference_roots_unavailable`, `reference_quarantined`)
until it is imported again, as owned bytes if need be.

`policy-generation` is the clean-cut path for a node whose complete signed
policy generation predates the current registered section set. It verifies a
publisher-signed init profile from the selected source root, treats that
profile's `exact_bundles` as the prospective complete bundle inventory, and
runs with the built-in trust roots plus every explicitly repeated
`--trust-file`; it then
runs the corresponding installs/removals and complete node-signed policy cut
inside the same locked init. The preceding completion record is durably
invalidated before the first mutation; a new signed fence is written only
after the operation completes, and startup refuses an absent or contradictory
fence. The cut preserves node identity, vault credentials, projects, and
execution history.

Sections an operator applied with `ryeos node policy-apply` carry forward.
Every generation records them in a signed `_operator-sections.yaml` member,
and the cut compiles each carried body under the current section schema. If
any no longer validates, the cut refuses before changing anything and names
each one; `--reset-section <section>` takes the profile's body instead. Every
other section comes from the profile. A generation published before the record
existed cannot say which sections were chosen: the cut lists every section
that differs from the profile and needs each named with `--keep-section` or
`--reset-section`. Nothing is reset silently. The pinned request digest
covers the carried result, so a rerun after a crash reproduces it exactly.

The capacity issuance pins the `native_capacity` policy it was granted under.
When the resulting generation's `native_capacity` differs from the policy in
force (the section was reset, or the profile changed one no operator applied),
the cut amends the issuance in the same step, as `policy-apply
native_capacity` does, and its report carries `capacity_amendment`. The
amendment's checks run before the completion record is removed: while an
incarnation debit is outstanding, or the account's image does not fit the new
policy, the cut refuses with nothing changed; settle the account with
`ryeos node capacity reissue --reason "..."` and rerun it. A rerun after a
crash converges on the same amendment.

#### Bundle replacements that strand a binding

`ryeos init` over an existing node, `ryeos node reset policy-generation` and
`ryeos bundle install --replace` compare the installed `external_execution`,
`runtime_snapshot_production` and `runtime_snapshot_qualification` bindings
with the artifacts the replacement would install, before anything changes. A
replacement that would leave a binding pinning an adapter, supervisor,
launcher, restoration verifier, consumer verifier, connector or spec it
removes is refused with `replacement_strands_bindings` (HTTP 409 for
`bundle install`). The refusal lists each binding (section, id, digest), the
field, the pinned hash and the incoming one, and nothing is installed. Only
pins the replacement itself breaks count; a pin that already failed is left
to `ryeos node doctor`.

To replace anyway, name every stranded binding with
`--invalidate-binding <section>/<id>` (repeatable; `invalidate_bindings` in the
`bundle/install` request). Overrides are exact: naming a binding the
replacement does not strand is refused with
`invalidated_binding_not_stranded`. The named bindings stay installed, the
report lists them under `invalidated_bindings`, and `ryeos node doctor` fails
them until they are recomposed against the installed bundles.

```bash
ryeos init --source <dir> --node-profile <name> --host-class <class> \
  --invalidate-binding runtime_snapshot_production/render-snapshot \
  --invalidate-binding runtime_snapshot_qualification/render-snapshot-qualification
```

The same cut moves a node to a renamed profile. A node records the profile it
was initialized under in its substrate identity; a release that renames a
profile ships no profile under the old name, so the node keeps running on its
current generation but cannot be cut again under the old name. The remote
Codex controller profile `f5r-controller` is now `hosted-controller`, built
as the image `ryeos-hosted-controller`. Move a controller with:

```bash
ryeos node reset policy-generation --node-profile hosted-controller --host-class <recorded class> --confirm
```

The host class is the one the node recorded; it does not change. The cut
records `hosted-controller` in the substrate identity. On a hosted container,
sign the same `node.reset.policy-generation` operation against the
`ryeos-hosted-controller` image's seed and substrate digest (see
`deploy/composition-images.md`), move the service to that image, and set
`RYEOS_INIT_NODE_PROFILE=hosted-controller` wherever the deployment overrides
the image's value.

### `ryeos node host-access grant|revoke|list`

```bash
ryeos node host-access grant <item_ref> --project <dir> [--id <id>] \
  [--origin direct|graph_child|schedule]... [--env <NAME>]... \
  [--containment scope_required|group_allowed] [--app-root <dir>] [--json]
ryeos node host-access revoke <id> [--app-root <dir>] [--json]
ryeos node host-access list [--project <dir>] [--app-root <dir>] [--json]
```

The operator's grants of host-direct execution, in the `host_access`
node-policy section. `grant` resolves the item in the project, computes its
signer, source-closure and runtime digests, and installs the edited section
through the operator-signed `node.policy-apply`; re-running it replaces the
grant for that item. `revoke` removes one grant. `list --project` reports each
grant as `current` or `stale` against the item's bytes there. The node must be
stopped; grants take effect at the next start. A granted item runs on the host
with the operator's authority: see `ryeos/core/node/host-access`.

### `ryeos node external-execution compose`

```bash
ryeos node external-execution compose --id <binding-id> --backend <backend> \
  --transport https --origin <https://host[:port]> --roots <roots.pem> \
  --account <label> --settings <file> --program <program.json> \
  --guest-runtime-manifest-hash <hash> \
  [--capacity-group <group>] [--runtime-qualification <file|none>] \
  [--limits <limits.json>] [--app-root <dir>] [--json]
ryeos node external-execution compose --id <binding-id> --backend <backend> \
  --transport file-relay --owner-workspace-id <id> --private-mailbox-parent <dir> \
  --account <label> --settings <file> --program <program.json> \
  --guest-runtime-manifest-hash <hash> [...same optional flags]
```

Composes, signs with the node identity and installs one external placement
binding under `.ryeos/node/external_execution/<id>.yaml` on a stopped node. It
holds the node state lock, so it refuses while the daemon runs. Artifact
identities (backend, supervisor, launcher, configuration adapter, connector)
and the settings schema digest come from the installed, verified bundles; an
unknown provider or backend, or an ambiguous installed generation, is refused.
The https origin must be a
canonical bare origin (lowercase ASCII host, no default port, no path, query,
fragment or userinfo, non-zero port) and `--roots` must hold only X.509
CERTIFICATE blocks. Every run names a fresh credential generation; provision
the provider secret next and then restart the node.

### `ryeos node external-execution snapshot-compose`

```bash
ryeos node external-execution snapshot-compose --id <binding-id> \
  (--binding <external-execution-id> | --backend <backend> --account <label> \
   --owner-id <owner> --roots <roots.pem>) \
  --provider-spec <snapshot-spec.json> --sandbox-group-id <sbg-...> \
  --region <region> --source-plan <starter|standard|pro> \
  [--contact-timeout-seconds <s>] [--maximum-bootstrap-lifetime-seconds <s>] \
  [--maximum-upload-bytes <n>] [--app-root <dir>] [--json]
```

Composes one node-signed `runtime_snapshot_production` binding on a stopped
node. Backend, account, owner and provider API trust roots come either from an
installed external-execution binding (`--binding`) or are stated together; the
adapter artifact comes from the installed bundles, and `--provider-spec` must
be the snapshot production spec the installed adapter declares. Every run names
a fresh credential generation: provision it with `provision-credential
--section runtime_snapshot_production`, then restart the node.

### `ryeos node external-execution snapshot-qualification-compose`

```bash
ryeos node external-execution snapshot-qualification-compose --id <binding-id> \
  --snapshot-binding <production-id> --provider-spec <provider-spec.json> \
  --verifier <restoration-verifier-hash> --launch-shape <file> \
  [--consumer-verifiers <file>] [--contact-timeout-seconds <s>] \
  [--delivery-timeout-seconds <s>] [--maximum-lifetime-seconds <s>] [--app-root <dir>] [--json]
```

Composes one `runtime_snapshot_qualification` binding anchored to an installed
production binding: it pins that binding's id and digest and reuses its
provider settings. `--launch-shape` is required: a JSON object stating the
shape every occurrence under the binding is created with, for example
`{"controller_transport": "https", "sandbox_network_policy": {"kind":
"allow_list", "hosts": ["controller.example"]}, "network_inputs": {"resolver":
{"source": "/etc/resolv.conf", "max_bytes": 65536, "required": true}, "hosts":
{"source": "/etc/hosts", "max_bytes": 65536, "required": true}}}` (an https shape
declares the resolver and hosts sources its launches capture, each with
`required`: a required source that is missing refuses the launch, an optional
one that is missing is recorded as absent and the resolver gets no bytes from
it; a relay shape declares none) or `{"controller_transport":
"relay", "sandbox_network_policy": {"kind": "deny_all"}}`. There is no default
shape; a composition without the file is refused naming the input. The
provider sandbox is created under that network policy, and a launch whose
shape differs is refused. `--consumer-verifiers` is a JSON object mapping
scenario id to a consumer verifier selection (`scenario_source_digest`,
`verifier_artifact_hash`, `archive_budget`), the output of the running node's
consumer qualification context derive. It uses the producer's credential.

### `ryeos node external-execution qualification-session-compose`

```bash
ryeos node external-execution qualification-session-compose --id <binding-id> \
  (--binding <external-execution-id> | --backend <backend> --account <label> \
   --owner-id <owner> --roots <roots.pem>) \
  --policy-ref <ref> --provider-declaration-id <id> \
  --runtime-manifest-hash <hash> [--guest-runtime-manifest-hash <hash>] \
  --runtime-member-sha256 <sha> --snapshot-id <snp-...> --plan <plan> \
  --region <region> --private-mailbox-parent <dir> [--capacity-group <group>] \
  [--limits <limits.json>] [--app-root <dir>] [--json]
```

Composes the qualification-only structured-session placement binding a
consumer qualification's Worker session is placed under, restored from the
provider snapshot `--snapshot-id`. Artifact identities come from the installed
bundles; every run names a fresh credential generation to provision.

### `ryeos node external-execution recompose`

```bash
ryeos node external-execution recompose [--binding <section>/<id>]... \
  [--consumer-verifiers <file>] [--dry-run] [--app-root <dir>] [--json]
```

Re-pins installed bindings to the installed bundles after a payload change, on
a stopped node. Without `--binding` it recomposes every binding whose pins the
`external_bindings` doctor row fails; a named binding is recomposed even when
coherent (to take new consumer selections, for example). The order is fixed:
`runtime_snapshot_production` bindings, then every
`runtime_snapshot_qualification` binding that names a recomposed producer (it
follows the producer's new digest), then `external_execution` bindings. Only
artifact identities change: adapter, supervisor and launcher generations,
restoration verifier, provider and snapshot specs, connector and configuration
adapter, and the producer digest a qualification pins. Every fact the operator
stated is carried, and so is the credential generation: the vault keys a
credential by signer, backend, account and generation, none of which a re-pin
changes, so no secret is provisioned again. An explicit compose still names a
fresh generation.

A qualification that selects consumer verifiers needs `--consumer-verifiers`
(the derive output); its scenario set is carried and each selection is taken
from the file. Refusals are typed and publish nothing:

| Code | Meaning |
|---|---|
| `recompose_artifact_not_installed` | nothing installed fills a pinned role (adapter, restoration verifier, consumer verifier, provider executables) |
| `recompose_settings_schema_changed` | the installed adapter declares another settings schema; restate the settings with `compose` |
| `recompose_consumer_verifiers_required` | a qualification to recompose selects consumer verifiers and no file was given |
| `recompose_consumer_selection_missing` | the file has no selection for a scenario the qualification selects |
| `recompose_binding_not_installed` | a named binding, or the producer a qualification names, is not installed |

A rerun converges: a re-pin that changes nothing publishes nothing. A
`binding_credential_absent` finding is listed, not recomposed. `--dry-run`
prints what would be recomposed. Hosted controllers accept
`node.external-execution.recompose` from their origin operator as a signed
offline operation, as they do `compose`. Recompose never waits on open work:
a qualification occurrence or bootstrap source keeps the generation it was
made under and is terminated through it; see
[Runtime Snapshots](runtime-snapshots.md).

A binding signed under a retired schema cannot be decoded, so recompose does
not re-pin it. It is skipped, never silently: the report lists every skipped id
under `stale_skipped` with the schema seen and the `retire` verb that clears
it (the banner marks each `SKIPPED`), and naming one with `--binding` or
recomposing a qualification whose producer is stale is refused with
`recompose_binding_stale`. Every other decode failure stays fatal.

### `ryeos node external-execution retire`

```bash
ryeos node external-execution retire <section>/<id> [--dry-run] \
  [--app-root <dir>] [--json]
```

Removes one installed binding that is signed under a retired schema, on a
stopped node, where `<section>` is `external_execution`,
`runtime_snapshot_production` or `runtime_snapshot_qualification`. It reads
the file, not a loaded snapshot, so it works when other commands cannot. It
verifies the file's signature (the current node must have signed it), refuses
a file whose signed schema is still admitted with `binding_not_retired_schema`
(retiring a live binding is a different, more dangerous operation that this
verb never performs), and removes the file atomically through the pinned
section directory. A missing id is refused with `retire_binding_not_installed`;
the id cannot name a path outside the section.

The report names the file, the retired schema, the signer and the secret
handle the binding carried, read from the signed body without decoding it
under the current shape. For `external_execution` schemas 17 to 19 and
`runtime_snapshot_production` schema 1 that is `backend`, `account` and the
`credential_generation` (status `credential`); for
`runtime_snapshot_qualification` schema 5 it is `none_carried`, because a
qualification uses its producer's credential. A document that lacks the
fields its schema promises reports `not_extractable`; nothing is guessed. The
credential is not carried to a replacement: compose the binding again, which
names a fresh generation, and provision it with `provision-credential`. The old
vault entry stays in place. `--dry-run` checks everything and removes nothing.
It is an authority-bearing offline operation, `node.external-execution.retire`;
no shipped profile delegates it to a remote signer.

### `ryeos node external-execution provision-credential`

```bash
ryeos node external-execution provision-credential --binding <binding-id> \
  [--secret-fd <fd>] [--app-root <dir>] [--json]
```

Stores the provider secret for an installed binding in the node vault. The
binding names the owner, generation, backend and account, so the operator
supplies only the secret, from stdin or an inherited sealed memfd
(`--secret-fd`). Provisioning is insert-only: the same secret again is a
no-op and a different secret for an existing generation is refused; a new
secret needs a newly composed binding. Reports never carry the secret or the
physical vault key.

### `ryeos external-content runtime-snapshot-run`

```bash
ryeos external-content runtime-snapshot-run '{"production_binding":"render-snapshot","qualification_binding":"render-snapshot-qualification","source":{"kind":"captured_product","witness_hash":"<witness>","witness_source":{"kind":"local_capture"}},"maximum_lifetime_seconds":600}'
```

Produces and qualifies one runtime snapshot on a running node through the
node's own services, in order: `bootstrap-runtime-source` (the node creates the
source sandbox, for a captured product or a bundle materialization),
`observe-bootstrap-runtime-source` until it runs, `produce-runtime-snapshot`
joined to that bootstrap operation, `observe-runtime-snapshot-readiness`,
`terminate-bootstrap-runtime-source`, `create-runtime-snapshot-qualification`,
`observe-runtime-snapshot-qualification` until the restored occurrence runs,
`verify-runtime-snapshot-qualification`, and
`terminate-runtime-snapshot-qualification` unless `keep_occurrence` is true
(the report then gives the occurrence's deadline from the qualification
binding's `maximum_lifetime_seconds` and the terminate verb).

Before any provider contact it refuses if `ryeos node doctor`'s binding check
fails either named binding. It keeps no state file: every step's operation id
derives from its coordinates, so rerunning the same input reads the node's
journals and continues. A step the node has not settled (an attempt pending,
quarantined, late or rejected) stops the run with `stopped` naming the step,
its phase and the read verb for its record; the run never repeats provider
contact. The provider credential is only the production binding's, in the node
vault.

`verify-runtime-snapshot-qualification` observes the restored occurrence first
and refuses with HTTP 409 `occurrence_not_running` (status `creating`,
`terminated`, `absent`, ...) before claiming its one verifier attempt, so a
verify against a sandbox the provider is still creating no longer spends it.
`produce-runtime-snapshot` still accepts a captured product with an
operator-named `source_occurrence_id` instead of a `bootstrap_operation_id`
until the external snapshot driver is retired.

## Other operator verbs

- `ryeos trust ...` — manage the node's signer registry (table below).
- `ryeos authorize-key --public-key <ed25519:...> --label <label> --scopes <scope,...>` — authorize a caller. Daemon-backed: the node must be running.
- `ryeos remote-descriptor --name <name> --url <url>` — ask the running daemon for this node's signed remote descriptor (a trust pin signed by the node key inside the daemon). The reply carries the descriptor and its signed `yaml`.
- `ryeos admission-token --class <local_client|remote_node|remote_principal> --membership-class <class id> --scopes <scope,...> [--origin-site-id <site:id>] [--label <label>] [--ttl-secs <seconds>] [--grant-lifetime-secs <seconds>]` — mint a one-time local admission token file that admits one grant class into one membership class. `--membership-class` is required and must name a class of the node's membership policy, or the mint is refused `membership_class_unknown`. `--origin-site-id` is required for `remote_principal` and refused otherwise.
- `RYEOS_CLIENT_KEY=<key> ryeos admission claim --token-file <minted-token.json>` — claim a `local_client` admission token as the person being admitted. The token file is the minted result the operator handed over; the claim carries exactly its token, class, scopes and label, signed by the key `RYEOS_CLIENT_KEY` names, and is posted to `/admission/claim`. With no key selected it is refused `client_key_required`, never signed by the operator key; a remote-class token is refused `admission_claim_class_not_local` (claim those with `ryeos remote admit`).
- `ryeos bundle publish <source>` — the full bundle release pipeline (sign, manifest, trust doc).
- `ryeos publish <bundle> --not-after <YYYY-MM-DD or RFC 3339 UTC instant>` — publish an installed bundle to anyone holding the link, signing the record with your operator key in this CLI. The handler runs in the CLI and calls the node's publication service, so the node must be running.
  The node also serves `GET /published/index` with no credential: a node-signed list of its live publications by name and version, with each entry's record hash and the bundle's `requires_bundles`. Its sequence moves up only when the list changes and is kept in `<app root>/.ryeos/state/publication-index.state`. If that file becomes unreadable, the index answers 503 and the sequence is not reset, because pullers refuse a lower sequence than one they have seen: restore the file, or write `{"sequence": N, "entries_digest": ""}` with N above the last sequence the node served.
- `ryeos pull <https://host/published/id> --node fp:<node key fingerprint> --expect <record hash> [--allow-internal true]` — fetch, verify and stage a published bundle. It is staged, not installed; it takes effect at the next start by a signed operation (`ryeos node bundle-staging apply`).
- `ryeos registry add <name> <url> --node fp:<key>` and `ryeos registry remove <name>` — queue the signed request that pins, or unpins, a registry: a node whose signed `/published/index` names resolve through. Nothing changes until the node's next start applies it; the receipt is read with `ryeos node offline-operation list`. A pin grants nothing: the publisher pin and the node key still bind every pulled byte.
- `ryeos pull <bundle>@<version> [--from <registry>] [--replace true [--allow-rollback true]] [--allow-internal true]` — stage that exact bundle through a pinned registry. `--from` may be left out only when exactly one registry is pinned (`registry_choice_required` lists them otherwise), and a version is always required. The node fetches the registry's index, verifies it under the pinned key, refuses one older than (`index_rollback_refused`) or forked from (`index_equivocation_refused`) the last it saw, resolves the entry, then plans the pull before fetching anything: each bundle the entry requires is met by an installed bundle at a satisfying version or by the highest satisfying index entry, dependencies first, one version per name, every publisher pinned (refusals: `missing_dependency`, `dependency_unsatisfiable`, `dependency_cycle`, `lane_mixed_plan`, `dependency_plan_too_large`, `publisher_unpinned`, which names every unpinned publisher at once). Each planned bundle is then pulled by the link pull on its entry's record hash, in order, each entry compared with what was verified before staging, and a later bundle counts the earlier ones as present. The answer lists the `plan`, the requirements met by installed bundles (`met_by_installed`), and one entry in `stages` per bundle staged. A refusal part-way leaves the stages already made staged and names them (`staged_before_refusal`).

  `--replace true` makes the pull an update of the publication-lane bundle this node already holds under that name; without it an installed name is still refused. Before any payload is fetched the node reads the installed bundle's lane marker and judges the target, taken from the verified record and the index entry, against it: the publisher key must be the same (`publication_publisher_changed`), the serving node must be the same (`publication_node_changed`), the index sequence must not be below the marker's (`update_index_rollback_refused`), one version must be one record (`update_equivocation_refused`), and the version must order above the installed one (`update_rollback_refused`; versions that cannot be ordered are `update_version_not_comparable`). `--allow-rollback true`, valid only with `--replace`, lifts that last rule alone. An update that would leave another installed bundle's `requires_bundles` unmet is refused naming the dependent (`update_strands_dependent`). The target's requirements and kinds are checked as for a first pull, and its manifest signer must still be one the node admits (`publication_publisher_unpinned`). A name held by a native install is refused (`bundle_name_held_by_native_lane`), and so is a name that is not installed (`bundle_not_installed`). A target that is exactly the installed record answers `update.status` `already_current` and stages nothing. Otherwise the bundle is staged and the answer's `update` says it replaces version X with Y; the receipt says the installed bundle is unchanged and the update takes effect only through a signed apply-plan stage with replace, at the next start.
- `ryeos node bundle-staging apply-plan --stage <name>:<tree digest>:<record hash> ...` — queue the signed request that applies a pull's stages in the plan's order at the node's next start, one `--stage` per bundle, dependencies first. The request pins the bundle set the whole plan leaves. A refused stage stops the plan: earlier stages stay installed, it and later ones stay staged, and the receipt is `partially_applied`. Each stage is signed stating `replace` and `allow_rollback`, both false unless named: `--replace <name>` signs the stage of that name as an update of the installed publication-lane bundle (the stage of a pull made with `--replace true`), and `--allow-rollback <name>`, which needs `--replace` for the same name, lets its version order below the installed one. A name that is not one of the `--stage` bundles is refused.

## Endorsement verbs

Endorsements make items the authoring key signed trusted. They are signed with
the operator key inside the CLI and submitted to the running node; see
[Signing and Trust](../signing.md#endorsements).

| Verb | Effect |
|---|---|
| `ryeos --project <dir> endorse --item <ref\|path>...` | Endorse these exact items, by the digest of their signed bytes, in project `pid:v1:<owner>/<declared name>` with the operator's principal as owner (printed before signing) |
| `ryeos --project <dir> endorse --standing --kind <kind>... --lifetime-secs <n>` | Endorse every item of those kinds the authoring key signs in that project, until the lifetime passes (required, at most 30 days; the expiry is printed before signing). Only kinds whose schema allows a standing endorsement can be named; others are refused with `endorsement_kind_not_standing` |
| `ryeos sign`, `ryeos item remove`, `ryeos endorse` (announcement) | After the change is made and recorded, each tells a running local node through `items/revised` so seats showing the changed items can pick it up. With no node running the call is skipped and the output says so; the change is unaffected |
| `ryeos endorse list` | List recorded endorsements, whether each is in force or revoked, and the ledger head |
| `ryeos endorse revoke --endorsement <digest> [--reason <text>]` | Withdraw one endorsement with a node-signed tombstone |

## Trust verbs

The signer registry lives in `<app_root>/.ryeos/node/trust/`. See
[Signing and Trust](../signing.md) for roles, scopes and statuses.

| Verb | Effect |
|---|---|
| `ryeos trust pin --from <PUBLISHER_TRUST.toml> --role publisher\|operator\|project_author\|authoring [--project pid:v1:<owner>/<name>\|own:<name>]... [--space <space>] [--kind <kind>]` | Pin a signer with the given role and scope; project entries are owner+name identities, never paths |
| `ryeos trust scope <fp> [--space <space>] [--kind <kind>] [--project pid:v1:<owner>/<name>\|own:<name>]... [--any-project]` | Replace a signer's scope. Adding the project space needs `--project` or `--any-project`; leaving it drops the projects. For an authoring key it takes no flags and restores the authoring scope; endorsements, not scope, trust what it signs |
| `ryeos trust retire <fp>` | Retire a signer; it still verifies existing items |
| `ryeos trust revoke <fp>` | Revoke a signer; it verifies nothing and cannot be pinned again |
| `ryeos trust succeed --from <succession.toml> --old <fp>` | Apply a signed succession statement; the new key takes over the old record's role and scope and the old record is retired |
| `ryeos trust list` | List signer records (read-only) |
| `ryeos trust show --fingerprint <hex>` | Show one signer record and its key events (read-only) |

`list` and `show` work on a running or stopped node. The five mutating
verbs are signed offline operations (`node.trust.pin`, `node.trust.scope`,
`node.trust.retire`, `node.trust.revoke`, `node.trust.succeed`; local signer
only). On a running node they refuse with `node_running_trust_change`; cure
by stopping the node, or by `ryeos node offline-operation submit --stop`
(a stop is its own scope, `ryeos.execute.service.offline-operations/stop`,
separate from queueing; the node's local operator needs no grant for it).
Each change appends a node-signed, hash-chained key event under
`<app_root>/.ryeos/node/trust/events/`.

### The development key on a node that holds official bundles

The repository's development publisher key (`741a8bc6…`) has a published private half, so anyone can sign with it. A node whose profile or an installed bundle verifies under an official publisher key (current or retired) is mixed if it also trusts a known-public key: anything signed with the public key would load beside the official set. That is refused with `known_public_trust_in_mixed_node` at `ryeos init` (a `--trust-file` naming the key beside an official-signed profile or bundle), at every start, by a `ryeos trust pin` of the key on such a node, and by `ryeos node doctor`, whose `known_public_trust` row fails and names the key. A development node, signed under the development key, with bundles of your own or of a third party beside it, is not refused; doctor's `known_public_trust` row warns, with the key's label, that anything signed with the public key loads beside those bundles. A retired known-public key is refused the same way until a build refuses every new registration under a retired signer; doctor then warns instead, until the key is revoked. Initialise an official-signed set without the development trust file; on a node that keeps state, replace its dev-signed bundles with official-signed ones, then retire and revoke the key.

### Project registrations

| Verb | Effect |
|---|---|
| `ryeos project register <path> [--name <name>] [--owner pid:v1:<hex>]` | Register a live checkout under `pid:v1:<owner>/<name>`. The checkout's `.ryeos/manifest.yaml` must carry the name (its top-level `name:`), and `--name` defaults to it and must equal it. The owner defaults to the node's operator and is never the node key or the authoring key |
| `ryeos project unregister <path> [--name <name>] [--owner pid:v1:<hex>]` | Remove the checkout from the registration; the record is deleted when no checkout remains. A checkout that no longer exists is unregistered by naming `--name` |

Both are signed offline operations (`node.project.register`,
`node.project.unregister`; local signer only) and refuse on a running node with
`node_running_trust_change`. A path that is `/`, the node app root, an ancestor
of it or inside it is refused. Each registration is a node-signed record at
`<app_root>/.ryeos/node/projects/pid-v1-<hex>/<name>.yaml` listing the canonical
checkout paths. Refusal codes: `project_manifest_missing`, `project_manifest_name_missing`,
`project_manifest_name_invalid`, `project_name_mismatch`,
`project_name_required`, `project_owner_is_node_key`,
`project_owner_is_authoring_key`.

### Applying a published result to your checkout

`ryeos project apply <project-name> <base-snapshot-hash> <result-snapshot-hash> [--checkout <path>]`
writes a published result into a registered checkout of yours. The base is the
snapshot the result was authored against and the result is the snapshot it
produced. On a running node, service `project/apply-published`; it needs the
live-project-write capability and its own execute capability.

- The checkout is taken from your own registration of the project (name it with
  `--checkout` when you registered several); a path is never accepted from the
  request. A project registered by anyone else, or not at all, is refused the
  same way. The registered checkout must still declare the project's name.
- The result must be the project's published head or an ancestor of it, and the
  base an ancestor of the result.
- **Only the paths the result changes are checked.** A file you edited that the
  result does not touch stays as it is and never blocks the apply. A path the
  result changes must still equal the base (or already equal the result); a
  path the result adds must not exist (or already equal the result); a path
  inside a secret or node-owned control root is refused.
- **Nothing is merged.** If any path conflicts, nothing is written and the
  answer lists every conflicting path with a reason: `drifted` (you changed it),
  `missing` (you removed it), `blocks_new_file` (a different file is already
  there), `not_regular` (not a plain file, or a parent is a link),
  `protected_path`. The list names at most 256 paths and carries the total and
  a `truncated` flag. Move or commit those changes and apply again.
- It is crash-safe and repeatable: the apply stages, backs up and swaps under
  the same lock, journal and rollback as `ryeos remote pull`, an interrupted
  apply must be recovered before another starts (`project_apply_recovery_required`),
  and applying the same result again changes nothing.
- A second result that touches paths the first already changed conflicts on
  those paths until you commit the first.

`ryeos remote pull` uses the same apply and now also checks only the paths the
result changes.

A registration is what lets a live checkout state its project identity: a run
launched from a registered checkout, by the registering owner holding
`ryeos.write.project.live`, whose tree still declares the name, states
`pid:v1:<owner>/<name>`. Registration matters only for signers scoped to specific
projects; an unscoped signer is trusted in every checkout. See
[Signing and Trust](../signing.md).

#### Owner+name trust cut (epoch 143 operator note)

The epoch 143 build keyed project trust and pushed heads by `fp:<owner>/<name>`;
epoch 144 replaces the key owner with a principal (see the epoch 144 note above).

Before installing it, on the old build, run `ryeos trust list` on every node
and re-scope any signer record that lists project paths, for example
`ryeos trust scope <fp> --space bundle --any-project` for a key that should
sign bundles only. Such a record is otherwise refused by name after the
install (only that signer; the node still starts).

After installing, on a stopped node:

1. `ryeos node reset execution-history --include-project-heads --confirm
   --schema-cut-from <N-1> --schema-cut-to <N>`, then `ryeos node
   allow-restart` and `ryeos start`. Heads keyed by path are retired; pushed
   heads are keyed `projects/<owner>/<sha256(name)>/head`.
2. Make sure each project that uses scoped signers, pushed heads or remote bindings
   has a `.ryeos/manifest.yaml` whose `name:` is its project name.
3. `ryeos project register <checkout>` for each checkout a scoped signer must
   be trusted in.
4. Re-bind remote projects (`ryeos remote bind-project ...`): a binding now
   records the declared name, and every push, execute and sync re-reads the
   checkout's declaration and refuses a mismatch (`project_name_mismatch`).
5. Re-push heads, and re-make standing endorsements with `ryeos endorse
   --standing ...` (endorsements made before the cut are refused by name).
6. `ryeos node doctor`: `signer_records_refused` should list nothing; review
   `unscoped_project_signers` and `endorsements_covering_nothing`.

A stable project identity string (`{site}:{path}`) still appears in execution
records; it is a locator, not authority.

### Key rotation

| Verb | Effect |
|---|---|
| `ryeos node operator rotate [--json]` | Stage a new operator key, record the succession from the old key, re-issue the operator grant, install the genesis signed by the new key and reseal the init completion; the command then installs the new private key and the old key is retired |
| `ryeos node authoring rotate [--json]` | Stage a new authoring key and record the succession; the new key keeps the old key's scope |

Both are signed offline operations (`node.operator.rotate`,
`node.authoring.rotate`; local signer only; the operator one is applied alone).
They refuse on a running node with `node_running_trust_change`. See
[Identity Model](../identity-model.md#key-lifecycle) for what each does and the
refusal codes.

## Core daemon-backed verbs

- `ryeos external-execution status` — list unsettled external allocations, open
  Q local starts, superseded snapshot binding generations open work still
  references, and held credential-profile locks, each with its owner,
  attention and fix. Local configured operator only; the doctor's
  `external_capacity` and `credential_profiles` rows read it.
- `ryeos execute <ref> [params...]` — execute an item by canonical ref.
- `ryeos content pin <ref> --id <declaration>` — atomically complete a signed
  external-content pin through the daemon-owned, local-operator authoring path.
- `ryeos external-content bindings <consumer-ref> <installed_bundle|pinned_project> [project-snapshot-hash]`
  — list a consumer's content bindings and whether each still authorizes it at
  that generation; read only, local operator.
- `ryeos external-content product publish <producer-ref> <product-name> [--activation <config-ref>] [--from-thread <thread-id>] [--push-to <remote>]`
  — produce, capture, admit and optionally push one product, as one client
  composite over the verified commands; see
  [Retained products](../execution/retained-products.md).
- `ryeos admission submit <subject-hash> [--policy <id>] [--claim accepted]` —
  admit a local CAS root under the node's local admission policy (idempotent
  per subject and policy).
- `ryeos external-content push-product <remote> <witness-hash> <admission-hash> [maximum-bytes]`
  — push an admitted product; the bound defaults to the declaration's.
- `ryeos external-content rebind <prior-binding-hash> <project-snapshot-hash>` —
  renew a pinned-project content binding for a new snapshot or re-signed
  consumer; local operator, refused with a typed code when the consumer changed.
- `ryeos fetch <ref> [--with-content] [--verify]` — resolve/read an item. Alias: `f`.
- `ryeos sign <ref> [--source project|user]` — sign an item. Alias: `s`.
- `ryeos external-execution inventory <section>/<binding-id>` — list, read
  only, the sandboxes and snapshots the provider holds for one installed
  `external_execution` or `runtime_snapshot_production` binding's owner scope,
  through its adapter and vault credential. Each row is joined with the node's
  allocation, bootstrap-source, qualification-occurrence and snapshot journals
  of the same backend and classed `known_live`, `leaked` (the node's record
  ended, the provider still runs it), `unknown` (no node record: another node,
  a hand-made resource, or a quarantined allocation's lost answer) or `gone`
  (the node holds it open, the provider no longer runs it; only from a
  complete listing, and a record of another account of the same backend can
  show here). Nothing is deleted. The result is a node-signed CAS receipt;
  the reply carries its digest, the rows and the counts. Listing is bounded
  (256 rows); a cut listing is `complete: false`.
- `ryeos external-execution settle-unknown-allocation <placement> <reason> <inventory-receipt>`
  — release one quarantined allocation that never bound an occurrence, citing
  an inventory receipt by digest. Refused with `settle_inventory_refused`
  (409) unless the receipt is this node's signed, complete listing of the
  allocation's provider backend and account, taken after the allocation's
  last possible contact, with no `unknown` running sandbox created inside the
  allocation's contact window (two minutes of clock skew either side). The
  reason stays free text; the receipt digest is recorded with it. A receipt is
  an unreferenced CAS object, so `ryeos maintenance gc` may collect it; take a
  fresh inventory then.
- `ryeos verify <ref-or-.ryeos-path> [<ref-or-.ryeos-path>...]` — verify one or more items' signatures, trust, and path anchoring.

When the daemon refuses a buffered request with the typed
`process_creation_busy` 503 (see [HTTP API](http-api.md)), the CLI prints
the wait and reissues the same request, freshly signed, after the daemon's
`retry_after_ms`, for up to 30 seconds. The daemon raises that refusal only
before it admits the request, so the retry repeats nothing. Every other
failure, and a streamed run, is reported at once.

## Bundle Management

- `ryeos bundle install <name> <path>` — install bundle offline. `--replace`
  updates an installed bundle; a replacement that strands an installed binding
  is refused unless each is named (see
  [Bundle replacements that strand a binding](#bundle-replacements-that-strand-a-binding)).
- `ryeos bundle list` — list installed bundles.
- `ryeos bundle remove <name>` — remove installed bundle offline.

## Standard workflow verbs

Standard contributes thread, event, scheduler, command, and compose
verbs such as `thread list`, `thread get`, `events replay`,
`scheduler register`, and `compose`.

## Remote Operations

Remote verbs cover cross-node configure/status, push/pull, execute,
threads, token-based admission, remote authorization, staged bundle
install, and vault proxying.

- `ryeos remote pin <name> --descriptor <file>` — pin a remote from its
  signed v2 descriptor without contacting it, as a node-signed pin record; a
  descriptor without a URL pins an inbound-only remote (outbound commands
  refuse it with `remote_inbound_only`).
- `ryeos node offline-operation sign --operation node.authorize-client|node.remote.pin|node.bundle.replace ...`
  — wire a hosted node that delegates these operations: a remote grant, a
  remote pin (`--input descriptor=<file>`) or a bundle installed from an
  archive (`--input archive=<file.tar.gz>`). See "Wiring a hosted node
  without a shell" in [Remote Operations](../remote/remote-operations.md).
- `ryeos node offline-operation facts|submit|list --remote <name>` — read a
  remote's facts, deliver a request signed with your own key (with its input
  files), or read what the remote queued and applied, through your own node
  under the delegation you stored for that remote. The delegation must lend
  `ryeos.execute.service.offline-operations/facts`, `/submit` and `/status`
  (`ryeos remote delegate --remote <name> --scopes ...`); an inbound-only
  remote is refused with `remote_inbound_only`.
- `ryeos node offline-operation sign --facts <file>` signs under the authority
  the facts name for the signing key (`signer`): the local operator signs
  without a grant, and a remote operator's request takes its grant digest and
  origin site from the facts. `facts --json` reports the signer for
  `--signing-key` (default the operator key), `facts --remote` for you as the
  delegated principal. Facts without a signer, read for another key, or for a
  key the node holds no usable grant for are refused with
  `offline_operation_facts_without_signer`,
  `offline_operation_facts_for_another_signer` and
  `offline_operation_signer_ungranted`.
See [Remote Command Reference](../remote/remote-command-reference.md).

## Aliases Quick Reference

| Alias | Verb |
|---|---|
| `f` | `fetch` |
| `s` | `sign` |
