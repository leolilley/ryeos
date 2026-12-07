<!-- ryeos:signed:2026-12-07T20:24:27Z:e89d0fc5ec35a41d66b6275f0b0c3c6b42799379ddfa5d1f9c1a8dbda261830e:t0kZLPbR+OBo7eDULj4VU234QnIRK5P2GKgoU6TJ9k8SoxVA6SVxNNPOpM9gTtTnHHcyEOobybpz24/KnUU/Ag==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, doctor]
version: "1.0.0"
description: >
  CLI reference: what `ryeos node doctor` checks and prints.
---

# node doctor

Part of the [CLI reference](../cli-reference.md).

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

The `upgrade` row runs the check `ryeos node upgrade --dry-run` makes: `ok` when
no step would change the node and nothing blocks it, `warn` with the first
finding and the fix `ryeos node upgrade --app-root <app> --dry-run` otherwise,
and `n/a` when the node is not initialized. Unlike the start check, it also reports installed bundles that differ from the new bundle tree and a policy generation built from a node profile whose shipped content has changed; a node that recorded no profile digest is listed as not checked, and one whose record does not verify is refused with `node_upgrade_check_failed`.

The `operator_sections_not_reapplied` row lists each operator-applied policy
section that an upgrade reset to the shipped value (`ryeos node upgrade
--reset-section`) and that you have neither applied again nor accepted. It is
`n/a` when the node is not initialized or no upgrade has reset such a section,
`ok` when every recorded section is settled, and `warn` while any is listed,
with each section's name, the digest of your value that was replaced, the
digest of the shipped value it was replaced with and the digest of the shipped
value now. A section leaves the list when you apply your own value again with
`ryeos node policy-apply <section> <source.yaml>` (the generation holds it as
operator-applied with a body other than the shipped one), or when you accept
the shipped value with `ryeos node policy-apply --accept-shipped <section>`.
An acceptance names the digest of the value accepted, so a later, different
shipped value lists the section again. The records behind the row are
`policy-sections-not-reapplied.json` and `policy-shipped-acceptances.json`,
both signed by the node key, beside the policy generation.

The `accounting_ledger` row reads the ledger file's header (it does not open
the database): `current`, `absent`, an open write-ahead log (a warning, never a failure: a
running node keeps it open, so the stored version is not read while it is
non-empty; the checkpoint step for a stopped node is shown), or `older`/`newer` than this build, which
fails with the typed `ledger_version_unsupported` code and, for an older
ledger, the cure `ryeos node reset accounting-ledger` (see
[Maintenance](maintenance.md)). It also names the latest reset recorded in
`accounting.resets`: when, the old schema, the operator's fingerprint, the
anchor's last record and how many resets are recorded.

The `service_window` row reports the running node's service window (see
`ryeos node status`) as read for this doctor run: `ok` with
`seconds_until_rollover`, `work_steps_until_rollover` and `rolls_at` while the
node runs, and `n/a` while it is stopped or reports no window. It judges
nothing; the caller compares it with what it is about to run.

The `key_age` row lists the node, operator, authoring and publisher keys with
when each entered service and its age in days. It reports age only and warns
when the node has no active operator or authoring key (`ryeos init` creates
both). Node key rotation is not offered.

The `key_classes` row reports the protection class each key role achieved,
read from the key files' headers (nothing is unlocked): `operator_unlocked`
(a password slot), `platform_held` (a supplied-secret slot, with its source
kind `local_file` or `platform`), `hardware_sealed` (reported `unavailable`:
this build has no seal slot) and `memory_only` (no role uses it unless the row
says so). It judges them against the node's signed `key_custody` policy and
fails with `key_custody_below_policy` only for a role whose class is below that
policy's need. The operator row of that policy is where the local default for
the operator's key lives: the shipped profiles accept `platform_held` for it
(the release authority's profile does not), and a profile that lists only
`hardware_sealed` and `operator_unlocked` for it requires a person's unlock.
Each role also reports `person_unlock`: `available` when its key file has a password slot (read from the clear header, nothing unsealed), so a person can unlock it, and `absent` otherwise. A key with both a password slot and a platform slot stays `platform_held`, because the weaker slot decides the class; `ryeos init --node-key-password-file` makes such keys for the identity, authoring and vault roles. The capability report's `key_class:<role>` entries carry the same `person_unlock` word. When the operator's key is `platform_held` the row says so in plain words: the host platform's secret store can sign as this node's operator. When the node is locked the row says to run `ryeos node unlock` if the identity key has a password slot, and that the daemon relocks whenever it restarts; without one it says to restart the node with its platform unlock source supplied. It also reports a role whose signed need is `memory_only` alone: its key is generated at daemon start, held only in memory and never written.

The row also reports per-process hardening for this process and the running
daemon: whether it is non-dumpable, `no_new_privs`, and how much memory the
kernel has locked in RAM. Key buffers are not mlocked; root on the machine can
read any process's memory.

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
cure; see [`retire`](external-execution.md#ryeos-node-external-execution-retire).

Operator note for the session spend cut, epoch 151.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 150 --schema-cut-to 151` on its next upgrade. A detached child's link no longer records any spend: the unused draw, release and session-key columns are gone, and the link keeps only its settlement time. No node policy changes in this cut.

Operator note for the turn metrics cut, epoch 155.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 155` on its next upgrade (a node at epoch 154 uses `--schema-cut-from 154`). The thread snapshot is now schema 16: a terminal snapshot records the run's turn metrics, the daemon's own elapsed time, paused time, step count and compaction count. Snapshots written before this are refused rather than read, so the reset clears them. No other step is needed.

Operator note for the spend unit cut, epoch 156.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 156` on its next upgrade; the reset accepts any earlier epoch in one step. The admitted launch capsule is now schema 44: the sealed financial authority names the unit of its spend bound, where schema 43 named a currency. Capsules sealed earlier are refused rather than read, so the reset clears them.

Operator note for the settled recording depth cut, epoch 154.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 153 --schema-cut-to 154` on its next upgrade. The thread snapshot is now schema 15: a terminal snapshot records the recording depth its protocol declared and what the daemon observed among the run's stored events when it settled. Snapshots written before this are refused rather than read, so the reset clears them. No other step is needed.

Operator note for the retained recording depth cut, epoch 153.

Every node runs `ryeos node reset execution-history --confirm --schema-cut-from 152 --schema-cut-to 153` on its next upgrade. The admitted launch capsule is now schema 43: a direct item's closure keeps the recording depths its executor declared, so a recovered or restored run is judged against what it was admitted with. An epoch-152 store holds direct capsules without them and is reset without decoding; nothing older is read.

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
- A second key acts for the same owner only when the owner's principal record
  lists it: an `add_key` event signed by one of the owner's existing keys and
  by the new key. The node reads the record once it is pinned with
  `ryeos trust principal pin` on a stopped node. This release has no command
  that writes the event; a later release before 0.6.0 adds one. A record carries ownership
  only: the added key still needs its own grant, which carries its scope, and
  the grant's expiry is the time limit on what it may do. Retire or revoke a
  key on the record and pin it again to take its owner away.
- `ryeos node doctor` row `principal_keys_without_grant` names each key a
  pinned record lists as active that holds no live grant here (at most 50, with
  the total). If the key should act on this node, give it a grant with
  `ryeos authorize-client`; if it is no longer used, retire it on the record and
  pin the record again. The row is information only. A key that is the
  operator is never listed.
- `ryeos node doctor` row `principal_keys_retired_holdings` lists each key a
  pinned record retired and whether its holdings record (what the node held
  signed by it when the retiring record was pinned) is present and verifies. A
  retired key without one stands only for statements its record vouches;
  anything else it signed is refused `principal_key_retired_unheld`. The row
  warns then: with the node stopped, pin the record again so the node records
  what it holds (move a damaged holdings file aside first), or vouch the exact
  digests. The row is information only.
- Key links are gone. A node that still holds files under
  `.ryeos/node/trust/links/` does not start: `ryeos start` refuses
  `node_upgrade_required`, naming the first link file as a stored-record
  finding of `ryeos node upgrade --dry-run`, and the daemon itself refuses
  `key_links_retired`. Doctor's `key_links_retired` row lists the same files:
  each link's key, the principal it joined and its expiry. Note the keys, then, with the node
  stopped, add each key that should keep its owner to the owner's principal
  record and pin it; remove `.ryeos/node/trust/links/`; start the node. Until
  the release that writes record events, you may give the key its own grant
  instead: a grant gives it scopes but not its owner, so the owner's threads and project heads do not show under the grant. If the directory is already gone, start the node and pin the record or
  grant the key then.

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

