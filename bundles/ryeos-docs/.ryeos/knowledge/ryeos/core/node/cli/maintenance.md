<!-- ryeos:signed:2026-12-07T19:03:16Z:39f5264710c8f68001a5f8277ac21f24c87c7e621d9b93c02ee95765b779d6c5:58k5SYqrBV4YVV42HzyRgfq6PdOE0+Ixep6qvF6K6hgG8nTDkCaSqu/+MNpeHt980S2OH3KA5GBmmNSWMCEPCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, maintenance, reset, capacity]
version: "1.0.0"
description: >
  CLI reference: capacity repair, bundle-release records, execution-history reset, host access.
---

# Node maintenance verbs

Part of the [CLI reference](../cli-reference.md).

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

### `ryeos node reset accounting-ledger`

```bash
ryeos node reset accounting-ledger --confirm [--json] [--app-root <dir>]
```

The one cure for an accounting ledger whose stored format is older than the
build. Opening such a ledger is refused with the typed
`ledger_version_unsupported`, carrying `stored`, `expected` and `cure`; for an
older ledger the cure is this command. The node must be stopped (a live node
holds the ledger's process lock and the reset refuses `ledger_in_use`).

The reset is a format-cut cure and never a spend wipe. It runs only when the
stored schema is older than the build's: a ledger at the build's version is
refused `ledger_reset_refused_current_version`, a newer one
`ledger_reset_refused_newer_version` (there is no downgrade tool). It is one
step from any earlier version, never chained.

`--confirm` is required, and it acknowledges that the old ledger is not read:
its unsettled reservations and spend, and members' per-period usage, are lost.
Copy `accounting.sqlite3` elsewhere first if you want to keep it. A copy put
back after the reset is an older version and is refused when the ledger opens;
it cannot be used to restore spend history.

The authority is your operator key. The command reads the ledger's stored
schema and the file's sha256, and signs both into the request. Under its
locks the node reads both again and refuses `ledger_changed_since_consent`,
naming the field, when either differs. A ledger with a non-empty write-ahead
log is refused `ledger_wal_not_checkpointed` before its header is read, because
the header may be stale. The refusal carries a `cure`: with the node stopped,
apply the log to the file with SQLite's own checkpoint,
`sqlite3 <runtime state dir>/accounting.sqlite3 'PRAGMA wal_checkpoint(TRUNCATE);'`
(it decodes no row and empties the log), then run the reset again.

Every refusal of the verb is typed: `accounting_reset_confirm_required` (no
`--confirm`), `accounting_reset_operator_required` (no operator-signed request),
`accounting_reset_consent_invalid` (with the `field`), and the ledger codes
above. A newer ledger that a build cannot open is refused
`ledger_version_unsupported` with no reset cure: run a newer build.

Before anything is removed, the node appends a record to `accounting.resets`
in runtime state, outside the ledger, signed by the node under your signed
request: the old schema, the ledger file's sha256, the anchor's last valid
record (site, ledger epoch, high water, chain digest) or `anchor unreadable`,
the time, your key's fingerprint, `held: not read (schema N)` and
`credential_binding_key: kept`. The record is only ever extended. If the
write fails, nothing is removed. Then the ledger, its `-wal` and `-shm`, the
`accounting.initialized` marker and the `accounting.financial-anchor` are
removed together; the anchor is never removed alone. The credential binding
key stays. The next start creates a fresh ledger. The command prints the old
schema, the files removed, the old anchor's last record and the record's
path; `ryeos node doctor` names the latest reset in its `accounting_ledger`
row.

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

`ryeos init` and `ryeos node reset policy-generation` print one line for each publisher pin they widened, naming the namespaces it now also claims and the runtime authority it gained; read them before the node starts, and narrow a pin you did not intend with `ryeos trust scope`.

When `ryeos node upgrade --confirm` or `ryeos node reset policy-generation`
replaces the generation and `--reset-section` takes the profile's body for a section you had applied, the
node first records that section in a node-signed
`.ryeos/node/policy-sections-not-reapplied.json`: its name, the digest of your
value and the digest of the shipped value (none when the profile has no such
section). A section named in `--keep-section` is not recorded. `ryeos node
doctor` lists each recorded section in its `operator_sections_not_reapplied`
row until you apply your own value again with `ryeos node policy-apply
<section> <source.yaml>`, or accept the shipped value:

```
ryeos node policy-apply --accept-shipped <section> [--accept-shipped <section> ...] [--source <bundle tree>] [--app-root <dir>] [--json]
```

It runs on a stopped node as the signed offline operation
`node.policy.accept-shipped`, signed by the node's own operator (it is local
signer only, authority-bearing, and is never delegated or queued for a
daemon). The request pins each section and the digest of the shipped value read
from `--source` (default: the bundle tree beside the running binary). The
operation installs no policy and writes a node-signed
`.ryeos/node/policy-shipped-acceptances.json` naming each section, the digest
of the shipped value accepted and the digest of the request. A shipped value that has
changed since is not accepted. A section the upgrade did not reset is refused
with `policy_section_not_pending_acceptance`.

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

