<!-- ryeos:signed:2026-12-30T23:00:39Z:58cf7efbdad334b543a7740ce720c49f45aaffea56084e633bb21af4f1ae4870:ed25519.5kq03xtr84gFJAhTdaCqgjZ7r7fxm/LsODM1/q8Dj3xYMoadKGc1A0kVp0fsF2mmvMOYZMrEudfCXhNLgf9pBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->

---
category: ryeos/core
tags: [reference, services, daemon, in-process]
version: "1.2.0"
description: >
  The in-process service layer — daemon services, endpoints,
  capabilities, and exposure modes.
---

# Services

Services are in-process daemon endpoints. Unlike tools, services run
inside the daemon process with no subprocess spawn overhead. A service
can be exposed through `/execute`, through a dedicated HTTP route,
through a CLI verb/alias, or through multiple surfaces at once.

Service descriptors live under `.ryeos/services/`; the Rust handlers live
under `crates/daemon/ryeos-api/src/handlers/` and export `DESCRIPTOR`
records consumed by the daemon registry.

## Bundle Services

| Service | Endpoint | Caps Required |
|---|---|---|
| `bundle/install` | `bundle.install` | `ryeos.execute.service.bundle/install` |
| `bundle/export` | `bundle.export` | `ryeos.execute.service.bundle/export` |
| `bundle/list` | `bundle.list` | none |
| `bundle/remove` | `bundle.remove` | `ryeos.execute.service.bundle/remove` |

Local bundle install/remove require stopped-node authority. `bundle/export` is
daemon-only and is used by remote bundle installation to export bundle file
hashes through CAS.

## Core System Services

| Service | Endpoint | Caps Required |
|---|---|---|
| `fetch` | `fetch` | `ryeos.execute.service.fetch` |
| `verify` | `verify` | `ryeos.execute.service.verify` |
| `projection/verify` | `projection.verify` | `ryeos.execute.service.projection/verify` |
| `projection/rebuild` | `projection.rebuild` | `ryeos.execute.service.projection/rebuild` |
| `maintenance/gc` | `maintenance.gc` | `ryeos.execute.service.maintenance/gc` |
| `external-execution/provider-inventory` | `external-execution.provider-inventory` | `ryeos.execute.service.external-execution/provider-inventory` |
| `external-execution/settle-unknown-allocation` | `external-execution.settle-unknown-allocation` | `ryeos.execute.service.external-execution/settle-unknown-allocation` |
| `external-execution/status` | `external-execution.status` | `ryeos.execute.service.external-execution/status` |
| `health/status` | `health.status` | none |
| `identity/public_key` | `identity.public_key` | none |
| `identity/authorize-key` | `identity.authorize-key` | `ryeos.execute.service.identity/authorize-key` |
| `identity/grants/list` | `identity.grants.list` | `ryeos.execute.service.identity/grants/list` |
| `identity/renew-key` | `identity.renew-key` | `ryeos.execute.service.identity/renew-key` |
| `identity/revoke-key` | `identity.revoke-key` | `ryeos.execute.service.identity/revoke-key` |
| `identity/revoke-delegation` | `identity.revoke-delegation` | `ryeos.execute.service.identity/revoke-delegation` |
| `node/status` | `node.status` | none |
| `system/ingest-ignore` | `system.ingest-ignore` | none |
| `system/push-head` | `system.push-head` | `ryeos.execute.service.system/push-head` |

`external-execution/provider-inventory` lists, read only, what the provider
holds for one binding's owner scope and stores a node-signed receipt (see the
CLI reference). `external-execution/settle-unknown-allocation` takes
`placement_thread_id`, a free-text `reason` and `inventory`, the digest of such
a receipt; it refuses with `settle_inventory_refused` unless the receipt is
fresh, complete, for the allocation's provider account and lists no unknown
running sandbox created inside the allocation's contact window.

`health/status` (a fixed "alive") and `identity/public_key` (the node's
own public key material) back unauthenticated discovery routes;
`system/ingest-ignore` requires signed auth. Mutating routes such as
`identity/authorize-key` and `system/push-head` require signed auth plus
the listed capability.

`identity/grants/list` reads the node's authorized-key grants on the shared
read envelope, ordered by fingerprint and paged with `limit` (1 to 200, default
50) and `cursor`. Each row carries the fingerprint, label, principal class,
scopes, creation and expiry time and a `state` of `current`, `stale`, `invalid`
or `revoked` (a revoked grant stays listed from its revocation tombstone). Each
row also names the roles its grant gives (`roles`). A holder admitted at scope any sees every grant and how it was issued (`issued`).
A holder at scope own sees only the grants of keys with its own owner (its own
grant and those of the other keys its owner's principal record adds) and never `issued`; the page total counts only
those rows. Coverage is `partial` with reason `revocation_ledger_unreadable`
for every caller when any revocation tombstone on the node fails to verify:
that is a fact about the node, and it names no grant and no count. A label
holding a value the node keeps secret withholds the whole answer from a caller
that is not the operator (`secret_floor_withheld`).

`ryeos sign` and `ryeos content pin` are not services: the daemon holds no
operator key, so the CLI signs with the operator key in its own process.
`projection/verify` and `projection/rebuild` require stopped-node
authority. Verification inspects the selected projection without mutation.
Rebuild performs a history-sized replacement while the daemon is stopped; it
is disaster recovery, never a scheduled maintenance job.

## Admission Services

| Service | Endpoint | Caps Required |
|---|---|---|
| `admission/claim` | `admission.claim` | none; verifies one-time token plus claimant key signature |
| `admission/submit` | `admission.submit` | `ryeos.execute.service.admission/submit` |
| `admission/status` | `admission.status` | `ryeos.execute.service.admission/status` |
| `admission/attestations-for-subject` | `admission.attestations-for-subject` | `ryeos.execute.service.admission/attestations-for-subject` |

`admission/claim` is the decentralized remote-node bootstrap path. It
does not trust a central account or a bearer token for ongoing access.
The target node must already have a one-time local token file at
`.ryeos/node/admission/tokens/<sha256(token)>.toml`; the claimant signs a
claim with the key being admitted; the service consumes the token and
writes a normal node-signed authorized-key grant. Future requests use
the ordinary `ryeos_signed` authorized-key path.

Admission token files are target-node-local control-plane material, not
execution credentials. Shape:

```toml
version = 2
token_hash = "sha256-hex-of-token"
label = "optional-default-label"
scopes = ["ryeos.execute.service.threads/list"]
expires_at_unix = 1767225600
class = "remote_principal"        # local_client | remote_node | remote_principal
origin_site_id = "site:home"      # remote_principal only
grant_lifetime_secs = 86400       # optional; bounded by the token role's lifetime_secs
```

The minted grant takes the token's class and origin site, the claim's scopes,
and an expiry bounded by the token role's `lifetime_secs`. Its
`authorized_by` is the claimant and the digest of its signed claim, and its
`[issued]` table is of kind `admission` with `evidence` naming the token. Tokens are a stored format with no reader for
older versions: a token of any other version is refused with
the same single refusal as an unknown, spent or forged token, and the cure is to
mint a new one. Version 5 tokens record the identity that minted them
(`minted_by`, the grant's `issued.issuer`; a token minted on disk with no
request names the node's own identity) and the role the admitted key's grant
gives (`role`, required at mint and naming a role installed on this node; the
minter must hold every capability of the role with leave to pass it on). The
claim writes the grant with that role, read live at each request like any
grant's role. A token minted through the daemon also records the minting key
(`minted_key`), and the minter must hold the token's direct scopes with leave
to pass them on too. Its claim writes the grant as passed on by that key
(`issued.kind = passed_on`, `issued.key` the minting key, `issued.evidence`
the token's `admission:<hash prefix>`), carrying the conditions of the
minter's entries that cover its scopes; at each request the grant's role and
scopes hold only while the minting key still holds them with leave to pass
them on, as for any passed-on grant. A token with no `minted_key` must be the
node's own (`admission_token_unbound_minter` otherwise), and a minting key
that no longer acts for `minted_by` is refused
(`admission_token_minter_moved`).

The claim signature covers:

```text
ryeos-admission-claim-v4\n{target_node_principal_id}\n{token_hash}\n{principal_class}\n{public_key}\n{origin_site_id_or_empty}\n{sorted_scopes_csv}\n{signed_at_unix}\n{nonce}\n{custody_or_empty}
```

`custody` (`file`, `hardware_store` or `browser_non_extractable`) is the
claimant's statement of where its key is held. It is required when the
token's role has an entry that asks for custody (`grant_custody_missing`),
refused when the node already knows the key otherwise
(`grant_custody_conflict`), and recorded as the grant's `issued.custody`.

A `remote_principal` claim also carries `forwarding_key_id` and
`forwarding_signature`: the co-signature of an admitted `remote_node` of the
token's origin site over the forwarded-request hash of the claim, which
includes the principal's own signature. A claim of the wrong class, for the
wrong origin site, or without a valid co-signature is refused with
`admission_class_mismatch`, `admission_origin_site_mismatch`,
`admission_cosignature_missing` or `admission_cosignature_invalid`.

## Object Services

| Service | Endpoint | Caps Required |
|---|---|---|
| `objects/has` | `objects.has` | `ryeos.execute.service.objects/has` |
| `objects/put` | `objects.put` | `ryeos.execute.service.objects/put` |
| `objects/get` | `objects.get` | `ryeos.execute.service.objects/get` |
| `objects/get-any` | `objects.get-any` | `ryeos.execute.service.objects/get-any` (operator only) |
| `objects/closure/get` | `objects.closure.get` | `ryeos.execute.service.objects/closure/get` |
| `objects/closure/describe` | `objects.closure.describe` | `ryeos.execute.service.objects/closure/describe` |
| `tree/list` | `tree.list` | `ryeos.execute.service.tree/list` |
| `blob/read` | `blob.read` | `ryeos.execute.service.blob/read` |
| `tree/diff` | `tree.diff` | `ryeos.execute.service.tree/diff` |
| `blob/diff` | `blob.diff` | `ryeos.execute.service.blob/diff` |

Object services read and write the node CAS. Reads (`has`, `get`, closure)
name a typed root and serve only what that root reaches; `objects/get-any` is
the operator-only unscoped read. `tree/list` and `blob/read` read the caller's
own project head by path instead of by hash: `tree/list` answers one directory
of the captured tree (truncated past the item's `max_items`), and `blob/read`
answers one file's bytes (refused past the item's `max_result_bytes`, with the
size and the limit named). `tree/diff` and `blob/diff` compare two project
snapshots, each side a typed root and optionally a snapshot digest that root
reaches (a run's `thread_result`, a worker's `placement`, or a `project_head`
alone for its head): `tree/diff` lists the paths added, removed and changed
(a change of mode alone counts; a rename is a removed and an added path),
stopping at the item's `max_items`; `blob/diff` answers the line hunks of one
file, bounded by the item's `max_blob_bytes`, `max_diff_edits` and `max_hunks`.
A digest the side's root does not reach is refused with the root scope code
and the `side` that named it. Remote push/pull, pushed HEAD execution, and
remote bundle install all depend on these services.
Object fetch flows fail closed when requested hashes are missing.

## Vault Services

| Service | Endpoint | Caps Required |
|---|---|---|
| `vault/set` | `vault.set` | `ryeos.execute.service.vault/set` |
| `vault/list` | `vault.list` | `ryeos.execute.service.vault/list` |
| `vault/delete` | `vault.delete` | `ryeos.execute.service.vault/delete` |

Vault services mutate or read the node vault. Vault storage is a single
node-level store, not a per-principal namespace; each name carries its own
recipient and writer ceiling in the signed `sealed_vault_names` policy, and a
name without one is operator-only (see [Services: vault](vault.md)).

Delivering vault secrets into an execution is separate from these services.
An execution policy whose environment exposes the operator vault (a project
overlay with `include_operator_vault: true`, or the `operator` vault
namespace) requires the fixed capability `ryeos.use.vault.operator`; see
[Secrets & credentials](../../standard/secrets.md#who-may-read-the-operator-vault).

## Remote Services

Remote services are daemon-only local orchestrators. They may call
unauthenticated discovery routes, signed routes on a target daemon, or
both. Keep local service caps separate from remote authorized-key scopes;
see [Remote Command Reference](../remote/remote-command-reference.md)
for the full matrix.

| Service | Endpoint | Local Caps Required |
|---|---|---|
| `remote/configure` | `remote.configure` | `ryeos.execute.service.remote/configure` |
| `remote/list` | `remote.list` | `ryeos.execute.service.remote/list` |
| `remote/status` | `remote.status` | `ryeos.execute.service.remote/status` |
| `remote/doctor` | `remote.doctor` | `ryeos.execute.service.remote/doctor` |
| `remote/admit` | `remote.admit` | `ryeos.execute.service.remote/admit` |
| `remote/push` | `remote.push` | `ryeos.execute.service.remote/push` |
| `remote/reconcile-project-head` | `remote.reconcile-project-head` | `ryeos.execute.service.remote/reconcile-project-head` |
| `remote/pull` | `remote.pull` | `ryeos.execute.service.remote/pull` |
| `remote/execute` | `remote.execute` | `ryeos.execute.service.remote/admin` |
| `remote/authorize` | `remote.authorize` | `ryeos.execute.service.remote/admin` |
| `remote/revoke` | `remote.revoke` | `ryeos.execute.service.remote/admin` |
| `remote/threads` | `remote.threads` | `ryeos.execute.service.remote/admin` |
| `remote/thread-status` | `remote.thread-status` | `ryeos.execute.service.remote/admin` |
| `remote/bundle-install` | `remote.bundle-install` | `ryeos.execute.service.bundle/install` |
| `remote/vault-set` | `remote.vault-set` | `ryeos.execute.service.remote/admin` |
| `remote/vault-list` | `remote.vault-list` | `ryeos.execute.service.remote/admin` |
| `remote/vault-delete` | `remote.vault-delete` | `ryeos.execute.service.remote/admin` |
| `remote/delegate` | `remote.delegate` | `ryeos.execute.service.remote/delegate` |
| `remote/delegation-list` | `remote.delegation-list` | `ryeos.execute.service.remote/delegation-list` |
| `remote/delegation-revoke` | `remote.delegation-revoke` | `ryeos.execute.service.remote/delegation-revoke` |
| `remote/offline-operations-facts` | `remote.offline-operations-facts` | `ryeos.execute.service.remote/offline-operations-facts` |
| `remote/offline-operations-submit` | `remote.offline-operations-submit` | `ryeos.execute.service.remote/offline-operations-submit` |
| `remote/offline-operations-status` | `remote.offline-operations-status` | `ryeos.execute.service.remote/offline-operations-status` |

## Core Thread Read Services

The core bundle ships `threads/list` and `threads/get`, so every node that serves the core `/threads` routes can answer them without any workflow bundle.

| Service | Endpoint | Caps Required |
|---|---|---|
| `threads/list` | `threads.list` | none |
| `threads/get` | `threads.get` | none |

`threads/list` answers on the shared read envelope:

```json
{
  "schema": "ryeos.read.threads.list/v1",
  "as_of": "...",
  "revision": "...",
  "coverage": {"state": "observed", "reason": "projection_locator_not_exhaustive"},
  "rows": [{"thread_id": "...", "kind": "...", "status": "...", "project": {"identity": "pid:v1:<hex>/<name>", "name": "<name>"}}],
  "page": {"next_cursor": "<opaque or null>", "total": null, "total_basis": "unknown"},
  "signers": {}
}
```

Rows are only threads the caller may read: a project's threads to the keys of
its owner, a projectless thread to the key that launched it. A browser seat
reads only its own project. A row's `project` is `{identity, name}` or null.
Params: `limit` (1..200, default 50), `cursor`, `if_revision`, `sort`
(`default` | `newest` | `watch`), `status`, `kind`, `requested_by`, `active`,
`facet_key` with `facet_value`, `exclude_item_prefixes`, `project` (a
`pid:v1:` identity; a path is refused `thread_list_project_not_identity`), and
`include_exact_id_only`. Kinds whose thread profile declares
`listing: exact_id_only` are left out unless `include_exact_id_only` is set.
`GET /threads`, `ryeos thread list` and `ryeos remote threads` answer the same
envelope.

## Core Item List Service

The core bundle ships `items/list` (`items.list`, no caps required). It lists
the items the caller's reader may resolve, on the shared read envelope with
schema `ryeos.read.items.list/v1`. Rows are ordered by kind, then canonical
ref, and each carries `canonical_ref`, `kind`, `bare_id`, `namespace`,
`label`, `space` (`project` | `bundle`), `executable`, `trust{class, reason}`
and `name{text, source}`; `source_path` and, on request, `shadowed` reach the
operator only.

A row's name comes from its kind schema's `display_name` declaration: an
authored top-level key, then a markdown body's first level-one heading, then
the leaf of the bare id (`source` is `authored`, `heading` or `derived`). A
name is read from an item only when the reader judges the item trusted;
every other item is named by its bare id.

The bundle spaces are readable by any key. A browser seat also reads its own
project; a signed key reads the project it names by `project` (a `pid:v1:`
identity its key is admitted to; a path is refused
`items_list_project_not_identity`, another owner's project
`no_project_bound`). Params: `limit` (1..200, default 50), `cursor`,
`if_revision`, `kind`, `space`, `query` (a case-insensitive substring of the
bare id or label), `include_shadowed` and `project`. `page.total` counts the
matched rows: `exact`, or `at_least` when the walk was cut short.
Coverage is `complete`, or `partial` with reason `item_unresolvable`,
`item_enumeration_failed` or `items_walk_bound` and the counts in its extra
fields; `coverage.by_kind` and `coverage.by_space` count the matched rows.

## Core Thread Tree Service

| Service | Endpoint | Caps Required |
|---|---|---|
| `threads/tree` | `threads.tree` | none |

`threads/tree` reads one thread's bounded execution tree on the shared read
envelope, schema `ryeos.read.threads.tree/v1`. Each row is a thread-list row
plus its position, `tree: {parent_thread_id, relation, depth, has_children}`;
a thread reached by two paths is a row per path.

The tree is all or nothing. The selected thread and every member are judged by
the caller's reader against their signed subjects, and every edge against its
signed proof: one member the caller may not read makes the whole tree absent,
the same not-found answer as an unreadable thread. A tree is never answered
with a member dropped.

Params: `thread_id`, `max_depth` (1..64, default 32), `max_nodes` (1..1000,
default 500) and `if_revision`. A bound out of range is refused
`threads_tree_max_depth_invalid` or `threads_tree_max_nodes_invalid`. The tree
is bounded, not paged: there is no cursor and never an exact total.

- A whole tree has coverage `observed` (reason
  `projection_located_signed_edges`) and `page.total_basis` `unknown`.
- A tree a bound cut short has coverage `partial` (reason
  `bounded_tree_limit`) and `page.total_basis` `at_least`.
- No `thread_id` (or a blank one) answers zero rows with coverage `complete`,
  reason `thread_not_selected`.

`coverage` also carries `root_thread_id` and `truncated`. A caller that reads
no thread answers zero rows with coverage `complete`.

## Thread/Event/Command and Scheduler Services

The `threads/*`, `events/*` and `commands/*` services below are shipped by the core bundle. The `scheduler/*` services are contributed by the scheduling bundle.

| Service | Endpoint | Caps Required |
|---|---|---|
| `threads/children` | `threads.children` | none |
| `threads/chain` | `threads.chain` | none |
| `threads/run_chains` | `threads.run_chains` | none |
| `threads/cancel` | `threads.cancel` | route-backed control surface |
| `events/replay` | `events.replay` | none |
| `events/chain_replay` | `events.chain_replay` | none |
| `commands/submit` | `commands.submit` | `ryeos.execute.service.commands/submit` |
| `scheduler/register` | `scheduler.register` | `ryeos.execute.service.scheduler/register` |
| `scheduler/list` | `scheduler.list` | `ryeos.execute.service.scheduler/list` |
| `scheduler/deregister` | `scheduler.deregister` | `ryeos.execute.service.scheduler/deregister` |
| `scheduler/pause` | `scheduler.pause` | `ryeos.execute.service.scheduler/pause` |
| `scheduler/run_now` | `scheduler.run_now` | `ryeos.execute.service.scheduler/run_now` |
| `scheduler/resume` | `scheduler.resume` | `ryeos.execute.service.scheduler/resume` |
| `scheduler/reauthorize` | `scheduler.reauthorize` | `ryeos.execute.service.scheduler/reauthorize` |
| `scheduler/show_fires` | `scheduler.show_fires` | `ryeos.execute.service.scheduler/show_fires` |
| `scheduler/next_fires` | `scheduler.next_fires` | `ryeos.execute.service.scheduler/next_fires` |

`threads/run_chains` lists every chain of a run the caller owns: the root
chain and each followed or spawned child chain at any depth, each with its
head, its parent link and whether that link is backed by a signed
`child_thread_spawned` event (`signed`) or only by the runtime link
(`link_only`). A descendant chain with a different owner is listed withheld,
ids only, and not walked. The walk stops at the service's own signed
`limits.max_chains` and says `truncated`; a request cannot raise it. A
service item may declare such positive-integer `limits`; its handler reads
them and refuses to run when one it needs is absent.

`events/replay` and `events/chain_replay` each return at most their own
item's `limits.max_replay_bytes` of serialized events a page. The node also
reads `events/replay`'s value once, at start, as the bound of every replay
it makes for itself: trace, `items/effective`, run chains, the timeline,
the event stream routes and the attachment scan. A change takes effect at
the next start; until the node holds a value, those replays answer 503
`event_replay_budget_unset`.

Scheduler support is a node/runtime surface, not part of HTTP route
handling. Schedules are represented as signed node config records under
`.ryeos/node/schedules/<schedule_id>.yaml` and project deploy can reconcile
project-authored schedule declarations into that node-owned section.

Schedule records include the target `item_ref`, schedule type,
expression, params, timezone, explicit misfire/overlap policy, lateness
grace, enabled state, optional project root, execution authority, and
optional `managed_by` metadata. This lets a verified bundle or project declare
periodic work such as send-queue processing, due campaign work, or IMAP
polling without inventing a separate cron shim.

Node schedule spec shape:

```yaml
spec_version: 2
schedule_id: ryeos-email.process-send-queue
item_ref: tool:ryeos-email/system/process_send_queue
ref_bindings: {}
schedule_type: interval
expression: "30"
params: {}
timezone: UTC
misfire_policy: fire_once_now
overlap_policy: skip
lateness_grace_secs: 60
enabled: true
project_root: /path/to/project-or-bundle
execution:
  authority:
    kind: node
    principal_id: fp:<node-fingerprint>
    effective_origin_site_id: site:<site-id>
  capabilities:
    - ryeos.execute.tool.ryeos-email/system/process_send_queue
    - ryeos.use.vault.operator
  policy:
    schema_version: 2
    ownership: daemon_owned
    recovery: restart_recoverable
    response: accepted
    target:
      kind: here
    environment:
      kind: project_overlay
      include_operator_vault: true
      name_policy:
        kind: declared_required
    project:
      kind: live_direct
      access: read_write
      child_policy:
        kind: inherit
managed_by: null
```

A schedule fires with exactly its declared `capabilities`. A policy that
exposes the operator vault, as both examples here do, must list
`ryeos.use.vault.operator`, or every fire is refused before launch.

Project-managed declarations use the deploy/reconcile path rather than
hand-editing node-owned schedule files. A declaration file lists desired
schedules; deploy writes the signed node schedule records and preserves
or validates existing execution authority.

```yaml
category: schedules/ryeos-email
version: "1.0.0"
schema_version: "1"
schedules:
  - schedule_id: ryeos-email.process-send-queue
    item_ref: tool:ryeos-email/system/process_send_queue
    schedule_type: interval
    expression: "30"
    params: {}
    timezone: UTC
    misfire_policy: fire_once_now
    overlap_policy: skip
    lateness_grace_secs: 60
    enabled: true
    capabilities:
      - ryeos.execute.tool.ryeos-email/system/process_send_queue
      - ryeos.use.vault.operator
    execution_policy:
      schema_version: 2
      ownership: daemon_owned
      recovery: restart_recoverable
      response: accepted
      target:
        kind: here
      environment:
        kind: project_overlay
        include_operator_vault: true
        name_policy:
          kind: declared_required
      project:
        kind: pinned
        source:
          kind: current_head
        realization:
          kind: cow
          terminal_publication:
            kind: retain_current_head
        child_policy:
          kind: inherit
```

The execution policy is authored data. Registration, project deploy,
node-config loading, and projection rebuild reject omissions; the runtime does
not choose policy defaults based on schedule type. `live_direct` remains the
explicit then-current-filesystem lane. `pinned` binds one durable current-head
or explicit-snapshot authority per fire. Recurring schedules reject
`capture_live` rather than silently turning capture into either lane.

Use scheduler services for imperative operator control (`register`,
`pause`, `resume`, `deregister`, `show_fires`). Use project deploy
schedule declarations for repeatable bundle/project-owned runtime jobs.

Hosted deployments should treat schedule declarations as part of bundle
activation. The operator flow is: install/verify the bundle, authorize the
execution principal that will own the scheduled work, reconcile declared
schedules into node schedule records, then inspect `scheduler/list` or
`scheduler/show_fires` before enabling traffic. Disable or pause schedules
before removing a bundle or revoking the execution principal.

Long-running bundle duties should be modeled as small scheduled tools
rather than HTTP callbacks: process send queues, run due campaign work,
poll IMAP or provider deltas, retry ambiguous side effects, and materialize
bundle-owned read models. Each scheduled tool should be idempotent
against bundle events or the provider's delivery IDs so missed, retried,
or overlapping fires do not duplicate external side effects.

## Service vs Tool

| Aspect | Service | Tool |
|---|---|---|
| Execution | In-process | Subprocess |
| Overhead | Minimal | Fork + exec |
| Isolation | Shared daemon memory | Separate process |
| Protocol | Direct function call | Runtime/tool wire protocol |
| Best for | Daemon ops, queries, orchestration | External binaries, file/network/shell work |

## Exposure modes

### Route-backed services

Route-backed services have a descriptor under `.ryeos/services/` and an
HTTP route under `.ryeos/node/routes/`. Examples:

- `service:system/push-head` via `/push-head`
- `service:objects/get` via `/objects/get`
- `service:threads/list` via `/threads`

Bundle handler routes follow the same node route table, but their source
is a fixed same-bundle `tool:` ref. A hosted public route is live only
after the bundle is installed into the node, its route items verify, the
daemon route table is built/reloaded, required runtime config/secrets are
available, and the public ingress forwards the desired path to the Rye OS
daemon over TLS.

Operator checklist for public bundle routes:

1. install or update the signed bundle and verify it against configured
   registry roots;
2. provision declared `required_secrets` and non-secret runtime config
   such as public base URL, OAuth redirect URI, provider region, and
   webhook verification settings;
3. authorize the setup/admin caller fingerprints for protected routes;
4. configure ingress to expose only intended public paths and preserve
   headers required by the route descriptor;
5. reload or restart the daemon if the deployment model does not hot-load
   route table changes;
6. probe health/setup/callback/webhook paths with expected auth and body
   shapes before handing the URL to the provider.

Use route auth for inbound provider verification and scheduler services
for background runtime duties. Do not make providers call generic
`/execute`, and do not use public handler routes for recurring internal
maintenance that can be represented as a signed schedule.

### Verb-backed services

Verb-backed services have a descriptor plus a verb/alias entry for CLI
or node-command invocation. Examples:

- `service:bundle/install` via `bundle install`
- `service:remote/execute` via `remote execute`
- `service:vault/set` via `vault set`

Command descriptors live under `.ryeos/node/commands/`; alternate token spellings
are embedded in each command's `aliases` list.

### Execute-only services

Some services are primarily invoked by canonical ref through `/execute`
or by internal code. They still need signed service descriptors and Rust
`ServiceDescriptor` records, but they do not need a dedicated route or
alias.

Worker candidate disposition uses four such exact-coordinate services:

- `service:worker-executions/start-candidate-evaluation` launches a trusted
  base-resolved evaluator against a frozen candidate view.
- `service:worker-executions/qualify-candidate` adopts only its exact successful
  terminal testimony; closure validation alone grants no publication authority.
  The caller names the evaluator thread and its item ref; the daemon derives the
  evaluator's sealed capsule hash and its definition and parameters digests from
  that thread, checks them against everything it sealed for this request, and
  writes them into the qualification record and the response. The response also
  carries the evaluator's own statement of what it checked (`evidence_scope`).
  `ryeos worker session evaluate` and `ryeos worker session qualify` drive the
  two steps. There is no default evaluator: a person names one. The shipped
  `tool:ryeos/core/evaluate/unchecked` runs no checks, refuses ("no checks
  configured") unless its parameters carry `accept_unchecked: true`, and says
  "no checks run" in its evidence; those parameters are part of the sealed
  testimony. A project's own signed evaluator replaces it by changing only the
  ref.
- `service:worker-executions/start-candidate-integration` launches a signed,
  namespace-bounded authoring wrapper in an isolated retained candidate CoW.
  `ryeos worker session integrate` drives it with the shipped
  `tool:ryeos/core/integrate/accept-candidate-tree`, which takes no parameters
  and writes nothing, so the integrated generation must equal the candidate.
  The daemon refuses the whole integration if any path the candidate changed is
  in the node's control floor or under `.ryeos/`.
- `service:worker-executions/publish` re-verifies the accepted evaluation and,
  for bounded candidates, the integration plus final re-evaluation before a
  serialized project-HEAD compare-and-swap. A HEAD that moved off the admitted
  base ends the session terminal `base_superseded` (typed 409
  `base_superseded`); any other refusal before the HEAD write is the retryable
  typed 409 `publication_not_applied`; only a failure at or after the write is
  `publication_unknown`.

These services do not replace `live_direct` execution or ordinary live-project
authoring. They provide the separate immutable-generation lane required when a
worker must retain a proposal without receiving signing or publication
authority.
