<!-- ryeos:signed:2026-12-18T16:25:00Z:de142446b2c8779c2427115d5cc16c8428e1ea34ec2faf651e9c44ecb660df74:ed25519.xzZBl7aQ35TPdf/t4Mls8VZsRY2pjXnwq4hmHmcdKn1PZSDVbsMwYZIC1NwuqxAHkM7an4R0XYII188LGmMWAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->

---
category: ryeos/core/state
tags: [architecture, cas, state, truth, projection, sqlite]
version: "1.4.1"
description: >
  The three-tier truth model — CAS objects, signed refs, and the
  rebuildable SQLite projection. Content-addressed storage as the
  foundation of all state in the system.
---

# CAS Architecture

Rye OS uses content-addressed storage (CAS) as its single source of
truth. All state — events, snapshots, manifests, project files — flows
through CAS. Everything else is a derived view.

## The Three-Tier Truth Model

| Tier | Mutable? | Rebuildable? | Purpose |
|---|---|---|---|
| **CAS objects** | No (append-only) | N/A | Authoritative source of truth |
| **Signed refs** | Yes (one per head) | No | Entry points into the CAS graph |
| **SQLite projection** | Yes (derived) | Fully | Query performance |

The critical contract is **CAS-first, journaled writes**. Every chain-head
change records a durable pending transition before publishing its signed ref.
If projection work fails, the pending record remains and the repair worker
replays that named chain. Normal startup enumerates only this journal; it does
not sweep every historical signed head.

The selected projection has a generation-scoped instance identity and path,
named
`projection.<instance-id>.sqlite3`, chosen by
`state/recovery/thread-projection/generation.json`. If that selected generation
is absent, invalid, or from another schema epoch, bootstrap builds a fresh
instance by walking trusted signed heads, verifies it, and then atomically
publishes the generation pointer. The bootstrap lifecycle surface remains
responsive while that offline recovery runs.

### CAS Objects

Objects are stored under `state/objects/` using a two-level hex shard
layout: `objects/<ab>/<cd>/<sha256hash>.json`. Writes use
`lillux::atomic_write` (write-then-rename) for crash safety. Content is
serialized to canonical JSON and SHA-256 hashed before storage.

Every object — events, snapshots, manifests, chain state — is an
immutable JSON blob in CAS. The hash is the identity.

Executable source uses two ordinary typed CAS objects. A
`ryeos.source_closure_manifest` is a content-only, regular-file manifest whose
edges retain its file blobs. A separate `ryeos.effective_source_binding`
retains the owner, testimony, signed kind ceiling, executor policy, logical
mount identity, and an edge to that manifest. Launch and persistent-session
capsules retain the binding, so online and offline closure traversal and GC
reach the complete source tree without consulting a live project or bundle
path.

#### Canonical JSON Contract

RyeOS has one canonical encoding for CAS JSON. It is part of durable object
identity and signing, not a replaceable serializer setting:

- arrays retain their input order and objects contain no insignificant
  whitespace;
- object keys are ordered lexicographically by their decoded Unicode scalar
  values, before escaping;
- quotes, backslashes, and control characters use JSON escapes; every other
  non-ASCII scalar uses lowercase `\uXXXX`, with a UTF-16 surrogate pair for a
  supplementary scalar;
- numbers retain `serde_json::Number` rendering, including distinctions such
  as `0`, `0.0`, and `-0.0`;
- the content address is lowercase SHA-256 over those exact UTF-8 bytes.

Readers verify both the addressed byte hash and exact canonical encoding.
They do not repair, rewrite, or reinterpret an object in place. This contract
is deliberately not RFC 8785/JCS. A future encoding cannot silently replace
it: doing so would require an explicit new content-address domain and a
separately designed authority-preserving graph transition.

### Signed Refs

Refs are mutable pointers into the CAS graph. They live under
`state/refs/` and are updated atomically. Each ref points to exactly
one CAS object hash. Refs include:

- **Chain heads** — the latest chain state per root
- **Project heads** — the latest snapshot per project/principal
- **Bundle registrations** — signed records linking bundle names to paths

Refs are written by the node's signing key, so they are tamper-evident.

### SQLite Projection

The selected `projection.<instance-id>.sqlite3` is a materialized view of CAS
state, optimized for query performance. Only `Durable` events are indexed;
journal and ephemeral events are not projected.

The projection is **not authoritative** — it is a cache that can be
fully rebuilt from CAS at any time.

### Stable Operational State

`state/operational.sqlite3` owns records that cannot be reconstructed from
signed chain heads: CAS-entry attribution, admission-attestation lookup rows,
sync jobs and attempts, and provider-neutral credential-profile ownership,
lifecycle, confirmed account evidence, generation, and deletion tombstones.
Opaque provider credential bytes remain in the profile's node-private artifact
home. RuntimeDb retains a revisioned live projection so profile leases and
hosted-session transitions can share its transaction, but OperationalDb is the
only credential authority preserved across an explicit runtime-history schema
cutover. The cutover never decodes a predecessor runtime projection; it rebuilds
the exact-current projection from stable operational records. The operational
database is never selected through `generation.json`, copied, replaced, or
removed by projection rebuild or generation cleanup.
`state/operational.initialized` fails closed if an established operational
database later disappears.

## SQLite Schema Ownership

Every database in the system is stamped with a `PRAGMA application_id`:

| Database | ID | Hex | ASCII |
|---|---|---|---|
| `runtime.sqlite3` | `0x52594541` | `RYEA` | Runtime |
| `operational.sqlite3` | `0x52594f50` | `RYOP` | Stable operational state |
| `projection.<instance-id>.sqlite3` | `0x5259504a` | `RYPJ` | Projection generation |
| `scheduler.sqlite3` | `0x52595343` | `RYSC` | Scheduler projection |

On open, the system performs a four-step exhaustive check:

1. **Application ID match** — verifies the file was created by this
   daemon, not a foreign process
2. **Table set verification** — every expected table exists; no
   unexpected tables
3. **Column verification** — column count, names, types, primary keys,
   and NOT NULL constraints match exactly
4. **Index verification** — all expected indexes exist with correct
   uniqueness, columns, and tables; no unexpected indexes

Ownership failure never renames, archives, resets, or replaces the file. The
database class determines recovery:

- `runtime.sqlite3` is exact-current execution history. A predecessor table or
  embedded authority contract fails before row interpretation and requires the
  operator-confirmed `ryeos node reset execution-history` (which also retires
  project heads only when the release's cut says so); normal open never
  migrates or reinterprets it;
- `operational.sqlite3` is retained source-of-truth state, and it is exact too:
  the binary opens only its current schema version and refuses any other with
  a typed error that says there is no migration. It is never silently reset,
  archived or rewritten. To start a fresh store the operator, with the node
  stopped and the old file preserved, removes `operational.sqlite3`, its
  `-wal` and `-shm` sidecars and its initialized marker, and loses what the
  store held (sync jobs, CAS-entry attribution, admission-attestation lookup
  rows and credential-profile ownership). Only its replay-index rows have a
  narrower reset, `ryeos node reset replay-indexes`;
- rebuildable stores (`projection.<instance-id>.sqlite3` and
  `scheduler.sqlite3`) evolve through their explicit reset-and-rebuild paths
  from durable source material.

An empty file (new database) triggers `init_owned()`, which runs the DDL and
stamps the application ID. A non-empty unstamped or foreign file fails closed
and remains untouched.

### Exact execution authority contracts

Thread snapshots, admitted launch capsules, runtime launch metadata, and
standalone persisted project authority are independent exact wire contracts.
Authoritative readers inspect the outer kind and numeric schema epoch before
typed deserialization, then validate the complete current shape and canonical
bytes. A nested predecessor shape therefore fails at its owning epoch instead
of being partially interpreted or reported as an incidental missing field.

RyeOS carries no compatibility decoder, alias, default, or in-place normalizer
for these execution contracts. When a clean-cut release changes them, startup
names the explicit offline reset command. That reset retires thread history
before recreating an empty exact-current runtime store. Project heads are
retired only when separately selected and explicitly confirmed;
it does not delete project source, bundles, vault values, or node identities.

## External-content receipts and shared bytes

An external-content import request identifies bounded byte acquisition under
node policy. It does not identify a consumer. Multiple Tools or pinned project
generations can legitimately reuse identical content through separate
target-node-authorized bindings.

Pinned-project binding identity commits to the exact generation, verified
publisher and pre-realization effective-program digest. Separately executed
source, when required by the signed program/executor contract, additionally
contributes its admitted source-closure projection and retained CAS edges.
A declarative exact-realization command has no such source tree: its current
binding records explicit null, never an invented empty closure. Omission is
invalid. Binding and launch use the same authority projection after source
admission; adding, removing or changing source evidence changes the binding
subject and cannot reuse a prior grant. Content use still requires the exact
active target-local binding and current authorizer.

The import service has four explicit sources. `source: filesystem` captures a
canonical member beneath a node-admitted named root. `source: retained_result`
selects a file or nonempty regular-file subtree from an exact successfully
completed execution's retained result snapshot. It requires the configured local
operator to own the exact chain root and thread; a snapshot hash alone grants
no access. `source: retained_binding` reuses the complete unchanged manifest of
an exact currently active node-signed binding. `source: retained_product` reuses
an exact published node-attested product witness. All four produce the same
staging receipt for separate consumer binding.

Retained-binding admission requires the configured local operator to be that
binding's authorizer and its exact authorizer grant to remain current. It
checks the signed current head, target node, manifest/blob/large-object
commitments and current import/closure limits under the existing publication
barrier. Shape, storage and manifest identity come from the binding, not new
caller fields. It does not reopen a host cache, recapture/exclude files, convert
storage tiers or rerun an acquisition or producer. Only stage metadata is new.
This enables new exact project generations to reuse bytes independently of
the original producer's execution-history retention.

Release serializes with import admission through the same barrier. After an
import succeeds its durable receipt is independent; later source release does
not retroactively cancel that receipt or turn it into destination authority.
The new consumer still needs separate exact declaration and operator admission.
Released, stale, foreign-node or predecessor bindings cannot mint new receipts.

Retained-result admission uses the lifecycle owner's completed status from the
verified immutable thread snapshot, with no error and a finished timestamp.
An outcome label such as `exit:0` describes the producer's execution; it neither
replaces that terminal classification nor grants access by matching an importer-
specific success string. The exact retained snapshot, launch capsule and
project-retention authority must still agree at the requested coordinate.

The CLI exposes these as:

```
ryeos external-content import <named-root> <path> <file|tree> <content|large_content> <maximum-bytes>
ryeos external-content import-result <chain-root> <thread> <result-snapshot> <path> <file|tree> <content|large_content> <maximum-bytes>
ryeos external-content import-binding <exact-active-binding-hash> <maximum-bytes> [binding-owner-principal]
ryeos external-content import-product <exact-product-witness-hash> <maximum-bytes>
```

A pinned-project binding is scoped to one project snapshot and one effective
consumer definition. To see which bindings a consumer holds at a generation and
renew one made at an earlier generation, use:

```
ryeos external-content bindings <consumer-ref> <installed_bundle|pinned_project> [project-snapshot-hash]
ryeos external-content rebind <prior-binding-hash> <project-snapshot-hash>
```

`rebind` re-stages the prior binding's manifest exactly as `import-binding`
does and binds it through the ordinary bind; see
`ryeos/core/execution/retained-products` for its refusals.

The optional binding owner is required when the active source binding belongs
to an admitted remote operator. Only the configured local operator may perform
the import. The node revalidates the named owner's current grant and the exact
grant generation retained by the binding before issuing a new locally owned
stage; naming an owner does not delegate import or bind authority.

Use exact returned execution coordinates, not thread discovery or a mutable
workspace path. Retained import shares verified CAS file blobs and derives the
ordinary content manifest; files above the small-content ceiling use the existing
verified large-store ingest and chunk commitments. Producer/snapshot provenance
changes acquisition identity, not the resulting payload manifest. Current node
capture exclusions and all selected-tier limits still apply.

### Large-object scrub and quarantine

Launch verifies a large object's manifest commitment, residency and identity,
never its bytes; `ryeos external-content scrub` is where bytes are re-hashed.
An object whose bytes no longer hash to the name it was published under is
moved, with its sidecar, from the served namespace into the store's
`quarantine/` directory, and the scrub response lists it under
`objects_quarantined`. Executions that already hold it keep their descriptors;
every later launch that needs it is refused with `large_object_quarantined`,
naming the cure. Re-importing the original bytes (or pushing the product
again) publishes a clean copy under the same hash; materialized generations
built on the damaged inode are rebuilt on next use. A chunk or size mismatch
beside a matching whole-file hash is sidecar damage, and an unreadable object
may be a transient fault: both are reported and left in place. Quarantined
copies are evidence. They count against the large-object budget but are never
eviction candidates, and nothing removes them except an operator purge on the
stopped node:

```
ryeos node large-objects purge-quarantine [--dry-run | --confirm]
```

### Named producer products

A producer Graph can name a signed Config once using `product_recipe`. The
graph-owned launch preparer validates its bounded `build_products` block and
retains the Config ref, raw digest, declarations and declaration hash in the
admitted capsule. Normal ref authorization and trust checks still apply; the
caller cannot supply different declarations during capture.

The configured local operator can use exact completed execution coordinates:

```text
ryeos external-content capture-product <chain-root> <terminal-thread> <product-name>
ryeos external-content product <chain-root> <terminal-thread> <product-name>
```

Capture requires successful terminal retained-project authority. The declaration
owns path, shape, storage, bounds and any expected manifest; current node policy
can narrow them. A missing optional output is distinct from an excluded,
malformed or over-budget output. Continued and failed threads cannot publish a
successful product.

The existing Attestation format carries compact node testimony and owns the
selected manifest closure. A signed exact-coordinate head preserves its one
immutable answer across retries. Capsule and historical snapshot hashes are
testimony, not owning edges to all build scratch. Exact lookup and import work
without re-opening that history; they verify current node/owner and actual bytes.
Import creates fresh staging, not a consumer grant or qualification claim.

Product declarations choose their source explicitly. `retained_project` selects
from the regular-file project snapshot. `workspace_output` selects from a named,
admitted output root. Output roots are disjoint from source capture and mounted
inputs; products may select nested subtrees within a root. Source snapshot and
output capture form one retained generation through suspension, continuation,
freeze and recovery. Missing roots and empty directories remain distinct.

Output capture uses the existing content or large-content manifest, preserving
contained relative symlinks, empty directories and normalized file modes
(0644 or 0755). It does not preserve arbitrary permission bits or owner metadata.
Native capture reads the frozen tree; enforced capture applies the authenticated
adapter delta to the retained lower manifest. An overlay upper directory is not
a complete result tree. Both paths apply the admitted bounds and exclusions.

Product heads currently retain their captured closures until an explicit product
lifecycle is implemented. Ordinary GC or binding release is not product release;
do not enable unbounded unattended production on this retention contract.

### Qualification and consumption

A product witness proves capture, not suitability for a consumer. A signed
producer relationship names the consumer declaration and any required independent
qualification policy. That bundle-owned policy chooses an admitted verifier and
finite claims. Qualification is published from the verifier's exact successful
terminal execution over the captured manifest, not producer-supplied assertions.
Static admission consumes this evidence without running probes.

Consumption reconstructs the current verifier artifact from its signed source,
runtime, protocol and exact executable-member content. This is an identity proof,
not permission to execute that verifier again on the consuming node. It retains
the qualification's authenticated execution realization and checks current
policy, trust, subject, scope and validity; it never substitutes a cached artifact
for current reconstruction. A consumer may therefore use valid qualification
produced on a different execution substrate. Any new verifier or evaluator
execution must separately satisfy its selected endpoint's admission requirements.

The current verifier lane requires a pre-authored literal pin for its subject.
It can qualify reproduction of that expected manifest; qualification of a new
manifest without re-signing the verifier is not yet supported by this lane.

`external-content qualify-product` publishes that exact qualification;
`external-content compose-product` creates a fresh consumer-scoped binding for an
exact project generation. Worker-environment product selections carry only the
declaration id and witness hashes. Current policy, subject bytes and scope are
checked before sealing the selected runtime. Reusing bytes does not reuse a
consumer's binding authority. Existing literal pins and explicit local execution
remain available. Hard-contained execution-runtime mounts require enforced
isolation. Explicitly trusted process-group sessions may consume the same exact
CAS realizations through a bounded private descriptor root without claiming
read-only namespace or hostile-worker containment.

### Recorded producer execution

The covenants every recorded node keeps (its result is its entire effect, its
action payload is stable across runs) and the checks RyeOS applies to them are
in `knowledge:ryeos/standard/graphs/authoring`.

Build reuse is an ordinary wrapper Graph's `effects: recorded` action targeting
the product producer Graph. The wrapper has no output partition. The producer
uses its own awaited, retained workspace root; its admitted source, definition,
parameters and output partition determine the build subject. On a valid hit,
RyeOS returns the typed accepted-product result without creating a new producer.
On a miss, only successful terminal capture can publish that result. Failed
producers and arbitrary stdout cannot create accepted-product authority.

The retained effect answer owns the accepted product witnesses and their payload
closures, not the producer's unrelated scratch or historical source snapshots.
Replay checks required product coverage, current trust and policy, and retained
bytes. Independent qualification is separate from build acceptance. Original
admission determines the build identity; final placement remains execution
evidence when the producer continues into a successor.

Project snapshots retain regular files and normalized executable modes, not
symlinks or empty directories. Retained tree import derives only directories
needed by retained files. It is not a lossless exporter of arbitrary filesystem
trees; use filesystem capture for richer trees, or a retained archive file when
the consumer explicitly handles that format. No source is silently substituted.

The staged manifest is a typed transitive GC root for both content stores. Binding
verifies that exact manifest and its complete closure, then stages the binding
root. Receipts need not enumerate every descendant. Import never publishes a
consumer binding or modifies the original workspace.

A binding retry validates its exact current signed binding and settles only
the presented principal-bound upload receipt. A fresh retry protects that
already-current binding root before completing its receipt; a receipt already
completed for another binding is refused. Do not treat every upload with the
same acquisition digest as a duplicate binding or settle another caller's
pending receipt. Unused stages remain protected until the existing explicit
maintenance policy permits their retirement. Content deduplication never
merges consumer authority or writable worker workspaces.

Synchronous external-content capture holds the existing shared CAS mutation
guard while writing bytes and verifying its completed manifest. Before returning
the import receipt, it durably stages that manifest root; GC follows its typed
edges. It does not enumerate every small blob again in the receipt. Explicit
large-object roots remain because binding verifies their import authority.
Binding likewise verifies the complete closure, stages the already-written
binding root, and publishes the signed binding head before receipt settlement.
An interrupted capture before root publication leaves unacknowledged bytes for
GC, not a durable root pointing to a missing manifest. Multi-request upload
acknowledgements retain their existing per-request staging contract.

Staging-root records have one symmetric bounded reader/writer envelope, separate
from small recovery journals. It accounts for object, blob and large-object
roots across their distinct stores; it does not expand node-policy admission.
Deterministic capacity refusal leaves the handle unchanged. A publication I/O
failure fences the handle, retaining its lock until drop, because rename may
have succeeded before sync failed. Normal reopen determines the actual durable
state; the old handle cannot continue using stale roots or undo settlement.

Execution workspace capture validates the complete bounded mutation set, then
protects its expected project-file objects and blobs in one update to the
existing staging lease before opening the first changed file. Those roots are
capture expectations, not testimony that missing bytes exist. Pinned reads
and bounded CAS streams must still agree on size, hash and portable executable
mode before a resulting tree can be published. The shared CAS guard and the
same lease retain crash/GC protection; neither per-file journal rewrites nor a
second capture journal is needed. Descendant replacement uses the project
tree's sorted path range rather than scanning unrelated files on every upsert.

## Event Durability Tiers

Events have three tiers that control CAS storage and SQLite indexing:

| Tier | CAS Stored? | SQLite Indexed? | Survives Crash? | Use Case |
|---|---|---|---|---|
| `Durable` | Yes | Yes | Yes | State changes, artifacts, lifecycle |
| `Journal` | Yes | No | Yes | Observations, foreach iteration results |
| `Ephemeral` | No | No | No | Token deltas, streaming snapshots, reasoning |

The SQLite `events` table has a CHECK constraint that only accepts
`'durable'`:

```sql
durability TEXT NOT NULL CHECK (durability IN ('durable'))
```

Journal events are in CAS (recoverable on rebuild) but not queryable
through the projection. Ephemeral events are transient — lost on process
crash.

The daemon assigns tiers from the node's signed `event_storage` policy; a
runtime sends no storage class. In every shipped profile, token, stream-snapshot and
reasoning deltas (`token_delta`, `stream_snapshot`, `cognition_reasoning`) are
ephemeral, because the turn-complete `cognition_out` keeps their content, and
`observation` and `graph_foreach_iteration` are journal-only. Only these
progressive events can leave the durable tier; all lifecycle and audit events
are always durable. See [Event Braid](event-braid.md#durability-tiers).

## CAS-First Write Contract

The system never writes to the projection without first writing to CAS and
publishing through the per-chain transition journal. The projection is a
**second-class citizen**:

- CAS/head succeeds, projection fails → the pending Set stays durable and the
  named-chain repair worker converges it
- Selected generation is deleted → bootstrap performs a verified full rebuild
  into a new selected instance before the application becomes Ready
- `INSERT OR IGNORE` in the projection prevents duplicate event indexing

`projection verify` is a fail-only, read-only inspection of the selected
generation. `projection rebuild` explicitly constructs and verifies a new
generation while the daemon is offline. Neither command runs as an automatic
history-sized sweep on a normal current-generation boot.

This is an event sourcing pattern where the events live in a
content-addressed graph with hash-linked chains, and the projection is
just a materialized view.

## Object Services

The CAS layer is exposed through three service endpoints:

| Service | Endpoint | Purpose |
|---|---|---|
| `objects/has` | `POST /objects/has` | Check whether hashes exist |
| `objects/put` | `POST /objects/put` | Write content to CAS |
| `objects/get` | `POST /objects/get` | Fetch content by hash |

Reads are scoped: `objects/has`, `objects/get` and the closure services take a
required `root` and serve only hashes reachable from it, refusing the rest with
`object_not_in_scope`; `objects/get-any` is the operator-only unscoped read.
All three are fail-closed: `objects/get` aborts if any requested hash
is missing rather than returning partial results. Remote push/pull,
pushed-head execution, and remote bundle install all depend on these
services.

## Garbage Collection

GC operates on the CAS layer in two phases:

1. **Compact** (opt-in): prunes snapshot DAGs per project according to
   `RetentionPolicy`, rewrites parent hashes, advances HEAD refs
2. **Sweep** (always): mark-and-sweep across all sharded directories,
   deletes unreachable objects and blobs, cleans empty shard directories

See [maintenance-gc](../services/maintenance-gc.md) for details.
