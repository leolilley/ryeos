<!-- ryeos:signed:2026-12-01T18:04:51Z:19960f111b26870943f3ec114031f2f9549170704d534497cb7f03776ff26250:ik41BDuiIYA6uS0lKgY1oDcI/mp6Qq9z28zwmmFVHkrtvZOMuNQbmjAUgdUbU2F9lj5VkxLa0KpVcMFY/ovOAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->

---
category: ryeos/core/state
tags: [architecture, events, braid, chain, thread, durability, replay]
version: "1.1.0"
description: >
  The dual hash-linked event braid — two independent hash chains in a
  single event stream, enabling efficient global and per-thread replay.
  Also covers event durability tiers and replay mechanisms.
---

# Event Braid

Every event in Rye OS carries two hash links, creating a **braid**: a
single event stream with two independent traversal paths.

## The Two Links

Each `ThreadEvent` has two `Option<String>` back-link fields:

| Field | Links to | Purpose |
|---|---|---|
| `prev_chain_event_hash` | Previous event in the **chain** (across all threads) | Global ordering |
| `prev_thread_event_hash` | Previous event for this **thread** | Per-thread sub-chain |

Both fields are `None` for the first event in their respective chains.

## How the Braid Works

When events are appended, the chain module maintains two pointers:

1. The chain-level pointer — the hash of the last event appended to
   the chain, regardless of thread
2. The thread-level pointer — the hash of the last event appended to
   this specific thread

Each new event gets both pointers as its back-links, then both pointers
advance to the new event's hash.

```
Chain:   E1(A) → E2(A) → E3(B) → E4(A) → E5(B)
Thread A: E1 → E2 ──────────────→ E4
Thread B:           E3 ──────────────→ E5
```

You get efficient **global replay** (follow chain links) AND efficient
**per-thread replay** (follow thread links) without duplicating events.

Both links are SHA-256 hashes stored as 64-character hex strings. They
are validated against `lillux::valid_hash()` on append.

## Event Structure

Events are stored as CAS objects in canonical JSON. Each event contains:

| Field | Type | Description |
|---|---|---|
| `chain_root_id` | String | The chain root this event belongs to |
| `chain_seq` | i64 | Monotonic sequence number in the chain |
| `thread_id` | String | The thread this event belongs to |
| `thread_seq` | i64 | Monotonic sequence number in the thread |
| `event_type` | String | The event type (e.g. `thread_created`, `tool_call_start`) |
| `durability` | String | One of `durable`, `journal`, `ephemeral` |
| `ts` | String | ISO 8601 timestamp |
| `prev_chain_event_hash` | Option\<String\> | Chain back-link |
| `prev_thread_event_hash` | Option\<String\> | Thread back-link |
| `payload` | Value | Event-specific data |

## Durability Tiers

| Tier | CAS Stored? | SQLite Indexed? | Survives Crash? | Use Cases |
|---|---|---|---|---|
| `Durable` | Yes | Yes | Yes | Lifecycle events, artifacts, tool dispatch |
| `Journal` | Yes | No | Yes | Observations, foreach iteration results |
| `Ephemeral` | No | No | No | Token deltas, streaming snapshots, reasoning |

Only durable events appear in the SQLite projection. Journal events are
signed into the chain in CAS and survive a projection rebuild, but are not
queryable through the projection. Ephemeral events are transient — they
exist only in the broadcast stream and are not persisted.

### Storage class is node policy

The daemon stores each runtime-appended event under the node's signed
`event_storage` policy section (`.ryeos/node/policies/event_storage.yaml`). A
runtime's `runtime.append_event(s)` event carries only `event_type` and
`payload`; one that also sends `storage_class` is refused. The section is
mandatory and has no code
fallback. Its floor is in code: only the progressive events take a class from
policy, and the policy must name each of them exactly once. Every lifecycle,
audit, launch, terminal and transcript event is always durable; a policy that
names one is refused. A `cognition_out` streaming fragment (`delta`,
`tool_use_partial`, mid-stream `tool_use`) is always ephemeral, because the
turn-complete `cognition_out` is its durable record. A durable `provider_retry`
for the same turn voids the fragments published before it (its `supersedes`
names how many); a reader that has drawn them must discard them.

Every shipped init profile carries this mapping:

```yaml
event_storage:
  schema: 2
  classes:
    cognition_reasoning: ephemeral
    graph_foreach_iteration: journal_only
    observation: journal_only
    stream_snapshot: ephemeral
    token_delta: ephemeral
  running_texts:
    - event_type: cognition_out
      text: /delta
      key: [/turn]
    - event_type: cognition_out
      text: /tool_use_partial/delta
      key: [/tool_use_partial/id]
    - event_type: cognition_in
      text: /content_chunk
      key: [/content_hash]
```

The split follows what each event would lose:

- `token_delta`, `stream_snapshot` and `cognition_reasoning` are ephemeral.
  The turn-complete `cognition_out` keeps the text and the reasoning, so
  only their timing is lost.
- `observation` and `graph_foreach_iteration` are journal-only (API storage
  class `journal_only`, durability `journal`). Nothing else keeps what they
  carry, so they are stored in CAS without being indexed.

`running_texts` names the records that carry one text streamed in pieces:
model text, tool-call arguments and a large input sent in chunks. Records of
the same thread with equal values at every `key` pointer are pieces of the
same text. The secret floor reads this list for streams served to a caller
that is not the operator (see [Secrets](../../standard/secrets.md)). An entry
must name a runtime event type, once per text pointer; a pointer into a
payload the runtime defines as one struct must name one of its fields. A
list missing a shipped entry loads, and doctor reports it.

An operator may choose `ephemeral`, `journal_only` or `indexed` for each
progressive event with `ryeos node policy-apply event_storage`. A node whose
generation predates the section does not start; the daemon names the section
and the cure, the stopped-node `ryeos node reset policy-generation`, which
takes it from the release's profile (see
[Operator Init](../node/operator-init.md)).

## Replay

Two replay endpoints provide separate traversal paths:

### Thread-Scoped Replay (`events.replay`)

Replays events for a single thread, ordered by `chain_seq`. Supports
cursor-based pagination via `after_chain_seq`.

```bash
ryeos events replay <thread_id> --limit 200
```

### Chain-Scoped Replay (`events.chain_replay`)

Replays the entire chain (root + all descendant threads), ordered by
`chain_seq`. Includes events from all threads in the chain.

```bash
ryeos events chain-replay <chain_root_id> --limit 200
```

### Pagination

Both endpoints use `chain_seq` as a monotonic cursor. `next_cursor` is the
`chain_seq` of the last returned event whenever another event remains. A page
can therefore carry a cursor even when it is shorter than the requested count:
the daemon also enforces a 6 MiB conservative serialized-response budget.
Public services default to 200 records and accept limits from 1 through 500;
runtime UDS callbacks use the tighter 32-record ceiling.

### Projection Rebuild

The projection rebuild walks the chain toward earlier links via
`prev_chain_event_hash`, starting from signed chain heads. It projects
only durable events into the SQLite `events` table. This is a full CAS
replay that produces an identical projection to the original.

### Live Streaming

Real-time event streaming uses per-thread `tokio::sync::broadcast`
channels. Events are published **after** CAS persistence. Lagged SSE
subscribers catch up by replaying from `after_chain_seq = last_seen_seq`.

## Bundle Events

Bundle events are durable, bundle-scoped application events owned by Rye
OS state/CAS. They are distinct from thread lifecycle events: a bundle
uses them for its own domain history, while the daemon still owns
identity, authorization, storage, and attribution.

Bundle manifests declare event kinds and allowed operations:

```yaml
name: example-bundle
runtime_authority:
  bundle_events:
    - event_kind: example_event
      operations: [append, scan]
```

When a verified bundle-qualified tool executes, Rye OS derives callback
capabilities from the signed manifest and the tool ref. For the manifest
above, a direct `tool:example-bundle/...` execution receives callback caps
such as:

```text
ryeos.append.bundle-events.example-bundle/example_event
ryeos.scan.bundle-events.example-bundle/example_event
```

Bundle code must not pass `bundle_id`. The daemon mints callback tokens
with `effective_bundle_id` derived from the verified root item ref and
rejects caller-supplied bundle identity. The runtime callback APIs take
only event-kind and chain data; daemon-side UDS handlers enforce the
callback token and required capability before touching state.

Runtime callback operations:

| Operation | Capability checked | Purpose |
|---|---|---|
| `bundle_events_append` | `ryeos.append.bundle-events.<bundle>/<event_kind>` | Append one event to a bundle chain. |
| `bundle_events_read_chain` | `ryeos.scan.bundle-events.<bundle>/<event_kind>` | Read a bounded, newest-first page from one chain. |
| `bundle_events_scan` | `ryeos.scan.bundle-events.<bundle>/<event_kind>` | Page across chains for an event kind. |

`read_chain` is covered by the `scan` manifest operation in the current
schema. If a future manifest adds an explicit `read` or `read_chain`
operation, this table and the capability derivation must be updated
together.

Append request shape:

```json
{
  "event_kind": "example_event",
  "chain_id": "example_123",
  "event_type": "example_planned",
  "schema_version": 1,
  "payload": {"campaign_id": "campaign_abc"},
  "idempotency_key": "example_record:example_123",
  "expected_chain_head_hash": null,
  "correlation_id": null,
  "causation_id": null
}
```

Read-chain request shape:

```json
{
  "event_kind": "example_event",
  "chain_id": "example_123",
  "cursor": null,
  "limit": 16
}
```

Scan request shape:

```json
{
  "event_kind": "example_event",
  "cursor": null,
  "limit": 16
}
```

Both operations return `events` and `next_cursor`, enforce at most 16 records
and 8 MiB of serialized records per page, and may return a short page when the
byte budget is reached. Read-chain cursors are event hashes. Scan cursors are
`{chain_id, event_hash}` objects. Scan visits chain ids lexically and walks each
chain newest-first; callers continue until `next_cursor` is null. Selecting the
next chain inspects at most 4,096 chain-directory entries and rejects a larger
namespace rather than holding the state lock for an unbounded filesystem walk.

The daemon adds `thread_id` and callback authentication on the UDS
request. Tool authors should use the runtime callback client available to
their runtime rather than shelling out to operator commands such as
`ryeos-core-tools bundle-events ...`.

### Bundle events are durable state, not secret storage

Bundle event payloads are persisted to CAS and indexed/replayed by Rye OS
state machinery. They are appropriate for domain history, projections,
idempotency records, state-machine transitions, and audit trails. They
are not a secret boundary for provider refresh tokens, webhook signing
secrets, OAuth client secrets, or other plaintext credentials.

For secret-bearing bundle state, store only one of these in bundle
events:

- a vault reference or sealed secret identifier;
- an envelope-encrypted blob whose plaintext key is not recorded in the
  event chain;
- non-sensitive metadata needed to reconstruct projections.

The event chain may record that a token was created, rotated, revoked, or
failed verification; it should not record the raw token unless the bundle
has explicitly encrypted it outside the event payload.

### Runtime recipes

One-time state consumption, such as OAuth `state`, should be represented
as a single chain per state nonce or setup session. Append `state_issued`
with an expiry and owner principal, then consume with an append guarded by
`expected_chain_head_hash`. If the guarded append fails, reread the chain:
an existing `state_consumed` means replay/reuse and should be rejected;
an expired state should append or return an expiry outcome without
exchanging the provider code.

Token rotation should use one chain per external account or credential
binding. Record non-secret metadata such as provider account id,
principal id, scopes, expiry, vault/sealed-secret ref, and rotation
reason. Use idempotency keys derived from provider delivery IDs or the
rotation attempt id so retries converge on one durable outcome.

Idempotent side effects should use stable `idempotency_key` values based
on the external event or local command being applied, for example
`gmail-webhook:<history_id>` or `send:<message_id>`. On ambiguous tool
results, reread the relevant chain before retrying. If the side effect may
have happened outside Rye OS, append a reconciliation-needed event and let
a scheduled reconciler observe the provider/system of record before
issuing another side effect.

Projection rebuilds should treat bundle events as the source of truth for
bundle-owned materialized views. Rebuilders scan event kinds, replay
chains in order, ignore duplicate idempotency keys, and tolerate terminal
failure events. A projection that cannot decide whether an external side
effect occurred should materialize an explicit ambiguous/reconcile state
rather than silently assuming success or failure.

## Reachability

The GC sweep's `collect_reachable` function follows both hash links via
BFS traversal. Any event reachable from a signed head (through either
chain or thread links) is considered live and will not be collected.
