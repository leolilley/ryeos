<!-- ryeos:signed:2026-12-18T16:24:59Z:10cbcd4d3ad0e7d8bc22efa8591355adaa096955bee9ff7f045fe57a9b349fbd:ed25519.tU7XJh1kExJXgMhQNJeERS0M0/EpyW2SzEz7Xr3ROnyRTWBy5n+i7XFcaaTkKqLmOBIt4OXmBvJht7Pf5ZUIAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, events, usage, outcome]
version: "1.0.0"
description: >
  Reference: the usage and outcome events an application embedding ryeos reads, the services that carry them, their fields, the capability and scope each is read under, and the resume rule.
---

# Usage and outcome events

Part of the [CLI reference](../cli-reference.md).

An application that embeds ryeos reads what a run cost and how it ended from
records the node already keeps. There is one source and one set of read
services; nothing here is a second store.

## Events

Each event belongs to one chain and one thread and has `event_hash` (its content
hash), `chain_seq` (the chain's order, part of the signed event), `thread_seq`,
`event_type`, `ts`, `thread_id` and `chain_root_id`. `event_id` is a
node-local row number that a projection rebuild renumbers: never key on it; key on `chain_seq`.

### `thread_usage`

Written at each settled turn. The figures are **cumulative** for the thread, so
the latest event is the thread's total; a later event never lowers a field.

| Payload field | Type | Meaning |
|---|---|---|
| `completed_turns` | integer | turns settled so far |
| `input_tokens`, `output_tokens` | integer | tokens |
| `spend_usd` | decimal string | exact USD; a JSON number is refused |
| `spawns_used` | integer | child launches used |
| `started_at`, `settled_at` | RFC 3339 string | thread start and this settlement |
| `last_settled_turn_seq` | integer | the last turn counted |
| `elapsed_ms` | integer | run time so far |
| `usage_status` | string, may be absent | `partial` or `unavailable` when a turn could not be fully measured; absent means complete |

### Outcome

One terminal event ends a thread: `thread_completed`, `thread_failed`,
`thread_cancelled`, `thread_killed` or `thread_timed_out`. `thread_continued` is
not the end of the run: the run goes on in a successor thread of the same
chain, and its outcome is that successor's terminal event. The `thread_continued`
payload names no successor; read the chain's later events in `chain_seq` order
(or list the chain's threads with `threads.chain`).
The event is a bounded lifecycle fact; the full result and error stay on the
thread (`threads.get`, `threads.result`). Payload fields:

| Field | Type | Meaning |
|---|---|---|
| `outcome_code` | string or null | the run's typed outcome code |
| `result_present` | boolean | the thread has a result |
| `result_size_bytes`, `result_digest` | integer, string or null | size and digest of the result; the digest is null when there is none |
| `has_error` | boolean | the thread has an error |
| `error_size_bytes`, `error_digest` | integer, string or null | size and digest of the error; the digest is null when there is no error |
| `process_settlement_witness_digest` | string, may be absent | present on a completed run whose process tree settled cleanly |
| `error` | object, may be absent | the error itself when it is small; otherwise `error_omitted: true` and `error_preview` |
| `artifact_count` | integer | artifacts published |
| `result_project_snapshot_hash`, `result_workspace_output_capture_hash` | string or null | retained result generations |

## Services and capabilities

Each read is a capability, held through a grant, with a scope: `own` (the
caller's own threads) by default, and `any` for a caller whose grant says so.

| Service | Use | Capability |
|---|---|---|
| `threads.tail` | live: an SSE stream that follows the whole chain | `ryeos.execute.service.threads/tail` |
| `events.chain_replay` | catch-up for a chain, in `chain_seq` order | `ryeos.execute.service.events/chain_replay` |
| `events.replay` | catch-up for one thread | `ryeos.execute.service.events/replay` |
| `threads.usage.window` | totals for `last_hour`, `today` or `last_7d` | `ryeos.execute.service.threads/usage/window` |
| `threads.usage.summary` | rows by namespace, subject, provider, model | `ryeos.execute.service.threads/usage/summary` |

A read of a chain that is not the caller's is answered `404 not_found`, the
same as a chain that does not exist.

A caller whose grant lacks the capability is refused with `403`, on every one
of the five reads. The two replay services and `threads.tail` are refused by
the execute route, which requires `ryeos.execute.service.<service>`; the stream
the tail names (`GET /chains/<chain>/events/stream` and
`GET /threads/<thread>/events/stream`) is refused the same way when opened
directly, with the `threads.tail` capability. The owner filter then limits what
a caller who holds the capability sees to its own threads.

## Resuming

Replay pages are ordered by `chain_seq`. Events are not removed one by one from a chain, and a rebuild of the node's projection replays them with the same `chain_seq` and `event_hash`, so a cursor is never "too old". A terminal chain can be retired as a whole under the node's thread-history retention; a retired chain answers `not_found`. A cursor at or past the last event returns an empty page with no `next_cursor`, and a chain id that is unknown, retired or not the caller's returns `not_found` (the cases are not told apart). Pass the last `chain_seq` you read as
`after_chain_seq` to get the events after it; `next_cursor` is set when more
remain. Open `threads.tail` first, then catch up with `events.chain_replay`
from the last `chain_seq` you hold, so no event falls between the two. An event
can then arrive on both: key events by `chain_seq` within a chain (the key both reads carry) and
drop one you already hold, so a usage or outcome is counted once. A tail frame
puts the `chain_seq` in its SSE `id:` field and the event type in `event:`; the
synthetic `stream_started` frame has no `id` and is not an event of the chain.
Reconnecting a tail with `Last-Event-ID: <chain_seq>` resumes after that event.

## The tail frame's data

The `data:` of an event frame is one JSON object: the same event record a replay
page returns, with `event_id`, `chain_root_id`, `chain_seq`, `thread_id`,
`thread_seq`, `event_type`, `storage_class`, `ts` and `payload`, plus
`event_hash`, `prev_chain_event_hash` and `prev_thread_event_hash` when the
event is durable (they are left out, not null, on an ephemeral one). Read
usage and outcomes from `payload`, with the fields above. Any value the run
holds as a secret is masked in `payload` before it is sent.

A frame whose `storage_class` is `ephemeral` carries no SSE `id:`, so a
reconnect never resumes from one; keep the `chain_seq` of the last durable
frame you saw. An ephemeral event is live only: the store refuses to persist one, so `events.chain_replay` and `events.replay` never return it, and catch-up does not repeat what the tail showed live. The `data:` of `stream_started` is `{"chain_root_id": "<id>"}`.
