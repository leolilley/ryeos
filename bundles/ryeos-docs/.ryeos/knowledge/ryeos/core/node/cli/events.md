<!-- ryeos:signed:2026-12-12T15:45:44Z:16b6ce395b501f41500691598b63cdc9be47e3d5ff3a2d5de4c240fb5fd68b19:LvpNRLGzy4Zxymrp/OAkEj1QS8rw7UIOez/wRFtr8BC3xN4kvXGVN2v8IzID72piNaRXbg586ZA8p4q94/ljDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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

Each event belongs to one chain and one thread and has `event_id`, `chain_seq`
(the chain's order), `thread_seq`, `event_type`, `ts`, `thread_id` and
`chain_root_id`.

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
`thread_cancelled`, `thread_killed`, `thread_timed_out` or `thread_continued`.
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

Today the two usage services require their capability. The tail and replay
services are limited to the caller's own threads by an owner filter and do not
yet require their capability; the capabilities above are the names they will
require.

## Resuming

Replay pages are ordered by `chain_seq`. Pass the last `chain_seq` you read as
`after_chain_seq` to get the events after it; `next_cursor` is set when more
remain. Open `threads.tail` first, then catch up with `events.chain_replay`
from the last `chain_seq` you hold, so no event falls between the two.
