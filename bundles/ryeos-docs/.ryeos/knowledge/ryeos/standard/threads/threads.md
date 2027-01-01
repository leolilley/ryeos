<!-- ryeos:signed:2027-01-01T00:57:22Z:0ae91d04d60bcef961865edf68a6ca3b076e159b3a09ce18e2d2ac0d04111b3c:ed25519.EaIZmNzm/MIB+efUW89PFithL7mtLwN4s/WluKQ6c8UHd7ZFwL3gL8OOMcY7ezv2BT6xD5xCiH0kwvd+TGCrDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
tags: [fundamentals, threads, execution, lifecycle]
version: "1.0.0"
description: >
  How threads work — lifecycle, events, trees, cancellation,
  and the thread API.
---

# Threads

Every execution in Rye OS runs in a **thread** — a tracked unit of work
with its own ID, event log, and lifecycle. Threads provide observability,
cancellation, and replay.

## Thread Lifecycle

```
created → running → completed
                 → failed
                 → cancelled
```

- **created** — thread registered, waiting to start
- **running** — subprocess active, events streaming
- **completed** — execution finished successfully, result captured
- **failed** — execution errored out
- **cancelled** — operator cancelled via `ryeos commands submit <id> cancel` or HTTP cancellation

## Thread IDs

Thread IDs are unique identifiers assigned at creation. They appear in:
- `RYE_THREAD_ID` environment variable (in subprocess tools)
- CLI output (`ryeos thread list`, `ryeos thread get`)
- HTTP API responses
- Event logs

## Event Log

Each thread maintains an append-only event log. Events include:
- `launched` — subprocess started
- `stdout_chunk` — output received (streaming tools)
- `tool_call` — tool invocation within a directive
- `tool_result` — tool return value
- `llm_request` / `llm_response` — model interaction
- `completed` / `failed` / `cancelled` — terminal events

### Which event means "done"

Runtime-authored events such as `graph_completed` mean the run ended; the
thread record may not have settled yet, because the runtime appends them
before it calls the daemon's finalize callback. The daemon's own terminal
events (`thread_completed`, `thread_failed`, `thread_cancelled`,
`thread_killed`, `thread_timed_out`, `thread_continued`) are committed in the
same transaction as the thread's terminal snapshot and published only after
it. Once one is visible, `threads/get` returns the terminal status and the
result. Clients that need the result key on the daemon's `thread_*` event (or
on `threads/get` leaving `running`), never on a runtime event.

Events can be replayed:
- `ryeos events replay <thread_id>` — replay a single thread
- `ryeos events chain-replay <thread_id>` — replay entire chain

## Thread Trees

Threads can have parent-child relationships:
- A directive can **fork** sub-threads for parallel work
- Parent threads can wait for, cancel, or aggregate child results
- The tree is traversed via `ryeos thread children` and `ryeos thread chain`
- `service:threads/tree` reads one thread's whole execution tree, bounded by
  depth and size, and only when the caller may read every member

## Thread API

| Verb                    | Description                             |
|-------------------------|-----------------------------------------|
| `ryeos thread list`     | List the threads the caller may read    |
| `ryeos thread get <id>` | Get thread detail + result              |
| `ryeos thread tail <id>` | Tail thread events (live SSE)          |
| `ryeos thread children <id>` | List direct children            |
| `ryeos thread chain <id>` | Get full parent chain                |
| `ryeos events replay <id>` | Replay persisted events             |
| `ryeos events chain-replay <id>` | Replay chain events        |

### Edit counts

A settled thread that ran on a pinned project snapshot has `edit_counts` beside `thread` in its `threads/get` answer: the files it touched, the lines it added and the lines it removed. They are counted when the thread is read, from the project snapshot the thread started on against the snapshot it retained at settle, so they are the daemon's own count and never a tool's claim, and nothing about them is stored.

| Field | Meaning |
|---|---|
| `files_touched` | Files added, deleted, changed or given a different mode. Always exact. |
| `lines_added`, `lines_removed` | Line counts over text files. A changed line is one removed and one added. A final line without a newline is a different line from the same text with one. |
| `binary_files` | Touched files with a NUL byte in their first 8 KiB, counted in `files_touched` and in no line count. A binary file over 1 MiB on a side is not read, so it is counted in `truncated_by` (`blob_bytes`) and not here. |
| `truncated`, `truncated_by` | True when a bound left some line counts short, with the bounds that fired as codes: `files` (more than 500 changed files), `blob_bytes` (a side over 1 MiB), `total_bytes` (more than 16 MiB read in all), `edit_distance` (a file needing more than 2000 line edits, counted as wholly replaced). `truncated_by` is empty when `truncated` is false. |

A thread whose start and retained snapshots are the same reads zeros. When there is nothing to count, `edit_counts` is null and `edit_counts_unavailable` says why: `not_pinned` (projectless, or a live checkout, which keeps no start snapshot), `not_settled` (still running), `no_result_snapshot` (settled without a retained result), or `snapshot_unavailable` (a retained snapshot has been collected). `threads/get` counts on every read, so a client reads it on an event or a settle rather than polling.

### Turn metrics

A settled thread's `threads/get` answer carries `thread.turn_metrics`, the
daemon's own measure of the run, written once when the thread settles through
finalize. It is present on a thread that settles as completed, failed,
cancelled, killed or timed out, whatever its kind and whether or not it reported a cost. It is
absent while the thread is still running, and a thread that ends as `continued`
carries none: its successor's record measures the run from there. The same
owner-scoped read that returns the rest of the thread record returns it.

| Field | Meaning |
|---|---|
| `elapsed_ms` | `finished_at` minus `started_at` (`created_at` when the thread never recorded a start). The daemon's timestamps have one-second resolution, so this is whole seconds times 1000, exact to the second and never finer. |
| `paused_ms` | Time spent waiting on a person's approval, inside `elapsed_ms`, also whole seconds times 1000. A hosted approval opens a pause at `hosted_session.approval_requested` and closes it at the person's recorded decision (`hosted_approval.decision_reserved`) or the approval's expiry (`hosted_session.approval_expired`), whichever came first. Delivering the decision to the worker comes after the pause and never extends it, so `hosted_approval.delivery_unknown` does not end one. Overlapping approvals count once. Threads with no approval mechanism (directive, graph, tool) record 0. |
| `pause_open_at_settle` | True when an approval was still open at settle; `paused_ms` then counts its wait up to `finished_at`. |
| `steps` | The count of stored `tool_call_start` and `graph_step_started` events. Model turns are not steps; they stay in `completed_turns`. |
| `compactions` | The count of stored `cognition_compaction` events, counted by the daemon. |
| `checks` | Null, with `checks_reason: "check_not_recorded"`: no producer records checks yet. |
| `context_left_out` | Null, with `context_left_out_reason: "context_budget_not_reported"`: no runtime reports a context budget yet. |

These counts read the thread's stored events when it settles; the terminal
event itself and anything appended after settle are not in them. They are not
the `elapsed_ms` of a cost report: the usage record's `elapsed_ms` is left as
it was and does not measure the thread's duration.

### Windowed usage

`threads.usage.window` reads tokens, completed turns, tokens per second and
spend for one named window. It takes `window` (`last_hour`, `today` or
`last_7d`) and `scope` (`own`, the default, or `node`). The window is half-open,
`[window_start, window_end)`, and ends at the node's clock; `today` starts at
00:00 UTC. Both bounds come back as RFC 3339 UTC. `scope` echoes the scope the
read used. `own` is the caller's own usage subjects, the same confinement as
`threads.usage.summary`; `node` is every subject on the node and is read
only with the service's capability at scope any. A browser seat that asks for
`node` is refused with `node_scope_requires_scope_any`; it is not silently
narrowed.

A thread counts by the instant its latest usage settled (`settled_at`):
`attribution: "thread_settled_in_window"`. A thread settled exactly at
`window_start` is in; one settled exactly at `window_end` is out. A thread's
whole usage lands in the window it settled in; a run that spans a boundary is
not split. Continuation lineage is resolved by the same query base as
`threads.usage.summary` (one effective-usage definition), so a continued
thread is not counted twice.

Access: `scope: own` is reachable by any key whose grant holds
`ryeos.execute.service.threads/usage/window`; an operator can give that
capability in a grant or a role. No shipped role but `full` gives it (nor
`threads/usage/summary`), and `scope: node` stays operator-only.

| Field | Meaning |
|---|---|
| `totals` | `threads`, `completed_turns`, `input_tokens`, `output_tokens` over every thread in the window, with no cap. |
| `rows` | The same counts per provider, model and profile, each with a `spend` and its reason when there is none. |
| `spend`, `spend_total` | A row's spend is `{"unit": "usd", "value": "0.1234"}`, a canonical decimal string, never a float. `spend_total` maps each unit, in byte order, to its total (`{"usd": "4"}`); amounts of different units are never added. The unit comes only from node-admitted data, never from the provider's name. A row whose unit is not known has `spend: null` and `spend_unavailable: "unit_unknown"`, adds nothing to `spend_total` and is never given a default unit. No stored usage record carries a unit yet, so every row reads `unit_unknown` and `spend_total` is empty until one does. |
| `tokens_per_second` | Output tokens divided by summed active seconds, over one set of threads: those among the newest 500 in the window whose snapshot carries `turn_metrics`. Null, with `reason: "no_thread_duration_in_window"`, when that set has no positive active time. |
| `duration`, `active_seconds` | `duration` is `"active"`: each thread's `elapsed_ms` minus `paused_ms` from its `turn_metrics`, so time waiting on a person's approval is not counted. `active_seconds` is the sum over the rate's thread set. |
| `threads_counted`, `threads_without_metrics` | Threads in the rate's set, and threads among the newest 500 with no `turn_metrics` (a continued or unsettled thread). A thread without metrics is left out of both the numerator and the denominator of `tokens_per_second`; it is still in `totals` and `rows`, which cover the whole window. |
| `truncated` | True when the window holds more than 500 threads. Only the rate is limited to the newest 500 by `settled_at`; `totals`, `rows` and `spend_total` still cover all of them. |

### Retained project results

`ryeos thread get <exact-thread-id>` exposes
`thread.result_project_snapshot_hash` alongside the thread's admitted
`project_authority`. It is the retained generation recorded by that exact
thread's immutable snapshot, or JSON null when no result was retained.

The query does not follow a continuation, select a later execution, advance
project HEAD, or infer a result from snapshot history. Retain-result execution
can therefore leave ordinary `snapshot log` unchanged while its private
result remains available. Thread reads retain their existing owner check.
Thread-list fields remain rebuildable display projections; use the exact
thread-detail query before selecting a retained result for qualification.

This coordinate is a locator, not publication or import permission. A retained
result import still verifies the exact chain/thread, successful terminal
authority, caller ownership, retained-result policy and requested snapshot.

## HTTP Routes

| Method | Path                          | Auth          | Description            |
|--------|-------------------------------|---------------|------------------------|
| GET    | `/threads/{thread_id}`        | `ryeos_signed` | Thread detail         |
| GET    | `/threads/{thread_id}/events/stream` | `ryeos_signed` | SSE event stream |
| POST   | `/threads/{thread_id}/cancel` | `ryeos_signed` | Cancel thread         |

## Cancellation

Threads can be cancelled via `ryeos commands submit <id> cancel` or the HTTP
`POST /threads/{thread_id}/cancel` endpoint. The daemon sends SIGTERM to the subprocess, waits
`cancellation_grace_secs` (default 5s), then SIGKILL if still running.

Cancellation mode is configurable in `config/execution/execution.yaml`:
- `graceful` — SIGTERM → grace period → SIGKILL
- `immediate` — SIGKILL immediately

### What a stop records

A stop is recorded on the stopped thread as separate daemon-authored events,
never as one "stopped":

- `thread_stop_requested` — one per request: the intent (`cancel` or `kill`),
  the origin (`explicit`, `cascade`, `inherited`, `parent_end`,
  `grant_revoked`, `grant_narrowed`, `node_action`), who asked (`requested_by`: the
  authenticated caller's principal, the thread whose stop or end this one
  follows from, or the node) and an optional reason of at most 512 bytes. A
  child born under a parent that was already stopped takes the stop at birth,
  recorded as `inherited` and asked by the parent; a stop the node writes at
  shutdown or in recovery is `node_action`. A kill after a cancel appends a
  second request.
- `thread_stop_fenced` — once, with the first request: the time from which the
  thread admits no new work.
- `thread_stop_acknowledged` — when the run showed it saw the stop: `runtime`
  (the runtime appended `thread_stop_observed`; the directive runtime does on
  SIGTERM), `command_claim` (the graph runtime claimed the stop command) or
  `session_cancel` (a persistent-session worker answered the cancel frame of
  the thread's request). A run that never shows it has no such event.
- `thread_stop_terminated` — how it ended: the status, the kill method and,
  when one is recorded, the process settlement. A SIGKILL whose process group
  was not yet gone is terminated only once recovery settles it.
- `thread_effect_unresolved` — one per effect left with an unknown outcome
  (an open tool call, an unsettled child launch, an unresolved external
  allocation, an unsettled approval delivery, a hosted session send of unknown
  outcome), naming the subsystem's record by id. When the record later
  settles (a tool result arriving after the thread ended, a child's link
  settling, an allocation, approval delivery or session send reaching a
  settled state), `thread_effect_resolved` names it with its outcome; the late
  tool result itself is not written. Remote forwards are not gathered: their
  job records do not name the thread that started them.

Stop facts are not recorded for chain members that run inside the daemon's own
process: a member born under a stopped parent records no request or fence of
its own, and the parent's stop still reaches it.

After a stop a runtime may still append exactly one `thread_stop_observed` and
one `tool_call_result` per tool call it had started and not answered, and only
until `thread_stop_terminated`; everything else it appends is dropped.

## Remote thread inspection

Use `ryeos remote threads` and `ryeos remote thread-status` to inspect threads on another node. See [Remote Command Reference](../../core/remote/remote-command-reference.md).
