<!-- ryeos:signed:2026-12-23T03:31:40Z:81f865b750502a0229caf7a39125a081666425b811154105c92c25b8fb2e8fbe:ed25519.yWzOeCb8EveaSUvKsqJhZjFViSV1njcVlFXuUEfW+k4e6qKwvsX6Rbb9LuhMJlI3puLATH8Jn1L9SkRFcbaSCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/standard/services
tags: [service, threads, lifecycle]
version: "1.0.0"
description: Thread query service reference.
---

# Services: threads

Invariant: thread query services expose persisted execution state without directly controlling subprocesses.

Services: `threads/children`, `threads/chain`, `threads/list` and `threads/get`, all shipped by the core bundle so the core `/threads` routes work on a core-only node. Thread cancellation is route-backed by a core service descriptor because the public HTTP cancellation route is a daemon control-plane surface.

A thread has one title, stored as its `title` facet. A launch that states a
title (the caller's, a schedule's, or one taken from the first line of its
input) keeps it; a fresh root launch with none is titled from its item ref, the
last segment of the ref (`directive:team/plans/weekly_review` is titled
`weekly_review`), so every launch path stores one. A stated title or a rename is
trimmed, 1 to 160 characters, with no control characters; a default title is
cut to 80 characters on a character boundary with a single `…` when something
was cut. A chained-resume successor keeps its lineage's title and is not
defaulted. `threads/get` returns the title (disclosed with the free-text
fields). `threads/set_facet` with the key `title` renames a thread: it is judged
like any other facet change, by the caller's capability and scope over the
thread, so a caller whose scope does not reach the thread gets not found and a
caller without the capability is refused. The old title stays in the thread's
events.

`threads/graph-state` returns the state variables a graph thread held at one
step, for a running or a finished graph: the walker records the state beside
each checkpoint (`graph_state_recorded`), the latest recording of a step
answers and names its retry attempt, and with no step the latest step answers.
A state over its size bound answers `state_omitted` with its size. A step with
no recording answers `graph_step_not_found`, and a thread that recorded no
graph state at all answers `graph_state_not_recorded`. Read it with
`ryeos thread graph-state <thread-id> [--step <n>]`; the caller needs the
`ryeos.execute.service.threads/graph-state` capability over the thread's owner.

Normal child lineage is projected from `upstream_thread_id` and runtime spawn
events. Trace branches are different: `trace.branch` deliberately creates a
child thread with no `upstream_thread_id` and records the relation as
`edge_recorded { relation: "trace_branch" }`. Use `trace.inspect` or replay
the branch provenance event when the question is "what trace point did this
branch come from?", not `threads/children`.

`threads/get` with `include: ["inspect"]` also returns an `inspect` object: the
thread row checked against its signed subject, the result and outcome
coverage, artifacts, signed facets, recent events (`event_limit`, clamped to
the node policy), usage, execution posture, launch facts and a coverage row for
each part that is not signed testimony. Without `include` the answer is the
plain read. The caller is judged once, by the thread's owner; a call forwarded
from another site reads no inspection.
