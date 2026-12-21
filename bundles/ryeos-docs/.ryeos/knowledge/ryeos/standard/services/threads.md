<!-- ryeos:signed:2026-12-18T16:25:03Z:59d2921d6cf55b039022fb6dddaa39bb2350908b8761068ac472400c646930b3:ed25519.WrQds6pG2VivdPgPVwiNlXpp1025HRGM28KVyzYNvEZmFzg6lWb4Zqy9KA9yB3K1YVnhPnL8t8ype5xx2+dRAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/standard/services
tags: [service, threads, lifecycle]
version: "1.0.0"
description: Thread query service reference.
---

# Services: threads

Invariant: thread query services expose persisted execution state without directly controlling subprocesses.

Services: `threads/children`, `threads/chain`, `threads/list` and `threads/get`, all shipped by the core bundle so the core `/threads` routes work on a core-only node. Thread cancellation is route-backed by a core service descriptor because the public HTTP cancellation route is a daemon control-plane surface.

Normal child lineage is projected from `upstream_thread_id` and runtime spawn
events. Trace branches are different: `trace.branch` deliberately creates a
child thread with no `upstream_thread_id` and records the relation as
`edge_recorded { relation: "trace_branch" }`. Use `trace.inspect` or replay
the branch provenance event when the question is "what trace point did this
branch come from?", not `threads/children`.
