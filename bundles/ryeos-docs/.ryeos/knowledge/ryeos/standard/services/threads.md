<!-- ryeos:signed:2026-12-05T02:23:16Z:67c2b0a27b6ec7ed4dfd715e613ae7b97be2b5d7b358ec65c98b5f4641490a5d:ORvvFWpN/gluuEeBF+0FV+9OErVcC2YqftUs9Zw8ZGe7Q0k3EGM22SrV7eYH1WBXXyBokjBJyXafedjL1nPYDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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
fields). `threads/set_facet` with the key `title` renames a thread: the thread's
owner and the operator may, any other caller who can read the thread is refused
with the typed code `thread_title_rename_refused`, and a caller who cannot read
it gets not found. The old title stays in the thread's events.

Normal child lineage is projected from `upstream_thread_id` and runtime spawn
events. Trace branches are different: `trace.branch` deliberately creates a
child thread with no `upstream_thread_id` and records the relation as
`edge_recorded { relation: "trace_branch" }`. Use `trace.inspect` or replay
the branch provenance event when the question is "what trace point did this
branch come from?", not `threads/children`.
