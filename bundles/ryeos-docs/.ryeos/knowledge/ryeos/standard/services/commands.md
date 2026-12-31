<!-- ryeos:signed:2026-12-18T16:25:02Z:84dd8eb506aedc3cb8fac00dfc2da77e57f1ef0f222600ab2acd461ef509160f:ed25519.b3BWBEmO/x5DdDrv/ax9mKC08836ZQYFE4ocCLLWp1I12244jPnSvvSqufa+Ur8MRQSUHJnacnHTtAOdiYG2DQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/standard/services
tags: [service, commands, threads]
version: "1.0.0"
description: Commands service reference.
---

# Service: commands/submit

Invariant: commands/submit records an operator/runtime command against an active thread so the runner can react through the thread lifecycle machinery.

Commands include cancellation, kill, interrupt, and continue-style operations. The service is shipped by the core bundle; this reference lives in the ryeos-docs bundle because commands target runtime-managed thread execution.

A `cancel` or `kill` also stops the thread and its live descendants at once and records the stop on the thread exactly as `threads/cancel` does: `thread_stop_requested` names the authenticated caller, never anything the request states, and `params.reason` (a string of at most 512 bytes) is recorded as the stop's reason. If the command is enqueued but stopping the thread fails, the call answers `409 command_stop_failed`; the body carries the enqueued command and the error, and the stop can be retried.
