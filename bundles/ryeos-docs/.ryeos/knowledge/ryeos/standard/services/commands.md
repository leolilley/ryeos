<!-- ryeos:signed:2026-12-31T23:32:03Z:e2572d015005ce5395de5f0b6ded0fb1186929755947aad56b4a1e4c7ecf780c:ed25519.phRxRJLV+rLlv6lBh5CnWgYvDxpXnGsA5pYtxTIcV3NKnTxSyx8oYWgpMLem9P/kBT7xIRwW9mUMNvY1s8wMCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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
