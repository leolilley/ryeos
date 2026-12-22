## `threads/get` answers a thread's inspection when asked

`threads/get` now takes `include: ["inspect"]` (and, with it, an optional `event_limit`, clamped to the node policy's `max_event_limit`). The answer then carries an `inspect` object beside the plain fields: the thread row checked against its signed subject, the result and outcome coverage, artifacts, signed facets, recent events, settled usage, execution posture (capabilities minted, limits, trust class, model, runtime), the launch facts row with `isolation_enforced` where the launch recorded it, and an explicit coverage row for each part that is not signed testimony. Without `include` the answer is the plain read it was, field for field. An `include` value the service does not name is refused, and so is an `event_limit` sent without `include: ["inspect"]`. A call that arrived from another site reads no inspection. The caller is judged once, by the service gate's owner filter, and a thread outside the caller's scope answers as one that does not exist. The `ui/ryeos-ui/thread/inspect` service answers through the same read and is unchanged for its callers.

Detector: none: a new optional part of an existing read; no stored record changes
Operator steps:
- None. A key that holds `ryeos.execute.service.threads/get` for a thread's owner reads that thread's inspection with it.
