## A worker item declares the workload profile it runs

The worker kind (schema 1.8.0) requires every worker item to carry `workload_profile`, one of the ids the kind lists (`worker:claude-code/portable`, `worker:codex/portable`, `worker:opencode/portable`, `worker:local-inference/persistent`). A worker item without it, or with an id the kind does not list, stops loading, typed, naming the key. All ten shipped worker items declare theirs and are re-signed with the core kind schema; no Rust names a profile id.

Detector: a worker item an owner wrote without `workload_profile` is refused at load, naming the key
Operator steps:
- For a worker item you wrote yourself: add `workload_profile` with an id from the worker kind's list (`bundles/core/.ryeos/node/engine/kinds/worker/worker.kind-schema.yaml`) and re-sign the item.
