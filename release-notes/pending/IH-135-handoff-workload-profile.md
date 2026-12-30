## A worker handoff records the workload profile its session ran under

A worker session's sealed capsule now carries the `workload_profile` its worker item declared at launch, and a handoff reads that id from the capsule into the handoff job's stored operation, so the id is the launched item's and does not change if the installed item does. A launch whose capsule holds no structured-session profile (local inference) is refused typed (`worker_handoff_workload_not_handoffable`) before any record is written, and a structured capsule with no id is refused with `worker_handoff_workload_profile_absent`. The handoff crash qualification now runs every shipped hand-off-able workload (claude-code, codex, opencode) against every crash point.

Detector: a worker handoff job or a persistent-session capsule stored before this release
Operator steps:
- Finish or end worker sessions and in-flight handoffs before updating; a capsule or handoff operation stored without the new id does not load. No release has shipped the old shape.
