## Project snapshots restore to an earlier version

`project/restore` makes an earlier snapshot of a project the head again as a new version. The new snapshot carries the earlier snapshot's tree and policy, the observed head as its parent, `source` `restore` and `restored_from` naming the earlier snapshot, so history only grows. The project snapshot schema goes from 6 to 7: a snapshot written before this release is refused wherever a snapshot is read, with `project_snapshot_layout_superseded`, until the project is captured again. The `object_closure` node policy goes from schema 1 to 2 and requires `restore_history_walk_limit` (shipped as 10000 snapshots; zero refuses every restore): the shipped profiles carry it, and a node policy you published yourself must add it, or the node refuses to load it.

Detector: a project head or a node policy written before this release is refused with `project_snapshot_layout_superseded` or a policy schema error
Operator steps:
- Capture each project again (`ryeos snapshot create`) after the upgrade.
- Add `restore_history_walk_limit` and set `schema: 2` in an `object_closure` policy you published yourself, then publish it with the node stopped.

## Cuts

### version crates/state/ryeos-state/src/objects/project_snapshot.rs::ProjectSnapshot::SCHEMA

The project snapshot is schema 7: it adds `restored_from`, the snapshot a restore copied its tree from (null on every other snapshot). A stored head at schema 6 or 5 stays readable as history but is refused for launch, apply, transfer, capture and restore with `project_snapshot_layout_superseded`.

Detector: none: a stored head at the earlier schema is refused typed when it is used, naming the code, so no upgrade step finds it ahead of time
Operator steps:
- Capture each project again (`ryeos snapshot create`) after the upgrade; the new snapshot is schema 7 and the project works from it.
