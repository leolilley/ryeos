## A live launch is built on the directory its path admission opened

A launch on a live project path now records the identity of the directory its admission opened, so a directory swapped in at the path between the check and the launch no longer becomes the identity the run is recorded against. The run itself still resolves its project by path in this release. A resumed run re-admits its root and is built on the re-admitted directory. The launch route and the streaming gateway route now admit a live `project_path` before reading it, as the execute route does: a path no registration of the caller holds is refused with the same answer. A route that runs inside a workspace its own route declares refuses a project path that reaches the workspace through a link or a `..`, answering `live_path_outside_workspace`; a part of that path that does not exist or is not a folder is answered as a bad path that names the part.

## A spawned child shares its parent's admitted project directory

A detached or followed child of a live-project run now records the identity of the directory its parent was admitted on, and refuses to start with `live_root_replaced` when the path its project authority names no longer opens that same directory, so a folder swapped in between the parent's launch and the child's no longer becomes the child's project. A callback child holds the same directory as its parent. A launch route that runs inside its declared workspace answers a part of the project path it cannot read for a reason of the node's own as a server error (500), not as a refusal of the caller's grant.

## A run launched by a fixed route resumes inside the workspace it was confined to

A run a fixed-principal route launched inside its declared workspace now records that workspace in its stored launch context, and a resume (or a recovery after a restart) admits the run's project root again by the same confined walk below that workspace, never by a registration of the key that ran it: no registration of that key ever admitted the run. A root that has been replaced by a link or moved outside the workspace ends the run with `resume_project_not_admitted`. The walk goes below the workspace recorded at launch, not the one the route declares now, so re-signing a route with a narrower workspace does not narrow runs already launched. A spawned child and a continuation keep the workspace of the run they belong to. The launch metadata schema moves from 42 to 43 and the runtime store gains a new epoch, so runs stored by an earlier release are not read: clear them as the entry below says.

## Cuts

### launch-route-project-path-admission
A signed route whose `project_path` (from its `source_config` or a `${path.*}` capture) names a folder that no registration the caller speaks for holds now refuses at launch, where it ran before. This covers the launch route, the streaming gateway route and a dispatch route that runs as the caller; a route that runs inside its own declared workspace is not affected by registration.

Detector: none: no constant or schema moves, so `ryeos node upgrade` cannot see it; the route's refusal names the path
Operator steps:
1. Before upgrading, list the routes under your node's signed routes that name a `project_path`, and the key each runs as.
2. For each such path, register the checkout to that key (`ryeos project register`), or declare the route's confined workspace so the path is read inside it.
3. After upgrading, call each such route once; a `not registered` refusal names the path still to register.

### version crates/daemon/ryeos-app/src/launch_metadata.rs::LAUNCH_METADATA_SCHEMA_VERSION
The stored launch context of a run now carries `confined_workspace` (the workspace a fixed route confined the launch to, or null), so launch metadata moves to schema 43. A run stored under schema 42 is not read.

Detector: D6
Operator steps:
- Run `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 159` once on the next upgrade (159 is the epoch this change adds; if another change takes it first, use the next free epoch the refusal names). Nothing is migrated: the older execution history is cleared, not read.

### runtime-epoch fragment live-launch-confined-workspace
Detector: D6
Operator steps:
- The same reset as the launch metadata entry above covers this fragment: `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 159`.
