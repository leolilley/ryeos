## A live launch is built on the directory its path admission opened

A launch on a live project path now records the identity of the directory its admission opened, so a directory swapped in at the path between the check and the launch no longer becomes the identity the run is recorded against. The run itself still resolves its project by path in this release. A resumed run re-admits its root and is built on the re-admitted directory. The launch route and the streaming gateway route now admit a live `project_path` before reading it, as the execute route does: a path no registration of the caller holds is refused with the same answer. A route that runs inside a workspace its own route declares refuses a project path that reaches the workspace through a link or a `..`, answering `live_path_outside_workspace`; a part of that path that does not exist or is not a folder is answered as a bad path that names the part.

## Cuts

### launch-route-project-path-admission
A signed route whose `project_path` (from its `source_config` or a `${path.*}` capture) names a folder that no registration the caller speaks for holds now refuses at launch, where it ran before. This covers the launch route, the streaming gateway route and a dispatch route that runs as the caller; a route that runs inside its own declared workspace is not affected by registration.

Detector: none: no constant or schema moves, so `ryeos node upgrade` cannot see it; the route's refusal names the path
Operator steps:
1. Before upgrading, list the routes under your node's signed routes that name a `project_path`, and the key each runs as.
2. For each such path, register the checkout to that key (`ryeos project register`), or declare the route's confined workspace so the path is read inside it.
3. After upgrading, call each such route once; a `not registered` refusal names the path still to register.
