# Pending release notes

Notes for the next release. At release this file's content moves to
`release-notes/v<version>.md` and this file starts again from this header.

The release workflow (publish-ryeosd, job `qualify`) refuses a release while
any cut since the last release has no entry under `## Cuts` here, in the
version's own notes file, or (for a stable version) in its release
candidates' notes files. The cuts and their ids are listed by:

    python3 -I -B .ryeos/tools/ryeos/development/repository-validation/lib/release-cuts.py report --to HEAD --version <version>

An entry under `## Cuts` is a level-three heading carrying the cut id exactly
as the report prints it, followed by an `Operator steps:` line and at least
one step (`- ...` or `1. ...`). `None: <reason>` is a valid step for a cut
that needs no operator action. A release that crosses a minor or major
version as a clean cut (every node reinstalls fresh) may instead carry one
entry whose id is `clean-cut`, with the reinstall steps. Other sections, such
as known issues, are free text.

## Cuts

### version crates/daemon/ryeos-node/src/supervision.rs::HOST_SERVICE_BINDING_SCHEMA_VERSION added 5

The host-service association now records the memory kept for the daemon (`controller_reserve_bytes`) and the daemon's `oom_score_adj` (`controller_oom_score_adj`), and `ryeos node host setup` requires both: `--controller-reserve-bytes <size>` (positive, below `--node-memory-bytes`; no job is given more than the ceiling less it) and `--controller-oom-score-adj <score>` (-999 to -1; the recipes use -500). A node set up by an earlier release is refused with `host_service_binding_stale` by `ryeos start` and `ryeos node host setup` until it is set up again.

These are the node upgrade steps for this cut; the refusal prints the same three commands with the node's own app root.

Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Retire its host association: `ryeos node host retire --confirm --app-root <app>`.
3. Set it up again with all four values: `ryeos node host setup --confirm --app-root <app> --node-memory-bytes <n> --node-processes <n> --controller-reserve-bytes <n> --controller-oom-score-adj <n>`. For example, an 8 GiB node: `--node-memory-bytes 8GiB --node-processes 512 --controller-reserve-bytes 1GiB --controller-oom-score-adj -500`.
4. Start it: `ryeos start --app-root <app>`. Nodes that never ran host setup need nothing.

### version crates/kernel/lillux/src/host_service/mod.rs::HOST_SERVICE_LAUNCH_SCHEMA_VERSION added 2

The host service's launch record now carries the daemon's `oom_score_adj`, written as root before the daemon starts. A service set up by an earlier release is refused (its launch record is not current) until it is set up again. This is the same adoption as the host-service binding's schema 5: one retire and setup covers both.

Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Retire its host association: `ryeos node host retire --confirm --app-root <app>`.
3. Set it up again with all four values: `ryeos node host setup --confirm --app-root <app> --node-memory-bytes <n> --node-processes <n> --controller-reserve-bytes <n> --controller-oom-score-adj <n>`.
4. Start it: `ryeos start --app-root <app>`. Nodes that never ran host setup need nothing.
