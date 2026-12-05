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

### clean-cut

0.5.x to 0.6.0: fresh install required; nothing carries over. This covers every
cut between `v0.5.19` and `v0.6.0`. No node identity, key, grant, vault value,
remote pin, installed bundle, thread, snapshot, product or schedule moves from a
0.5.x node to 0.6.0, and there is no upgrade command.

Operator steps:
1. On the 0.5.x node, with its own `ryeos`, write down what you will re-create. These commands list it; none exports values: `ryeos vault list` (secret names only; keep the values where they came from), `ryeos remote list` (ask each remote's operator for a fresh 0.6 descriptor), `ryeos bundle list`, `ryeos scheduler list`.
2. Keep your project directories. They are your own files, and 0.6.0 reads them as they are.
3. `ryeos stop`.
4. Move the old app root aside instead of deleting it: by default the `ryeos` folder in your data directory (`~/.local/share/ryeos` on Linux), or your `RYEOS_APP_ROOT`. Delete it once 0.6.0 works for you.
5. Remove the 0.5.x install. If you ran `ryeos node host setup`, its runit service is named `ryeos-<sha256 of the app root>` and has both an activation link and a service directory; a 0.6.0 node at the same app root gets the same name, so remove both: `name="ryeos-$(printf '"%s"' "$HOME/.local/share/ryeos" | sha256sum | cut -d' ' -f1)"` (put your `RYEOS_APP_ROOT` in place of `$HOME/.local/share/ryeos` if you set one), then `sudo rm -f "/etc/runit/runsvdir/default/$name"`, wait about ten seconds for runit to stop supervising it, then `sudo rm -rf "/etc/runit/sv/$name"`. Then delete the 0.5.x binaries you installed (or remove its package).
6. Install 0.6.0. Arch: `yay -S ryeos-bin`. Other Linux 6.9+ x86-64 (glibc): download the release's node archive and its `.sha256`, check it with `sha256sum -c`, unpack, then `./ryeos install`.
7. Run `ryeos`. The first run checks what the machine can enforce, creates your new node and key, sets up the host service and opens the workbench (`ryeos tui` for the terminal).
8. Re-create on the 0.6.0 node: secrets with `ryeos vault set`; remotes with `ryeos remote pin <name> --descriptor <file>` from each operator's new signed descriptor; your own bundles again with `ryeos bundle install` (the first run already installed the official bundle set); schedules with `ryeos scheduler register`.
9. Anyone who granted your old node a key or a scope grants the new node again: its key is new.

### version crates/daemon/ryeos-node/src/supervision.rs::HOST_SERVICE_BINDING_SCHEMA_VERSION added 5

The host-service association now records the memory kept for the daemon (`controller_reserve_bytes`) and the daemon's `oom_score_adj` (`controller_oom_score_adj`), and `ryeos node host setup` requires both: `--controller-reserve-bytes <size>` (positive, below `--node-memory-bytes`; no job is given more than the ceiling less it) and `--controller-oom-score-adj <score>` (-999 to -1; the recipes use -500). A node set up by an earlier release is refused with `host_service_binding_stale` by `ryeos start` and `ryeos node host setup` until it is set up again.

These are the node upgrade steps for this cut; the refusal prints the same three commands with the node's own app root.

Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Retire its host association: `ryeos node host retire --confirm --app-root <app>`.
3. Set it up again with all four values: `ryeos node host setup --confirm --app-root <app> --node-memory-bytes <n> --node-processes <n> --controller-reserve-bytes <n> --controller-oom-score-adj <n>`. For example, an 8 GiB node: `--node-memory-bytes 8GiB --node-processes 512 --controller-reserve-bytes 1GiB --controller-oom-score-adj -500`.
4. Start it: `ryeos start --app-root <app>`. Nodes that never ran host setup need nothing.

### version crates/kernel/lillux/src/host_service/mod.rs::HOST_SERVICE_LAUNCH_SCHEMA_VERSION added 2

The host service's launch record now carries the daemon's `oom_score_adj`, written as root before the daemon starts. A service set up by an earlier release is refused (its launch record is not current) until it is set up again. This is the same adoption as the host-service binding's schema 5: one retire and setup covers both. Every node that ran host setup takes these steps for this release, even if its binding is otherwise current: replacing only the daemon is not enough, because the launch record itself changed.

Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Retire its host association: `ryeos node host retire --confirm --app-root <app>`.
3. Set it up again with all four values: `ryeos node host setup --confirm --app-root <app> --node-memory-bytes <n> --node-processes <n> --controller-reserve-bytes <n> --controller-oom-score-adj <n>`.
4. Start it: `ryeos start --app-root <app>`. Nodes that never ran host setup need nothing.
