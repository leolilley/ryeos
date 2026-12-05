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

### kind-schema core/protocol

A protocol now declares a required `recording_depth` (opaque, captured, signalled or structured): how much of a run the node can record under it. A protocol file without one no longer loads.

Operator steps:
- None: the shipped protocols already declare it. If you ship your own protocol files in a bundle, add `recording_depth: opaque` (or the depth that protocol really provides) and re-sign them.

### kind-schema core/runtime

A runtime may declare `recording_depths`, the depth it provides for each protocol, and `recording_depth_judged_by: launched_worker` when the worker it launches judges the depth instead.

Operator steps:
- If you install a runtime from outside the official set that serves the runtime protocol (`protocol:ryeos/core/runtime`), add `recording_depths: [{protocol: "protocol:ryeos/core/runtime", depth: structured}]` to it and re-sign. Without it a launch is refused `recording_depth_unavailable`, before anything starts.

### kind-schema core/worker

A worker may declare `recording_depths`, the depth it provides for each session protocol it names. An entry for any other protocol is refused with `recording_depth_foreign_protocol`.

Operator steps:
- If you install a worker from outside the official set that names `structured_session`, `trusted_structured_session` or `contained_structured_session`, add a `recording_depths` entry for that protocol, for example `recording_depths: [{protocol: "protocol:ryeos/core/structured_session", depth: structured}]`, and re-sign. Without it a launch is refused `recording_depth_unavailable`, before anything starts. Opaque needs no declaration.

### version crates/state/ryeos-state/src/objects/admitted_launch_capsule.rs::ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION
The admitted launch capsule is schema 43: a direct item's closure keeps the recording depths its executor declared, so a recovered or restored run is judged against what it was admitted with.

Operator steps:
- Covered by the single runtime operator epoch reset in the epoch entry below. Nothing is migrated; older capsules are cleared, not read.

### version crates/state/ryeos-state/src/objects/thread_snapshot.rs::THREAD_SNAPSHOT_SCHEMA_VERSION
The thread snapshot is schema 15: a terminal snapshot records the recording depth its protocol declared and what the daemon observed among the run's stored events when it settled. Snapshots without it are refused, not read.

Operator steps:
- Covered by the single runtime operator epoch reset in the epoch entry below. Nothing is migrated; older snapshots are cleared.

### version crates/daemon/ryeos-app/src/runtime_db.rs::RUNTIME_OPERATOR_SCHEMA_EPOCH
Runtime operator epoch 154 covers launch capsule schema 43 and thread snapshot schema 15 above.

Operator steps:
- Run `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 154` once on the next upgrade (a node at epoch 153 uses `--schema-cut-from 153`; a node at 152 uses `--schema-cut-from 152`). If another change takes 154 first, the numbers in this entry move to the next free epoch.

### version crates/daemon/ryeos-node/src/supervision.rs::HOST_SERVICE_BINDING_SCHEMA_VERSION
The host-service association now records the memory kept for the daemon (`controller_reserve_bytes`) and the daemon's `oom_score_adj` (`controller_oom_score_adj`), and `ryeos node host setup` requires both: `--controller-reserve-bytes <size>` (positive, below `--node-memory-bytes`; no job is given more than the ceiling less it) and `--controller-oom-score-adj <score>` (-999 to -1; the recipes use -500). A node set up by an earlier release is refused with `host_service_binding_stale` by `ryeos start` and `ryeos node host setup` until it is set up again.

These are the node upgrade steps for this cut; the refusal prints the same three commands with the node's own app root.

Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Retire its host association: `ryeos node host retire --confirm --app-root <app>`.
3. Set it up again with all four values: `ryeos node host setup --confirm --app-root <app> --node-memory-bytes <n> --node-processes <n> --controller-reserve-bytes <n> --controller-oom-score-adj <n>`. For example, an 8 GiB node: `--node-memory-bytes 8GiB --node-processes 512 --controller-reserve-bytes 1GiB --controller-oom-score-adj -500`.
4. Start it: `ryeos start --app-root <app>`. Nodes that never ran host setup need nothing.

### version crates/engine/ryeos-engine/src/authority/trust/publication.rs::PUBLICATION_SCHEMA
Publication records are `ryeos.publication/v2`. A record names its root from a closed set (`bundle_export`, `catalog_channel_pointer`, `qualified_product`), which every reader refuses when it does not handle it, and carries the publisher's public key, which must hash to the signer. The signed publication index names each entry's root kind. A `ryeos.publication/v1` record is refused, never read: one v1 document in a node's publication store makes the whole store refuse to load, so nothing on that node is served until it is cleared.

Operator steps:
1. Only on a node that has published with `ryeos publish`; others need nothing. Stop the node: `ryeos stop --app-root <app>`.
2. Move its publication store aside: `<app>/.ryeos/state/publications` (the whole directory, including `retired/`). Keep it until the new publications are served, then delete it.
3. Start the node: `ryeos start --app-root <app>`.
4. Publish each bundle again: `ryeos publish <bundle> --not-after <YYYY-MM-DD or RFC 3339 UTC instant>`. Pullers re-pin nothing: the publisher key is the same.

### version crates/engine/ryeos-engine/src/authority/trust/catalog_channel_pointer.rs::CATALOG_CHANNEL_POINTER_SCHEMA
A new signed document, `ryeos.catalog-channel-pointer/v1`, names a catalog channel's current exact coordinate; `ryeos pull <set>@<channel>` resolves through it. Its schema is inside the signed bytes, it is checked with strict Ed25519 verification, and its sequence and `not_after` are checked with a per-channel high-water mark.

Operator steps:
- None: a new signed format; nothing on an existing node holds it.

Also in this change: an offline `node.trust.pin` request now carries a required `expected_fingerprint` (`ryeos trust pin --key <file> --publisher <fp>`). A pin request written by an older CLI is refused; write it again with this release's CLI. Offline requests are not stored state, so there is no node step.

### version crates/engine/ryeos-engine/src/authority/trust/registry.rs::SIGNER_RECORD_SCHEMA
Signer records are `ryeos/trust-signer/v3`. A publisher pin's scope gains `namespaces` (the bundle-id first segments that publisher may supply, no wildcard), and each segment can be claimed by one publisher only; a claim outlives retirement and revocation. A `ryeos/trust-signer/v2` record is refused with `trust_record_schema_unsupported`: the node still starts, only that signer is unusable (its bundles stop verifying and it admits nothing), and `ryeos node doctor` names the record under `signer_records_refused`. The new `ryeos trust release-namespace <fp> --segment <segment>` is the only act that ends a claim.

Operator steps:
1. Only on a node that pinned signers under an earlier build; others need nothing. See the refused records: `ryeos node doctor --app-root <app>` and read `signer_records_refused`.
2. Stop the node: `ryeos stop --app-root <app>`.
3. For each refused record, delete its file, `<app>/.ryeos/node/trust/signers/<fingerprint>.yaml`.
4. Re-pin each publisher with the namespaces it supplies: `ryeos trust pin --from <PUBLISHER_TRUST.toml> --publisher fp:<fingerprint> --role publisher --namespace <segment> --app-root <app>` (repeat `--namespace`; add `--runtime-authority <segment>:<kind>` only for kinds you allow). Pin the other roles again the same way without `--namespace`.
5. Start the node: `ryeos start --app-root <app>`.

### node-policy profile release-authority.yaml
The release-authority profile's seven release-build recipe grants move from
`ryeos.execute.config.bundle-release/<recipe>` to `ryeos.execute.config.release-execution/<recipe>`;
a release-authority node keeps the old grants until its policy generation is rebuilt from the new profile.
Operator steps:
1. On each release-authority node, after installing this release: `ryeos stop`, then `ryeos node reset policy-generation --node-profile release-authority --host-class <the class the node recorded> --confirm`, then `ryeos start`.
2. `ryeos node doctor` passes. Nodes on other profiles do nothing.

### bundle-resign bundle-release
Operator steps:
- None: the release's bundle set carries the re-signed bundle-release (its recipe templates now under `config/release-execution/`); a release-authority node also follows the release-authority.yaml entry.

### bundle-resign ryeos-docs
Operator steps:
- None: documentation only, carried by the release's bundle set.
