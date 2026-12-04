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
### version crates/engine/ryeos-engine/src/authority/trust/principal_record.rs::PRINCIPAL_EVENT_SCHEMA added ryeos/principal-event/v2

Principal records now carry tagged keys: `root_public`, `signer_public` and `subject_public` are `ed25519:<base64>` (`ryeos/principal-event/v2`). A record written by an earlier release is refused, never read or converted: `principal_record_key_untagged` for an untagged key and `principal_record_schema_retired` for a v1 event. No fingerprint or principal id changes. Nodes that never pinned a principal record need nothing.

Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Move the pinned records aside: `<app>/.ryeos/node/trust/principals/`.
3. Start the node, then have each person issue their principal record again with this release and pin it with `ryeos trust principal pin`.

### version crates/engine/ryeos-engine/src/authority/trust/key_link.rs::KEY_LINK_SCHEMA added ryeos/key-link/v2

Key links now carry tagged keys: `key_public` and `linked_by_public` are `ed25519:<base64>` (`ryeos/key-link/v2`, stored at store version 2). A link written by an earlier release is refused with `key_link_schema_retired`, and the node's links load fails closed until it is removed, so no link applies. No fingerprint changes. Nodes with no key links need nothing.

Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Move the links aside: `<app>/.ryeos/node/trust/links/`.
3. Link each key again on this release: `ryeos key link-body`, then `ryeos key link-sign` with each of the two keys, then `ryeos key link` on the stopped node.
4. Start the node: `ryeos start --app-root <app>`.

### version crates/engine/ryeos-engine/src/authority/trust/key_link.rs::STORE_SCHEMA_VERSION added 2

The key-link store version that holds `ryeos/key-link/v2` links; a version 1 link or tombstone is refused with `key_link_schema_retired`.

Operator steps:
1. The steps of the `KEY_LINK_SCHEMA` entry above; nothing more.

