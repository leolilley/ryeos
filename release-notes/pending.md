# Pending release notes

Notes for the next release. At release this file's content moves to
`release-notes/v<version>.md` and this file starts again from this header.

The release workflow (publish-ryeosd, job `qualify`) refuses a release while
any cut since the last release has no entry under `## Release verification

Every release now carries `ryeos-release-V.manifest.json` and a detached
signature (`.sig`) from the official publisher key: the manifest names each
archive's size and SHA-256. `deploy/install/ryeos-install.sh` and
`scripts/release/prepare-aur.sh` verify the signature against the official key
held inline in the script, and check every archive against the manifest, before
they install or package anything. They no longer read the `.sha256` files. A
binary cannot vouch for itself: the first binary you run is your first trust,
so take it from the AUR package, the fetch script, or a build from the signed
tag. The `ryeos install` command that verifies the same manifest arrives with
its own release.

## Cuts` here, in the
version's own notes file, or (for a stable version) in its release
candidates' notes files. The cuts and their ids are listed by:

    python3 -I -B .ryeos/tools/ryeos/development/repository-validation/lib/release-cuts.py report --to HEAD --version <version>

An entry under `## Cuts` is a level-three heading carrying the cut id exactly
as the report prints it, followed by a `Detector:` line and an `Operator steps:`
line with at least one step (`- ...` or `1. ...`). `None: <reason>` is a valid
step for a cut that needs no operator action. The `Detector:` line names how
`ryeos node upgrade` detects the cut on an existing node: one or more of `D2`
(host-service binding or launch record schema), `D3` (installed bundle
manifests no longer decode or verify), `D3b` (installed bundles differ from the
new bundle tree), `D4` (node policy generation no longer decodes), `D4b` (the
policy generation was built from a profile whose shipped content changed), `D5`
(native substrate identity of the installed binaries differs), `D6` (runtime
operator schema epoch), `D7` (the publication store holds a document of an
older schema), `D8` (a stored record, such as principal pins, principal events, the principal-pin store or calibration platform evidence, is at a schema this build refuses, or a removed record such as a key link file is still present), joined with `, `; or `fresh-install-only`; or
`none: <reason>` when the cut needs nothing on an existing node. A release that
crosses a minor or major version as a clean cut (every node reinstalls fresh)
may instead carry one entry whose id is `clean-cut`, with the reinstall steps.
Other sections, such as known issues, are free text.

## Operator authority

Keys linked to your operator identity (`ryeos key link`), or listed in a
principal record pinned for it, no longer act as the operator, locally or
when another node forwards them as a remote principal. The node's operator
is its configured operator key or an Active Operator-role signer; a linked
device acts on its own grant. Nothing in remote pinning or delegation made a
key the operator by itself, so only keys you linked or listed this way are
affected. To give a key on another of
your nodes operator authority here, re-pin or re-issue the work under your
operator key (preferred), or register the key with
`ryeos trust pin --role operator <key>`, which gives that key full operator
authority on this node. `ryeos node doctor` lists Active Operator signers
(`operator_signers`) and the retained sessions, requests, allocations and
bindings whose key no longer qualifies (`retained_operator_owners`), each
with its cure; other retained owners fail closed when used. Known limit
until revocation ends a running thread's callbacks: a thread a linked key
launched as operator before the upgrade keeps its callback capabilities
until it ends. The bundle id `ryeos-node` is reserved and is refused at
install, stage and pull (`bundle_id_reserved`).

An Active Operator-role signer is a full operator everywhere, including a
signer registered only so it can endorse; there is no narrower endorsing key.
Endorsing needs the configured operator key or an Active Operator signer, and
the cure for a refused endorser is to register its key as an Operator signer
(`ryeos trust pin --role operator <key>`).

Only a signed act of the configured operator key, run on this node, makes a
key an Operator-role signer: `ryeos init`, `ryeos node operator rotate`, or
`ryeos trust pin --role operator <key>` (local-signer only). An Operator
signer never adds another one. A second known limit, beside the callback
one: a guest scratch area keeps the authority judged when it was issued and
is not re-judged at use.

## Key links removed

Key links are gone: `ryeos key link-body`, `link-sign`, `link` and `unlink`, the offline operations `node.key.link` and `node.key.unlink`, and the node's link store. A second key joins its owner only when the owner's principal record lists it (an `add_key` event signed by an existing key of the owner and by the new key), pinned with `ryeos trust principal pin`; what the key may do still comes from its own grant, and the grant's expiry limits it. This release has no command that writes record events; a later release before 0.6.0 adds one. Until then a key that was linked can be given its own grant with `ryeos authorize-client`: a grant gives it scopes but not its owner, so the owner's threads and project heads do not show under the grant.

A node that still holds link files does not start: `ryeos node upgrade --dry-run` lists each file as a stored-record finding (D8), so `ryeos start` refuses `node_upgrade_required`, and the daemon itself refuses `key_links_retired`, listing each link's key, principal and expiry; `ryeos node doctor` lists the same files. A signed request for `node.key.link` or `node.key.unlink` is refused as an unknown operation. Items signed by a formerly linked key under an `own:`-scoped signer record stop verifying as its person's until the person's record adds the key. `ryeos node doctor` gains `principal_keys_without_grant`: keys a pinned record lists as active that hold no live grant here.

Grants are no longer narrowed to one request's arguments: the grant field `offline_constraints`, the grant-use ledger, `ryeos-core-tools authorize-client --offline-bind` and the authorization policy's `single_use_grant_max_lifetime_secs` are gone. A grant that still carries `offline_constraints` is refused `grant_constraints_retired`; re-issue it without them. Offline-operation refusal records that name a removed refusal reason (the grant-constraint reasons and `key_link_grant_not_operator_issued`) are ignored: they drop from refusal listings, and they may be deleted.

## Upgrading an installed node from rc.1

Nothing in a newer release reaches an existing node by itself: at start the node verifies the bundles it already holds, and a release that changes their schema fails start ("verify bundle manifest for 'core': ... unknown variant ..."). Upgrade a stopped node from the new release's bundle tree:

1. Install the new release's binaries and bundle tree (package upgrade, or unpack the release archive). `<prefix>` below is where they are: `/usr` for the package (binaries in `/usr/bin`, bundles in `/usr/share/ryeos`).
2. `ryeos stop`
3. Work out the new release's substrate digest (no command prints it yet):
   `D=$( { printf 'ryeos/native-substrate/v1\n'; for b in ryeosd ryeos; do printf '%s %s\n' "$b" "$(sha256sum "<prefix>/bin/$b" | cut -d' ' -f1)"; done; } | sha256sum | cut -d' ' -f1 )`
4. Re-initialise the node from the new bundle tree, keeping its identity, keys and state:
   `ryeos init --non-interactive --source <prefix>/share/ryeos --node-profile <the node's profile> --host-class <the node's class> (read both from `ryeos node doctor`, which prints the recorded identity) --substrate-image-digest "sha256:$D" --substrate-protocol 1 --replace-node-policy-generation --confirm-node-policy-generation-replacement --replace-substrate-identity --confirm-substrate-identity-replacement`
   Add the `--trust-file` arguments you gave at first init. If it refuses with `replacement_strands_bindings`, it names each binding the new bundles would strand; add `--invalidate-binding <section>/<id>` for each and rerun.
5. If the node has a host service, rebuild its binding (this release changes the binding schema): `ryeos node host retire --confirm`, then `ryeos node host setup --confirm --node-memory-bytes <N> --node-processes <N> --controller-reserve-bytes <N> --controller-oom-score-adj <N>`. Use the values you chose at setup; the node does not print the old ones. Without this, start refuses `host_service_binding_stale`.
6. Reset the runtime store to this release's epoch (the runtime store changes with this release): `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 156`, which is `--schema-cut-from 152 --schema-cut-to 156` for an rc.1 node. Nothing is migrated: the older execution history is cleared, not read. Without this, start refuses the older store. The epoch entry under `## Cuts` carries the same step.
7. `ryeos start`, then `ryeos node doctor`.

Known gaps in this release: the start failure for old bundles does not name this procedure; the package's upgrade message repeats the fresh-install line; there is no command that prints the substrate digest or adopts a new bundle tree short of `ryeos init`; the four refusals (old bundles, substrate identity, host binding, runtime epoch) appear one at a time.

## Node status exit

`ryeos node status` now exits non-zero in two states, each with a stable `code` in `--json`: an uninitialized node (`node_not_initialized`) and a daemon that could not start (`daemon_start_failed`). Every other state, a stopped or starting node included, still exits zero. A script that treated every exit as success reads the code instead. Existing nodes need no step.

## Host requirements

The glibc floor is 2.34 (it was 2.39 in 0.6.0-rc.1): the highest version any shipped binary needs, which the release build now checks both ways. The kernel floor is unchanged at Linux 6.9 and is usually the one that binds. Tested and promised: Debian 13+, Ubuntu 26.04, Ubuntu 24.04 with the HWE kernel, Fedora, Arch and Void; any other host that meets both floors runs without that promise. Debian 12 (stock kernel 6.1) and Ubuntu 22.04 (5.15) have a new enough glibc and still need a newer kernel. Existing nodes need no step.

## Signing refusal

Signing an item whose content starts with a signing-domain line (for example `ryeos-endorsement-v2` followed by a newline) is now refused with `item_content_is_framed_message`: such content would hash to the digest that domain signs. Ordinary items are unaffected.

## Node requirement refusal codes

A launch refused for a node requirement now carries a stable code in its own field: `node_requirement_unmet`, `node_capability_report_absent`, `node_capability_report_invalid`, `node_capability_report_unreadable_persistent`, `node_requirement_credential_kind_refused` or `node_requirement_declaration_invalid`. For an unmet requirement it also carries every unmet entry (list, label, capability names, reason) as structured details. The `/execute` error code for this refusal changes from `capability_rejected`, and the retained thread failure code from `launch_failure` or `node_requirement_refused`, to the specific code; the HTTP status is unchanged. Earlier thread history keeps the old codes. Existing nodes need no step.

Detector: none: a refusal response; nothing stored requires the new fields

## Web fetch

The web fetch tool's private-network check now also refuses shared address space (100.64.0.0/10), the benchmarking and reserved ranges, multicast, site-local addresses and the IPv6 forms that carry an IPv4 address (NAT64, 6to4, IPv4-compatible). With private blocking on, a fetch an environment proxy (`HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`, minus `NO_PROXY`) would carry is refused with `fetch_proxy_unchecked` and nothing is sent; a host that can only reach the network through a proxy needs two steps: the operator sets `allow_private_networks: true` in `$RYEOS_APP_ROOT/.ryeos/config/web/fetch.yaml`, and the tool call passes `block_private_networks: false`.

## Setup steps

A host below the floor is refused on one line that ends with the fix, and `ryeos node doctor` shows the fix under its `host_floor` row. `ryeos node host setup` and `ryeos start` end by printing the next command. Existing nodes need no step.

## Local operator files and the app root

A node started with `--app-root` and no matching `RYEOS_APP_ROOT` could write its local operator's project list, ryeos-ui settings, recent list and terminal home under the user's default data directory (`.local/share/ryeos`). Every node started with `ryeos start` was such a node, because its daemon runs under the host service with no `RYEOS_APP_ROOT`. Those files stay there; this release no longer reads or writes them. To keep them, move `.ryeos/config/projects.yaml`, the ryeos-ui settings `.ryeos/config/ryeos-ui.yaml`, and the ryeos-ui and ryeos-tty state files (`.ryeos/state/ryeos-ui/recent.yaml`, `.ryeos/state/ryeos-tty/home.yaml`) into the node's own app root, with the node stopped.

## Fingerprint spelling

A key fingerprint, signer fingerprint or principal id has one spelling: 64 lowercase hex characters (after any `fp:` or `pid:v1:` prefix). Every place that reads one now refuses any other spelling, uppercase included, with its existing code and the reason `fingerprint is not 64 lowercase hex characters`. Before, some places accepted uppercase and then matched nothing. Where you type a fingerprint (CLI arguments such as `--node`, `--fingerprint` and `--registry-publisher`, and request fields you send through the CLI), the refusal also prints the lowercase form to use. `ryeos thread verify-attestation --node` and `ryeos bundle resign --fingerprint` and `--registry-publisher` used to lowercase what you typed; they now refuse uppercase in the same way. Content digests are unchanged.

`ryeos node upgrade` reports a stored registry pin record whose fingerprint this release refuses. Policy sections, the bundle-publication policy and the external-execution configuration already refused an uppercase fingerprint, so nothing stored there changes.

Detector: D8
Operator steps:
- If `ryeos node upgrade` or `ryeos node doctor` reports a registry pin whose `node_fingerprint` is not 64 lowercase hex, remove the file it names, then pin the registry again with `ryeos registry add`, giving the fingerprint in lowercase. A pin written with an uppercase fingerprint never matched its node, so no pull that worked before is lost.
- In your own scripts and hand-written node files, write fingerprints in lowercase, and sign again any file you change.

## Cuts

### clean-cut

0.5.x to 0.6.0: fresh install required; nothing carries over. This covers every
cut between `v0.5.19` and `v0.6.0`. No node identity, key, grant, vault value,
remote pin, installed bundle, thread, snapshot, product or schedule moves from a
0.5.x node to 0.6.0, and there is no upgrade command.

Detector: fresh-install-only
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
### version crates/clients/runtime/src/platform/native.rs::OPERATOR_GENESIS_SCHEMA

The terminal client now reads the node's operator genesis record (`<app>/.ryeos/node/operator/genesis.json`, schema `ryeos/operator-genesis/v1`) to decide whether its signer is the configured operator: it mints the operator's local seat only when it is linked to this app root's own daemon and its key is the operator key the record names, and otherwise asks for a hosted-lane seat. This constant is the client's copy of the schema id the node already writes and reads; no format changes, and no record is written by the client.

Operator steps:
- None: the client only reads the record `ryeos init` already writes. A non-operator key that asks the terminal for the operator's local seat is now refused at the mint ("configured local operator required").

Detector: none: a reader of an existing record whose schema id is unchanged; a record of any other schema, larger than 64 KiB or naming another key leaves the client on the hosted lane.

### version crates/engine/ryeos-engine/src/authority/trust/principal_record.rs::PRINCIPAL_EVENT_SCHEMA

Principal records now carry tagged keys: `root_public`, `signer_public` and `subject_public` are `ed25519:<base64>` (`ryeos/principal-event/v2`). A record written by an earlier release is refused, never read or converted: `principal_record_key_untagged` for an untagged key and `principal_record_schema_retired` for a v1 event. No fingerprint or principal id changes. A retired key's statement stands under the record only when the record vouches its digest for that key (the `retire_key` event may now carry `vouched`, and a later `vouch` may name a retired key); any other statement by a retired key is refused with `principal_key_retired_unvouched`. Nodes that never pinned a principal record need nothing.

Detector: D8
Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Move the pinned records aside: `<app>/.ryeos/node/trust/principals/`.
3. Start the node, then have each person issue their principal record again with this release and pin it with `ryeos trust principal pin`.

### version crates/engine/ryeos-engine/src/authority/trust/holdings.rs::PRINCIPAL_KEY_HOLDINGS_SCHEMA

A key a pinned principal record retires now stands on the node only for what the node held signed by it at the retire. When `ryeos trust principal pin` applies a record that retires a key, the node writes a node-signed holdings record for that key (`ryeos/trust-principal-key-holdings/v1`, `<app>/.ryeos/node/trust/principal-key-holdings/<fingerprint>.yaml`): the digests of its registered bundles' files, the publication attestations behind its active bundle selection and the stored endorsements signed by the key. From then on the retired key's past statements stand only for content in that record, or for a digest the principal record vouches; anything else, such as content signed with the key after the retire (a leaked key), is refused with `principal_key_retired_unheld` (item verification, bundle loading and pulls, own-scope judgement and endorsements alike). A holdings record already present is kept when the record is pinned again. A node that retired a principal key on an earlier build has no holdings record for it, so that key's statements stand only where its record vouches them. `ryeos node doctor` row `principal_keys_retired_holdings` lists each retired principal key and whether its holdings record is present and verifies. Active and revoked keys, and keys no record names, are judged as before. Launched runtimes and the daemon's own config reads (execution limits, method runtime configs, release recipes and policies) judge a key its principal retired or revoked the same way: the signer list a launch carries marks it with the content it may still stand behind (held or vouched for a retired key, vouched only for a revoked one), so anything else it signed is refused with `trust_signer_retired_unheld`. This is a clean cut for in-flight launches: an envelope sealed before the upgrade for a launch whose signer list includes a principal-limited key fails its sealed digest on a runtime rebuilt after the upgrade, and that launch must be started again.

Detector: none: the cure re-applies the retire with this release's pin writer, so it can only run on the upgraded node and an upgrade blocker could never be cleared before the upgrade; the upgraded node's `ryeos node doctor` row `principal_keys_retired_holdings` names every retired principal key without a holdings record.
Operator steps:
1. After the upgrade, run `ryeos node doctor` and read the `principal_keys_retired_holdings` row. If it passes, nothing more is needed.
2. For each key it lists as `missing` (or `damaged`, after moving that file aside from `<app>/.ryeos/node/trust/principal-key-holdings/`): stop the node with `ryeos stop --app-root <app>`, apply the principal record that retires the key again with `ryeos trust principal pin --record <file> --expect-head sha256:<hex>`, and start the node. The node records what it holds signed by the key at that moment.
3. Or, instead of step 2, have the person whose record it is vouch the exact digests that should stand with a `vouch` event naming the retired key, and pin the extended record.

### version crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs::PRINCIPAL_PIN_SCHEMA

The node's principal pins now record the pinned record's head as `sha256:<hex>` (`ryeos/principal-pin/v2`, store version 2). A pin written by an earlier release is refused with `principal_pin_schema_retired`, and `ryeos trust principal pin --expect-head` takes the tagged head only (a bare head is refused with `principal_head_untagged`). Principal records themselves are re-issued in the same release (the principal-event v2 entry above), so every pin is made again anyway.

Detector: D8
Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Move the pins aside: `<app>/.ryeos/node/trust/principals/`.
3. Start the node and pin each re-issued record again with `ryeos trust principal pin`, passing the head as `sha256:<hex>`.

### version crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs::STORE_SCHEMA_VERSION

The principal-pin store version that holds `ryeos/principal-pin/v2` pins; a version 1 pin or tombstone is refused with `principal_pin_schema_retired`.

Detector: D8
Operator steps:
1. The steps of the `PRINCIPAL_PIN_SCHEMA` entry above; nothing more.

### version crates/engine/ryeos-engine/src/authority/trust/key_link.rs::KEY_LINK_SCHEMA

Key links (`ryeos/key-link/v1`) are removed; see "Key links removed" above. The node never reads a link file again: while any remain, the upgrade check finds each (D8) and start refuses, and the daemon refuses `key_links_retired`, listing each.

Detector: D8

Operator steps:
1. Nodes that never linked a key: none.
2. Otherwise, with the node stopped, note the keys `ryeos node doctor` lists under `key_links_retired`.
3. For each key that should keep its owner, add it to the owner's principal record and pin it with `ryeos trust principal pin` once record authoring is released, or meanwhile give it its own grant with `ryeos authorize-client` (scopes only, not ownership).
4. Remove `<app>/.ryeos/node/trust/links/`, then `ryeos start`.

### version crates/engine/ryeos-engine/src/authority/trust/key_link.rs::STORE_SCHEMA_VERSION

The link store version that held `ryeos/key-link/v1` links and their withdrawals.

Detector: D8

Operator steps:
1. The steps of the `KEY_LINK_SCHEMA` entry above; nothing more.

### version crates/engine/ryeos-node-runtime/src/grant_use_ledger.rs::GRANT_USE_SCHEMA_VERSION

The ledger of uses of constrained grants is removed with the constraints themselves. Nothing reads it.

Detector: none: nothing in this release reads `node/auth/grant-uses`; the directory left on an older node is inert

Operator steps:
1. Optionally remove `<app>/.ryeos/node/auth/grant-uses/` with the node stopped; nothing reads it.
2. A grant still carrying `offline_constraints` is refused `grant_constraints_retired`: re-issue it with `ryeos authorize-client` (without `--offline-bind`, which is gone).

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/authorization.rs::SCHEMA

The authorization policy section is read at schema 3, which drops `single_use_grant_max_lifetime_secs`. A schema-2 section is refused by number.

Detector: D4

Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init there writes this release's profiles, whose authorization section is at schema 3.
- A node that keeps its own policy: run `ryeos node reset policy-generation`, or edit the section to schema 3 without `single_use_grant_max_lifetime_secs` and apply it.

### version crates/engine/ryeos-engine/src/authority/isolation/policy.rs::ISOLATION_POLICY_VERSION

The isolation policy is version 12. Its `enclosure_inits` list names each trusted init by name and by the sha256 of its executable (`{name, sha256}`), and the node trusts a hosted node's container init only when the bytes read through `/proc/1/exe` match an entry by name and digest. The release image pins `tini` 0.19.0-3+b8 and checks its digest at build; every shipped init profile lists that one entry. A version-11 isolation body (the three bare names `catatonit`, `dumb-init`, `tini`) is refused by its schema number, not read.

Detector: D4, D4b
Operator steps:
- A node initialised or reset on this release's profiles already carries version 12: nothing more. For an installed node, the isolation section changes with the rc.1 upgrade's policy-generation replacement ("Upgrading an installed node from rc.1"); if `ryeos node doctor` names the isolation section at the wrong schema, with the node stopped run `ryeos node reset policy-generation --node-profile <profile> --host-class <class> --reset-section isolation --reset-section host_access --confirm` (the refusal prints the command with the node's own app root).
- If you applied your own isolation policy, re-apply it in the version-12 shape afterwards with `ryeos node policy-apply isolation <file>`: an `enclosure_inits` entry is now `{name: <init>, sha256: "<64 hex digits>"}`, not a bare name.
- A hosted node run under `docker --init`, catatonit or dumb-init, or any init other than the release image's `tini`, is no longer trusted by name alone: the doctor refusal prints the init's name and digest, and you add a signed `{name, sha256}` entry for it to your isolation policy (`ryeos node policy-apply isolation <file>`). Nothing is trusted silently.
- Nothing is stored on the node beyond the policy section itself, so there is no history reset.

### version crates/engine/ryeos-isolation-protocol/src/lib.rs::ISOLATION_TARGET_NOT_EXECUTED_STATUS_SCHEMA

The isolation adapter may now send an optional third status document, `ryeos.isolation-adapter.target-not-executed/v1`, after the applied-launch receipt, when the target was never executed. The daemon reads it to report a launch that did not start; its absence changes nothing.

Detector: none: a protocol document between the adapter and the daemon, which ship together; nothing is stored on the node
Operator steps: None: the adapter and the daemon ship together in the node archive and nothing is stored on the node, so installing the release is the whole change.

### kind-schema core/protocol

A protocol now declares a required `recording_depth` (opaque, captured, signalled or structured): how much of a run the node can record under it. A protocol file without one no longer loads.

Detector: D3, D3b
Operator steps:
- None: the shipped protocols already declare it. If you ship your own protocol files in a bundle, add `recording_depth: opaque` (or the depth that protocol really provides) and re-sign them.

### kind-schema core/runtime

A runtime may declare `recording_depths`, the depth it provides for each protocol, and `recording_depth_judged_by: launched_worker` when the worker it launches judges the depth instead.

Detector: D3, D3b
Operator steps:
- If you install a runtime from outside the official set that serves the runtime protocol (`protocol:ryeos/core/runtime`), add `recording_depths: [{protocol: "protocol:ryeos/core/runtime", depth: structured}]` to it and re-sign. Without it a launch is refused `recording_depth_unavailable`, before anything starts.

### kind-schema core/worker

A worker may declare `recording_depths`, the depth it provides for each session protocol it names. An entry for any other protocol is refused with `recording_depth_foreign_protocol`.

Detector: D3, D3b
Operator steps:
- If you install a worker from outside the official set that names `structured_session`, `trusted_structured_session` or `contained_structured_session`, add a `recording_depths` entry for that protocol, for example `recording_depths: [{protocol: "protocol:ryeos/core/structured_session", depth: structured}]`, and re-sign. Without it a launch is refused `recording_depth_unavailable`, before anything starts. Opaque needs no declaration.

### version crates/daemon/ryeos-node/src/init.rs::INIT_COMPLETION_SCHEMA

The init completion record is now `ryeos/init-completion/v6`: it carries `previous_completion_digest` (null on a root), and a node that adds a bundle while running extends a chain of signed successor completions in `completion-chain/` beside the head record. A node whose head record is `ryeos/init-completion/v5` (written by `v0.6.0-rc.1`) is refused at start; v5 is never read or converted.

Detector: D3b

Every rc.1 node's installed bundles differ from this release's bundle tree, so `ryeos node upgrade` plans the init that rewrites the completion.

Operator steps:
1. Upgrade the node in place as "Upgrading an installed node from rc.1" says: `ryeos stop`, then its re-initialisation step (`ryeos init ... --replace-node-policy-generation`), which keeps identity, keys and state and writes a new root completion at `ryeos/init-completion/v6`. No separate step is needed for this cut.
2. A node that is started with a v5 completion before that re-init is refused; run the re-init, then `ryeos start`.

### version crates/state/ryeos-state/src/objects/admitted_launch_capsule.rs::ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION
The admitted launch capsule is schema 44: a direct item's closure keeps the recording depths its executor declared, so a recovered or restored run is judged against what it was admitted with, and the sealed financial authority names the unit of its spend bound (`unit` on the certificate and on the embedded tariff, where schema 43 had `currency`). A capsule of schema 43 is refused, not read.

Detector: D6
Operator steps:
- Covered by the single runtime operator epoch reset in the epoch entry below. Nothing is migrated; older capsules are cleared, not read.

### version crates/daemon/ryeos-node/src/accounting_reset.rs::RECORD_SCHEMA
`ryeos node reset accounting-ledger` writes an append-only, operator-signed `accounting.resets` record (schema `ryeos/accounting-reset/v1`) in the node's runtime state before it removes the ledger: the old schema, the ledger file's sha256, the financial anchor's last valid record (or "anchor unreadable"), the time and the operator's fingerprint. `ryeos node doctor` names the latest reset.
Detector: none: a new record that only the reset verb writes and doctor reads; no earlier build wrote or reads it, so no node holds one to refuse or migrate (the ledger it clears is the ACCOUNTING_SCHEMA_VERSION entry below, which carries D8).

Operator steps:
- None. Keep the file: it is the node's record of what each reset discarded.

### version crates/daemon/ryeos-node/src/unreapplied_sections.rs::NOT_REAPPLIED_SCHEMA_VERSION
`ryeos node upgrade --confirm` now writes a node-signed `.ryeos/node/policy-sections-not-reapplied.json` (schema `ryeos/policy-sections-not-reapplied/v1`) beside the policy generation, before the init that replaces it, naming each operator-applied section that `--reset-section` takes from the shipped profile, from `ryeos node upgrade --confirm` or `ryeos node reset policy-generation`: the section, the digest of your value and the digest of the shipped value. A section named in `--keep-section` is not recorded. `ryeos node doctor` lists each recorded section in a new `operator_sections_not_reapplied` row until you apply your own value again with `ryeos node policy-apply` or accept the shipped value.
Detector: none: a new node-local record that only the upgrade apply writes and doctor reads; no earlier release wrote it, so no node holds one to refuse or migrate.

Operator steps:
- None unless the doctor row lists a section: then re-apply your value with `ryeos node policy-apply <section> <source.yaml>`, or accept the shipped one with `ryeos node policy-apply --accept-shipped <section>`.

### version crates/daemon/ryeos-node/src/unreapplied_sections.rs::SHIPPED_ACCEPTANCE_SCHEMA_VERSION
`ryeos node policy-apply --accept-shipped <section>` (repeatable, no source file) writes a node-signed `.ryeos/node/policy-shipped-acceptances.json` (schema `ryeos/policy-shipped-acceptances/v1`) naming each accepted section, the digest of the shipped value accepted and the digest of the operator-signed request that accepted it (the new signed offline operation `node.policy.accept-shipped`, local signer only). The doctor row clears a section only while the shipped value's digest is the one accepted, so a later, different shipped value lists it again. A section the upgrade did not reset is refused with `policy_section_not_pending_acceptance`.
Detector: none: a new node-local record that only `--accept-shipped` writes and doctor reads; no earlier release wrote it, so no node holds one to refuse or migrate.

Operator steps:
- None. Keep the file: it is the node's record of which shipped values you accepted.

### version crates/daemon/ryeos-app/src/accounting_db.rs::ACCOUNTING_SCHEMA_VERSION
The accounting ledger is schema 9. No table changes: the sealed spend authority a ledger row stores as `authority_json` now names the unit of its spend bound (`unit`, in place of `currency`), so a row written under version 8 no longer decodes. A version-8 ledger is refused at open with the typed `ledger_version_unsupported` (stored, expected, cure), and a newer ledger is refused the same way with no reset cure.
Detector: D8
The upgrade plan refuses (`stored_record_schema_refused`) until this reset is run, naming the stored and expected versions and the cure below.

Operator steps:
- With the node stopped, run `ryeos node reset accounting-ledger --confirm`. It accepts any earlier schema in one step (rc.1's version 8 straight to 9, never chained), refuses a ledger already at this version or newer, and removes the ledger and its financial anchor together. Unsettled reservations and spend in the old ledger are LOST (held funds are recorded as "not read"): copy `accounting.sqlite3` first if you want to keep it. It writes an operator-signed, append-only `accounting.resets` record in the runtime state before it removes anything.
- If a node that crashed leaves a non-empty write-ahead log (`accounting.sqlite3-wal`), the reset refuses `ledger_wal_not_checkpointed` and names the cure: with the node stopped, run `sqlite3 <runtime state dir>/accounting.sqlite3 'PRAGMA wal_checkpoint(TRUNCATE);'` and run the reset again. That cure needs the `sqlite3` command-line tool on the host.
- The execution-history reset in the epoch entry below is separate and also needed.

### version crates/state/ryeos-state/src/objects/thread_snapshot.rs::THREAD_SNAPSHOT_SCHEMA_VERSION
The thread snapshot is schema 16: a terminal snapshot records the recording depth its protocol declared and what the daemon observed among the run's stored events when it settled (schema 15), and the run's turn metrics: the daemon's own elapsed time, paused time, step count and compaction count, shown by `threads/get` as `thread.turn_metrics`. Snapshots without them are refused, not read.

Detector: D6
Operator steps:
- Covered by the single runtime operator epoch reset in the epoch entry below. Nothing is migrated; older snapshots are cleared.

### version crates/daemon/ryeos-app/src/runtime_db.rs::RUNTIME_OPERATOR_SCHEMA_EPOCH
Runtime operator epoch 156 covers launch capsule schema 44 and thread snapshot schema 16 above, and the replay index epoch 23: a store whose replay index is at epoch 22 is refused typed at open (`ReplayIndexActivationRequired`, naming `ryeos node reset replay-indexes --confirm`), and the execution-history reset below clears those rows too.

Detector: D6
Operator steps:
- Run `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 156` once on the next upgrade (a node at epoch 155 uses `--schema-cut-from 155`; a node at 154 uses `--schema-cut-from 154`; a node at 153 uses `--schema-cut-from 153`; a node at 152 uses `--schema-cut-from 152`). The reset accepts any earlier epoch in one step. If another change takes 156 first, the numbers in this entry move to the next free epoch.

### version crates/engine/ryeos-accounting/src/authority.rs::SPEND_TARIFF_SCHEMA_VERSION
The signed spend tariff is schema 2: it states `unit` (an opaque label, 1 to 16 bytes of lower-case letters and digits with single hyphens, starting with a letter) where schema 1 stated `currency`, and the sealed spend certificate carries the same `unit`. A schema 1 tariff is refused, not read. A route whose tariff unit differs from its certificate or from the provider's `reported_cost_unit` is refused `amount_unit_mismatch` at config load or verification.
Detector: D3b, D8

Operator steps:
- If you author provider configs with a `spend_authority.tariff`, change `schema_version: 1` to `schema_version: 2` and `currency: usd` to `unit: usd`, set `reported_cost_unit` (when you declare one) to the same label, and re-sign. The shipped provider configs already carry this.

### version crates/engine/ryeos-accounting/src/authority.rs::PROVIDER_CHARGE_CAP_SCHEMA_VERSION
The signed provider charge cap is schema 2: `unit` in place of `currency`, checked the same way as the tariff's.
Detector: D3b, D8

Operator steps:
- If you author a provider config with `spend_authority.request_charge_cap`, change `schema_version: 1` to `2` and `currency` to `unit`, and re-sign. No shipped provider config carries a cap.

### version crates/engine/ryeos-accounting/src/resource.rs::RESOURCE_TARIFF_VERSION
The resource tariff document is version 2: `unit` in place of `currency`. A version 1 document is refused, not read.
Detector: D4

Operator steps:
- If your node policy states a resource tariff, change `version: 1` to `2` and `currency` to `unit`, and replace the node policy generation. No shipped profile carries one.

### version crates/daemon/ryeos-node/src/supervision.rs::HOST_SERVICE_BINDING_SCHEMA_VERSION
The host-service association now records the memory kept for the daemon (`controller_reserve_bytes`) and the daemon's `oom_score_adj` (`controller_oom_score_adj`), and `ryeos node host setup` requires both: `--controller-reserve-bytes <size>` (positive, below `--node-memory-bytes`; no job is given more than the ceiling less it) and `--controller-oom-score-adj <score>` (-999 to -1; the recipes use -500). A node set up by an earlier release is refused with `host_service_binding_stale` by `ryeos start` and `ryeos node host setup` until it is set up again.

These are the node upgrade steps for this cut; the refusal prints the same three commands with the node's own app root.

Detector: D2
Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Retire its host association: `ryeos node host retire --confirm --app-root <app>`.
3. Set it up again with all four values: `ryeos node host setup --confirm --app-root <app> --node-memory-bytes <n> --node-processes <n> --controller-reserve-bytes <n> --controller-oom-score-adj <n>`. For example, an 8 GiB node: `--node-memory-bytes 8GiB --node-processes 512 --controller-reserve-bytes 1GiB --controller-oom-score-adj -500`.
4. Start it: `ryeos start --app-root <app>`. Nodes that never ran host setup need nothing.

The association also records the path of the platform unlock file (`platform_unlock_file`, in its runtime binding, null when none was given): `ryeos node host setup --platform-unlock-file <path>` for a node whose key files are platform held (sealed by a non-interactive `ryeos init --platform-unlock-file`). The supervised daemon is launched with `--platform-unlock-file <path>` and checks the file at every start (absolute, mode 0600, owned by the node's account, outside the app root, at least 32 bytes); the secret is never recorded and a descriptor source is refused for a supervised service. On a platform-held node add `--platform-unlock-file <path>` to the setup command in step 3; the file is not part of a credential backup. The association moves to schema 7 with the runtime binding below (the unlock file moves into the runtime binding, which every host runtime reads); an association of schema 6 or earlier is refused `host_service_binding_stale`, and the refusal names the same steps.

### version crates/daemon/ryeos-node/src/host_runtime.rs::HOST_RUNTIME_BINDING_SCHEMA_VERSION
The daemon's host runtime binding now carries the controller reserve (`controller_reserve_bytes`), so the running daemon gives every job its own memory ceiling: the node memory less the reserve. Setup writes the reserve from the same values as the host association. A host association or runtime binding of an earlier schema is refused, never read. A binding written by an OCI hook carries no reserve, and jobs on such a node get no ceiling of their own.

The binding (schema 4) also carries the platform unlock source the daemon is started with, a required field: `platform_unlock_file` is the absolute path of the node's platform unlock file, passed to the daemon as `--platform-unlock-file` on every host runtime (the host service, an external `ryeosd host-runtime --binding <path>` and the OCI hook route), or an explicit null for a daemon that starts locked. A binding without the field is refused `host_runtime_binding_platform_unlock_missing`. The daemon checks the named file at start as it checks any named source, and a named file that does not exist leaves the node locked. The contained-workflow image's OCI hook writes `/run/secrets/ryeos-unlock`, the platform secret its node setup mounts read-only, so that node starts unattended. `ryeos node upgrade` finds the binding inside a host association (D2); a binding an external supervisor keeps is outside the node and is found when `ryeosd host-runtime` refuses it at start.

Detector: D2
Operator steps:
1. On a node set up with `ryeos node host setup`: follow the steps under the host-service association entry above: stop, `ryeos node host retire --confirm --app-root <app>`, set up again with all four values (and `--platform-unlock-file <path>` on a platform-held node), start. One set-up covers both schemas.
2. On a node an external supervisor starts with `ryeosd host-runtime --binding <path>` (including `RYEOS_HOST_RUNTIME_BINDING`): rewrite the binding file for schema 4 before starting this release, with `"schema_version": 4` and `"platform_unlock_file"` set to the absolute path of the node's platform unlock file, or to null for a node that should start locked. A binding written for the previous schema is refused at start.
3. A contained-workflow node: its OCI hook writes the new binding at each container start; nothing to rewrite. Nodes on no host runtime need nothing.

### version crates/daemon/ryeos-node/src/init/policy_profile_identity.rs::POLICY_PROFILE_IDENTITY_SCHEMA_VERSION
`ryeos init` now records, beside the policy generation it installs from a node profile, which profile and the digest of that profile's exact bytes (`.ryeos/node/policy-profile-identity.json`, signed by the node key). `ryeos node upgrade` and `ryeos node doctor` compare it with the profile the new install ships, and plan the policy generation replacement when it changed. A node initialized before this release has no record: its profile is listed as not checked, and the record is written the next time `ryeos init` or `ryeos node reset policy-generation` installs a generation from a profile. A record that does not verify is refused with `node_upgrade_check_failed`.

Detector: D4b
Operator steps:
- None: nothing needs doing on an existing node. To start the comparison on a node with no record, run the node's next policy generation replacement (`ryeos node reset policy-generation --node-profile <profile> --host-class <class> --confirm`).

### node-policy profile release-authority.yaml
The release-authority profile's seven release-build recipe grants move from
`ryeos.execute.config.bundle-release/<recipe>` to `ryeos.execute.config.release-execution/<recipe>`;
a release-authority node keeps the old grants until its policy generation is rebuilt from the new profile.
Detector: D4b
Operator steps:
1. On each release-authority node, after installing this release: `ryeos stop`, then `ryeos node reset policy-generation --node-profile release-authority --host-class <the class the node recorded> --confirm`, then `ryeos start`.
2. `ryeos node doctor` passes. Nodes on other profiles do nothing.
3. The same rebuild applies this release's other profile change, the item-listing disclosure swap (`service:items/list` replaces `service:ui/ryeos-ui/items/list`). A policy of your own that discloses the old name must name `service:items/list` instead.

### bundle-resign bundle-release
Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle-release (its recipe templates now under `config/release-execution/`); a release-authority node also follows the `node-policy profile release-authority.yaml` entry.

### bundle-resign ryeos-docs

The documentation bundle is re-signed for this release's documentation changes. Among them, the trust commands page describes the new `ryeos bundle resign` command. It re-signs every item of a bundle source tree under a replacement publisher key and rebuilds the bundle's manifest, for a publisher that is rotating its key.
- The key is taken only from an explicit absolute `--signing-key` path, and `--fingerprint` must name that key; a mismatch is refused before anything is written.
- It reads no node: each `--registry-root` supplies the kind schemas, parsers and publisher trust for the signing, and runs the named roots' signed parsers as you. Each root's publisher must be named with `--registry-publisher fp:<hex>` (repeatable); the official publisher's root needs none. A root whose publisher is not named is refused `bundle_resign_registry_publisher_unbound`, a named publisher that is the publisher of no root `bundle_resign_registry_publisher_matches_no_root`, and a trust file whose key does not hash to its fingerprint `bundle_resign_registry_publisher_key_mismatch`, all before the signing key is loaded or any parser starts.
- A source that is, holds or sits inside a node's state or installed bundles is refused (`bundle_resign_source_in_node_state`).

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": documentation only; nothing changes for nodes. A publisher rotating a key with `ryeos bundle resign` adds `--registry-publisher fp:<hex>` for the publisher of each `--registry-root` other than the official one.
- The model-routing page documents effort ceilings (`max_effort`, provider `order` and `default`, the refusals `effort_order_absent` and `effort_above_ceiling`, and effort variants as separate model bindings).


### bundle-resign scheduling
Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed scheduling bundle, which adds the read-only `scheduler.explain_fire` service (`ryeos scheduler explain-fire <fire id>`).

### bundle-resign environment-qualification

The environment-qualification bundle is re-signed because its Cargo vendor lock intent (`config:development/ryeos/cargo-vendor-lock-intent`) names this release's `Cargo.lock`, which changes in this release: `argon2` is pinned to 0.5.3 without default features (with its `blake2` 0.10.6), `web-tools` gains a workspace-internal dependency on `ryeos-http-egress`, and `serde_json` moves from 1.0.149 to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed environment-qualification bundle.
- A release-authority node re-qualifies its Cargo vendor environment product before its next release calibration, because the qualification it holds was measured against the previous lock. Other nodes do nothing.

### bundle-resign web

The web bundle is re-signed because its fetch config now documents the `fetch_proxy_unchecked` refusal (a comment only; the config's values are unchanged).

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed web bundle.

### bundle-resign .ryeos
Detector: D3b
Operator steps:
- None: the re-signed files under `bundles/.ryeos` are node init profiles; each profile change carries its own `node-policy profile <file>` entry with its steps.

### version crates/daemon/ryeos-api/src/handlers/bundle_release.rs::PLATFORM_EVIDENCE_SCHEMA
Detector: D8
Operator steps:
- Release calibration now accepts only the development-platform evidence the platform verifier has emitted since September (`ryeos.development_platform_evidence.v2`). A release-authority node stores that evidence in its calibration policy and re-reads it at every substrate and core-seed build, which refuse older evidence. If `ryeos node upgrade` (D8) reports pre-v2 platform evidence, run release calibration again on that node (the `ryeos/bundle-release/authority-calibrate` graph). A node that is not a release authority does nothing.

### version crates/daemon/ryeos-api/src/handlers/bundle_release.rs::PLATFORM_EVIDENCE_SCHEMA_VERSION
Detector: D8
Operator steps:
- The evidence schema version (2) that goes with `PLATFORM_EVIDENCE_SCHEMA`: the same check and the same step. If `ryeos node upgrade` (D8) reports pre-v2 platform evidence, run release calibration again on the release-authority node; other nodes do nothing.

### node-policy section accounting.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section approval_ceiling.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section authorization.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section bundle_staging.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section candidate_integration.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section client_address.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section command_registration.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section event_storage.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section execution.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section external_content.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section host_access.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section hosted.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section ingest_ignore.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section isolation.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section key_custody.rs

New policy section `key_custody` (schema 1), required in every node policy generation. It states, per key role (identity, vault, authoring, publisher, operator, official_publisher) and per named workload, which key storage satisfies it: `hardware_sealed`, `operator_unlocked`, `platform_held` (the unlock secret sits in the host platform's secret store) or `memory_only`. Which of them is enough is data in the signed section. The shipped profiles accept `platform_held` for a node's own keys (identity, vault, authoring) and never for the publisher, operator or official publisher keys. A role or workload whose need the host cannot meet is refused `key_custody_below_policy`, naming the role, the class found and the classes required; everything else runs. A host with no secure chip is not refused as a whole. The section's required `operator_recovery` names which keys of the operator's record may perform operator recovery (`none`, `keys: [<fingerprint>, ...]` or `any_active_record_key`), set per profile; a section without it is refused `key_custody_operator_recovery_missing`.

Detector: D4, D4b

Operator steps:
- On a node initialised on this release's profiles there is nothing to do: the section is already in its policy generation.
- A node whose policy generation lacks `key_custody` refuses to start naming the missing section. Take the shipped value by resetting the policy generation from this release's profile (`ryeos node upgrade` adopts it with `--reset-section key_custody`; by hand, `ryeos node reset policy-generation`). The reset replaces the whole generation, so re-apply any section you had applied yourself afterwards.

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/key_custody.rs::CURRENT_SCHEMA

The schema number (1) of the new `key_custody` policy section; see the entry for that section.

Detector: none: the first schema of a section no earlier release wrote to a node
Operator steps:
- None: this is the number the new section is read at; the section's own entry carries the steps.

### node-policy section launch_trust.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section maintenance.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section membership.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section mod.rs

A node-policy section can now state what its absence means. A section that declares a typed value for a generation carrying no body for it compiles to that value; every other section is still mandatory, and a generation without it is still refused. In this release only `self_enrolment` declares one: its absence means self-enrolment is off.

The section list also gains `key_custody`, which is mandatory: a generation without it is refused (see the entry for `key_custody.rs`).

Detector: D4, D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": no existing section changes meaning, and a generation written before this release keeps loading without a `self_enrolment` section.

### node-policy section native_capacity.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section object_closure.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section persistent_sessions.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section provider_environment.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section public_routes.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section publication.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section publication_lane.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section read_disclosure.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section sealed_vault_names.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section self_enrolment.rs

A new node-policy section, `self_enrolment`, lets the operator allow keys owned by named principals (a pinned principal record or a succession lineage) to enrol themselves on the node. The node then writes an expiring grant for the key that carries exactly the section's scopes, bounded by the owner's member class ceiling. The section refuses, by name, a scope with a wildcard, a service classed `operator_only` or declaring `issues_authority`, an authority-bearing offline operation, an unknown service or operation, a scope the operator's own grant does not cover, or a launch capability on a hosted-class node. It checks the scopes when the node loads the policy and again at every issue. An enrolled key is never judged as the operator, even when the operator's own principal owns it. A member's class follows the member's principal, so a key the member rotates in after admission is held to the same ceiling.

Detector: none: a new optional section no earlier release wrote to a node; a generation without it loads with self-enrolment off
Operator steps:
- None for a node that does not want self-enrolment: a generation without the section, or with an empty `principals` list, keeps it off.
- To turn it on, add a signed `self_enrolment` section naming the principals, scopes and grant lifetime, and replace the policy generation. A refused scope names itself and the reason; remove it or change its service's class.
- Admitted-member records now carry the member's principal. Members admitted on a pre-release build of this feature are re-admitted; no shipped release wrote these records.

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/self_enrolment.rs::CURRENT_SCHEMA

The `self_enrolment` node-policy section's schema starts at 1. See `node-policy section self_enrolment.rs`.

Detector: none: the first schema of a section no earlier release wrote to a node
Operator steps:
- None beyond that entry.

### node-policy section thread_attachments.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section thread_history.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section ui_browser_sessions.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section ui_inspection.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads, which is every node initialised or reset on this release's profiles. The re-init in that section replaces the node's policy generation with this release's.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### node-policy section bundle_publication.rs

Every node-policy section now declares the schema number it reads. A stored record whose schema is older, newer or missing is refused by that number, naming the section, the stored number and the one this build reads, before its body is parsed. The section's qualification and substrate-build signer keys are also read through Lillux's one strict key path: a key that is not a valid full-order Ed25519 point is refused when the policy loads, not at first use. The field names and the 32-byte key format are unchanged, and the shipped policies' keys pass.

Detector: D4
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node whose signed policy sections are all at the schema this release reads and whose keys are valid, which is every node initialised or reset on this release's profiles. A key that could never verify is refused earlier.
- If the node refuses to start or `ryeos node doctor` names a policy section at the wrong schema, run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root). If the generation no longer loads at all, the reset asks for `--substrate-image-digest`: pass the digest the node recorded (the refusal and `ryeos node doctor` print it, labelled unverified), and only when that is the image you are running. A node still on rc.1's recorded image takes step 4 of "Upgrading an installed node from rc.1" instead, which moves the recorded identity.

### bundle-resign claude-code

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-signed claude-code workers declare the recording depth they provide for the session protocol each runs under (`recording_depths`); the re-init in "Upgrading an installed node from rc.1" installs it. A worker or runtime you installed from outside the official set needs its own entry; see the `kind-schema core/worker` and `kind-schema core/runtime` entries.

### bundle-resign codex

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-signed codex workers declare the recording depth they provide for the session protocol each runs under (`recording_depths`); the re-init in "Upgrading an installed node from rc.1" installs it. A worker or runtime you installed from outside the official set needs its own entry; see the `kind-schema core/worker` and `kind-schema core/runtime` entries.

### bundle-resign opencode

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-signed opencode worker declares the recording depth it provides for its session protocol (`recording_depths`); the re-init in "Upgrading an installed node from rc.1" installs it. A worker or runtime you installed from outside the official set needs its own entry; see the `kind-schema core/worker` and `kind-schema core/runtime` entries.

### bundle-resign directive

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-signed directive runtime declares the recording depth it provides for the runtime protocol (`recording_depths`), and the directive kind schema gains a `display_name` block (see `kind-schema directive/directive`); the re-init in "Upgrading an installed node from rc.1" installs it. A worker or runtime you installed from outside the official set needs its own entry; see the `kind-schema core/worker` and `kind-schema core/runtime` entries.
- Effort ceilings (W-67): the shipped `deepseek` provider config now declares `effort.order: [high, max]`. A provider config may declare optional `effort.default` and `effort.order` (a permutation of its `effort.values`), and a model binding may set `reasoning.max_effort`; an older node refuses the new keys (the config structs refuse unknown keys), so install this build before authoring them. Threads already running keep their sealed effort: the sealed launch holds the binding's effort and a hash of the whole provider config, neither of which changes.


### bundle-resign graph

The graph bundle gains `graph:ryeos/onboarding/walkthrough`, the first steps of a new node with no model: what the node is, your key, adding a provider and a worker, and running something, each fixed text with one next step. It reads the node's status, public key, installed worker items and threads, calls no model provider and reads no secret. Run it with `ryeos execute graph:ryeos/onboarding/walkthrough`.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-signed graph runtime declares the recording depth it provides for the runtime protocol (`recording_depths`); the re-init in "Upgrading an installed node from rc.1" installs it. A worker or runtime you installed from outside the official set needs its own entry; see the `kind-schema core/worker` and `kind-schema core/runtime` entries.

### bundle-resign core

The core bundle is re-signed by six changes in this release. Installing the release brings all of them: an existing node takes them through the re-init in "Upgrading an installed node from rc.1".

- Recording depth: the protocol kind schema requires a `recording_depth` on every protocol, all the shipped protocols are re-signed with theirs, the runtime and worker kind schemas gain `recording_depths` (the runtime kind also `recording_depth_judged_by`), the worker-execution runtime carries `recording_depth_judged_by: launched_worker`, and the method runtime protocol is opaque. The per-kind effects are in the `kind-schema core/protocol`, `core/runtime` and `core/worker` entries.
- Isolation adapter protocol: the core manifest's isolation adapter declaration moves from `ryeos.isolation-adapter/v17` to `v18`, the protocol that adds the optional target-not-executed status document. The rc.2 adapter and daemon speak v18 and the core bundle is re-signed to declare it, so an installed node takes the rc.2 core bundle together with the rc.2 node.
- Signing moved fully into the CLI: the `bundle.sign` service and the two tool items `ryeos/core/sign` and `ryeos/core/bundle/sign` are removed from core, so no daemon or tool path signs with the operator key any more. `ryeos sign <ref>` signs project and user items with the key the CLI selects, and `ryeos bundle sign` signs a bundle source tree; both are local CLI handlers (the core command item `bundle-sign` stays and now dispatches to the local `bundle_sign` handler). Anything that called the removed service or tool items (for example `ryeos execute tool:ryeos/core/sign`) should call `ryeos sign` or `ryeos bundle sign` instead. No step for nodes.
- Item listing (U-6): core gains the read service `service:items/list` (`services/items/list.yaml`, schema `ryeos.read.items.list/v1`) and the core services knowledge item is re-signed to describe it. See `version crates/daemon/ryeos-api/src/handlers/items_list.rs::SCHEMA`.
- Tool files: the `tool` kind schema no longer lists `.json` as a tool file extension, and the item-authoring and signing knowledge items were re-signed with it. See `kind-schema core/tool`.
- Unrecorded reads for the UI: the read services `credential-profiles/list`, `vault/list` and `worker-executions/approvals` declare `record_thread: false` (and `vault/list` and `worker-executions/approvals` also `ui_read_only: true` and `state_access: read_only_existing`), so the browser's views can answer them; a call to them no longer records a service thread. What each answers, and to whom, is unchanged.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node that has no tool authored as a `.json` file. A tool authored as `<name>.json` needs the step in `kind-schema core/tool`.

### kind-schema core/tool

A tool can no longer be authored as a `.json` file. The tool kind never declared JSON; the resolver used to accept `.json` as a second spelling of a YAML-parsed tool, and that path is closed. The accepted tool formats are the ones the kind schema declares, such as YAML as `.yaml` or `.yml` and the interpreter-script formats. The authoring service now refuses an attempt to create a tool as JSON, and a config likewise, with a typed refusal that names the YAML spelling.

Detector: D3b
Operator steps:
- If you wrote a tool as `<name>.json` (your own, or a third-party tool you installed), rename it to `<name>.yaml` and re-sign it with your own key, as for any item you edit. The JSON is already YAML-compatible, so the body usually needs no edit.
- Nothing shipped with ryeos is a `.json` tool, so shipped tools are unaffected.
- After a bundle refresh, if a tool you rely on stops resolving, look for a `.json` file under its tool directory.

### bundle-resign knowledge

The knowledge bundle is re-signed with the `knowledge` kind schema's new `display_name` block (see `kind-schema knowledge/knowledge`).

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1".

### bundle-resign ryeos-ui

The ryeos-ui bundle is re-signed. The UI's own item-listing wrapper (`service:ui/ryeos-ui/items/list`), its item-titles config and the reader of that config are deleted; the surfaces and the presentation ceilings name the core read `service:items/list`; six views rebind to the core list's rows; the picture, surface, theme, view and view_set kind schemas gain a `display_name` block (see their entries). The view kind schema closes `widget` to the drawn widgets and adds `hero`, and the frame contract (`frame-v2`) documents them; the Home overview tab shows a hero view. The three `projects/add` service items (`service:projects/add`, `service:ui/projects/add`, `service:ui/ryeos-ui/projects/add`) now declare `ryeos.write.project.live` beside their execute capability: registering a project root writes the owner's project registry at a path the caller names. A browser seat registers a project only when its node's browser-session ceiling (`ui_browser_sessions.session_scopes`) admits that capability, which no shipped profile does; a seat without it is refused with `capability_required`, naming the capability. Recorded service acts that write no project (Decline, Accept) run from a projectless browser seat without it. The Surfaces and presentation configs that offer the registration (lens, node, thread, workbench, and the browser and terminal presentations) list `ryeos.write.project.live` in their affordance lane beside `projects/add`, so the act reaches the session's own capability check.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1".
- A surface or view of your own that read `service:ui/ryeos-ui/items/list` must read `service:items/list` instead, and be re-signed.
- A config of your own at `config:ryeos/ui/item-titles` now does nothing: move its names into `display_name` blocks on the kind schemas (see the kind-schema entries) and remove it.
- To let a browser seat register projects on a node of your own, add `ryeos.write.project.live` to that node policy's `ui_browser_sessions.session_scopes`, and re-sign the policy.
- A Surface or presentation of your own that binds `projects/add` must list `ryeos.write.project.live` in its affordance lane, and be re-signed; otherwise the registration is left out of it.

Detector: D3b

### kind-schema directive/directive

The kind schema gains a `display_name` block that names its items for the core item listing: the authored title, then the first heading. The list and the item inspector read the name from this declaration, and the UI's separate item-titles config is removed. Behaviour change: an item now names itself only from its kind's `display_name` block, so graph and tool items, and items of kinds you wrote yourself, that carry an authored title now list by their derived bare-id name; graph and tool declare no `display_name` (ruling 1.157), and nothing shipped changes.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for the shipped kind schemas: they are re-signed with the release's bundle set.
- To keep authored names for a kind of your own, add `display_name: {authored: [title]}` (optionally `heading: true`) to its kind schema and re-sign it. Unknown keys in the block are refused.

### kind-schema knowledge/knowledge

The kind schema gains a `display_name` block that names its items for the core item listing: the authored title, then the first heading. The list and the item inspector read the name from this declaration, and the UI's separate item-titles config is removed. Behaviour change: an item now names itself only from its kind's `display_name` block, so graph and tool items, and items of kinds you wrote yourself, that carry an authored title now list by their derived bare-id name; graph and tool declare no `display_name` (ruling 1.157), and nothing shipped changes.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for the shipped kind schemas: they are re-signed with the release's bundle set.
- To keep authored names for a kind of your own, add `display_name: {authored: [title]}` (optionally `heading: true`) to its kind schema and re-sign it. Unknown keys in the block are refused.

### kind-schema ryeos-ui/picture

The kind schema gains a `display_name` block that names its items for the core item listing: the authored title. The list and the item inspector read the name from this declaration, and the UI's separate item-titles config is removed. Behaviour change: an item now names itself only from its kind's `display_name` block, so graph and tool items, and items of kinds you wrote yourself, that carry an authored title now list by their derived bare-id name; graph and tool declare no `display_name` (ruling 1.157), and nothing shipped changes.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for the shipped kind schemas: they are re-signed with the release's bundle set.
- To keep authored names for a kind of your own, add `display_name: {authored: [title]}` (optionally `heading: true`) to its kind schema and re-sign it. Unknown keys in the block are refused.

### kind-schema ryeos-ui/surface

The kind schema gains a `display_name` block that names its items for the core item listing: the authored title. The list and the item inspector read the name from this declaration, and the UI's separate item-titles config is removed. Behaviour change: an item now names itself only from its kind's `display_name` block, so graph and tool items, and items of kinds you wrote yourself, that carry an authored title now list by their derived bare-id name; graph and tool declare no `display_name` (ruling 1.157), and nothing shipped changes.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for the shipped kind schemas: they are re-signed with the release's bundle set.
- To keep authored names for a kind of your own, add `display_name: {authored: [title]}` (optionally `heading: true`) to its kind schema and re-sign it. Unknown keys in the block are refused.

### kind-schema ryeos-ui/theme

The kind schema gains a `display_name` block that names its items for the core item listing: the authored title. The list and the item inspector read the name from this declaration, and the UI's separate item-titles config is removed. Behaviour change: an item now names itself only from its kind's `display_name` block, so graph and tool items, and items of kinds you wrote yourself, that carry an authored title now list by their derived bare-id name; graph and tool declare no `display_name` (ruling 1.157), and nothing shipped changes.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for the shipped kind schemas: they are re-signed with the release's bundle set.
- To keep authored names for a kind of your own, add `display_name: {authored: [title]}` (optionally `heading: true`) to its kind schema and re-sign it. Unknown keys in the block are refused.

### kind-schema ryeos-ui/view

The kind schema gains a `display_name` block that names its items for the core item listing: the authored title. The list and the item inspector read the name from this declaration, and the UI's separate item-titles config is removed. Behaviour change: an item now names itself only from its kind's `display_name` block, so graph and tool items, and items of kinds you wrote yourself, that carry an authored title now list by their derived bare-id name; graph and tool declare no `display_name` (ruling 1.157), and nothing shipped changes.

The view's `widget` is also closed to the eight widgets the clients draw: `document`, `field`, `key_value`, `rows`, `sections`, `table`, `text` and `timeline`. Behaviour change: a view naming any other widget is refused when it is read, instead of reaching a renderer as a "not supported" placeholder; its Surface still opens without it, and the binding names the view as unavailable with the schema's `enum_mismatch` reason. Every shipped view uses one of the eight. The view kind schema's version moves from 1.3.0 to 1.4.0 for this narrowing (and for the `display_name` block above).

The view kind schema then moves to 1.5.0 for the `hero` widget: `hero` joins the closed widget set, a view's `hero` block names the parts a hero draws (eyebrow, title, line, up to four numerals, up to four of the view's own affordances as actions, a quiet line and a provenance line), and an affordance may be `primary` (at most one per view) and name a page-scoped `key` (`enter`, `esc`, `1` to `9`, or one lowercase letter, never repeated in a view). A hero amount in a unit its `units` table lists is written by that entry, and in any other unit plainly as `<value> <unit>`; an absent or malformed amount is a dash, and amounts of different units are never summed. An affordance may also invoke `step_forward` or `step_back` (UI plane), which moves to the next or previous view set in the active set's `sequence`. A view that breaks one of those rules is refused when its binding compiles, with a typed code (`ui_view_more_than_one_primary`, `ui_view_key_outside_set`, `ui_view_duplicate_key` or `ui_view_invalid_hero`) that the launch answers as a 4xx refusal. The tile's authored `heading` is removed (no shipped view set it). Home shows the first registered project as a hero. The daemon and both clients move together from the UI binding contract `ryeos.ui.binding.v18` to `ryeos.ui.binding.v19`.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for the shipped kind schemas: they are re-signed with the release's bundle set.
- To keep authored names for a kind of your own, add `display_name: {authored: [title]}` (optionally `heading: true`) to its kind schema and re-sign it. Unknown keys in the block are refused.
- A view of your own whose `widget` is not one of the eight is now left out of its Surface: change it to one of the eight and re-sign it.
- A bundle of your own whose manifest requires `view@1.3.0` exactly is now refused at install and pull as `kind_version_unsatisfiable`. Once its views use only the eight widgets, widen the requirement to `^1.3` or `1.5.0` and re-sign the manifest.
- A view of your own that set `body.heading` no longer shows it: move that text into a `hero` view and re-sign it.
- A browser or terminal client from an earlier release is refused at launch (binding `ryeos.ui.binding.v18`): open the UI with this release's `ryeos web` or `ryeos tui`.

### kind-schema ryeos-ui/view_set

The kind schema gains a `display_name` block that names its items for the core item listing: the authored title. The list and the item inspector read the name from this declaration, and the UI's separate item-titles config is removed. Behaviour change: an item now names itself only from its kind's `display_name` block, so graph and tool items, and items of kinds you wrote yourself, that carry an authored title now list by their derived bare-id name; graph and tool declare no `display_name` (ruling 1.157), and nothing shipped changes.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for the shipped kind schemas: they are re-signed with the release's bundle set.
- To keep authored names for a kind of your own, add `display_name: {authored: [title]}` (optionally `heading: true`) to its kind schema and re-sign it. Unknown keys in the block are refused.

### node-policy profile bundle-source.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile central-host.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile contained-workflow.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile core-knowledge.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile core-scheduling.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile core-workflow.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile core.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile development.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile hosted-controller.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile hosted-node.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile hosted-workflow.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile local-inference.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile member.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile standard-central-auth.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### node-policy profile standard.yaml

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.

### version crates/daemon/ryeos-api/src/handlers/items_list.rs::SCHEMA

The core read service `service:items/list` answers on the schema `ryeos.read.items.list/v1`: the items the caller's reader may resolve, on the shared read envelope, with the caller's own project space when a project is named. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes. Callers of the removed UI wrapper use `service:items/list`.

### key-file v1

Every private key ryeos writes is now a `ryeos/key-file/v1` file: the seed is encrypted, and the file opens only with a password or a supplied secret. A plain PEM private key (or a plain vault key line) at a key path is refused `key_file_plain_refused` and never read; one loader reads every private key (the node identity, the operator key, the vault key, the authoring key and any key file named by `RYEOS_CLIENT_KEY`), and `lillux identity keypair generate` writes key files. The one plain file still read is the public development key, and only where its fingerprint is in the compiled known-public list.  A key file opens only with an explicit unlock (a password or a supplied secret); without one it is refused `key_file_locked`.

Detector: D8
Operator steps:
1. Stop the node: `ryeos stop`.
2. Import each plain key with the node stopped: `ryeos key import <path> --slot supplied_secret` (or `--slot password --password-file <file>`) for the node identity key, the operator key, the vault key, the authoring key and any key file you point `RYEOS_CLIENT_KEY` at. The fingerprint and principal id do not change. Use one supplied secret for the node's keys: the first import prints it; save it to a file and pass `--secret-file` to the later imports.
3. `ryeos start`.
4. A key that lay plain may survive in backups and snapshots: rotate it where that matters.

### offline-request signing domains

An offline-operation request now names the signing domain it is signed under (`ryeos-offline-operation-authority-request-v1` for an operation the table marks authority-bearing, `ryeos-offline-operation-request-v1` for the rest), and the signature covers that domain and the canonical body. A node refuses a request whose domain is missing or is not the one its operation calls for, `offline_request_domain_mismatch`. A request signed before this release has no domain and is refused the same way: a request an earlier release left queued is not run, it is refused `offline_request_domain_mismatch`. `ryeos node upgrade` reads each queued request and reports every one that names no domain, or not the one its operation calls for, as a stored-record finding naming its file.

Detector: D8
Operator steps:
- An old queued request is refused typed (`offline_request_domain_mismatch`) and never run; re-issue it with `ryeos node offline-operation sign` (or the verb that queued it) and queue the new one. No verb drops a queued request.

### version crates/daemon/ryeos-api/src/handlers/grants_list.rs::SCHEMA

The core read service `service:identity/grants/list` answers on the schema `ryeos.read.identity.grants.list/v1`: the node's authorized-key grants on the shared read envelope. The operator sees every grant and who granted it; any other verified key sees only the grants of keys with its own owner, without the granting authority. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes.

### node locked start
A node whose identity key needs unlock material the daemon does not have (a key sealed under a password, or a platform secret that was not supplied or whose file is not there yet) no longer refuses to start. It starts locked: it answers `lifecycle.status` (the startup message reads `node_locked`), `lifecycle.identity_proof` (the unsigned locked form, so `ryeos stop` still stops it) and `node.unlock` on its local control socket, refuses every other method `node_locked`, and runs and signs nothing. `ryeos node unlock` asks for the password at your terminal and sends it over that socket; the daemon admits only the node's own account or the account that owns the app root, refuses a wrong password (`node_unlock_wrong`) and waits 1 s, 2 s, 4 s and so on up to five minutes before the next try (`node_unlock_rate_limited`), and writes every attempt, never the password, to its standard error. The unlock is held in the daemon's memory only, so the daemon relocks whenever it restarts and `ryeos node unlock` reopens it (the refusal text says so, and `ryeos node doctor` shows the locked state). Daemon keys sealed under a platform secret are re-read from their source at each start, so the relock affects only keys with a password slot alone. A locked daemon stays up and answers status for its supervisor and never exits while locked, so a supervised node started locked shows the service active. A kernel-keyring unlock holder that would keep the unlock across a restart is later work, for a release after the stable one. The platform secret's naming variables (`RYEOS_PLATFORM_UNLOCK_FILE`, `RYEOS_PLATFORM_UNLOCK_FD`) are removed from the daemon's environment at start. At every start, and when an unlock completes one, the daemon refuses `node_identity_mismatch` unless the key it opened, the key file header's public key and the node's verified public identity name one key, and offline operations waiting for a locked node are applied once the unlock completes the start. Stopped-node checks read the header without opening the key, cross-checked only with the public identity: a full substitution of a stopped node's key file and public identity is caught only when the key is opened, or by peers that pinned the node.

Detector: none: a start behaviour; nothing is stored and no node state changes
Operator steps:
- None for a node whose keys are platform held with the secret supplied: it starts as before.
- A node whose keys are sealed under a password starts locked after every restart (including a supervised host service's): run `ryeos node unlock` and type the password at your terminal.
- A node started through an external host runtime (`RYEOS_HOST_RUNTIME_BINDING`, the entrypoint's `host-runtime --binding` route, and the contained-workflow image) is handed its platform secret by its binding: the binding's required `platform_unlock_file` names the platform unlock file and the bootstrap passes it to the daemon as `--platform-unlock-file`. A binding whose field is null starts the node locked. Rewrite a binding written for the previous schema with the field, as the host runtime binding entry under `## Cuts` says.
- A replacement that takes a section an operator applied from the new profile (`--reset-section <name>`) first records that section, signed with the node key, so `ryeos node doctor` names it until it is re-applied or the shipped value is accepted. The command opens that key from a platform unlock source only, so on a stopped node whose key is sealed under a password alone the replacement is refused before any change. Until `ryeos node upgrade` asks for the node key's password the way `ryeos node unlock` does, leave out `--reset-section` on such a node; operator sections carry forward on their own.

### every launch is exact
Every program the daemon, the CLI's helpers or a sandbox launcher starts through Lillux now has every descriptor above stderr that its request does not name made close-on-exec before exec, and a kernel without `close_range` refuses the launch. Before this a descriptor left inheritable by the parent (a key file, a sealed memory file, a connected socket) could reach a spawned program unless the launch was one of the exact-inheritance ones. Launches name what they pass; nothing else crosses exec.

Detector: none: a launch behaviour; nothing is stored and no node state changes
Operator steps:
- None: a program that relied on inheriting a descriptor its launch did not name must have its launch name it.

### key classes in doctor and the capability report
`ryeos node doctor` has a `key_classes` row and the node capability report lists `key_class:<role>` entries: the class each key role achieved (`operator_unlocked` for a password slot, `platform_held` for a supplied-secret slot with its source kind `local_file` or `platform`, `hardware_sealed` reported unavailable, `memory_only`), judged against the node's signed `key_custody` policy; a role below its need refuses the start with `key_custody_below_policy`. The operator's key is no longer under a code floor: whether it may be platform held is the operator row of `key_custody`, and the shipped profiles now accept `platform_held` for it, except the release authority's, which still requires `hardware_sealed` or `operator_unlocked`. The publisher and official publisher keys keep their code floor (never `platform_held` or `memory_only`). A role whose signed need is `memory_only` alone gets a key generated at daemon start, held only in memory and never written; no shipped profile names it. When the operator's key is `platform_held`, doctor and the capability report say the host platform's secret store can sign as this node's operator.

Detector: D4b
Operator steps:
- On a node initialised on this release's profiles there is nothing to do.
- To take the operator row on an existing node, run the node's next policy generation replacement (`ryeos node reset policy-generation --node-profile <profile> --host-class <class> --confirm`). A node that keeps its old generation keeps the stricter operator row, which still starts when its operator key is password sealed or absent from the node's volume.


### node key password at init
`ryeos init --node-key-password-file <path>` is a new, opt-in init option: the node's identity, authoring and vault keys are also sealed under a password, in a password slot beside their platform slot, written in the same sealing when init creates each key. The platform source still opens them, so unattended starts keep working; the password lets `ryeos node unlock` open a node started without its platform source. The file is read exactly as a platform unlock file is (absolute, regular, owned by you, mode exactly 0600, not a link, outside the app root; read once and never copied into the node; `node_key_password_file_refused` otherwise). The password must have at least 12 characters (`node_key_password_too_short`) and must not be the operator key's password (`node_key_password_reuses_operator`), both checked before any key is written; its slot uses the operator key's calibrated Argon2id parameters. An interactive init offers the same option explicitly, with no default, and asks for the password twice at the terminal. The operator key is unchanged. The key classes are unchanged (a key with a platform slot is still `platform_held`); `ryeos node doctor`'s `key_classes` row and the capability report add `person_unlock: available | absent` per role. `node.unlock` on a node whose identity key has no password slot is refused `node_unlock_no_password_slot` before any password is checked and without counting toward the wait, and such a node's locked status and refusals say to restart it with its platform source instead of naming `ryeos node unlock`.

Detector: none: a new init option; no stored record changes and existing nodes are untouched
Operator steps:
- None for a node that does not use the option.
- An existing node cannot gain the password slot in this release: init refuses the option on a node that already holds a daemon key (`node_key_password_existing_key`). Only a node initialised fresh with the option gets it.
- A node key's password is as strong as the weaker of the password and the platform source: either one opens the keys. A node that loses both its platform source and this password cannot be recovered; keep the password apart from the platform source.
