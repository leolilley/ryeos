# Pending release notes

Notes for the next release. At release this file's content moves to
`release-notes/v<version>.md` and this file starts again from this header.

The release workflow (publish-ryeosd, job `qualify`) refuses a release while
any cut since the last release has no entry under `## Signature envelope

A signed item line now carries a signature over a domain-framed payload (the kind of document, the signed time, the content hash, the signer's fingerprint and the algorithm tag) instead of over the bare content hash, and the signature field names its algorithm (`ed25519.` then the base64). A signature made for one kind of document, item, document record or evidence record, is refused as another kind, and the signing time shown on a line is the signer's own claim. Stamp lines (`ryeos:stamp:`) directly after the signature line are outside the content hash so a stamp can be added without a new signature; any other added line changes the hash. Items signed in the old shape stop verifying.

Detector: none: an item signed before this release is refused when it is read, with `signature_malformed`
Operator steps: re-install each bundle from a release of this version, and re-sign project files and records you signed yourself with `ryeos sign`

## A worker execution item declares how its threads take an interrupt, a follow-up and a decline

Every worker execution item now carries `config.thread_acts`, a required block naming, for interrupt and follow-up, a `mode` of `mid_turn`, `between_turns` or `none`, and for decline a `reason` of `in_reply`, `next_prompt` or `none`. A bundle whose item has no `thread_acts`, or names another value, is refused when it is admitted; there is no default. The shipped Claude Code, Codex and OpenCode items declare `none` for all three, as none of their adapters delivers these acts yet. Re-sign any worker execution item of your own with the block before installing it.

## A worker thread's read shows the acts its item signed

A thread of a worker execution item now carries `acts` in its read: the `interrupt` and `followup` modes and the `decline` reason its item signed, sealed with the launch. A thread launched before this release sealed none, so its read leaves `acts` out; absent is not `none`. Nothing yet changes what a caller may do.

## A worker thread takes an interrupt or a follow-up only as its item signed

An interrupt and an operator follow-up on a worker thread are now allowed only when the acts sealed with its launch take them (a mode other than `none`). An act the item signed as `none` is refused with `thread_act_not_supported` and mode `none`; a thread launched before this release sealed nothing, so it takes neither and is refused with mode `not_sealed`. The thread's read reports its follow-up fact the same way. Cancel and kill are unchanged. Through `commands/submit` the refusal is a 409 with the code `thread_act_not_supported`, the act and the mode, not a 500. A command the thread's kind or status does not allow (such as a cancel of a settled thread) is likewise a 409 with the code `command_not_allowed`, the command and the thread's status. An operator follow-up on a worker thread whose item signed `none` (or that sealed nothing) is refused through `threads/input` with the same `thread_act_not_supported` 409, naming the mode, not the earlier kind-based notice.

## A hosted worker's commands are told apart across placement threads

The timeline now keys a hosted worker's command entries by the placement thread that hosts the session as well as the command's sequence. A sequence restarts at 1 on each placement thread, so two sessions' first commands in one chain used to share one entry and an unknown outcome could take the other's place; they are now two entries. An entry's id reads `act:<placement thread>/<sequence>`.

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
older schema), `D8` (a stored record, such as principal pins, principal events, the principal-pin store, calibration platform evidence, an authorized-key grant or an unclaimed admission token, is at a schema this build refuses, or a removed record such as a key link file is still present), joined with `, `; or `fresh-install-only`; or
`none: <reason>` when the cut needs nothing on an existing node. A release that
crosses a minor or major version as a clean cut (every node reinstalls fresh)
may instead carry one entry whose id is `clean-cut`, with the reinstall steps.
Other sections, such as known issues, are free text.

## Release verification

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
5. Re-issue the node's grants (this release changes the grant format and the admission token format; the re-init keeps the old grants, which this release refuses): with the node still stopped, `ryeos node reset authorization --confirm`, which writes the grant for the node's first holder. Every other key the node admitted (clients, remote nodes, token-admitted members) is admitted again once the node runs, with `ryeos authorize-client` or a new admission token; an admission token minted before this release and not yet claimed is refused as an unknown token, so mint it again. The grant and token entries under `## Cuts` carry the same step.
6. If the node has a host service, rebuild its binding (this release changes the binding schema): `ryeos node host retire --confirm`, then `ryeos node host setup --confirm --node-memory-bytes <N> --node-processes <N> --controller-reserve-bytes <N> --controller-oom-score-adj <N>`. Use the values you chose at setup; the node does not print the old ones. Without this, start refuses `host_service_binding_stale`.
7. Reset the runtime store to this release's epoch (the runtime store changes with this release): `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 158`, which is `--schema-cut-from 152 --schema-cut-to 158` for an rc.1 node. Nothing is migrated: the older execution history is cleared, not read. Without this, start refuses the older store. The epoch entry under `## Cuts` carries the same step.
   Then start a fresh operational store (its schema changes with this release): remove `state/operational.sqlite3`, its `-wal` and `-shm` sidecars and `state/operational.initialized`. Credential profiles, sync jobs, replay records and the CAS entry and admission-attestation indexes are lost; the operational store entry under `## Cuts` lists what to redo. Move `<app>/.ryeos/node/schedules/*.yaml` aside too, and register your own schedules again after start (the schedule entry under `## Cuts`).
8. `ryeos start`, then `ryeos node doctor`.

Known gaps in this release: the start failure for old bundles does not name this procedure; the package's upgrade message repeats the fresh-install line; there is no command that prints the substrate digest or adopts a new bundle tree short of `ryeos init`; the five refusals (old bundles, substrate identity, host binding, grant format, runtime epoch) appear one at a time.

## Signature wording

Every sentence a client draws about a signature now comes from one signed entry, `config:ryeos/ui/signature-wording`, served with the node capability wording under `signature`. The provenance line reads `signed by a key this node labels <label> (<key>)` for a key the node's trust registry labels, and `signed by key <key>` for one it does not; the label is the node's own, not a name the key's holder chose. A guard test fails a client or UI source that carries its own signature sentence.

## Answered corrections in the timeline

The thread timeline now draws a run's empty-reply correction as one entry that reads `carried` until the run records that it stopped carrying it, then `answered`. The record is new in this release, so a thread recorded before it shows its answered corrections as `carried`; there is no backfill.

## Node status exit

`ryeos node status` now exits non-zero in two states, each with a stable `code` in `--json`: an uninitialized node (`node_not_initialized`) and a daemon that could not start (`daemon_start_failed`). Every other state, a stopped or starting node included, still exits zero. A script that treated every exit as success reads the code instead. Existing nodes need no step.

## Host requirements

The glibc floor is 2.34 (it was 2.39 in 0.6.0-rc.1): the highest version any shipped binary needs, which the release build now checks both ways. The kernel floor is unchanged at Linux 6.9 and is usually the one that binds. Tested and promised: Debian 13+, Ubuntu 26.04, Ubuntu 24.04 with the HWE kernel, Fedora, Arch and Void; any other host that meets both floors runs without that promise. Debian 12 (stock kernel 6.1) and Ubuntu 22.04 (5.15) have a new enough glibc and still need a newer kernel. Existing nodes need no step.

## Signing refusal

Signing an item whose content starts with a signing-domain line (for example `ryeos-endorsement-v2` followed by a newline) is now refused with `item_content_is_framed_message`: such content would hash to the digest that domain signs. Ordinary items are unaffected.

## Source contract refusal

A kind schema may declare `source_value_contract`, the shape an item's parsed source value must have before composition. An item that breaks it is refused with the new code `source_contract_violation`, which names the item, the layer it was read from (project, bundle or node) and the field. The composed check and its `contract_violation` code are unchanged, and a kind without a source contract is checked exactly as before.

Detector: none: a new refusal for kinds that declare the new key; no shipped kind declares it yet, and a signed schema's content hash changes only when its own file does
Operator steps: none

## Sourced runs that write discarded files

A sourced tool launched without an explicit live-project request runs from a private workspace that is discarded when the process ends. A run that completes after creating, changing or deleting a file in that workspace now ends failed with `sourced_run_discarded_writes`, naming each path (up to a cap, with a count of the rest) and the five ways to keep a result. An existing sourced tool that writes into its private root, which used to complete and lose the write, now fails. A run that wrote nothing is unchanged. The same check applies under enforced isolation.

Detector: none: a run is refused when it finishes, so an existing node has nothing to find in advance
Operator steps: none

## A Python client for the node's signed API

The `clients` bundle carries a Python client, `ryeos_client.py`, for programs that call a node: signed requests, typed refusals, launch cancel, stream reconnect, lost-acknowledgement discovery and exact 64-bit integers. The contract page's eight cases also run through it against a real node. It is part of the development bundle set only and needs the `cryptography` package, version 42 or later. A TypeScript client (`ryeos_client.ts`, no dependency, Node 22.18.0 or later) covers the same guarantees.

Detector: none: nothing existing changes
Operator steps: none

## Node requirement refusal codes

A launch refused for a node requirement now carries a stable code in its own field: `node_requirement_unmet`, `node_capability_report_absent`, `node_capability_report_invalid`, `node_capability_report_unreadable_persistent`, `node_requirement_credential_kind_refused` or `node_requirement_declaration_invalid`. For an unmet requirement it also carries every unmet entry (list, label, capability names, reason) as structured details. The `/execute` error code for this refusal changes from `capability_rejected`, and the retained thread failure code from `launch_failure` or `node_requirement_refused`, to the specific code; the HTTP status is unchanged. Earlier thread history keeps the old codes. Existing nodes need no step.

Detector: none: a refusal response; nothing stored requires the new fields

## Web fetch

The web fetch tool's private-network check now also refuses shared address space (100.64.0.0/10), the benchmarking and reserved ranges, multicast, site-local addresses and the IPv6 forms that carry an IPv4 address (NAT64, 6to4, IPv4-compatible). With private blocking on, a fetch an environment proxy (`HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY`, minus `NO_PROXY`) would carry is refused with `fetch_proxy_unchecked` and nothing is sent; a host that can only reach the network through a proxy needs two steps: the operator sets `allow_private_networks: true` in `$RYEOS_APP_ROOT/.ryeos/config/web/fetch.yaml`, and the tool call passes `block_private_networks: false`.

## Setup steps

A host below the floor is refused on one line that ends with the fix, and `ryeos node doctor` shows the fix under its `host_floor` row. `ryeos node host setup` and `ryeos start` end by printing the next command. Existing nodes need no step.

## CLI errors under `--json`

A failing command run with `--json` now writes
`{"error": {"code", "message", "fix"}}` (plus `details` when the source refusal
had typed fields) as the whole of stdout; `fix` is the same fix stderr names.
stderr keeps the text and the exit status is unchanged. Programs that
parsed the text for a refusal can read `code` instead. Typed refusals keep
their own codes; every other failure has one of the CLI's `cli_*` codes. A
command that already printed its own result or diagnostic (`cli_reported`)
writes no error object. The codes are listed in the CLI reference under
"Failures with `--json`".

## Local operator files and the app root

A node started with `--app-root` and no matching `RYEOS_APP_ROOT` could write its local operator's project list, ryeos-ui settings, recent list and terminal home under the user's default data directory (`.local/share/ryeos`). Every node started with `ryeos start` was such a node, because its daemon runs under the host service with no `RYEOS_APP_ROOT`. Those files stay there; this release no longer reads or writes them. To keep them, move `.ryeos/config/projects.yaml`, the ryeos-ui settings `.ryeos/config/ryeos-ui.yaml`, and the ryeos-ui and ryeos-tty state files (`.ryeos/state/ryeos-ui/recent.yaml`, `.ryeos/state/ryeos-tty/home.yaml`) into the node's own app root, with the node stopped.

## Fingerprint spelling

A key fingerprint, signer fingerprint or principal id has one spelling: 64 lowercase hex characters (after any `fp:` or `pid:v1:` prefix). Every place that reads one now refuses any other spelling, uppercase included, with its existing code and the reason `fingerprint is not 64 lowercase hex characters`. Before, some places accepted uppercase and then matched nothing. Where you type a fingerprint (CLI arguments such as `--node`, `--fingerprint` and `--registry-publisher`, and request fields you send through the CLI), the refusal also prints the lowercase form to use. `ryeos thread verify-attestation --node` and `ryeos bundle resign --fingerprint` and `--registry-publisher` used to lowercase what you typed; they now refuse uppercase in the same way. Content digests are unchanged.

`ryeos node upgrade` reports a stored registry pin record whose fingerprint this release refuses. Policy sections, the bundle-publication policy and the external-execution configuration already refused an uppercase fingerprint, so nothing stored there changes.

Detector: D8
Operator steps:
- If `ryeos node upgrade` or `ryeos node doctor` reports a registry pin whose `node_fingerprint` is not 64 lowercase hex, remove the file it names, then pin the registry again with `ryeos registry add`, giving the fingerprint in lowercase. A pin written with an uppercase fingerprint never matched its node, so no pull that worked before is lost.
- In your own scripts and hand-written node files, write fingerprints in lowercase, and sign again any file you change.

## Bundle files are read with a size limit and no symlinks

A bundle's manifest, its source manifest and its publisher trust document are read with a limit of 1 MiB, and every other file the bundle preflight reads (items and node configuration) with a limit of 8 MiB. A file over its limit is refused before it is parsed, and the refusal names the file and the limit. The reads also refuse a symlink or any file that is not a regular file: a bundle whose manifest, item, trust document or node configuration entry is a symlink is refused at install, publish and preflight. The official bundles ship no symlinks and no file near either limit.

Detector: none: this is read when a bundle is staged, installed or published, not by the upgrade detector; nothing the node already stores is read differently.
Operator steps:
- If you author a bundle, replace each symlinked manifest, item or configuration file with a regular copy of the file (and sign it again if the copy is signed content), and keep each manifest under 1 MiB and every other file under 8 MiB, then stage the bundle again.

## Project pushes carry the `.ryeos` paths the sync table lists

A project push or snapshot in AI-only scope now ships the `.ryeos` paths the node's composed sync table lists (each installed bundle's `sync_include`). Before, the capture skipped the `.ryeos` directory itself, so no file under it was shipped. Nothing outside the table ships: an unlisted `.ryeos` path, the never-deploy secrets and the node-owned state stay out.

Detector: none: this changes what a push captures, not anything a node stores.
Operator steps:
- None: after upgrading, the next push of a project carries its listed `.ryeos` items; read the pushed tree to check.

## Approval decision refusals

The route `worker-executions.resolve-approval` now refuses a decision with typed 409 codes: `approval_not_pending` (the approval was already decided, expired or unknown; it was a 404), `approval_request_stale` (the decision names another request digest than the approval records; it was a 400) and `approval_decision_lost` (another decision or an expiry won the reservation first; it was a 500). The only client that reads this route, the timeline, does not match on those statuses.

## Stopped-node services are judged by the operator's grant

`ryeosd run-service` (and `ryeos` falling back to it while the daemon is
down) is now judged by the same capability check as a call to the running
daemon, from the local operator's stored grant: the node-signed grant the
node wrote for the operator's key at its first start. A stopped-node service
whose capability that grant does not hold is refused with
`service_cap_denied`, naming the capability; before, a stopped-node call was
not checked at all. A node whose operator grant file is missing gets it back
with `ryeos node reset authorization --confirm` on the stopped node; starting
the daemon no longer writes it. An operator whose grant was narrowed is given
the capability with a new grant.

## Offline operations are judged by the signer's grant

An offline operation (`ryeos node ...` applied from the inbox while the node
is stopped) is admitted by the signer's stored grant: the grant must name the
operation's exact `ryeos.offline.<id>` capability as a direct entry, and its
conditions (where the key is held) are judged as at the running daemon. A
first holder's grant, written at `ryeos init` or by `ryeos node reset
authorization`, names every offline operation directly beside its role, so
the operator and every `--holder` key can run them; a grant holding only a
role or only `*` is refused, naming the missing capability, and an unmet
condition is refused `condition_unmet`. A grant written at genesis whose key now acts for another identity is refused `genesis_holder_moved`, as on the running daemon. When the trust registry does not load, an offline operation is still judged by the signer's grant alone (a warning is logged), so a broken registry can be repaired. A local signer names no grant digest
and is judged by its grant as it stands when the request is applied. Every
grant entry now states `pass_on`; the operations only a local signer may run
are kept (`pass_on = false`), `policy-apply` among them, and are refused to
every remote signer. `ryeos node reset authorization` admits the operator
again as a first holder (its role from the node's genesis, the custody rule
from that role's installed item) rather than with a bare `*`.

The seven operations that write a document recording the operator's consent
(`policy-apply`, `policy.accept-shipped`, `bundle-release.abandon-record`,
`capacity.reissue`, `capacity.repair-account`, `capacity.reanchor`,
`reset.accounting-ledger`) still need the node's operator key, since the
document names it: a second genesis holder is refused there with
`consent_signer_not_operator`. A node set up before first grants came from
genesis is set up again (clean cut).

## Offline operations that need the machine are judged by their grant entry

An offline operation that only a request from the node's own machine may ask for (the `node.reset.*` operations, policy apply and acceptance, bundle apply, trust revoke, and the others the operations table marks) now counts only when the signer's grant entry for it carries the `local_socket` condition and the request arrived on the node's operator socket. The grants a node writes at first run and at an authorization reset carry that condition on those entries; the old rule that refused a remote operator's grant for them by its class is gone, so a grant entry written without the condition admits a remote request (a grant that holds the entry for an operation the profile delegates). Where the inbox's writer records the arrival: delivery through the operator socket and requests the command line writes into a stopped node's inbox count as arriving on the machine; delivery over HTTP, loopback included, does not, and is refused `condition_unmet` naming `local_socket` for these operations. `ryeos node offline` delivery to the node on this machine now goes over its operator socket, and a signed request sent over the operator socket has 30 seconds, not the probe's 750 ms, to be answered. A grant entry may carry its own `conditions` list. Node-key unlock is named as the grant entry `ryeos.offline.node.keys.unlock` with the same condition; nothing reads it yet.

## Offline request limits are recorded in the node's init completion

How many offline requests an inbox holds, how long a request may live, and the lifetime a signer gives one that names none are no longer fixed numbers in the build. `ryeos init` records them in the signed init completion, from the `offline_limits` section of the profile the owner chose (the shipped profiles name 16 requests, 86400 seconds and 3600 seconds, the values earlier builds used). The signer reads them from the node's facts report, delivery and apply judge against them, and every reseal of the completion carries them forward. `node.limits.set` is the one operation that changes them: it needs a signer whose grant entry carries the `local_socket` condition and a request that arrived on the operator socket, it refuses a zero inbox bound and a default lifetime above the maximum, and the next request is judged by the new values.

A node initialised by an earlier build has a completion that records none, so it refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the limits its profile names. `node.limits.set` cannot be the way out, because it is itself an offline request.

A `ryeos init` that named no profile, or a profile that declares no limits, used to seal the new completion with no limits, dropping what `node.limits.set` had recorded; such a node refuses every offline request with `offline_limits_unconfigured` and needs `ryeos init` run again, naming a profile. An init now keeps the recorded limits, and refuses with the integrity error when the recorded completion does not verify instead of sealing none.

## Offline authorize-client refuses what its signer does not hold

`ryeos node authorize-client` on a stopped node now passes on only what the signing key holds at that moment with leave to pass it on, as the live command does, and the grant it writes carries the conditions of the entries that give it. It no longer writes any scope the signer asks for. A name the signer holds only through a role is passed on only while the node's installed bundles can be read; if they cannot (a missing, ambiguous or untrusted role, or a bundle that does not load), the command refuses with `issuer_not_holding` naming the role refusal. Repair the bundles with `node.bundle.replace`, or run authorize-client on the live node.
## Rotating an operator key whose grant states custody

`ryeos node operator rotate` on a node whose operator grant states where the key is held (every node whose operator key is on its volume) always refused `rotation_custody_unknown`, because the new key is never on the volume and nothing stated where it is held. The command now takes `--custody` (`file`, `hardware_store` or `browser_non_extractable`), which the signed succession statement carries. The new grant records it as stated, unless the node's genesis or a pinned record for the new key says otherwise, in which case the rotation refuses `rotation_custody_conflict`. A statement never says the key file is on the node's volume. A rotation of a grant that states no custody needs none.

## A direct entry's own conditions ride on what it passes on

A grant entry that names a capability directly and carries conditions of its own (for example the operator-socket condition) passed that capability on without them: the grant it wrote carried only the grant's conditions, so the receiver held the capability unconditioned. Passing a capability on now carries the entry's conditions as well as the grant's, as a role's entries already did, live and offline. A grant written earlier by passing on such an entry stops holding that name when it is used, because its issuer now holds the name only with the condition; re-issue it so it carries the condition. This reaches the operator-socket entries genesis writes for the offline operations that need the machine: a grant that passed one of those on without the operator-socket condition must be re-issued. A delegated remote signer that holds only `ryeos.offline.*` entries can no longer pass on other names offline: give it the names it passes on.

## The UI's pages refuse to be framed

The pages a node serves for the UI (`/ui`, `/ui/assets/*` and the launch redirect) now carry `Content-Security-Policy: frame-ancestors` and, when no origin may frame them, `X-Frame-Options: DENY`. A route declares that its pages carry the policy with `frame_policy: true` in its response (the UI bundle's index, assets and launch routes do; a route that is not a static or launch response refuses it). The origins come from the new required `frame_ancestors` list in the signed `ui_browser_sessions` node policy, which goes from schema 6 to 7; an empty list means no site may frame the UI. An application that embeds ryeos and must frame the UI lists its origin there in its own signed policy. A node whose installed policy is still at schema 6 refuses to start; `ryeos node doctor` names the section.

Detector: `ryeos node doctor` (the `ui_browser_sessions` check) and the daemon's policy load, which refuse the section at schema 6.
Operator steps:
- Re-run `ryeos init` for the profile, or edit the installed `ui_browser_sessions` section to schema 7 with `frame_ancestors: []` (or the origins that may frame the UI) and re-sign it.

## Opening a thread's or chain's live stream needs the tail capability

`GET /chains/{chain}/events/stream` and `GET /threads/{thread}/events/stream` now refuse a caller whose grant lacks `ryeos.execute.service.threads/tail` with 403 `missing required capability`. They checked only that the caller owned the thread. A caller that reaches the stream through `ryeos thread tail` already needs that capability to be handed the stream's address, so it is unaffected, and so is any grant that holds `ryeos.execute.*` or `*`. The browser UI's own chain feed does not use these routes.

Detector: none: a refused request names the capability it lacks.
Operator steps:
- If a custom grant opens these stream routes directly, add `ryeos.execute.service.threads/tail` to it.

## A streamed run whose final result cannot be read exits 76

When `ryeos` runs a command through the node's stream, reaches the run's terminal event, and the read of its final result then fails, it now exits 76 (`result_fetch_lost`). It exited 1. The run finished: the record is on the node. A program that treated 1 as "failed, run it again" must read the thread (`ryeos thread tail <thread>`) on 76 instead.

Detector: none: the exit status is the signal.
Operator steps:
- If a script branches on this command's exit status, add 76 as "finished, result not read".

## A directive's return is checked against its declared outputs

A directive's `directive_return` call is refused `tool_arguments_invalid` when the returned values do not fit the output types the directive declares; the run keeps going and the model may retry. An output `type` that is not a JSON Schema type (`string`, `number`, `integer`, `boolean`, `array`, `object`, `null`) no longer loads, and a directive whose declared outputs cannot be compiled into a check fails its return with `directive_outputs_uncheckable` instead of accepting an unchecked return. A run whose return settled under the old, looser check fails on resume.

Detector: none: the refusal codes are the signal.
Operator steps:
- Correct any directive whose `outputs` name a type outside the JSON Schema types.
- Re-launch a run that fails on resume for a return it settled before this change.

## First grants come from the node's genesis

`ryeos init` now writes the node's grants. A first initialization writes a
node-signed genesis record (`.ryeos/node/genesis.json`, schema
`ryeos/node-genesis/v1`) naming the node's identity and key with the role its
own grant holds, and the identity that ran first run with its key, its role
and the custody stated for that key; then one grant per entry, naming only
the role. The profile names the roles (`genesis_roles`: `full` for the first
holder, `node-own` for the node); a profile without them, or naming a role no
installed bundle provides, is refused (`profile_genesis_role_missing`,
`profile_genesis_role_unknown`). The record is written once: an
initialization that would write a different one is refused with
`genesis_mismatch`, and a run over an initialized node writes no grant.
Daemon start no longer writes the operator's grant.

The operator key init makes is stated as a file on the node's volume. A key
given with `--operator-key` needs `--operator-custody file` or
`--operator-custody hardware_store`; without it init is refused with
`genesis_holder_custody_missing`. Admission reads the custody genesis states
only for the keys it names as holders, labelled "stated at genesis"; a value
the node must find itself (`node_volume_file`) is never met by a statement.
A statement that differs from what the node finds is refused at init
(`genesis_custody_conflicts_with_node`); where genesis and a key's pinned
principal record state different custodies, the key's custody is refused
with `custody_conflict`, naming both. A real change of custody is a new key
with its own pinned record, the old one retired.

More identities may hold the first grant: `ryeos init --holder <public key
file>=<custody>` (repeatable) names another identity by the Ed25519 public key
(SPKI PEM, from outside the app root) of its key, with the custody stated for
that key (`file` or `hardware_store`). The identity is that key's own; the
genesis names it and its grant holds the first holder's role. A file that is
not such a key is refused (`genesis_holder_key_invalid`), as is a key named
twice or equal to the node's or the first holder's
(`genesis_holder_duplicate`). A grant written at genesis stands for the
identity genesis named: if a principal record pinned later puts its key under
another identity, the grant is refused (`genesis_holder_moved`) rather than
carried over; grant that identity's key what it should hold by an act.

The full role's wildcard is passed on (`pass_on: true`): a holder of the full
role may pass on what it holds, and no more. Rotating the operator key keeps
the grant's roles and states the new key's custody, never the old one's.

A grant passed on carries the conditions of the issuer's entries that give
what it passes, so passing on never sheds one. When one of them asks where
the holder's key is held (the full role's does), `authorize-key` and
`authorize-client` take the receiving key's custody (`custody`: `file`,
`hardware_store` or `browser_non_extractable`) and refuse without it
(`grant_custody_missing`). The grant records the statement; admission reads it
for that key, labelled "stated at authorization", the same way as a custody
stated at genesis: `node_volume_file` is never met by it, and one the node's
finding, its genesis or the key's pinned record contradicts is refused at the
write (`grant_custody_conflict`) or, when a record pinned later disagrees, at
use with `custody_conflict`.

A first holder's genesis grant carries the custody condition its role item
names, read from the installed item at init (the full role's: `file`,
`hardware_store` or `node_volume_file`), not the holder's own custody, so what
it passes on can be met by a receiver held off the node; the holder's custody
is stated on the grant's issuance (`issued.custody`), and rotating the
operator key states the new key's there. A node set up before this keeps a
genesis grant that names the holder's custody, and nothing passed on from it
can be used: set the node up again (clean cut).

A grant that never expires is honoured for the configured operator and for a
first holder the node admitted at genesis (`ryeos init --holder`); any other
is still refused with `grant_never_expires_not_operator`.

## Membership classes are gone; admission tokens name a role

A node's policy has no `membership` section, and a key admitted by token is
judged like any other key, by the one check over its live grant. A policy
generation or profile that still holds a `membership` section is refused
(`node_policy_section_unknown`); with the daemon stopped, replace the
generation with `ryeos node reset policy-generation`. `ryeos admission-token`
takes `--role <name>` in place of `--membership-class`: the role must be
installed on the node (`admission_role_unknown`) and the minter must hold
every capability of it with leave to pass it on (`issuer_not_holding`). The
claimed grant gives that role, read live at each request. Tokens are format
5; an unclaimed token of an earlier format is refused at claim like an
unknown token, and is minted again. `identity/grants/list` rows name their
grant's `roles` in place of `membership_class` and `scope_ceiling`. Only the
node's operator opens a UI Surface until Surfaces carry their own open
capability.

Admission claims are protocol 4: the claim signature covers the claimant's
stated custody (`--custody file|hardware_store|browser_non_extractable` on
`ryeos admission claim`), which the claim must carry when the token's role has
an entry that asks where the holder's key is held (`grant_custody_missing`),
is checked against what the node already knows of the key
(`grant_custody_conflict`), and is recorded on the grant. A protocol-3 claim
is refused. `ryeos policy-apply membership` is refused with
`node_policy_section_unknown`. A remote node or remote principal claim states
custody the same way (see `remote admit` states where the claiming key is held).

A grant or role entry can require `fact: host_enforces_tool_limits`: met only
when the node's running host class enforces what a member's tool needs (an
enforcing isolation backend, required process scopes, no trusted
process-group sessions, and the member tool floor required outright). It is
judged at every launch, attended or not, and an unmet one is refused
`condition_unmet` saying the fact is absent. A role that gives a member a
launch capability on a hosted node should carry it on those entries; the
shipped roles do not.

A grant claimed from a token minted through the daemon is passed on by the
key that minted the token: the token records that key (`minted_key`, signed
with the token), the grant carries the conditions of the minter's entries
that cover its scopes, and at each request its role and scopes hold only
while the minting key still holds them with leave to pass them on. Revoking
the minter's grant, retiring its key or taking away its pass-on refuses the
admitted key's entries naming the broken link (`issuer_missing`,
`issuer_not_holding`). A token the node minted on disk stands on its own as
before. A claim of a token whose minting key no longer acts for its minter is
refused (`admission_token_minter_moved`), and an unclaimed token minted
through the daemon before this release, which names no minting key, is
refused (`admission_token_unbound_minter`): ask its minter to mint it again.

## Error text for callers

A caller without the diagnostics capability no longer receives node text in an error. A run that fails inside the daemon answers with a code and a fixed step text (`subprocess_run_failed`, a failed method run, a refused admission or schema step) and the cause goes to the thread's diagnostics record, or to the node log when no thread exists yet. The error stored on a thread that failed before its runtime attached, or on a child that failed to link, or on a native resume that failed, is now `{"code", "step"}` instead of `{"code", "message"}` or `{"code", "reason"}`; threads finalized before this release keep their old stored error, and readers accept both shapes. Read the reason with `threads/diagnostics` under the diagnostics capability. The wire answer of a failed run now also carries the failing step as `details.step`.

## Publication index validity is a policy field

How long a published index stays valid is now `index_validity_secs` in the node's signed `publication` policy (schema 2, required; the shipped profiles set 259200, three days). The node refuses a policy that lacks the field or sets it outside its bounds. A node whose signed policy is still schema 1 does not load: re-run init, or add the field and re-sign the policy.


## A launch's binding, runtime and evidence capabilities are judged by the caller's live grant

What a launch needs beyond its item (each ref binding's execute capability, the capabilities a runtime declares in `required_caps`, a method target's execute capability, each evidence attachment's bundle-event scan capability) is now judged by the one check of the acting key's live grant, at the owner the launch runs as, on every path including recovery and continuation. Before, these were matched against the request's scope list, so a withdrawn grant, an expired one or an entry whose condition is unmet could still pass them. A refused runtime capability still answers `insufficient_caps` (403); its message now names the check's refusal code instead of listing the caller's scopes. A refused binding still answers `ref_binding_unauthorized` with the binding's name. A forwarded schedule's forwarding node is judged the same way at each fire for the forwarded-operator attestation capability (`forwarding_attestation_not_covered` when it no longer holds it). A route invoker holds no grant: these capabilities are judged against the capability list its signed route seals, so a route can no longer launch with a binding, runtime or evidence capability it does not list. `scheduler.reauthorize` judges each capability a schedule carries by the one check of the registrant key's live grant at the schedule's owner, as a fire does, and still answers `schedule_reauthorize_not_covered` with the uncovered capabilities.

## Seat services refuse a project path that is not canonical

A signed direct call to a UI seat service that names a project by path (such as `ui/ryeos-ui/files/list` and `ui/ryeos-ui/files/tree`) must name the checkout's canonical path. A path that resolves elsewhere, such as one through a symlink, is now refused with code `project_path_not_canonical` (400) instead of being followed. Callers that pass the path `ryeos` registered, or the path `realpath` prints, are unaffected.

## An answered empty-reply correction is recorded as no longer carried

A directive run now records a `cognition_input_dropped` event, naming the recorded kind of the correction and the reason `answered`, when a later reply answers an empty-reply correction and the conversation stops carrying it. Threads recorded before this release have no such event, so an answered correction in an old thread reads as carried in any view that depends on it. That is not true of the old thread: the run did drop it. Nothing is backfilled and nothing reads the old shape.

## Thread services are judged by capability scope

Every core thread service now requires its own capability, `ryeos.execute.service.threads/<name>`, and the node judges it at the owner of the thread the request names. The reads that needed none before (`threads/attestation`, `chain`, `children`, `get`, `list`, `receipts`, `result`, `run_chains`, `tail`, `timeline` and `tree`) now refuse a caller without it (`missing_required_capability`). A grant at scope own reaches the threads of its own identity, at scope named owners the threads of those identities, and at scope any every thread; a thread outside the caller's scope answers exactly as one that does not exist. The operator's full grant (`*`) holds every one at scope any, so the operator's own use is unchanged. Three answers move: the attestation and timeline reads no longer give the configured operator key every thread by key alone (its scope-any grant does), `threads/diagnostics` is read by any holder of its capability at scope any instead of the configured operator key only, and a scope-any holder may now cancel, tag or send input to a thread of another identity. A client key that read its own threads without a grant entry for these reads needs one; re-issue its grant with the capabilities it uses. A browser seat still reads only the threads its own reader admits. The live event stream of one thread (`/threads/{thread_id}/events/stream`) judges the `threads/tail` capability the same way.

The event and command services follow the same rule. `events/replay`, `events/chain_replay` and `commands/list` now require their capabilities; `events/chain_replay` gives each thread of the chain only to a caller whose scope reaches that thread's owner (a scope-any holder reads the whole chain, where before only the configured operator key did), `commands/get`, `commands/submit` and `commands/wait` are judged at the owner of the command's thread, and `commands/wait` now admits a scope-own holder for its own identity's commands.

A service call is judged once, by the service gate, at the owner its item declares. `/execute` no longer judges a service call at a new thread of the caller first, so a key holding a service capability for named owners that leave out its own identity, or narrowed to some records, now reaches the records it names. A listing of the caller's records admits a named-owners holder and lists the named owners' records. `events/chain_replay` builds its page and `next_cursor` from the events the caller receives, so the cursor is never the position of another owner's event.

## Scheduler services are judged by capability scope

Every scheduler service now requires its own capability, `ryeos.execute.service.scheduler/<name>`, and the node judges it at the owner of the schedule the request names (for `scheduler/explain_fire`, the schedule of the fire). The reads that needed none before (`scheduler/explain`, `explain_fire`, `list` and `show_fires`) now refuse a caller without it (`missing_required_capability`). A grant at scope own reaches its own identity's schedules, at scope named owners those identities', and at scope any every schedule, node-owned ones included; a schedule outside the caller's scope answers exactly as one that does not exist. `scheduler/list` lists the schedules the caller's scope reaches, and reports `identity_filtered: false` and `node_owned_included: true` only at scope any. The configured operator key no longer reads node-owned schedules by key alone; its full grant (`*`) holds every scheduler capability at scope any, so the operator's own use is unchanged and it now also reads and acts on other identities' schedules. Registering over an existing schedule, and a project sync reconciling one, is still refused unless the caller acts for the schedule's owner, whatever its scope. A client key that read its own schedules without a grant entry for these reads needs one; re-issue its grant with the capabilities it uses.

## Trace, usage window, record and external-content reads are judged by capability scope

`trace/inspect` now requires `ryeos.execute.service.trace/inspect`. It and `trace/branch` are judged at the owner of the thread they name, as the thread services are, and a chain-wide trace shows only the events of the chain's threads the caller's scope reaches (a scope-any holder sees the whole chain, as `events/chain_replay` does). `threads/usage/window` with `scope: "node"` is read by any holder of its capability at scope any instead of the operator key only; a browser seat asking for it is refused with `node_scope_requires_scope_any` (it was `node_scope_requires_operator`). Reading a record that failed verification (`include_unverified`) needs `ryeos.read.records.unverified` at scope any. `external-content/stranded`, retained result import and retained product capture need their service's capability at scope any instead of the configured operator key; the retained result must still have been requested by the calling key. A browser seat is refused on them with `scope_any_required`. The operator's full grant (`*`) holds every one at scope any, so the operator's own use is unchanged.

## Project, object and revision services are judged by capability scope

`project/status`, `project/snapshot-status`, `project/apply-snapshot`, `revisions/get` and `revisions/list` are judged at the identity that registered the checkout their `project_path` names: a key holding the capability at scope own reaches its own identity's checkouts (from any of its keys), another identity's checkout answers as one that does not exist, and scope any reaches every checkout. A live project path is admitted when it is a checkout registered to an identity the call's grant reaches (the caller's own at scope own, the named identities at scope named owners, every checkout at scope any); any other path only at scope any, which replaces the operator check. `objects/get-any` and `objects/stage-chunk` need their capability at scope any (`scope_any_required`) in place of the operator. A service that names no capability, such as `items/effective`, reaches a live directory nobody registered to the caller only for a grant holding live project reads (`ryeos.read.project.live`) at scope any. `project/snapshot-status` (checkout status) admits its path as a live project path: it refuses a directory that is not a registered checkout of the caller's identity unless the call reaches its owner or every owner. `objects/get` reads a thread or placement record under a root when the caller owns it or holds the capability at scope any. Thread and event records that carry the node's own secrets are served unredacted to a read whose capability reaches the node's identity (scope any, or named owners naming the node), where before only the operator key read them unredacted; every other reader still gets them withheld. `revisions/get` reads an unverified revision only for a scope-any holder of the include-unverified capability, and `project/apply-published` judges the live-write capability at the caller's own checkout. A live run admitted in a checkout of the caller's identity carries the live capability it was admitted for into the run, so a key holding live project writes only at scope own can create a snapshot of its own checkout (`ryeos snapshot create`). The run's provider and vault secrets are still delivered by the caller's own capability names, so that live capability reaches no node secret.

`project/snapshot-status` no longer asks for the configured local operator: the gate's judgement at the checkout's owner is the whole check. Binding inventory, project binding inventory, rebind, retained-binding import and explicit product composition need their capability at scope any (`scope_any_required`) in place of the configured or admitted operator; a rebind still names only a prior binding the calling key authorized.

Operator steps:
- None: grants keep their names; a key that relied on being the operator for these reads needs the capabilities at scope any.

## A stopped daemon leaves its cause

A daemon now keeps a `last-stop-cause` file in its state directory: a panic or a fatal signal (SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE) writes one line to it, and the next start copies that line into the `node.exit_inferred_unclean` journal record as a `cause` field, then removes the file. A stop no handler can see (SIGKILL, the kernel's out-of-memory kill, power loss) records the statement that no in-process cause was recorded. `ryeos node doctor` shows the newest recorded end of a run and its cause under `node_journal.last_stop`. Journal records written before this release have no `cause`; they read as "no cause recorded". An older daemon on the same node reads a journal with `cause` fields without trouble, since detail keys are open.

## External content entry limit

The `max_entries` limit of an external-content import counts every directory as
well as every file in the tree, plus seven to ten entries the import adds. The
declared figure therefore overstates the number of files. Nothing counted
changes; only the wording in the profile comments, the node-policy field
documentation and the activation guides does.

## Typed refusals and one fixed internal line

A request the node cannot serve for a reason the caller can act on now answers a stable code with a fixed text and the status of its class, where it used to answer `internal` with a text that could carry a path or a key name: `vault_store_refused` (500), `project_schedules_need_scheduler` (422), `service_requires_daemon` and `service_requires_stopped_node` (400), `qualification_attestation_hash_mismatch`, `attestation_not_product_qualification`, `attestation_not_content_qualification`, `publication_root_not_staged`, `upload_capability_other_principal`, `large_object_chunk_hash_mismatch` and `product_transfer_other_operator` (400), and `qualified_product_not_received`, `large_object_chunk_out_of_order`, `content_qualification_not_published` and `accepted_testimony_immutable` (409). Any other internal failure answers code `internal` with one fixed line; its cause is written to the node's log. A client that matched an internal answer's text must match the code instead. Nothing stored changes.

## A chain replay page stops after its item's scan bound

`events/chain_replay` now reads at most `limits.max_scanned_events` of the chain's events for one page, kept or not, a bound its signed item must declare (core declares 4096); a service item that lacks a limit its handler reads, or declares one no handler reads, is refused when the node starts (`service_limit_missing`, `service_limit_unknown`). A page the bound stops answers `truncated: "scan_bound"` with `next_cursor` at the last event read, so a page may be empty and still carry a cursor; a page the replay byte budget stops answers `truncated: "byte_budget"`. A client pages on while `next_cursor` is set.

Detector: none: an answer field and an item limit; no stored record changes
Operator steps:
- None: core's item declares the bound. A replaced chain_replay item must declare `limits.max_scanned_events`.

## A key at scope own registers its own schedules

`scheduler/register` now names the schedule it acts on (`owner: {record_kind: schedule, request_field: schedule_id, when_record_absent: creates}`), so a capability at scope own admits registering a schedule id that does not exist yet, owned by the caller's identity, and updating the caller's own schedules; a schedule of another identity answers `not_found`, and a schedule that exists with no owner is still reached only at scope any. A service item may declare `when_record_absent: creates` only beside one required request field; any other form is refused when the node starts (`service_when_record_absent_not_allowed`). The register answer no longer carries `spec_path`, and the `schedule_id_reuse_refused` message no longer names the fire-history path.

Detector: none: an item owner form and an answer field; no stored record changes
Operator steps:
- None: a key that registered at scope any keeps doing so.

## Remote setup, pull and sync-job services are judged by their capability at scope any

`remote/configure`, `remote/pin`, `remote/bind-project`, `remote/pull`, `sync/jobs/list` and `sync/jobs/inspect` no longer check for the configured or admitted operator key: their items declare no owner, so any key holding the service's capability at scope any is admitted, and a key holding it only at scope own is refused at the gate. A pull still goes out as the caller, under the caller's own delegation. `federation/heads/list` with a `chain_root_id` is judged at the chain's owner by its item's owner field: a key at scope own of that identity is admitted, and another identity's chain answers as one that does not exist.

Detector: none: who is admitted changes; no stored record changes
Operator steps:
- None: the operator's full grant holds every capability at scope any. Check that no grant you issued holds these capabilities at scope any for a key you did not mean to let configure remotes.

## Node machine, maintenance, doctor, logs and status are judged by their capability

Declaring or removing a machine, `maintenance/gc`, the provider inventory and the qualification verifier no longer ask whether the caller is the node's operator: each is judged at the gate by the capability its service item names. `node/doctor`, `node/logs` and `node/status` now name `ryeos.execute.service.node/doctor`, `.../logs` and `.../status` where they named none, so a role that lists names instead of `*` must list the ones its holder needs (the shipped profiles already list `node/status` for browser sessions). A request that stops the node needs the exact `ryeos.execute.service.offline-operations/stop` name, and the node's own operator is no longer excused: the `full` role now carries that name, and a role or grant that lists names must add it. `node doctor` and `node logs` are refused to a key that holds neither `*` nor those names; grant the names to keep them.

## Bundle-release services are judged by their capability alone

The bundle-release services (bootstrap, status, submit, the build, capture, qualify and finalize steps, calibration, measurement and the catalog publish) no longer ask whether the caller is the node's operator or its local configured operator: each is judged at the gate by the capability its item names, at scope any. A key that holds one of these capabilities now runs the service, including a remote key; before, the handler refused every key but the operator's.

Detector: none: who is admitted changes; no stored record changes
Operator steps:
- None: the operator's full grant holds every capability at scope any. Check that no grant you issued holds a `bundle-release` capability at scope any for a key you did not mean to let start or run a release.

## Having the node's key sign needs the node-signature capability

A call that has the node's key sign for its caller now needs `ryeos.sign.node.outbound` at scope any, unless the node's own key calls directly; a request another node forwards under a delegation from the node's key needs the capability among the names that delegation lends. That covers `remote/descriptor`, `remote/doctor`, `remote/project-status`, `remote/sync-project-ai` and `remote/import-admitted-root-advanced`, whose outbound calls the node's key signs, and `outbound_principal: node` on `remote/push` and `remote/run`. A key without it, the operator's own key included when its grant does not hold it, is refused `node_signature_not_granted` (403) before the request is read; the code `outbound_principal_node_operator_only` is gone. The full grant holds the capability through `*`. With no `outbound_principal`, a call still goes out as the caller, or as the node when the calling key is the node's.

Detector: none: who is admitted changes; no stored record changes
Operator steps:
- None for the operator's full grant. A grant you wrote for a key that runs these services must add `ryeos.sign.node.outbound`.

## A delegation's tombstone is revoked by its delegator's identity or at scope any

`identity/revoke-delegation` on the receiving node no longer checks for the configured operator. A caller holding the service's capability at scope any revokes any delegation; otherwise the caller's key must act for the same identity as the delegation's `delegator` key (any active key of that identity, not only the signing key; a retired key is refused).

Detector: none: who is admitted changes; no stored record changes
Operator steps:
- None: the operator's full grant holds the capability at scope any.

## Head reconcile and worker-result pulls judge the requesting identity

`remote/reconcile-project-head` no longer checks for the configured operator: the requesting key's identity must own the local project head it reconciles. `remote/pull-worker-result` compares the delegator's identity with the local head's owner through the same key-to-identity rule instead of a separate speaks-for lookup, so any active key of the owning identity passes and a retired key is refused.

Detector: none: who is admitted changes; no stored record changes
Operator steps:
- None: the operator's own keys act for the identity that owns the operator's projects.

## Remote-worker workflows belong to the key that starts them; remote run and execute judge named items at the caller's identity

`remote-worker-workflows/start`, `resume` and `query` no longer check for the configured operator. A workflow belongs to the key that starts it; any active key of that key's identity may resume or query it, and another identity's key gets the not-found answer. `remote/run` and `remote/execute` judge each named item's execute capability by the caller's whole grant at a new thread the caller owns, so a scope-own entry passes where a scope-any one did before.

Detector: none: who is admitted changes; no stored record changes
Operator steps:
- None: workflows the operator started stay the operator's.

## `remote admit` states where the claiming key is held

`ryeos remote admit` now states custody in the claim it signs, so a token whose role asks where the holder's key is held (the full role does) can be claimed on a remote. As the node, the claim states where the node finds its own key: a key file on its own volume, stated to the remote as `file`, since a stated `node_volume_file` names the remote's own volume and is never accepted there. With `--as-principal`, the claim states what `--custody file|hardware_store` names, with no default. The remote judges the statement by its usual custody rule: missing is refused `grant_custody_missing`, one that contradicts what the remote knows of the key `grant_custody_conflict`, and an accepted one is recorded on the grant.

Detector: none: a claim field the remote already reads; no stored record changes
Operator steps:
- An older `ryeos` claims with no custody, and a remote refuses it `grant_custody_missing` when the token's role asks for custody: upgrade, and with `--as-principal` rerun with `--custody file` (or `hardware_store`), which the refusal names.

## A publication is signed by the identity that owns what it covers

A publication of a frozen bundle export is now signed by a key of the identity that froze the export, and the node checks that, not a signer role. `publication/freeze` records the freezing identity beside the export (the first identity to freeze a manifest owns it; another identity freezing the same bytes is refused), `publication/publish` takes the signing key's fingerprint in a new required `signer` field (`fp:` and 64 lowercase hex digits) because the submitter need not be the signer, and `publication/retire` records who retired a publication. The four services are judged by the one gate: a holder at scope own publishes for its own exports and retires its own publications, a holder at scope any does so for anyone's, and another identity's export or publication is answered as one that does not exist. A key the owning identity has retired no longer signs a publication, and a stored publication whose signing key was retired stops being served until its owner signs again. The refusal codes are `publication_signer_not_owner`, `publication_signer_key_not_active`, `publication_root_unknown`, `publication_root_unowned` and `publication_frozen_by_another`; `publication_signer_not_operator` is gone. A retirement reason reads `retired`, `expired` or `version_cut` (was `operator`). The fixed statement now says the owner published it, so records signed before this release no longer match it and are refused; sign them again. `publication/list` now reports `signer_not_owner` where it said `signer_not_operator`.

Detector: D7
Operator steps:
- Freeze each export again and publish it again; the cut entry below gives the steps.

## Publication limits an owner could want different are node policy fields



Detector: D4
Operator steps:
- Reset the policy generation; the cut entry below gives the command.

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
### runtime-epoch fragment history-to-158
Detector: none: the runtime epoch's value does not move; it is now derived from the fragments and freeze markers under `crates/daemon/ryeos-app/runtime-epoch/`, and this fragment holds the per-epoch history that sat above the old constant
Operator steps:
- None: the derived epoch is 158, the value the constant held

### runtime-epoch freeze 158
Detector: none: the first freeze marker releases epoch 158, the value the constant held
Operator steps:
- None: no stored epoch moves

### version crates/clients/runtime/src/platform/native.rs::OPERATOR_GENESIS_SCHEMA

The terminal client now reads the node's operator genesis record (`<app>/.ryeos/node/operator/genesis.json`, schema `ryeos/operator-genesis/v1`) to decide whether its signer is the configured operator: it mints the operator's local seat only when it is linked to this app root's own daemon and its key is the operator key the record names, and otherwise asks for a hosted-lane seat. This constant is the client's copy of the schema id the node already writes and reads; no format changes, and no record is written by the client.

Operator steps:
- None: the client only reads the record `ryeos init` already writes. A non-operator key that asks the terminal for the operator's local seat is now refused at the mint ("configured local operator required").

Detector: none: a reader of an existing record whose schema id is unchanged; a record of any other schema, larger than 64 KiB or naming another key leaves the client on the hosted lane.

### version crates/engine/ryeos-engine/src/authority/trust/principal_record.rs::PRINCIPAL_EVENT_SCHEMA

Principal records now carry tagged keys: `root_public`, `signer_public` and `subject_public` are `ed25519:<base64>` (`ryeos/principal-event/v2`). A record written by an earlier release is refused, never read or converted: `principal_record_key_untagged` for an untagged key and `principal_record_schema_retired` for a v1 event. An `add_key` event states where the added key is held, `custody`: `file`, `hardware_store`, `browser_non_extractable` or `node_volume_file`, covered by the event digest; one without it is refused with `principal_record_custody_missing` and an unknown value with `principal_record_custody_unknown`. Every record also carries the root key's signed inception, `inception` (`ryeos/principal-record-inception/v1`): it names the principal and the root key and states the root key's `custody` from the same values, signed by the root key. The first event's `previous`, and the head of a record with no events, is the inception's digest. A record without it is refused with `principal_record_inception_missing`; one naming another principal, another key or another schema with `principal_record_inception_malformed`; one not signed by the root key with `principal_record_inception_signature`; and a missing or unknown root custody with `principal_record_custody_missing` or `principal_record_custody_unknown` at event 0. No fingerprint or principal id changes. Nodes that never pinned a principal record need nothing.

Detector: D8
Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Move the pinned records aside: `<app>/.ryeos/node/trust/principals/`.
3. Start the node, then have each person issue their principal record again with this release, with its signed inception, and pin it with `ryeos trust principal pin`.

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

### version crates/engine/ryeos-node-runtime/src/identity.rs::AUTHORIZED_KEY_SCHEMA_VERSION

Authorized-key grants are written and read at schema version 4. A grant names the identity its key speaks for (`identity`), its `roles`, its direct `capabilities` (each a `name` with a `scope` of `any`, `own` or `named_owners`, and an optional `resources` list), `conditions`, and how it was issued (`[issued]`: kind `passed_on` with the issuer's identity and the key that passed it on, or kind `admission` with the issuer's identity and the evidence). No expiry is the word `none`; `never` is refused. The old `scopes`, `granted_by` and `owner` fields are gone. A grant at schema version 3 or older is refused (`grant_schema_stale`) and never converted, and the daemon does not start over one. Until roles and owner scopes are checked, only direct capabilities of scope `any` with no `resources` admit a request.

Detector: D8
Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. `ryeos node reset authorization --confirm`, which writes the version 4 grant for the node's first holder.
3. Start the node and admit every other key again: `ryeos authorize-client` for clients and remote nodes, a new admission token for members.

### version crates/engine/ryeos-node-runtime/src/admission_token.rs::ADMISSION_TOKEN_FORMAT_VERSION

Admission tokens are written and read at format version 4, which records the identity that minted the token (`minted_by`; a token minted on disk names the node's own identity). The grant a claim writes names that identity as its issuer. An unclaimed token of format version 3 or older is refused like an unknown token, and a claimed version 3 token no longer gives its member a class (that member's grant is version 3 and is admitted again anyway).

Detector: D8
Operator steps:
1. Remove each unclaimed token file that `ryeos node upgrade --dry-run` lists (`<app>/.ryeos/node/admission/tokens/<hash>.toml`) and mint it again with `ryeos admission-token`.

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

### kind-schema directive/directive

A model provider record's `family` now names a wire shape (`chat_completions`, `content_blocks` or `generate_content`) and every record must declare `capabilities: {seed, temperature}`. The old family names `anthropic_messages` and `google_generate_content` are gone, a record naming any other family is refused `provider_family_unregistered`, and a record claiming a capability its codec cannot encode is refused `provider_capability_unencodable`. A thread whose sealed provider snapshot names a retired family is refused `provider_family_unregistered` at resume, and one sealed without `capabilities` fails to decode; both go through the same load check a record does.

Detector: D3b, D6, D8

Operator steps:
- If you ship your own provider records, rename `family` to the wire shape (`anthropic_messages` becomes `content_blocks`, `google_generate_content` becomes `generate_content`), add `capabilities` (`seed: false` for `content_blocks` and `generate_content`), and re-sign. The shipped records already carry both.
- A thread paused under an older snapshot (its sealed provider snapshot names a retired family or has no `capabilities`) is not resumable: reset it or re-launch the directive so a fresh snapshot is sealed.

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
Runtime operator epoch 158 covers launch capsule schema 44 and thread snapshot schema 16 above, thread inputs recorded with origin `input` (a store holding the old `operator` origin is cleared, not read), credential profiles that record their owner identity (see the operational store entry below), and the replay index epoch 23: a store whose replay index is at epoch 22 is refused typed at open (`ReplayIndexActivationRequired`, naming `ryeos node reset replay-indexes --confirm`), and the execution-history reset below clears those rows too.

Detector: D6
Operator steps:
- Run `ryeos node reset execution-history --confirm --schema-cut-from <the node's current epoch> --schema-cut-to 158` once on the next upgrade (a node at epoch 157 uses `--schema-cut-from 157`; a node at epoch 156 uses `--schema-cut-from 156`; a node at epoch 155 uses `--schema-cut-from 155`; a node at 154 uses `--schema-cut-from 154`; a node at 153 uses `--schema-cut-from 153`; a node at 152 uses `--schema-cut-from 152`). The reset accepts any earlier epoch in one step. If another change takes 158 first, the numbers in this entry move to the next free epoch.

### version crates/state/ryeos-state/src/operational.rs::OPERATIONAL_SCHEMA_VERSION
The operational store (`state/operational.sqlite3`) is schema 8: a credential profile records the identity its creating key acts for, and every key of that identity owns it: it reads, lists, confirms, revokes and deletes the profile. A key of another identity sees no such profile. Creating a profile is refused, typed with the owner resolver's code, when the creating key acts for no identity on the node: 403 when the cause is the key (retired or revoked, not a key, conflicting records), 503 when it is the node (no registry, damaged succession records). A schema 7 store has no owner identity to recover, so it is refused at open with an error that says there is no migration. Nothing is converted.

Detector: none: `ryeos node upgrade` does not read the operational store; daemon start refuses a schema 7 store with the step below
Operator steps:
- With the node stopped, preserve `state/operational.sqlite3` if you want to keep a copy, then remove it, its `-wal` and `-shm` sidecars and `state/operational.initialized`. The next start creates a fresh store. Everything the store held is lost: credential profiles (each owner creates and logs in to them again), sync jobs and their attempts, replay records and the replay index epoch, the CAS entry index, and the admission-attestation index (the attestations stay in CAS; owners admit again what they import from peers). Do this together with the execution-history reset in the epoch entry above.

### version crates/engine/ryeos-scheduler-contract/src/execution.rs::SCHEDULE_SPEC_VERSION
A schedule source is spec version 3: its sealed execution names the identity that owns the schedule, and every key of that identity may update, pause, resume and remove it, while a key of another identity cannot. Registering a schedule is refused the same way, typed by cause (403 for the key, 503 for the node), when the registering key acts for no identity on the node. A schedule source below version 3 names no owner identity, so it is refused and the scheduler does not start over one. Nothing is converted.

Detector: none: `ryeos node upgrade` does not read schedule sources; the scheduler refuses an older source at start with its file named
Operator steps:
- With the node stopped, move `<app>/.ryeos/node/schedules/*.yaml` aside and start the node. Its maintenance schedules are written again from its policy. Register each other schedule again with `ryeos scheduler register`; a project's schedules come back on its next sync.

### version crates/bin/daemon/src/maintenance_schedule.rs::MANAGED_SPEC_VERSION
The node's own maintenance schedules are written at the schedule source's spec version (3, above) instead of a version of their own, and name the node's identity as their owner. Pausing or resuming one is judged like any other schedule: the caller needs `ryeos.execute.service.scheduler/pause` or `/resume` at a scope that reaches the node's identity (scope any for a person's grant), and any other caller is answered as for a schedule that does not exist. Before, any verified caller could pause or resume it.

Detector: none: the node writes these schedules again from its policy at start
Operator steps:
- None beyond the schedule entry above: moving the old schedule sources aside lets the node write its maintenance schedules again.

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

### version crates/daemon/ryeos-node/src/host_runtime.rs::HOST_RUNTIME_BINDING_SCHEMA_VERSION
The daemon's host runtime binding now carries the controller reserve (`controller_reserve_bytes`), so the running daemon gives every job its own memory ceiling: the node memory less the reserve. Setup writes the reserve from the same values as the host association, which moves to schema 6 with it. A host association or runtime binding of an earlier schema is refused, never read. A binding written by an OCI hook carries no reserve, and jobs on such a node get no ceiling of their own.

Detector: D2
Operator steps:
1. Only on a node set up with `ryeos node host setup`; others need nothing. Follow the steps under the host-service association entry above: stop, `ryeos node host retire --confirm --app-root <app>`, set up again with all four values, start. One set-up covers both schemas.

### version crates/daemon/ryeos-node/src/init/policy_profile_identity.rs::POLICY_PROFILE_IDENTITY_SCHEMA_VERSION
`ryeos init` now records, beside the policy generation it installs from a node profile, which profile and the digest of that profile's exact bytes (`.ryeos/node/policy-profile-identity.json`, signed by the node key). `ryeos node upgrade` and `ryeos node doctor` compare it with the profile the new install ships, and plan the policy generation replacement when it changed. A node initialized before this release has no record: its profile is listed as not checked, and the record is written the next time `ryeos init` or `ryeos node reset policy-generation` installs a generation from a profile. A record that does not verify is refused with `node_upgrade_check_failed`.

Detector: D4b
Operator steps:
- None: nothing needs doing on an existing node. To start the comparison on a node with no record, run the node's next policy generation replacement (`ryeos node reset policy-generation --node-profile <profile> --host-class <class> --confirm`).

### node-policy profile release-authority.yaml
The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The release-authority profile's seven release-build recipe grants move from
`ryeos.execute.config.bundle-release/<recipe>` to `ryeos.execute.config.release-execution/<recipe>`;
a release-authority node keeps the old grants until its policy generation is rebuilt from the new profile.
Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
1. On each release-authority node, after installing this release: `ryeos stop`, then `ryeos node reset policy-generation --node-profile release-authority --host-class <the class the node recorded> --confirm`, then `ryeos start`.
2. `ryeos node doctor` passes. Nodes on other profiles do nothing.
3. The same rebuild applies this release's other profile change, the item-listing disclosure swap (`service:items/list` replaces `service:ui/ryeos-ui/items/list`). A policy of your own that discloses the old name must name `service:items/list` instead.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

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

The environment-qualification bundle is re-signed because its Cargo vendor lock intent (`config:development/ryeos/cargo-vendor-lock-intent`) names this release's `Cargo.lock`, which changes in this release: the workspace-internal dependency of `web-tools` on `ryeos-http-egress` (no new external crate), and `serde_json` 1.0.149 to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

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

The `external_content` section reads schema 4: it adds the required table `content_tier` with four fields, `max_entries`, `max_file_bytes`, `max_total_bytes` and `max_manifest_bytes`, the size bounds of the ordinary CAS-content tier, with no default in code. A node whose signed policy lacks the table is refused at load. The shipped profiles carry today's figures (10000, 33554432, 268435456 and 1048576). A figure may be zero, which admits nothing of that kind, and a figure above the large-content format's own bound is refused at load. The four limits that were fixed in code (10000 entries, 32 MiB a file, 256 MiB in all, 1 MiB of manifest) are node policy now, and the constants are gone. Where ordinary content first arrives (an import, a retained result, a launch's content, a workspace output captured as ordinary content), the figures apply: an import whose `limits.max_entries` is above `content_tier.max_entries` is refused naming that field, and a file or total above the tier's figure is refused naming `content_tier.max_file_bytes` or `content_tier.max_total_bytes`; before, such an import was silently cut to the old figures. `content_tier.max_file_bytes` is also the size at which a large-content capture stores a file as one blob instead of chunks. Content already stored is not judged again against a lowered figure: it still reads, and only the large-content format's own bounds apply on a read. A workspace-output capture root now carries a required `effective_blob_file_bytes` sealed at launch; a launch or capture record written by an earlier build is refused at load and the work is re-run. The closures that verify already-stored content (an activation receipt, retained guest-runtime materialization evidence, an effective source binding, a candidate's output capture) now bound a blob by the format's own ceilings instead of the generic 32 MiB closure default, so an ordinary-tier blob above that size no longer makes them refuse.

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

The core bundle is re-signed by eight changes in this release. Installing the release brings all of them: an existing node takes them through the re-init in "Upgrading an installed node from rc.1".

- Recording depth: the protocol kind schema requires a `recording_depth` on every protocol, all the shipped protocols are re-signed with theirs, the runtime and worker kind schemas gain `recording_depths` (the runtime kind also `recording_depth_judged_by`), the worker-execution runtime carries `recording_depth_judged_by: launched_worker`, and the method runtime protocol is opaque. The per-kind effects are in the `kind-schema core/protocol`, `core/runtime` and `core/worker` entries.
- Isolation adapter protocol: the core manifest's isolation adapter declaration moves from `ryeos.isolation-adapter/v17` to `v18`, the protocol that adds the optional target-not-executed status document. The rc.2 adapter and daemon speak v18 and the core bundle is re-signed to declare it, so an installed node takes the rc.2 core bundle together with the rc.2 node.
- Signing moved fully into the CLI: the `bundle.sign` service and the two tool items `ryeos/core/sign` and `ryeos/core/bundle/sign` are removed from core, so no daemon or tool path signs with the operator key any more. `ryeos sign <ref>` signs project and user items with the key the CLI selects, and `ryeos bundle sign` signs a bundle source tree; both are local CLI handlers (the core command item `bundle-sign` stays and now dispatches to the local `bundle_sign` handler). Anything that called the removed service or tool items (for example `ryeos execute tool:ryeos/core/sign`) should call `ryeos sign` or `ryeos bundle sign` instead. No step for nodes.
- Item listing (U-6): core gains the read service `service:items/list` (`services/items/list.yaml`, schema `ryeos.read.items.list/v1`) and the core services knowledge item is re-signed to describe it. See `version crates/daemon/ryeos-api/src/handlers/items_list.rs::SCHEMA`.
- Tool files: the `tool` kind schema no longer lists `.json` as a tool file extension, and the item-authoring and signing knowledge items were re-signed with it. See `kind-schema core/tool`.
- Roles: core gains the `role` kind (`kind-schema core/role`), and the `node` kind no longer treats `node/roles/` as node config (`kind-schema core/node`). See those entries.
- The full role: core ships `node/roles/full.yaml`, a role item holding every capability (`*`) at scope any for a key not held in a browser's non-extractable store (custody `file`, `hardware_store` or `node_volume_file`). It is data: an owner may replace the wildcard with a list. No grant names it yet, so no node's answers change.
- The node's own role: core ships `node/roles/node-own.yaml`, a role item for the node's own key holding the acts the node makes on itself that the capability check judges: today only `ryeos.execute.service.maintenance/gc` at scope any, the capability the shipped node policies give the node's own maintenance schedule, for a key held on the node's own volume (custody `node_volume_file`). The node's calls to peers (judged by each peer's grant to this node) and its signatures over receipts and records (not capability acts) are not in it. It is data: an owner may replace the list. No grant names it yet, so no node's answers change.
- Unrecorded reads for the UI: the read services `credential-profiles/list`, `vault/list` and `worker-executions/approvals` declare `record_thread: false` (and `vault/list` and `worker-executions/approvals` also `ui_read_only: true` and `state_access: read_only_existing`), so the browser's views can answer them; a call to them no longer records a service thread. What each answers, and to whom, is unchanged.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node that has no tool authored as a `.json` file. A tool authored as `<name>.json` needs the step in `kind-schema core/tool`.

### kind-schema core/role

New kind: a role is a signed item under `node/roles/<name>.yaml` that names a set of capabilities a grant can take by naming the role. A grant names its roles in `roles`; each named role is read from its item at every request and never kept, so changing a role changes what its holders may do on their next request. A role in the node's own space counts only when the node's own key signed it; a role in a bundle counts under the publisher trust for kind `role`. A request whose grant names a role that is missing, defined twice, untrusted or malformed is refused with `role_unknown`, `role_ambiguous`, `role_untrusted` or `role_field_invalid`, naming the role. Nothing shipped names a role yet.

Detector: D3, D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init from the new bundle tree installs the kind.

### kind-schema core/node

The `node` kind lists `roles` in `excluded_directories`, so files under `node/roles/` are read as `role` items and never as node config.

Detector: D3, D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init from the new bundle tree installs the changed kind.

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

The ryeos-ui bundle is re-signed. The UI's own item-listing wrapper (`service:ui/ryeos-ui/items/list`), its item-titles config and the reader of that config are deleted; the surfaces and the presentation ceilings name the core read `service:items/list`; six views rebind to the core list's rows; the picture, surface, theme, view and view_set kind schemas gain a `display_name` block (see their entries). The view kind schema closes `widget` to the drawn widgets and adds `hero`, and the frame contract (`frame-v2`) documents them; the Home overview tab shows a hero view. The three `projects/add` service items (`service:projects/add`, `service:ui/projects/add`, `service:ui/ryeos-ui/projects/add`) are now signed `operator_only`: registering a project root from the browser is the configured operator's own local seat alone, judged on every call. A hosted-lane seat (even of the operator's key), a member's seat and any other key's seat are refused with `service_refused` before anything is written; no browser-session ceiling gains a capability for it. Their answer is the operator's alone, so they no longer declare a principal tier. Recorded service acts that write no project (Decline, Accept) run from a projectless browser seat under explicit projectless authority.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1".
- A surface or view of your own that read `service:ui/ryeos-ui/items/list` must read `service:items/list` instead, and be re-signed.
- A config of your own at `config:ryeos/ui/item-titles` now does nothing: move its names into `display_name` blocks on the kind schemas (see the kind-schema entries) and remove it.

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

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile central-host.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile contained-workflow.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core-knowledge.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core-scheduling.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core-workflow.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile development.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile hosted-controller.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile hosted-node.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile hosted-workflow.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile local-inference.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

The profile's `external_content.limits.max_depth` is 12, up from 11: the real local-inference runtime archive nests eleven directory levels below the root a hand import opens, which the old limit refused. Its `max_entries` is 4491, up from 4480: the archive holds 4481 entries and an import adds up to ten. An existing node keeps its policy until its re-init.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile member.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile standard-central-auth.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile standard.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### version crates/daemon/ryeos-api/src/handlers/items_list.rs::SCHEMA

The core read service `service:items/list` answers on the schema `ryeos.read.items.list/v1`: the items the caller's reader may resolve, on the shared read envelope, with the caller's own project space when a project is named. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes. Callers of the removed UI wrapper use `service:items/list`.

### version crates/daemon/ryeos-api/src/remote/descriptor.rs::REMOTE_DESCRIPTOR_VERSION

The signed remote descriptor is version 3: it adds `issued_at`, `protocol_versions` and `serves`, and its `descriptor_id` is the `sha256:` hash of the signed text. A version 2 descriptor is refused with `remote_descriptor_malformed` and the cure (export a new one); there is no reader for it. The same release gives the vault fingerprint one wire form, `sha256:<hex>`: a descriptor carries it tagged, the live `/public-key` answer reports it tagged, and the comparison is exact, so a bare value never matches a tagged one. Two consequences follow. A remote you configured with `ryeos remote configure` on an earlier release stored the bare fingerprint its old `/public-key` answered, and this release refuses authenticated contact with it until it is configured again; `ryeos node upgrade` finds such a pin. A node on this release also refuses a peer that still answers a bare vault fingerprint, so both ends of every remote must run this release. A node can now publish its own descriptor to anyone without a key at `GET /published/node`; the route stays off unless the node's signed `public_routes` policy names `published/node`.

Detector: D8

D8 reads each stored remote pin's vault fingerprint (a pin whose `remote.vault_fingerprint` is not written `sha256:<hex>` is a finding); such a pin no longer loads (`remote_pin_invalid`), and `ryeos node upgrade` lists it with the cure below.

Operator steps:
1. On every remote's node (on this release), export a new descriptor: `ryeos remote-descriptor --name <name> --url <url>` (add `--issue` to keep it for `GET /published/node`).
2. On every node that pins or configured that remote, pin the new descriptor with `ryeos remote pin <name> --descriptor <file>`, or run `ryeos remote configure` again, so the stored vault fingerprint is the tagged one.
3. Upgrade both ends of a remote before relying on it: a node on this release and a peer on an earlier one refuse each other.

### version crates/daemon/ryeos-api/src/handlers/grants_list.rs::SCHEMA

The core read service `service:identity/grants/list` answers on the schema `ryeos.read.identity.grants.list/v1`: the node's authorized-key grants on the shared read envelope. The operator sees every grant and who granted it; any other verified key sees only the grants of keys with its own owner, without the granting authority. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes.

### node-policy section authority_change.rs

New policy section `authority_change` (schema 1), required in every node policy generation. It declares three starting statements about what happens when authority changes, each required with no code default: `run_on_grant_narrowing` (`next_step` or `at_once`: what happens to a run in progress whose owner's grant is narrowed or withdrawn), `node_may_be_sealed` (whether an act that would leave nobody able to issue grants or change roles is allowed) and `one_key_change_delay_secs` (seconds a high-impact change signed by one key waits; 0 is no wait). A body that omits a field is refused with `authority_change_field_missing` naming it, and a value the field does not take with `authority_change_field_invalid`. The shipped profiles state `at_once`, `false` and `0`: revoking a grant already cancels the work its authority covered, and no delay or sealing refusal exists today. Nothing reads the fields yet: later rows read them.

Detector: D4, D4b

Operator steps:
- On a node initialised on this release's profiles there is nothing to do: the section is already in its policy generation.
- A node whose policy generation lacks `authority_change` refuses to start naming the missing section. Take the shipped value by resetting the policy generation from this release's profile (`ryeos node upgrade` adopts it with `--reset-section authority_change`; by hand, `ryeos node reset policy-generation`). The reset replaces the whole generation, so re-apply any section you had applied yourself afterwards.

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/authority_change.rs::CURRENT_SCHEMA

The schema number (1) of the new `authority_change` policy section; see the entry for that section.

Detector: none: the first schema of a section no earlier release wrote to a node
Operator steps:
- None: this is the number the new section is read at; the section's own entry carries the steps.

### node-policy section authority_log.rs

New policy section `authority_log` (schema 1), required in every node policy generation. It declares the node's authority log retention: `body_retention_days` (how long an entry's body, its actor, subject and act, is kept), `envelope_retention_days` (how long the chain of envelopes every identity on the node may read and pin is kept, at least the body window) and `max_bytes`. Envelopes past their window are dropped behind a signed checkpoint entry that names the last dropped envelope, so the kept chain still verifies; nothing inside either window is dropped to meet `max_bytes`, and a log over it is reported instead. The shipped profiles keep bodies 90 days, envelopes 400 days and set 256 MiB. A first initialization writes the log's first entries, one per genesis grant.

Detector: D4, D4b

Operator steps:
- On a node initialised on this release's profiles there is nothing to do: the section is already in its policy generation.
- A node whose policy generation lacks `authority_log` refuses to start naming the missing section. Take the shipped value by resetting the policy generation from this release's profile (`ryeos node upgrade` adopts it with `--reset-section authority_log`; by hand, `ryeos node reset policy-generation`). The reset replaces the whole generation, so re-apply any section you had applied yourself afterwards. An existing node's log starts empty; its genesis grants are not written back into it.

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/authority_log.rs::CURRENT_SCHEMA

The schema number (1) of the new `authority_log` policy section; see the entry for that section.

Detector: none: the first schema of a section no earlier release wrote to a node
Operator steps:
- None: this is the number the new section is read at; the section's own entry carries the steps.

### version crates/daemon/ryeos-api/src/handlers/authority_log_read.rs::SCHEMA

The core read service `service:authority-log/read` answers on the schema `ryeos.read.authority-log/v1`: the node's signed authority log head, its newest checkpoint, and the envelopes from a pinned sequence (`from`, at most `limit`, `more` when the answer was cut), so a client can check its pinned head for a rollback or a fork. A caller holding `ryeos.execute.service.authority-log/read` gets every envelope; each entry's body is shown only where that capability reaches one of the entry's parties (its actor or subject) through the caller's grant: scope own shows the acts the caller's own identity took part in, scope any shows every body, and a body past the retention window is shown to no one. `ryeos node authority-log check --pin-file <path>` is the client of this read: its first run pins the node's public key and head in the pin file (keep it off the node's volume); each later run verifies the head with the pinned key, reports `authority_log_rollback`, `authority_log_fork`, `authority_log_node_key_changed`, `authority_log_pin_trimmed_early` or `authority_log_unverifiable` and exits non-zero, and moves the pin only when the log extends it (or an honest trim, `authority_log_pin_trimmed`, passed it). Node maintenance (`ryeos maintenance gc`) now applies the `authority_log` retention and reports `authority_log_bodies_removed`, `authority_log_envelopes_dropped` and `authority_log_over_size`. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes.

Stopped-node grant changes are authority acts. `node.authorize-client`, `node.authorization.revoke` and `node.reset.authorization` write their files together with one authority log entry per act: `grant_issue`, one `grant_withdraw` for each grant a revocation withdraws (its tombstone, then the grant file's removal), and `authorization_reset` for the whole new grant directory. Each act's new files are staged under the authority log's `pending/` directory before its entry is appended, so a crash leaves one answer: the next offline pass, before it applies any request, finishes an act whose entry was logged and drops one whose entry was not, and applies nothing (`AuthorityActTorn`) when the files hold neither the act's before nor its after. A revocation rerun that finds a grant already withdrawn writes nothing. The daemon settles a staged act the same way at start, before it serves. An act's entry carries the envelope window the log's signed head already states, so offline revoke and reset work on a node whose policy generation does not load; trimming the authority log waits for a policy that loads. A grant directory that holds anything but regular files is refused by the reset (`authority_act_tree_not_flat`).

Detector: none: no stored record changes shape; the log gains entries
Operator steps:
- None.

Core now ships a signed role `mcp-server` (`node/roles/mcp-server.yaml`) for the MCP server's key: `ryeos.execute.service.threads/list`, `threads/get` and `threads/result`, each at scope own, and nothing else, so the server reads only the threads it started and is refused launching, granting, endorsing and cancelling with a missing-capability error. Grant a new MCP key by this role (the integration page says how); a key granted by scopes before this release keeps working unchanged, and no migration is made.

Detector: none: a new role item; no stored record changes
Operator steps:
- None: existing MCP keys keep their grants. To move a key to the role, authorize it again naming the role.

A graph run now records its state variables beside each checkpoint, and the new read `threads/graph-state` (capability `ryeos.execute.service.threads/graph-state`, judged at the owner of the thread like the other thread reads) returns them at a step, while the graph runs and after it ends. The step is optional: without it the latest recorded step answers. A step that was retried answers with its latest attempt and names it (`retry_attempt`). A state larger than the graph runtime item's `walker_limits.step_state_max_bytes` (shipped as 16384) is not recorded: the answer carries `state_omitted` with its size in bytes. A thread that recorded no state answers `graph_state_not_recorded` and a step it never recorded `graph_step_not_found`, both 404. The graph runtime item now requires that bound and a graph launch is refused without it; a graph run that was already in flight when the node updates records no state until its next checkpoint under the new runtime.

Detector: none: a new event type and a new read; no stored record changes
Operator steps:
- Grant `ryeos.execute.service.threads/graph-state` to any key that should read graph state; the operator's full grant holds it already.

### version crates/engine/ryeos-engine/src/authority/trust/publication.rs::STORE_SCHEMA_VERSION

The publication store version that holds a stored publication with its sealed `owner` and `signer` and a tombstone with `retired_by`. A version 1 stored publication or tombstone is refused when the store is read, never converted.

Detector: D7
Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Move the old store aside: `<app>/.ryeos/state/publications/`.
3. Start the node, freeze each export again with `ryeos publication freeze` and publish it again; a link printed before the change stops verifying, so re-share the new one.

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

The core bundle is re-signed by eight changes in this release. Installing the release brings all of them: an existing node takes them through the re-init in "Upgrading an installed node from rc.1".

- Recording depth: the protocol kind schema requires a `recording_depth` on every protocol, all the shipped protocols are re-signed with theirs, the runtime and worker kind schemas gain `recording_depths` (the runtime kind also `recording_depth_judged_by`), the worker-execution runtime carries `recording_depth_judged_by: launched_worker`, and the method runtime protocol is opaque. The per-kind effects are in the `kind-schema core/protocol`, `core/runtime` and `core/worker` entries.
- Isolation adapter protocol: the core manifest's isolation adapter declaration moves from `ryeos.isolation-adapter/v17` to `v18`, the protocol that adds the optional target-not-executed status document. The rc.2 adapter and daemon speak v18 and the core bundle is re-signed to declare it, so an installed node takes the rc.2 core bundle together with the rc.2 node.
- Signing moved fully into the CLI: the `bundle.sign` service and the two tool items `ryeos/core/sign` and `ryeos/core/bundle/sign` are removed from core, so no daemon or tool path signs with the operator key any more. `ryeos sign <ref>` signs project and user items with the key the CLI selects, and `ryeos bundle sign` signs a bundle source tree; both are local CLI handlers (the core command item `bundle-sign` stays and now dispatches to the local `bundle_sign` handler). Anything that called the removed service or tool items (for example `ryeos execute tool:ryeos/core/sign`) should call `ryeos sign` or `ryeos bundle sign` instead. No step for nodes.
- Item listing (U-6): core gains the read service `service:items/list` (`services/items/list.yaml`, schema `ryeos.read.items.list/v1`) and the core services knowledge item is re-signed to describe it. See `version crates/daemon/ryeos-api/src/handlers/items_list.rs::SCHEMA`.
- Tool files: the `tool` kind schema no longer lists `.json` as a tool file extension, and the item-authoring and signing knowledge items were re-signed with it. See `kind-schema core/tool`.
- Roles: core gains the `role` kind (`kind-schema core/role`), and the `node` kind no longer treats `node/roles/` as node config (`kind-schema core/node`). See those entries.
- The full role: core ships `node/roles/full.yaml`, a role item holding every capability (`*`) at scope any for a key not held in a browser's non-extractable store (custody `file`, `hardware_store` or `node_volume_file`). It is data: an owner may replace the wildcard with a list. No grant names it yet, so no node's answers change.
- The node's own role: core ships `node/roles/node-own.yaml`, a role item for the node's own key holding the acts the node makes on itself that the capability check judges: today only `ryeos.execute.service.maintenance/gc` at scope any, the capability the shipped node policies give the node's own maintenance schedule, for a key held on the node's own volume (custody `node_volume_file`). The node's calls to peers (judged by each peer's grant to this node) and its signatures over receipts and records (not capability acts) are not in it. It is data: an owner may replace the list. No grant names it yet, so no node's answers change.
- Unrecorded reads for the UI: the read services `credential-profiles/list`, `vault/list` and `worker-executions/approvals` declare `record_thread: false` (and `vault/list` and `worker-executions/approvals` also `ui_read_only: true` and `state_access: read_only_existing`), so the browser's views can answer them; a call to them no longer records a service thread. What each answers, and to whom, is unchanged.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1" for a node that has no tool authored as a `.json` file. A tool authored as `<name>.json` needs the step in `kind-schema core/tool`.

### kind-schema core/role

New kind: a role is a signed item under `node/roles/<name>.yaml` that names a set of capabilities a grant can take by naming the role. A grant names its roles in `roles`; each named role is read from its item at every request and never kept, so changing a role changes what its holders may do on their next request. A role in the node's own space counts only when the node's own key signed it; a role in a bundle counts under the publisher trust for kind `role`. A request whose grant names a role that is missing, defined twice, untrusted or malformed is refused with `role_unknown`, `role_ambiguous`, `role_untrusted` or `role_field_invalid`, naming the role. Nothing shipped names a role yet.

Detector: D3, D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init from the new bundle tree installs the kind.

### kind-schema core/node

The `node` kind lists `roles` in `excluded_directories`, so files under `node/roles/` are read as `role` items and never as node config.

Detector: D3, D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": its re-init from the new bundle tree installs the changed kind.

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

The ryeos-ui bundle is re-signed. The UI's own item-listing wrapper (`service:ui/ryeos-ui/items/list`), its item-titles config and the reader of that config are deleted; the surfaces and the presentation ceilings name the core read `service:items/list`; six views rebind to the core list's rows; the picture, surface, theme, view and view_set kind schemas gain a `display_name` block (see their entries). The view kind schema closes `widget` to the drawn widgets and adds `hero`, and the frame contract (`frame-v2`) documents them; the Home overview tab shows a hero view. The three `projects/add` service items (`service:projects/add`, `service:ui/projects/add`, `service:ui/ryeos-ui/projects/add`) are now signed `operator_only`: registering a project root from the browser is the configured operator's own local seat alone, judged on every call. A hosted-lane seat (even of the operator's key), a member's seat and any other key's seat are refused with `service_refused` before anything is written; no browser-session ceiling gains a capability for it. Their answer is the operator's alone, so they no longer declare a principal tier. Recorded service acts that write no project (Decline, Accept) run from a projectless browser seat under explicit projectless authority.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1".
- A surface or view of your own that read `service:ui/ryeos-ui/items/list` must read `service:items/list` instead, and be re-signed.
- A config of your own at `config:ryeos/ui/item-titles` now does nothing: move its names into `display_name` blocks on the kind schemas (see the kind-schema entries) and remove it.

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

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile central-host.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile contained-workflow.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core-knowledge.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core-scheduling.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core-workflow.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile core.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile development.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile hosted-controller.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile hosted-node.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile hosted-workflow.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile local-inference.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

The profile's `external_content.limits.max_depth` is 12, up from 11: the real local-inference runtime archive nests eleven directory levels below the root a hand import opens, which the old limit refused. Its `max_entries` is 4491, up from 4480: the archive holds 4481 entries and an import adds up to ten. An existing node keeps its policy until its re-init.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile member.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile standard-central-auth.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### node-policy profile standard.yaml

The profile names `genesis_roles` (`first_holder: full`, `node: node-own`), the roles of the grants a first initialization writes; see "First grants come from the node's genesis". An existing node is not changed: its grants stay as they are.

The profile discloses `service:items/list`, the core item listing, in place of `service:ui/ryeos-ui/items/list`, a UI wrapper this release deletes.

Detector: D4b
Operator steps:
- A node initialised by an earlier build records no offline limits in its init completion and refuses every offline request with `offline_limits_unconfigured` until `ryeos init` is run again on its app root, which records the `offline_limits` this profile names (16 requests, 86400 and 3600 seconds). `node.limits.set` cannot be the way out, because it is itself an offline request.
- None beyond "Upgrading an installed node from rc.1": its re-init replaces the node's policy generation with the profile's.
- A policy you wrote yourself that discloses `service:ui/ryeos-ui/items/list` names a service that no longer exists. Replace it with `service:items/list` and re-sign it.
- The profile now states the required `authority_change` section (`run_on_grant_narrowing: at_once`, `node_may_be_sealed: false`, `one_key_change_delay_secs: 0`); see the entry for that section. A node's policy generation lacks it until it is rebuilt from this profile: `ryeos stop`, `ryeos node reset policy-generation --node-profile <profile> --host-class <the class the node recorded> --confirm`, `ryeos start`.

### version crates/daemon/ryeos-api/src/handlers/items_list.rs::SCHEMA

The core read service `service:items/list` answers on the schema `ryeos.read.items.list/v1`: the items the caller's reader may resolve, on the shared read envelope, with the caller's own project space when a project is named. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes. Callers of the removed UI wrapper use `service:items/list`.

### version crates/daemon/ryeos-api/src/remote/descriptor.rs::REMOTE_DESCRIPTOR_VERSION

The signed remote descriptor is version 3: it adds `issued_at`, `protocol_versions` and `serves`, and its `descriptor_id` is the `sha256:` hash of the signed text. A version 2 descriptor is refused with `remote_descriptor_malformed` and the cure (export a new one); there is no reader for it. The same release gives the vault fingerprint one wire form, `sha256:<hex>`: a descriptor carries it tagged, the live `/public-key` answer reports it tagged, and the comparison is exact, so a bare value never matches a tagged one. Two consequences follow. A remote you configured with `ryeos remote configure` on an earlier release stored the bare fingerprint its old `/public-key` answered, and this release refuses authenticated contact with it until it is configured again; `ryeos node upgrade` finds such a pin. A node on this release also refuses a peer that still answers a bare vault fingerprint, so both ends of every remote must run this release. A node can now publish its own descriptor to anyone without a key at `GET /published/node`; the route stays off unless the node's signed `public_routes` policy names `published/node`.

Detector: D8

D8 reads each stored remote pin's vault fingerprint (a pin whose `remote.vault_fingerprint` is not written `sha256:<hex>` is a finding); such a pin no longer loads (`remote_pin_invalid`), and `ryeos node upgrade` lists it with the cure below.

Operator steps:
1. On every remote's node (on this release), export a new descriptor: `ryeos remote-descriptor --name <name> --url <url>` (add `--issue` to keep it for `GET /published/node`).
2. On every node that pins or configured that remote, pin the new descriptor with `ryeos remote pin <name> --descriptor <file>`, or run `ryeos remote configure` again, so the stored vault fingerprint is the tagged one.
3. Upgrade both ends of a remote before relying on it: a node on this release and a peer on an earlier one refuse each other.

### version crates/daemon/ryeos-api/src/handlers/grants_list.rs::SCHEMA

The core read service `service:identity/grants/list` answers on the schema `ryeos.read.identity.grants.list/v1`: the node's authorized-key grants on the shared read envelope. The operator sees every grant and who granted it; any other verified key sees only the grants of keys with its own owner, without the granting authority. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes.

### node-policy section authority_change.rs

New policy section `authority_change` (schema 1), required in every node policy generation. It declares three starting statements about what happens when authority changes, each required with no code default: `run_on_grant_narrowing` (`next_step` or `at_once`: what happens to a run in progress whose owner's grant is narrowed or withdrawn), `node_may_be_sealed` (whether an act that would leave nobody able to issue grants or change roles is allowed) and `one_key_change_delay_secs` (seconds a high-impact change signed by one key waits; 0 is no wait). A body that omits a field is refused with `authority_change_field_missing` naming it, and a value the field does not take with `authority_change_field_invalid`. The shipped profiles state `at_once`, `false` and `0`: revoking a grant already cancels the work its authority covered, and no delay or sealing refusal exists today. Nothing reads the fields yet: later rows read them.

Detector: D4, D4b

Operator steps:
- On a node initialised on this release's profiles there is nothing to do: the section is already in its policy generation.
- A node whose policy generation lacks `authority_change` refuses to start naming the missing section. Take the shipped value by resetting the policy generation from this release's profile (`ryeos node upgrade` adopts it with `--reset-section authority_change`; by hand, `ryeos node reset policy-generation`). The reset replaces the whole generation, so re-apply any section you had applied yourself afterwards.

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/authority_change.rs::CURRENT_SCHEMA

The schema number (1) of the new `authority_change` policy section; see the entry for that section.

Detector: none: the first schema of a section no earlier release wrote to a node
Operator steps:
- None: this is the number the new section is read at; the section's own entry carries the steps.

### node-policy section authority_log.rs

New policy section `authority_log` (schema 1), required in every node policy generation. It declares the node's authority log retention: `body_retention_days` (how long an entry's body, its actor, subject and act, is kept), `envelope_retention_days` (how long the chain of envelopes every identity on the node may read and pin is kept, at least the body window) and `max_bytes`. Envelopes past their window are dropped behind a signed checkpoint entry that names the last dropped envelope, so the kept chain still verifies; nothing inside either window is dropped to meet `max_bytes`, and a log over it is reported instead. The shipped profiles keep bodies 90 days, envelopes 400 days and set 256 MiB. A first initialization writes the log's first entries, one per genesis grant.

Detector: D4, D4b

Operator steps:
- On a node initialised on this release's profiles there is nothing to do: the section is already in its policy generation.
- A node whose policy generation lacks `authority_log` refuses to start naming the missing section. Take the shipped value by resetting the policy generation from this release's profile (`ryeos node upgrade` adopts it with `--reset-section authority_log`; by hand, `ryeos node reset policy-generation`). The reset replaces the whole generation, so re-apply any section you had applied yourself afterwards. An existing node's log starts empty; its genesis grants are not written back into it.

### version crates/engine/ryeos-node-runtime/src/node_policy/sections/authority_log.rs::CURRENT_SCHEMA

The schema number (1) of the new `authority_log` policy section; see the entry for that section.

Detector: none: the first schema of a section no earlier release wrote to a node
Operator steps:
- None: this is the number the new section is read at; the section's own entry carries the steps.

### version crates/daemon/ryeos-api/src/handlers/authority_log_read.rs::SCHEMA

The core read service `service:authority-log/read` answers on the schema `ryeos.read.authority-log/v1`: the node's signed authority log head, its newest checkpoint, and the envelopes from a pinned sequence (`from`, at most `limit`, `more` when the answer was cut), so a client can check its pinned head for a rollback or a fork. A caller holding `ryeos.execute.service.authority-log/read` gets every envelope; each entry's body is shown only where that capability reaches one of the entry's parties (its actor or subject) through the caller's grant: scope own shows the acts the caller's own identity took part in, scope any shows every body, and a body past the retention window is shown to no one. `ryeos node authority-log check --pin-file <path>` is the client of this read: its first run pins the node's public key and head in the pin file (keep it off the node's volume); each later run verifies the head with the pinned key, reports `authority_log_rollback`, `authority_log_fork`, `authority_log_node_key_changed`, `authority_log_pin_trimmed_early` or `authority_log_unverifiable` and exits non-zero, and moves the pin only when the log extends it (or an honest trim, `authority_log_pin_trimmed`, passed it). Node maintenance (`ryeos maintenance gc`) now applies the `authority_log` retention and reports `authority_log_bodies_removed`, `authority_log_envelopes_dropped` and `authority_log_over_size`. It is new in this release; nothing stored holds the schema.

Detector: none: a new read service response; nothing is stored under the schema
Operator steps:
- None: a new read service; nothing is stored under the schema and no node state changes.

Stopped-node grant changes are authority acts. `node.authorize-client`, `node.authorization.revoke` and `node.reset.authorization` write their files together with one authority log entry per act: `grant_issue`, one `grant_withdraw` for each grant a revocation withdraws (its tombstone, then the grant file's removal), and `authorization_reset` for the whole new grant directory. Each act's new files are staged under the authority log's `pending/` directory before its entry is appended, so a crash leaves one answer: the next offline pass, before it applies any request, finishes an act whose entry was logged and drops one whose entry was not, and applies nothing (`AuthorityActTorn`) when the files hold neither the act's before nor its after. A revocation rerun that finds a grant already withdrawn writes nothing. The daemon settles a staged act the same way at start, before it serves. An act's entry carries the envelope window the log's signed head already states, so offline revoke and reset work on a node whose policy generation does not load; trimming the authority log waits for a policy that loads. A grant directory that holds anything but regular files is refused by the reset (`authority_act_tree_not_flat`).

Detector: none: no stored record changes shape; the log gains entries
Operator steps:
- None.

Core now ships a signed role `mcp-server` (`node/roles/mcp-server.yaml`) for the MCP server's key: `ryeos.execute.service.threads/list`, `threads/get` and `threads/result`, each at scope own, and nothing else, so the server reads only the threads it started and is refused launching, granting, endorsing and cancelling with a missing-capability error. Grant a new MCP key by this role (the integration page says how); a key granted by scopes before this release keeps working unchanged, and no migration is made.

Detector: none: a new role item; no stored record changes
Operator steps:
- None: existing MCP keys keep their grants. To move a key to the role, authorize it again naming the role.

A graph run now records its state variables beside each checkpoint, and the new read `threads/graph-state` (capability `ryeos.execute.service.threads/graph-state`, judged at the owner of the thread like the other thread reads) returns them at a step, while the graph runs and after it ends. The step is optional: without it the latest recorded step answers. A step that was retried answers with its latest attempt and names it (`retry_attempt`). A state larger than the graph runtime item's `walker_limits.step_state_max_bytes` (shipped as 16384) is not recorded: the answer carries `state_omitted` with its size in bytes. A thread that recorded no state answers `graph_state_not_recorded` and a step it never recorded `graph_step_not_found`, both 404. The graph runtime item now requires that bound and a graph launch is refused without it; a graph run that was already in flight when the node updates records no state until its next checkpoint under the new runtime.

Detector: none: a new event type and a new read; no stored record changes
Operator steps:
- Grant `ryeos.execute.service.threads/graph-state` to any key that should read graph state; the operator's full grant holds it already.

### version crates/engine/ryeos-engine/src/authority/trust/publication.rs::STORE_SCHEMA_VERSION

The publication store version that holds a stored publication with its sealed `owner` and `signer` and a tombstone with `retired_by`. A version 1 stored publication or tombstone is refused when the store is read, never converted.

Detector: D7
Operator steps:
1. Stop the node: `ryeos stop --app-root <app>`.
2. Move the old store aside: `<app>/.ryeos/state/publications/`.
3. Start the node, freeze each export again with `ryeos publication freeze` and publish it again; a link printed before the change stops verifying, so re-share the new one.

The publication policy section is now schema 3 and requires `max_stored` (most publications the store holds, live and retired), `retired_report_days` (how long the capability report lists a retired publication) and `clock_skew_secs` (how far a record's creation time may differ from the node's clock); a policy that omits one refuses to load. The fixed 180-day ceiling on `max_lifetime_days` is gone: the policy's own value is the only bound. The 256-publication cap, the 30-day report window and the 300-second clock allowance are the values every shipped profile now carries, and changing one changes the next publish with no rebuild. The per-request read bounds and the frozen-manifest bounds stay in code: a puller with no node policy applies them before it trusts anything, and a reason sits beside each.

### node-policy section publication.rs

The `publication` section moved from schema 2 to schema 3 with the three new required fields; a stored schema 2 section is refused by number, naming the section.

Detector: D4
Operator steps:
- Run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root); it takes the new section from the node's profile. A node that changed its publication values copies its own into the three new fields afterwards.
