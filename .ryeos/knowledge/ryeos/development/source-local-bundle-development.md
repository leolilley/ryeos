<!-- ryeos:signed:2026-12-23T20:00:59Z:db1263e686b2eb4ed9b615253dc24b7a2229df846ee2ecf100f22b0fc71f955a:ed25519.fxQRpEx3iLcX2vz36YzI2TGqCsD5Zmj478zBEjb70/32XQWHZBoZuF3Q0msFSv9ROxsR6BQ7RXe/LenZ4IZNBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: ryeos/development
name: source-local-bundle-development
title: Source-Local Bundle Development
description: Source-local workflow, project-bundle, realization, and confinement contracts
entry_type: reference
version: "1.33.9"
```

# Source-Local Bundle Development

## Status

The dated checkpoints below preserve observations at their stated dates.
References to temporary ledgers identify historical working notes, which may
have been removed; they are not required inputs or current execution authority.
For later integration, re-read retained node evidence and follow the durable
contracts here, in [operation ownership](development-operation-ownership.md),
and in [the release process](release-process.md).

### Data-driven qualification source migration — 2026-09-29

The source qualification path now accepts a complete selected verifier input
set. The policy-derived subject is joined to exact auxiliary Root selections;
Cargo-vendor uses `verifier-platform`, and release checkers use `python`.
Normal composition authenticates every slot under the exact snapshot and its
current signed relationship. The pinned finalizer carries the existing
snapshot resolver through dependency qualification revalidation. The historical
single-subject description below records the earlier implementation.

Portable/native calibration and Core/substrate/native qualification stages use
the dedicated protected launch instead of ordinary COW qualifier execution.
They capture the publisher-authorized recipe overlay, verify its exact recipe
digest, compose the full verifier inputs, then require the protected owner's
checker and prepared selections to match. Build/capture still produce through
their ordinary COW Graphs. A successful ordinary Tool execution remains
insufficient to publish qualification evidence.

Platform provenance and static-link file expectations now have closed signed
policy profiles. Complete examples remain in the authored Standard policy
Configs, with checker/consumer rules in
[remote development and qualification](remote-development-and-qualification.md).
Supported data changes require new signed identities and affected
requalification; they preserve the checker artifact after the initial migration.

This records source support for later integration. The dated live evidence
below retains its original scope; it does not prove this source generation
installed, qualified, calibrated or activated. Requalify changed checker/policy
identities against retained subjects and reassess dependent release closure
eligibility. Unchanged subject bytes alone do not require a rebuild.

### Two signed static-input profiles, disposable-node proof — 2026-09-30

The A and B source profiles have now each produced a captured product and an
authority-issued qualification on separate disposable nodes. Both admitted launch capsules
name the same signed verifier source-content digest
`0a58066032b2bbb6a9e24536be0ea7f30c64d11f48493dc40d9125f5296efc5f`.
Their signed policy definition digests differ: A
`8c3ebbcabfaf71430c36083d318cac70ccece2dab52d83a64c793ebe8695ddef`,
B `0ea2da773cde1fcead2852e22a2077fa5f8d4b036778c53f74f86c1904a659e6`.
The complete exact-program hashes differ because selected subject and policy
parameters are part of that identity; identical checker source does not imply
identical admitted execution.

A direct comparison of the two retained verifier capsules also confirms one
admitted checker implementation across the profiles: both bind executable
content hash `1cc5c3f502179e2a4befae29658fb109102effefc75742893aa4a449fd3fbb03`,
the same signed Tool source identity, runtime identity and protocol identity.
They are distinct protected executions. Their admitted parameter digests,
execution-plan hashes, exact-program hashes, terminal snapshots and settlement
witnesses differ with the profile, subject and node. This is evidence that the
checker artifact was reused under changed signed data, not that an earlier
verifier run or its qualification was reused.

| Profile | Exact subject manifest | Captured witness | Issued qualification |
| --- | --- | --- | --- |
| A, 11 files / 9,989,612 bytes | `e16652fd10ff718182fe2b09fd8a4c913fc8c994baacf833e3e6a29a69750ebf` | `604a16cd72af3c6d6aecfea3e95dae015217929da723bc9c039137e6beace785` | `889f29f22efb6a907bf60d61f2d00131bfa685cb0f49b1bbec667eebf0ee31c3` |
| B, 12 files / 9,990,972 bytes | `2d949d2079ffa86459ccba2960b73332893aa9adebb0fb65b1f9e4d0576b5ff1` | `8eff4fe35af8654236e5965cd28e93c5695d06ef68c811cc97ed0fc08bf8c26c` | `adbba4cdd6f6b91abe6ecd75e6375e2be82c37b4781bc96bbc9703c30c2689c4` |

Each admitted launch capsule binds a fresh completed protected verifier thread, exact pinned
project snapshot, and `trusted_process_group_absent` settlement. Each reports
`compiler_execution_proven: false`: this is an independent checksum-closure
qualification, not native compiler execution or bundle release. The B run
used the corrected A daemon with the signed B candidate data; do not call it
a coherent rebuilt B host package. The B signed overlay and checker are now
retained in `tests/fixtures/static-link-inputs-b/`; its real 12-file export
passed signature, producer-copy, and verifier-inventory checks, including A
profile rejection. Actual `native-build` and `core-seed-build` consumers each
require Python, platform, Cargo-vendor and static-link-inputs selections, so
positive A/B consumer admission and swapped/stale rejection remain open.

The isolated qualification rehearsal branch joined the original source cut
with committed `next` tip `4c5e9305f` at `5450b0b5a`. The operational A daemon
and signed bundle set still come from the earlier pinned `ce23b1749` source;
the merged generation has passed format, focused contract compilation, the
B fixture check, and release-mode `cargo check` for `ryeos-app` and `ryeos-api`.
It has not been rebuilt as a daemon, signed, installed or qualified. The
disposable A node refused composition of only the qualified static-input
selection for `native-build`: its signed Graph requires all four slots, and
no consumer binding or build resulted. An epoch-71 recovery daemon probe from
clean source `5cc0b240a` was interrupted during Thin LTO at the shared disk
floor; it produced no binary. A later inventory found a pre-existing release
daemon binary at revision `3228a87c3477`, whose source declares runtime epoch
71. Its measured SHA-256 is
`0ab9dde9e911ab07caae0ad20fee48e6c21a7013b2ebb5a6bdc9a398d95acc54`;
an exact hardlink is retained in the isolated rehearsal worktree. Its
read-only policy preflight against the real node passed. This is a candidate
for preserving predecessor execution history, not evidence that it can reopen
the entire retained node under the currently installed bundles. The real
node's runtime database was copied byte-for-byte for offline recovery
inspection, but no recovery or reset has occurred.
An ephemeral copy-on-write overlay probe then confirmed the direct limitation:
the epoch-71 daemon refuses the newer installed `render-sandbox` manifest
before opening the runtime database. Hiding that bundle and its node
declaration only inside the overlay fails the signed init completion record's
bundle-set check. This is not a valid rollback. A coherent predecessor source
generation or a separately reviewed offline extraction would be required to
use the old binary for history preservation; neither has been established.
The real bundle files and runtime database remained unchanged after the probe.
The real release-authority node remains stopped on runtime schema epoch
71-to-78 incompatibility. The read-only exact-epoch reset preview identified
12 thread-chain heads and 36 chain artifacts for retirement while preserving
project HEADs; authorization to retire that live history is pending. No real
release qualification, publication, transfer, activation or recovery claim
follows from these disposable proofs.
Read-only inspection of the preserved epoch-71 runtime database found 12
thread rows with no live PID or workspace, two finished failed launch plans,
two launch epochs, and settled singleton guards; its live and preserved
database hashes still match. That narrows the runtime-row uncertainty, not the
signed chain or scheduler history loss. The `71 -> 78` reset preview belongs
only to the currently installed binary: the qualification source declares
epoch 80 and committed `next` declares epoch 89. Repreview against the exact
final installed binary and its epoch before any reviewed reset; do not perform
an intermediate reset merely to reach epoch 78.

A read-only audit of that node's retained build-input capsules found that its
installed GNU Python qualification policy is byte-identical to current source,
while its platform, Cargo-vendor and static-input policies are predecessors.
The retained platform capsule claims `development_platform_abi_v1`, whereas
current release consumers require `development_platform_profile_v2`;
Cargo-vendor changes from policy v1 to v2 even though its claim names remain;
static inputs change from a v1 claim to the current profile v2 claim. Those
four old admitted launch capsules are not a current four-slot release input set. Re-admit and
requalify affected exact retained products under current signed authority;
unchanged product bytes alone are not a reason to rebuild them.

A later read-only inventory confirmed the predecessor Python, platform and
Cargo-vendor witnesses and their referenced CAS objects remain present. They
are not a transfer shortcut for the disposable A/B proof. Product receipt
requires the same operator identity at origin and receiver; release authority,
A and B have different operators, and no surveyed app root shares the release
operator. The platform product also has five large-content sidecars that the
current product-transfer path rejects. Raw byte import would make local inputs,
not local product testimony. A/B must produce and qualify their own product
closures under their operators unless an explicit cross-operator and
large-content migration contract is implemented. The retained origin objects
remain preservation evidence for release-authority recovery.

Disposable A and B now each retain completed signed Standard activations and
node-local installed-bundle bindings for the exact raw authoring-source
manifest `c66ac1c984e0793416106cd2fefa1a45d1b00c17b5865ff751e41594a3d39857`
and GNU archive manifest
`ec7d4a2a749b0b709dabca0a7919c3a897a9b671be56332b67a659b6bd82cac6`.
Both nodes were stopped cleanly after receipt verification. This resolves the
first missing input bytes on both nodes; the prepared-inputs and GNU runtime
producer chains still require a clean final source generation, new snapshots
and their own protected qualification evidence. The activation receipts are
recorded in the disposable A operational handoff.
Both nodes also independently verified and materialized the retained Stage0
archive, then imported its exact 19,551-entry, 1,026,378,565-byte
`large_content` manifest
`b74b15f0877a2c4941e8bb5660b9f827091aeeb2b2a50b00311101c903895c00`.
Each separately imported raw registry bytes and obtained pinned manifest
`9de036779fbc33f8e33bc5068a286ac27813e80586d1b766ee7db99a1fa7a2e8`.
The four durable staging coordinates are retained in the A operational
handoff. Neither import grants pinned-project use, compiler execution,
product provenance or qualification; bind these exact local stages only after
the final clean source snapshot is installed and admitted on each node.

The original local command, state-root, signing, and bundle-smoke workflow is
implemented. The project-bundle and development-realization sections below
also record source-authored work that still has the explicit artifact,
runtime-root, signing, and qualification gates they name. They must not be read
as evidence that remote build/test execution is already available.

For continuation of the native release proof, start with the dated checkpoint
below and `development-operation-ownership.md`. Historical successful compiler
or binding evidence elsewhere in this document is not evidence for a newly
produced platform identity.

### Release-authority profile integration checkpoint — 2026-09-28

The current execution-policy schema requires a nullable producer ceiling.
`release-authority` must explicitly admit bounded, signed bundle-release
producers; `bundle-source` explicitly denies producer admission. Both signed
profiles now use execution schema 4, and the source-profile regression test
covers all ten declared init profiles. The focused policy/profile test and
`scripts/pkg/test-bundle-sets.sh` pass. This closes a test-coverage miss from
branch integration: the prior Rust test covered eight profiles and omitted
both role-specific profiles.

The release-authority ceiling matches the explicit bounded values already used
by `standard` and `development`. It is an operator-authored initial node-wide
ceiling, below structural producer maxima but not derived from per-recipe
measurements. Keep that distinction visible through qualification; do not
describe the current limits as measured recipe budgets.

The latest focused `release-authority` package population succeeded without a
substrate-image rebuild. Before installation, read-only validation found that
the running authority app root still has Core v11 while the candidate source
uses Core v12, and its existing policy generation is behind the current
execution schema. Do not retry qualification against that installed state.
The updated signed `release-authority` source profile has not yet been
installed; the next step is its scoped install with explicit policy-generation
replacement, then verify strict preflight, daemon readiness, host supervision,
and exact executable hashes. Preserve the full consumer and bundle-source
nodes. Implementation details and candidate hashes at that checkpoint were recorded in
`.tmp/bundle-release-execution-closure-implementation-plan-20260921.md`.

The first install then stopped at prospective source admission because the
published Core manifest required isolation adapter v12 but the adapter payload
was retained from an earlier generation and only spoke v11. The targeted
population's explicit Cargo list had omitted
`ryeos-lillux-isolation-adapter`; the population script therefore preserved the
old static binary. The correction rebuilt only that package and republished
the selected release-authority set without rebuilding the substrate image.
The Core payload hash and Cargo artifact hash both equal
`407ae8612e9fa4c8b28a930f9163a155cb0e4fd8e42c9e41a45be1e9bc13449b`; a sealed
inspection request to the published binary returned protocol v12. Because the
failed installer exits before daemon restart and host-upgrade completion, first
inspect the exact node and host-upgrade state. That read-only command is staged
in Clip-Kiwi secondary slot #1; do not retry installation until its output is
reviewed.

### Constrained publisher deployment boundary — 2026-09-24

The current release-authority source population builds
`ryeos-bundle-publisher`, but a successful Cargo build alone does not provide
the durable executable that `authority-measure` must observe. The
release-authority local install now owns a local measurement copy at
`/usr/bin/ryeos-bundle-publisher`. This is a host support artifact, not a
signed bundle payload or a general node/substrate image member. The constrained
publisher remains a separately operated key-bearing process; its service
deployment supplies the publisher key, bearer, policy, and publication CAS.
Its startup hashes `/proc/self/exe` and must match both the measured artifact
digest and the fixed operation-definition digest. A separate service host is
valid only when it runs byte-identical executable content. The measured
pathname does not claim the same host, inode, or running process.

The publisher executable is host-scoped: installing another app-root bundle
set neither installs nor removes it. This avoids coupling publisher process
lifecycle to one node's bundle selection. No publisher key is placed in the
release-authority, bundle-source, or consumer app root. Ordinary bundle
publication and consumer activation must not rebuild or replace the substrate
image; publisher-code deployment is a separately managed artifact, not a
bundle-payload update.

This deployment gap was missed because earlier acceptance checks covered
publication code, signed bundle sources, and release-authority node health but
did not trace `authority-measure.publisher_executable_path` through the host
installer and publisher-service deployment. Installing without that trace
would have produced a running but unusable measurement candidate. The
corrected bundle-set mapping and installer preflight the publisher executable
before administrator authorization or node shutdown. Focused tests check that
release-authority refuses a missing candidate while ordinary sets do not
require it. A bounded architecture review confirms that the executable is
excluded from `native_substrate_digest`: node substrate identity covers
`ryeosd` and the CLI, while publication policy separately pins publisher
bytes. Fresh operator evidence confirms the installed CLI, daemon, and
publisher paths are byte-identical to their retained release candidates; the
release-authority daemon is ready under PID 17600, its signed policy preflight
passes, and host-upgrade inspection reports `supervised`. The scoped app root
contains the exact eleven signed refs. The publisher has not been measured and
no publisher service has been started. The same host check found two separate
remote-development Docker containers restarting with exit 70; preserve them
and inspect non-secret state before deciding whether they are relevant to
bundle publication. Neither is established as the bundle-source service.

Additional historical execution notes were recorded in section 0 of
`.tmp/bundle-release-execution-closure-implementation-plan-20260921.md`.
Current local release-authority candidates are `ryeosd` SHA-256
`8092dec603a7edb3210bc5e18a6969dad8935cdd6bde6004eb671522216ee102`, CLI
`db96b2137de1ae2548e8b616da51463940cbc591d4ae9a56fde852415c132096`, and
publisher `f191ed3bb693fda203e789e577db374087b303c6129f508622fb4fcac422dcd9`.
The scoped `ryeosd` population installed those exact daemon/CLI candidates
without resetting policy; initialization explicitly preserved the existing
signed node-policy generation, strict policy preflight exited successfully,
and release-authority is running supervised on 127.0.0.1:7401. Do not reset
policy. The preceding clean source head
`b6885229171eb40ab9af0fd825a48bf5aa14c2f20496fd4c87a21611e29965e3` advanced
to `150d7a17e0c7bf2a8014126f66a32526624cb073068f135e6ad4bab5c43b77e3` after
the retained-terminal correction and knowledge update (3,296 entries; tree
hash `3c6cb8d1374cfee92b6dd4394bd099fa7f6a6bfd84263c76fbea1aa19506d60dcc38`).
The follow-up status reported a complete scan, `dirty: false`, and unchanged
effective-policy hash `a4f959db8559b9b19707431477e20557d06c1a5a136897fa610dac4199021894`.
Snapshot status also found the independently added
`.ryeos/knowledge/ryeos/future/nested-execution-ownership-and-evidence.md`; leave
that file untouched and include the present worktree state in the next
operator-authorized RyeOS source snapshot. Its bytes were included in the new
head, unchanged; do not edit it in this release task. The four exact retained
qualification pairs are inputs to the calibration's current-node attestation,
witness, producer-recipe and policy checks.

The first calibration attempt on source head
`3bacd88d08efebb0185f6f67bca81cdaa926a4c067b4fe30835e68b07838e4db` failed
before any lane at the CAS capacity reservation: 2,313,879,552 bytes were
required and 1,443,823,616 observed. This is a precondition/resource failure,
not evidence against any retained product, qualification or lane. The scoped
release-authority GC dry-run found only 11,306,865 bytes reclaimable and
preserved all nine rooted large objects. The focused API test had generated
5.9 GiB in this checkout's `target/debug`; after confirming `CARGO_TARGET_DIR`
was unset and the protected
`.worktrees/external-candidate-execution/target` was a different path, only
this main-checkout dev-profile cache was removed. `target/release` and the
other worktree's build data were left intact. `/home` now has 6.6 GiB free,
and source status for head `3bacd88d08efebb0185f6f67bca81cdaa926a4c067b4fe30835e68b07838e4db`
remains clean. Record this recovery checkpoint in a fresh ProjectSnapshot
before retrying the one-shot calibration.
Calibration, measured policy application, authority/catalog bootstrap, data
and native publication, cross-node activation, restart/recovery, unaffected
consumer behavior, and exported-closure acceptance remain unproven.

### Bundle-source schema-cut source closure — 2026-09-24

The first reset attempt used the checkout's `bundles/` root before
`bundle-source` had a published generation. `ryeos-node::init::discover_bundles`
intentionally admits only immediate children with `.ryeos/manifest.yaml`; the
source tree had that file for `core` and `central-auth`, but only
`.ryeos/manifest.source.yaml` for `bundle-source`. Init reserialized the existing
public identity and pinned trust before discovery failed, but did not replace
policy or install bundles. This failed attempt was not side-effect free.

The correction was the canonical RyeOS `ryeos-core-tools build` operation on
only `bundles/bundle-source`, using the already-published byte-identical
`bundles/core/.ryeos/bin/x86_64-unknown-linux-gnu/ryeos-core-tools` and
`bundles/core` as registry. `--owner` is a display/trust label, not key
selection: the publisher reads the signing key from
`$RYEOS_APP_ROOT/.ryeos/node/operator/signing/private_key.pem`. Therefore a build
must use an explicitly isolated signing-only app root containing the
authorized Development key and verify its derived fingerprint against source
trust before invocation. This temporary key context is not a node home or a
build environment. Never allow this authoring command to fall back to the
operator's default key. The published manifest signer must be checked after
the build as well.

On 2026-09-24 this published only `bundle-source`; the generated source
manifest hash was
`44a561f2da1b69e9223d9c1baeac7fb0e0567dad1bdeba1d9eb24f9f0768e174`, signed
by Development fingerprint
`741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea`.
RyeOS `bundle-verify` then passed for `core`, `central-auth`, and
`bundle-source` with zero warnings. Verification uses a registered isolation
policy and may create derived data in the app-root verified-code cache; select
a real current node policy context and an execution context permitted to use
that cache. A sandbox ownership rewrite of `/` is not host evidence and must
not be “fixed” by changing app-root ownership.

The stopped bundle-source node's signed policy generation was reset through
RyeOS for exactly `core`, `central-auth`, and `bundle-source`; strict preflight
then passed. Private node-key SHA-256
`78afaf82c8ec271eec30064107caab30db37e8a45c72a4140986a162a3481684` and
substrate-identity SHA-256
`7b6555ebfe3f89dd1098074918efc35e30b532e574812955e99dff181a260bdb` were
unchanged. Init may reserialize the public identity document, so its file hash
is not the invariant. The direct node is now running via `ryeos start` at
`127.0.0.1:7402`; it remains unsupervised (`host-upgrade --inspect: direct`).
This closes only source-node setup. Authority measurement/calibration,
publisher deployment/key custody, catalog bootstrap, publication, consumer
activation, and recovery acceptance remain open in the controlling
implementation plan.

### Full-consumer live boundary — 2026-09-24

The default full app root `/home/leo/.local/share/ryeos` is live at
`127.0.0.1:7400` (PID 307), but it is not yet an eligible current consumer.
Its running process still holds a deleted old `/usr/bin/ryeosd` inode
(SHA-256 `b73544655f1003c8542f385671675e7727fb0185c804c8ccdf02d972bb029c12`),
while the replaced installed path is the newer candidate. Strict current
policy preflight rejects its schema-1 publication section; explicit
schema-cut preflight succeeds; host-upgrade inspection reports `direct`.
Its substrate identity is still image digest
`sha256:be21e37940c7f75d84285361aeeb28b3f967b6affd5651a99d3c141dceac729b`,
protocol 1, profile `full`; its installed directory names match the ten
members of the signed `full` profile, but the signed ref contents still need
verification. All ten source bundles selected by the signed `full` profile
have passed `bundle-verify` under release-authority's current isolation policy
with zero warnings; this verifies source candidates, not the consumer's
installed refs.

Updating it is not merely rerunning preflight: `ryeos node reset
policy-generation` replaces one complete signed policy generation and exact
bundle inventory, and its lifecycle contract requires a stopped node. A stop,
reset, and restart would interrupt this default live app root. Do not stop it
without an explicit maintenance window or an independently confirmed
alternate consumer. Replaced executable paths do not change already-running
process images; inspect `/proc/<pid>/exe` and hash the live inode when checking
what code a node actually runs. The controlling execution plan records this
as a current gate; it is not permission to reset the node.

### Calibration manifest authority correction — 2026-09-24

The most recent calibration failure was initially attributed to Core seed, but
the execution trace proved that it stopped in the portable `bundle-release`
lane; no native or Core-seed Graph ran. Service root
`svc-1790212482057-83105957` failed at portable Graph
`T-869ff0cc-637c-adb5-1f4d-1287093873a5`, Tool child
`T-b2ca7805-8057-a27f-389b-ce683a7d6b59`. The portable candidate manifest was
normalized JSON (`7c696fd7…`), derived from the typed manifest admitted in
`release_input`. The failure message named the shared helper's Core source
snapshot comparison; it did not prove the Core producer ran.

The mistake was treating the checked generated `.ryeos/manifest.yaml` body as
authority for every lane. RyeOS's current source authority is the exact
`ProjectSnapshot` plus `manifest.source.yaml` and current kind schemas. Portable
and native candidates are valid when their parsed, closed `BundleManifest`
equals that source-derived materialization; normalized JSON is an allowed
serialization, and the exact validated candidate bytes are what calibration
signs. Core seed has an additional producer contract: its candidate must also
match the exact unsigned body of the checked generated Core manifest, while
still equaling the current source-derived typed manifest. The Core byte rule
must never be applied to portable/native lanes.

This boundary exposed a review failure: the helper's Core-only name and
assumption were shared by all calibration lanes, while review followed the
Core producer output rather than tracing the actual portable service/Graph/Tool
chain. The correction separates the lane authority in the generic manifest
calibrator and adds focused tests for normalized derived manifests, stale
generated non-Core manifests, semantic mismatch, and Core exact-body plus
semantic equality. Focused Rust tests exercise both lanes end-to-end, check the
signed manifest body and signature against the output tree/evidence hash, and
reject mismatched lane evidence. The five focused Rust tests, five static
calibration asset tests, API compile check, and formatting check pass after an
independent review caught and corrected a stale static assertion. No live
calibration evidence, authority measurement, catalog policy, publication, or
activation resulted. The controlling execution plan records the full trace,
superseded diagnosis, and finite next gates; do not reuse its older source
snapshots after source changes.

### Release-authority ownership/runtime correction — 2026-09-24

The scoped release-authority installation completed; installed daemon SHA-256
is `35bad6870296a592ea18f1fc8488de60e6838b3afead625d0a06fd6e8ccb47f8`
and the node was healthy at `127.0.0.1:7401`. A new calibration on snapshot
`939f71b3a305828b14621ad94c7ad1a136f92127cd091b75e326c35ea7175cf5`
reached native build Tool `T-f595b5e2-bb6d-041e-5756-386903bd326c` and
failed because the qualified isolated Python cannot import `yaml` from the
project-root `scripts/release/bundle-payload-ownership.py`. That parser also
imports `cryptography`; the Core-seed Tool uses it too. The four previously
qualified build-input products remain retained, but their qualification did
not exercise this Tool import graph. No successful calibration, catalog
bootstrap, or cross-node bundle activation is established.

The failure triggered a whole-boundary review, not host PyYAML or weaker
isolation. The old parser checked a project-local publisher trust file; that
file was not an independent node-trust anchor. The live generation-build
handler also did not use the separate Rust admitted-build helper. The reviewed
correction now resolves the one exact payload-ownership Config from admitted
RyeOS project content, verifies its signature and source manifest under node
trust, and pins their signer to the installed `bundle-release` source
publisher. This source publisher is a distinct role from the catalog
publisher that signs release recipes. The engine injects the verified Config
at root Tool resolution, replacing caller-supplied `resolved_config`; missing
project authority fails closed. Native, portable, and Core-seed Tools compare
the exact normalized payload projection using only qualified Python standard
library modules. API inspection and build handlers recheck the same signed
selection before recipe authorization. The offline parser is no longer a
build-Tool runtime dependency. Ordinary permissive Config resolution is not
used for this authority.

This is implemented source, not yet installed or live-proven. A coupled
engine/app/API compile, four focused engine trust/plan tests, the app
forged-selection regression, 42 release-asset tests, and retained-Python
loader/import smokes passed. The Python
executable's absolute `/ryeos/realizations/python-gnu` ELF interpreter means a
host-path invocation cannot emulate the RyeOS mount; explicitly invoking its
retained loader reached the Tool guards but is not an isolated launch. The
targeted one-job release-authority population completed, retaining unselected
payloads and static workers; candidate `ryeosd` SHA-256 is
`b254a9917046378a536e5565da011971cc1084178356672dd41c84d65491700a`.
Its read-only policy schema-cut preflight passed. The installed daemon remains
`35bad687...`; the exact isolated child launch and live calibration remain
gates. Preserve the four qualified inputs; do not rebuild unchanged Stage-0,
use host `site-packages`, or promote a source/host smoke to publication
acceptance.

#### Bundle-publication calibration checkpoint — 2026-09-26

The compact runtime-fact correction is installed and one fresh calibration
attempt against RyeOS ProjectSnapshot
`8de8932989f972e9df640b87a12d4993b2a7aac85c0506758b5ae11803aa940e` stopped
before any build lane. It rejected four retained qualification attestations
because their direct-execution-evidence projector executable digest
(`1631e839...`) differs from the currently installed signed Core projector
(`103d7338...`). The verifier contract correctly pins executable bytes and
signer while allowing unrelated Core binaries to change. Preserve the four
subject products; do not weaken this check or rebuild/import/rebind them.
Re-run only their four independent signed qualification Tools against those
same exact subjects and publish fresh attestations from the exact verifier
thread roots. Then revalidate all four pairs before a single calibration
retry. Exact failure root/child and the historical audited continuation were recorded
in section 0 of
`.tmp/bundle-release-execution-closure-implementation-plan-20260921.md`.

The managed execution shell subsequently refused local `ryeos bundle verify`
while preparing its protected `verified-code` cache and refused `node status`
because its mount view treats pinned `/` as unsafe. This does not establish a
host node failure. Resume RyeOS stateful verification/requalification only
from an authorized host execution context; do not work around the check or
start another calibration with stale evidence.

The first verifier launch then failed before process start with
`external-content consumer has no active operator binding` (accepted launch
thread `T-1ab2f7bc-703b-fe2d-1492-d1ce163ffa63`). The `gnu-python` verifier
declares the fixed `producer-python` manifest as ordinary pinned
`external_content`, in addition to its selected product slot. With a project
root selection, this verifier is a generation-scoped `PinnedProject`
consumer, so the exact active binding for the pinned bootstrap content must
exist for that verifier and ProjectSnapshot. A prior installed-bundle
activation or a project binding for another snapshot does not grant this
authority. Product slots have a separate binding path: compose each exact
retained product with `external-content compose-product` for the consumer and
snapshot. A later RyeOS bind completed for the exact bootstrap manifest
`800d4969489634cc3bbc5774bd9e99a330cdc23bbc1fd0fd231ec6a88ca9acdf`.
The retained subject witness
`40688684ef88af5b23904dcc3af610fa63a6e70f177c842766950c1f3d564c17` was
composed as the verifier's `subject` slot against snapshot
`2e17ce199aeeff755d46b78894a5fb4ab7436dbd5a7666c4be7d5a86a60f3c13`,
yielding subject manifest
`9bbe57a9fbde797bc0b99a09be779dd3462a4f46cbe569181af9d9ba14dc3ce8` and a
`PinnedProject` consumer binding. The signed verifier completed with the
expected claims under that same pinned snapshot, but qualification did not
publish: projectless qualification reconstruction produced a different
execution-plan identity.

A live RyeOS re-audit confirmed that the successful subject binding is not
projectless authority: its retained composition result is explicitly
`consumer.kind: pinned_project` for snapshot `2e17ce...`. The separate
projectless bind covers only `producer-python`, not the subject manifest. The
prior actual `--no-project` verifier launch failed before process start for
lack of an active consumer binding. Also, `gnu-python-products` is a
project-owned Config absent from the installed bundles; product-relationship
resolution under `Projectless` uses bundle roots only. Do not relabel the
pinned binding as `InstalledBundle`, rerun the verifier with `--no-project`,
move this development Config into an installed bundle, or weaken identity/authority
checks. The source-level correction is to retain the exact sealed pinned
snapshot through verifier re-admission using the RyeOS snapshot lease; this
candidate is not yet installed or live-verified. Publish qualification only
through policy-bearing `runtime_to_qualified_runtime` after verifier
consistency checks pass. Receipts and schema-install status at that checkpoint
were recorded in section 0 of
`.tmp/bundle-release-execution-closure-implementation-plan-20260921.md`.

For **every** unforeseen failure, stop at the first failed boundary. Retain
the exact terminal/snapshot/install/product identities, state the assumption
that failed and why the earlier check missed it, audit sibling/direct/recovery
paths, evaluate correction options against RyeOS ownership, and update the
single controlling next action before editing or repeating a launch. Historical
failure analysis and resume notes were recorded in
`.tmp/bundle-release-unexpected-boundary-review-20260924.md` and section 0
of `.tmp/bundle-release-execution-closure-implementation-plan-20260921.md`.
The next action is a scoped install of the already-populated release-authority
generation, without repopulation. It requires operator sudo authentication;
the API sandbox cannot elevate. The install/calibration instructions in
historical checkpoints below remain superseded. After installation and node
health/strict-bundle verification, capture a
new clean exact source snapshot after the last source-writing
population/signing step and immediately before a future calibration attempt;
the prior snapshot cannot be reused after these document changes.

### Historical release-authority continuation — 2026-09-24 (superseded)

The release-authority node is healthy at `127.0.0.1:7401`; its installed
daemon is still `b73544655f1003c8542f385671675e7727fb0185c804c8ccdf02d972bb029c12`.
An intermediate scoped population finished and signed all 11 bundles, with
retained daemon hash
`ff749daf12766bda919785eae45639ccd8f57c65cffe7dda7a07dbee3727e780`,
but was intentionally not installed because review found the missing native
qualification lane. The four prerequisite products and their qualifications
remain retained. Do not rebuild Stage-0 or repeat prerequisite qualification.

The current source adds separate portable and actual binary-owning native
calibration lanes against the same pinned RyeOS snapshot/environment. The
measured catalog policy is strict schema 2, with distinct exact verifier,
artifact and claim pins for each lane; publisher and consumer selection follows
the authenticated generation target. The native qualifier rejects zero
executable payloads. Review additionally caught and corrected phase-specific
build/capture selection verification, a portable calibration capture-tool ref,
and a missing native production capture-Graph relationship. Both changed
signed recipe templates were re-signed, with regression coverage against the
actual Graph and Tool declarations. Combined release-profile `cargo check`,
21 focused asset checks, 24 release-execution/data-only checks, a 53-test app
bundle-publication run and the corrected three-test publisher-policy rerun
passed. The focused API run caught a compiled `generation-qualify` capability
omission (6/7 passed); the exact native-qualification Config cap was added and
its one-case release-profile rerun passed. Both completed test executables
(about 166 MB combined) were removed after the sessions ended; Cargo can
regenerate them. One final scoped population completed on 2026-09-24 in
30m41s, signing the 11-bundle release-authority set while retaining existing
static workers. Its candidate daemon SHA-256 is
`35bad6870296a592ea18f1fc8488de60e6838b3afead625d0a06fd6e8ccb47f8`;
the installed daemon remains `b73544655f1003c8542f385671675e7727fb0185c804c8ccdf02d972bb029c12`.
The candidate's read-only `init-policy-preflight --schema-cut` passed on the
existing app root; the old installed node is HTTP 200 healthy at port 7401.
The next gate is a scoped install with explicit policy-generation reset, then
a fresh exact snapshot and live calibration. Source checks and population do
not prove calibration or publication.

The next sequence recorded at that checkpoint was:
install only the release-authority node, capture a clean exact source snapshot, then
calibrate and measure both lanes before catalog bootstrap and real data-only
then binary-bearing consumer updates. Clear only demonstrably obsolete
task-owned build outputs as necessary; never touch
`.worktrees/external-candidate-execution/` or other threads' active data.

### Native release proof checkpoint — 2026-09-23

The four release-environment prerequisites (Python, platform, Cargo-vendor and
static-link inputs) have retained qualifications. The child-owned execution
binding correction is installed. Calibration at RyeOS ProjectSnapshot
`ec9f7354dfa822947d446f0895f30a52bf1ac73a66f6f34a41c96c6312685df1`
launched portable Tool `T-1f4208a6-f276-33bb-381a-4f4a0243102c`, which
failed because `${tool_dir}` named an invisible installed-host path. A later
retry at clean snapshot
`103476e7b4939ce1c5a85e79f3862a166a1bdbfaa310e5812d1c704d57734479`
launched Tool `T-40964241-4393-f52d-cbd4-a68b6e785678`; its relative
`.ryeos/tools/ryeos/bundle-release/lib/native-build.py` argument resolved inside
the pinned workspace, but the source was not mounted there. Investigation of
`resolve_executor_source_policy` showed the exact cause: `source_scope` is
selected from verified executor-chain intermediates, not from the root Tool.
Root-only declarations therefore provided no source admission. The eleven
release Tools now point to one signed `tool:ryeos/bundle-release/runtime`
intermediate. That intermediate owns the narrower `item_directory` scope;
each root retains its own exact command, interpreter, product slots and
workspace-relative script argument. The focused asset test covers all eleven.
This corrected chain was signed, republished and installed on 2026-09-23;
strict bundle verification passed, and the signed release-authority policy
generation was replaced. The release-authority node is healthy at
`127.0.0.1:7401`; port 7400 belongs to a separate node and was left untouched.
The chain is not yet live-calibration-proven.
No successful calibration, catalog bootstrap or consumer bundle activation is
established. Continue from the controlling plan below; do not reproduce
qualified prerequisites or treat a host file's existence as sandbox visibility.
Preserve retained products, qualification evidence and outputs required for
installation. With operator authorization, reclaim this task's obsolete build
outputs after checking for active users; preserving useful build data does not
require keeping every debug or incremental cache. Never clear another thread's
worktree, build outputs or active execution data.

Revalidation on 2026-09-23 confirmed the installed and retained daemon at
`b73544655f1003c8542f385671675e7727fb0185c804c8ccdf02d972bb029c12`,
and a clean 3,294-entry source snapshot
`171916b788b46bb9bd49dce38f25596439faaf3ba3d33d794e1de9d109988471`.
The operator authorized removal of the main checkout's obsolete debug outputs;
release/static outputs and the active `external-candidate-execution` worktree
were preserved. A fresh calibration attempt uses that pinned snapshot and the
four retained qualified inputs. That attempt is now terminal, not acceptance:
root `T-cdb10c5e-5cc9-6646-6cfc-8181b6730c31` reached portable-build Tool
`T-64b7879a-77eb-6d80-4375-8b0584cd4a9e`. Its producer Graph
`T-6c221f48-9e59-724a-4ce9-6f1db05d479c` retains the exact isolation refusal:
the source-backed mount destination `.ryeos/tools/ryeos/bundle-release` was absent
from the captured project. Installed bundle source is not necessarily present
at its logical item coordinate in a project. Lillux correctly refuses creating
placeholder directories in the captured CoW workspace.

The source correction now uses typed retained-source-member arguments, redeemed
at launch into the existing private execution-runtime source namespace. All
eleven release Tools declare their exact script member. Retained plans keep
symbolic members; wait, background and recovery validate the exact admitted
manifest regular file before lowering only the spawn copy. Enforced isolation
does not create project placeholders or expose the installed host bundle;
disabled isolation retains its explicit private-project-copy behavior.
The Graph/direct dispatch response also now reads the exact thread's retained
terminal rather than treating the managed Graph's live wrapper as a direct Tool
terminal. It rejects absent, non-final and contradictory success evidence while
preserving bounded child failure diagnostics.

Release-specific normalization must account for the retained outcome
vocabulary of a direct subprocess Tool: a successful process is
`ThreadStatus::Completed` with `outcome_code: "exit:0"` and no error, while a
soft-failing process can also exit zero but is retained as `Failed` with an
error. Normalize only the exact retained, completed, error-free `exit:0`
terminal into the bundle-release adapter's `success` vocabulary. Do not make
`exit:0` globally authoritative or trust the live dispatch payload; preserve
failed/contradictory terminal diagnostics and result content.

Focused source validation passed: 16 release-asset checks, 8 portable
data-only checks, 5 Cargo-recipe checks, 3 engine source-member tests, 1
application spawn-copy test, 7 executor source-closure tests and 9 API release
execution tests. A coupled release-profile check of the CLI and daemon also
passed. These are source checks, not live calibration. A focused population of
the coupled daemon/CLI/core-tools generation is verifying this correction.
Because the two-lane catalog gap below is now known, do not install this
intermediate generation as final release authority. Complete the two-lane
correction and its focused verification, repopulate the coupled generation,
then perform one scoped release-authority installation. Capture a fresh clean
source snapshot and calibrate with the four retained qualified products.

A separate source audit found a later acceptance blocker: calibration currently
records portable `bundle-release` qualification in its field named `native`,
and authority measurement pins that single portable non-Core policy. An actual
native-binary successor uses a distinct native verifier and claim; exact
publisher/consumer qualification checks cannot accept it under the portable
pin. Before applying catalog policy for native release, retain the portable
lane, add a real native-binary calibration lane against the same snapshot and
environment, measure both exact policies, and select the corresponding pin from
the authenticated generation target. Existing signed native recipes are source
inputs, not evidence that this lane has run. Do not relax exact checks or treat
portable qualification as native qualification. This finding is code-review
evidence; live calibration and both-lane acceptance remain unproven.

Audit the whole lane before retrying a live build: each child Tool needs its own
signed execution declarations, explicit product selections and exact-consumer
composition. A Graph's sealed input bytes are not authority for the child to
execute them. Build inputs are stage-specific: compiler/vendor/static inputs
belong to native build; capture and qualification take Python and their subject.
Producer relationship parameters must equal the producer's admitted parameters,
including for calibration. An empty parameter object is not a wildcard.
Qualification policy, selected subject consumer and retained verifier thread
must name the same actual verifier. Do not substitute its wrapper Graph's
thread. Preserve the producer's actual failure before asking for product
acceptance, so downstream missing-evidence messages do not hide launch failures.

The source correction supplies child-owned declarations and exact selections
through the signed Graph/Tool handoff; calibration retains a trusted fixed
template identity and signs only exact invocation parameters. The constrained
substrate receipt recipe is publisher-signed, and direct qualifier Tools own
their subject and verifier identity. Focused API, recipe, Core, calibration,
composition and release-asset checks pass. These are source checks only. Build
of the coupled daemon/CLI/publisher/core-tools artifacts and population of the
signed 11-bundle release-authority set completed on 2026-09-23. The live node
now runs the corrected generation and policy. The signed project-snapshot
configuration excludes `bundle-release` generated payload/CAS/ref trees, as
it does for the other source bundles. Capture a fresh exact source snapshot,
recheck the retained prerequisite bindings, then retry live calibration. Only
the subsequent measured policy, catalog bootstrap and distinct-consumer
updates can close the release proof.

On 2026-09-25, the accepted authority-calibration graph failed at Core-capture
recipe admission, not while still running. Projection events show portable and
native build/capture/qualification completed, Core-seed build completed at
00:09:09Z, and Core manifest signing completed at 00:09:19Z; the service then
failed at 00:09:19Z with `admitted product recipe exceeds the runtime-fact
budget`. No Core-capture graph was created, and substrate calibration was not
reached. The child terminal record and event chain retain the budget error,
but not the generated capture request or signed Config bytes. Its raw dynamic
inputs can nevertheless be reconstructed from separate retained evidence:
the Core build witness carries the exact release input; the calibration
manifest attestation and CAS blob carry the materialization/tree/item hashes
and 1,360-byte signed manifest; and the parent calibration's sealed request
carries the Python product selection. Independent reconstruction gives a
4,905-byte canonical release input, a 7,866-byte canonical-shaped capture
parameter object, about 15,732 bytes for its repeated parameter values alone,
and a 9,575-byte compact fact estimate (excluding the Config trailing
newline). These are reconstructed values, not a Rust serialization of the
historical failed request: its complete runtime fact and exact signed overlay
were not retained. The estimate supports compaction but does not prove live
admission; the fresh calibration result must prove that.

Keep the relationship roles precise. A Core-seed *build* has separate Graph
and Tool consumer edges for the unsigned Core input. A Core-seed *capture*
uses two same-producer, same-qualifier-slot relationships: the policy-qualified
relationship binds qualification evidence, while the unqualified relationship
is the exact `external_product_slots` subject input required by the verifier.
The signed portable/native and substrate capture recipes use the same
qualified-evidence plus unqualified-subject pattern. Both edges are required;
they are not two different consumers, and the unqualified input does not
replace or weaken the qualified evidence relationship.

The current source candidate leaves one-off producer parameters inline and
interns only repeated values in a digest-sorted compact runtime-fact table,
referenced by bounded relationship indexes. The decoder verifies table
canonicality and reconstructs and validates the original full recipe before
evidence or policy checks. Limits and logical witness format remain unchanged;
no expanded-fact compatibility fallback is added. Focused state, Graph-launch,
managed launch-capsule JSON-wire/current-decoder, coupled release, and API regression
checks pass. The API test
uses the checked-in Core-capture template and a boundary-sized manifest value;
it is a source regression, not live acceptance. The admitted launch capsule regression does
not exercise a CAS write/reload or runtime-DB restart; those remain separate
recovery acceptance. Runtime-fact budget errors now report the canonical
encoded byte count and the unchanged 16,384-byte ceiling; a focused state test
proves that diagnostic for both encoding and decoding rejection. This does not
replay the old request or replace live calibration evidence. The compact-fact
correction is not installed. The
release-authority node is online with the current 11-bundle generation. The
main-checkout target was recreated for focused validation; the 11 GiB
`.worktrees/external-candidate-execution/target` remains protected and was not
touched. The previous graph is terminal failed, not running; its exact state was
recovered through read-only projection/CAS inspection because the CLI's thread
reader rejects the node's stale bundle-publication policy schema. Before one
retry, install only the reviewed compact-fact generation, qualify the
release-authority node, capture a fresh source snapshot, and revalidate all four
retained prerequisite product bindings. Do not reset node policy unless
preflight proves that necessary.

On 2026-09-25 the reviewed compact-fact source was built and the signed
release-authority bundle set was repopulated through the scoped one-job local
installer path. No Stage-0 or static-link input build ran. The installer then
stopped at its privileged host-install transition with `sudo: a password is
required`, before installed binaries, node lifecycle or policy state changed.
The populated source and release artifacts are ready for a no-populate host
install; do not repeat `--populate` or clear build caches. The exact next host
command is recorded in the current bundle-release execution checkpoint. After
it succeeds, verify the candidate through the live node before refreshing the
source snapshot and submitting one calibration retry. At that handoff,
`/home` retained about 5.8 GiB free; unrelated builds and Docker data were not
cleaned.

Focused revalidation on 2026-09-25 exposed and corrected an integration
regression in the oversize diagnostic: Graph-launch error classification
recognizes the stable `runtime-fact budget` marker, so adding the byte count
must preserve that marker. The first Graph-launch run returned
`product_recipe_admission_invalid` instead of the existing
`product_recipe_admission_too_large`; the diagnostic was corrected without
changing either ceiling or error policy. A second review found that storing a
64-character digest on every relationship unnecessarily enlarged recipes with
unique parameter values. The encoder now leaves one-offs inline and indexes
only repeated values in its digest-sorted table; decoding requires at least
two uses per table entry and rejects mixed inline/indexed duplicates. Current
focused results pass: 16 state compact tests, 8 Graph-launch tests, the
Core-capture API regression,
3 Core-seed builder tests, 8 release-recipe tests, the retained direct-Tool
terminal normalization test, and the three focused release-asset suites
(7/19/6). Formatting and `git diff --check` pass. These checks remain source
evidence only. The installed release-authority files currently hash to daemon
`8092dec603a7edb3210bc5e18a6969dad8935cdd6bde6004eb671522216ee102`, CLI
`db96b2137de1ae2548e8b616da51463940cbc591d4ae9a56fde852415c132096`, and
publisher `b4092e434af08c6fb75b12be2b1945181e0adb9ad6d9663b9945899bc28ea916`;
both installed-daemon and candidate-daemon strict policy-generation preflight
exit successfully. A host-equivalent read-only check confirms the live
release-authority node is running and supervised on port 7401. Its node-owned
bundle verification reports the populated `bundle-release` source as
`verified`, with no warnings. Earlier verification errors came from selecting
the default full-consumer app root and then from the sandbox's inability to
protect the live node's verified-code cache; the corrected exact-root,
host-equivalent invocation passed. No source-correction install, lifecycle
change, policy reset, or new calibration has occurred yet.

#### Retained prerequisite evidence and ownership

The objective is independently published bundle generations served by a stable
bundle-source node, with consumer verification and activation without another
host-image build/publication. The development-toolchain campaign supplies the
release authority's prerequisite evidence; it is not itself the bundle-transfer
proof and must not become work repeated for every bundle update.

This knowledge checkpoint owns durable evidence and operating boundaries.
The current stage is release-authority calibration after prerequisite qualification. The finish
line requires both a data-only and a binary-bearing non-Core bundle successor
published and activated on another node with unchanged substrate identity,
including failure/retry, pre-commit recovery and explicit refusal of
post-execution rollback in v1. The original publication acceptance also retains
a second consumer on the prior selection, restarts source/consumers and restores
a clean source from exported closure; a single successful update is insufficient.

Live calibration on 2026-09-24 established distinct source/materialization
boundaries, not calibration success. In enforced CoW execution, RyeOS hard-links
verified content-cache files into the admitted source view; source-file link
count is not authored-tree evidence. The native and Core seed builders therefore
copy from the verified view into private output files, while the produced bundle
and verifier continue to refuse hard links. A later error was initially
misclassified as a Core-seed byte-identity failure. Execution tracing proved
the affected run was portable: its normalized candidate was incorrectly
compared byte-for-byte with the checked generated manifest by a shared Core
guard. Portable/native lanes instead require typed equality with current
source-derived materialization; only Core additionally requires exact generated
body equality. The historical `.tmp` plan recorded the trace, superseded
diagnosis, corrections, and next install/snapshot requirements. Neither a
failed run nor focused tests authorize catalog policy.
The full development-worker proof, Stage1 reproduction, self-hosted CI cutover
and persistent build-cache work are separate campaigns. Add authoring utilities
only when an exact remaining release operation declares that dependency.

#### Retained capture and later consumer authority

The capture recipe and consumer relationship are separate signed authorities.
The witness permanently identifies the admitted producer, recipe binding,
parameters, product declaration and captured bytes. A consumer relationship may
be authored later in another trusted Config; selection records that Config's
exact ref, digest and relationship, then checks that its producer coordinate and
bounded product requirement match the witness. Adding a release consumer does
not require recapturing or requalifying unchanged product bytes.

Do not require a consumer slot's relationship Config to be the historical
capture recipe Config. That collapses production testimony and consumption
authority, prevents legitimate retained-product reuse, and would make every new
bundle builder repeat prerequisite production. The current signed consumer
relationship still owns the exact consumer and slot, producer coordinate,
product bounds, qualification policy and claims. The authenticated witness still
owns the exact product bytes and capture provenance. Either side changing must
fail its own comparison; neither side may overwrite the other's identity.

The operator completed the Stage-0 bootstrap export and canonical artifact
verification. The second export reused the completed BuildKit solve and finished
in approximately four seconds. This was cache reuse, not a second independent
production. The local files are user-owned and their archive digest was also
checked against the checksum file when recording this checkpoint:

| Coordinate | Recorded value |
| --- | --- |
| Output directory | `/tmp/ryeos-development-stage0-verified` |
| Archive | `ryeos-development-toolchain-stage0-rust-1.95.0-zig-0.15.2-x86_64-unknown-linux-gnu.tar.gz` |
| Archive bytes | `304969653` |
| Archive SHA-256 | `29a19fb73c84078ca19c013e62476a075d991b90bed5e65a986f0e1cf4fa0910` |
| Verification inputs | The output directory's retained `source/` tree |
| Established | Canonical bootstrap verification of a runtime-closed platform candidate |
| Not established by this run | RyeOS import, target binding, independent reproduction, isolated acceptance, release calibration, consumer bundle activation |

These are local checkpoint coordinates, not portable Config values or durable
CAS retention. `/tmp` may be cleared. Confirm the files and hashes still exist
before proceeding; preserve this verified result through the existing retained
content path, not by assuming a temporary path is a permanent artifact store.
The saved `source/` is the input copy used by the bootstrap helper, not a RyeOS
project snapshot or signed execution receipt.

Historical bootstrap sequence, completed through platform production/capture:
the coordinates below supersede its initial missing-input observations. Do not
repeat these steps as the next action.

1. Use the retained `source/` verifier, input Config and producer together to
   materialize this exact archive under an existing node-policy named root.
   Inspect that node's current admission and bounds before selecting a path.
   Do not verify historical output against whichever producer happens to be
   in the current checkout, rerun population, or rebuild Stage 0 unnecessarily.
2. Import the actual tree through existing external-content authority. Measure
   its real entries/bytes and use the admitted content tier. The archive SHA-256
   above is **not** its RyeOS tree-manifest hash. Record the returned staging,
   request and manifest coordinates; never invent them.
3. Reconcile project-owned platform declarations against that actual manifest.
   `platform-production/assemble.py` initially named the historical
   `98bceddd5b4024d5963eeac8c579e6d4e79c24577980fa9f88bce9ae3151d316`
   tree. Do not assume the corrected Stage-0 closure has the same identity.
   Inspect dependent Config/Tool declarations, sign exact changed items, retain
   the intended project snapshot and bind its exact consumers. Do not silently
   reuse a binding or qualification from another manifest or generation.
4. Complete platform and Cargo-vendor production, capture, independent
   qualification and composition using existing project relationships and
   retained generations. Inspect existing Python evidence for reuse at its
   exact coordinate; do not restart completed prerequisite work by default.
5. Complete release-authority calibration, then exercise signed publication,
   authenticated closure transfer and target-local verification/activation on
   another node. Record before/after substrate identity and installed bundle
   generation to demonstrate the update did not rebuild or publish a host image.
   Preserve failure/retry/recovery evidence required by that transaction.

The continuation has now completed the materialization, import and initial
consumer-binding part of that sequence. These are the exact live coordinates;
they are operational evidence for this release-authority node, not portable
values to copy into another node's policy:

| Coordinate | Recorded value |
| --- | --- |
| Materialized tree | `/tmp/ryeos-development-stage0-materialized` |
| Manifest entries | `19551` |
| Materialized bytes | `1026378565` |
| Release-authority import root | `/home/leo/.local/share/ryeos-release-authority-imports/development-platform-stage0` |
| Imported manifest hash | `b74b15f0877a2c4941e8bb5660b9f827091aeeb2b2a50b00311101c903895c00` |
| Import request hash | `470a49b2ce78aa66e58245d48a098f61dc074571df48ac4c85b2079f83fc7416` |
| Import staging id | `upload-18d77c7d2ee49a57-5930-1` |
| Pinned project snapshot | `4d6d1bdb083857747e79b6c5e644b0edced6631f058813eba1d1f02d58a43987` |
| Stage-0 assembler binding | `ff4005eac6dd891576a6ea36448d91371a034a5b3d076a95a4da2635ac369b59` |
| Reused Python manifest | `800d4969489634cc3bbc5774bd9e99a330cdc23bbc1fd0fd231ec6a88ca9acdf` |
| Python assembler binding | `c4ff6391725f4b3f4cd21c1472f2b5a45791ffa4a27ecd0180dace79c3679f88` |
| First expected failed run | `T-ce4ceab9-28bf-c9af-a915-6d55deabfcbb` — no active Python binding for the new snapshot |
| Corrected platform run | `T-e0b70c8f-a456-7581-3cb5-f4cdb5e5ab05` — Graph completed; terminal retained-result capture was still pending at handoff |

That corrected run subsequently reached durable `thread_completed` success.
Its result workspace capture is
`063977fadfe44ba13f7f55da7b21451eaaca6dd000533485d3a04b25a2bc1fc2`.
Product capture returned witness
`1dbfc122307ad9741ae776898b376f73ae6c05e5d1b7b7118f007cc38e5042fb`
and coordinate
`958fa30ff5af461437db25a28b3d1c3ba77932f37b39546c4de2b0ab52902e95`;
the captured product reproduces the imported `b74b15...` manifest exactly.

The independent verifier's unqualified `subject` slot was composed at the same
project snapshot, producing binding
`50433b61304c67f7c3908a840913359fd0396c9c67d907e4672cbc97ace7d5b4`.
The verifier's literal bootstrap-Python pin required a separate selected-D1
binding after composition. Its ordinary installed-bundle D0 binding is
`25db278f629368378fa85391b983aaf35f610fb324648056d1335c32bfd41c53`;
the selected-D1 pinned-generation binding is
`3a294155f142a06edff65ed9f70545e30365ae532b4be9d55453cd6f4f32b7d9`.
This distinction is intentional: product composition does not silently clone
literal external-content authority, and an installed bundle with a project
relationship becomes generation-scoped after selection.

Verifier thread `T-10beede8-be0e-abb7-b0cd-7baad87eb90c` then proved admission
and isolation reached exec, but failed with exit 125 because the verifier tried
to execute the dynamically linked bootstrap Python directly. The file existed;
the isolated namespace correctly lacked its ambient musl interpreter. The
platform and Cargo-vendor verifier Tools were corrected to enter Python through
the retained `lib/ld-musl-x86_64.so.1`, matching the established authoring
runtime contract. Subsequent attempts passed that startup boundary; this is
historical diagnosis, not a pending instruction to reinstall that correction.

Later verifier thread `T-31b3151b-9ce7-b396-a81c-ce8ca44bb39f` failed at the
Cargo identity probe with insufficient diagnostics. Thread
`T-bb23222c-4ad9-cdff-04c7-f98ce7161a24` exposed Cargo's missing-home error.
The attempted v1.0.6 source correction set `HOME=/tmp` and added an assertion
for that value. It was signed and passed focused host-side checks, but was not
installed or independently qualified at the pause. It is an unaccepted patch,
not evidence that the platform or complete build environment is qualified.

The existing enforced sandbox supplies a fresh private `/tmp` and controls
`TMPDIR`. A one-shot verifier can create a scoped temporary directory there,
with a dedicated Cargo state directory and, if needed, an explicit private
home child for that subprocess. It must not inherit host HOME or use the whole
scratch root as HOME. Persistent-session runtime views have a separate durable
lifecycle and are unnecessary for this identity probe. Keep the identity and
closure checks; correct their environment instead of removing the failing gate.

The node's signed `external_content` policy originally contained no named
roots. The operator added the `release-inputs` root to the live signed policy,
using the inspected device and inode for the durable directory above, through
the supported stop / policy-apply / start lifecycle. Do not commit those
machine-local coordinates to the release-authority seed profile. A new node
must create and inspect its own durable import root and apply its own signed
policy generation before importing content.

The active source declarations now name the imported `b74b15...` manifest only
for `tool:ryeos/development/platform-production/assemble`. The old
`98bced...` value remains valid only where it is explicitly historical test or
qualification evidence. Cargo-vendor production and authoring-utility
production receive the independently qualified platform product through the
`platform_to_cargo_vendor_production` and
`platform_to_authoring_utility_production` relationships. They must never bind
the raw bootstrap manifest as their own ambient platform dependency.

The consolidated environment review has now produced source corrections:
platform verifier v1.0.7 owns separate temporary Cargo/home state; vendor
verifier v1.0.2 checks the actual admitted workspace and lock instead of
inventing an all-packages dependency graph; release GNU Python slots now match
its embedded `python-gnu` runtime mount. Eleven prerequisite, four vendor and
12 release closure tests pass. These are source checks, not installed proof.

That same review found unresolved native/Core builder closure: host build
scripts/proc macros need different execution linkage from shipped binaries,
the chosen GCC lacks its C frontend, and the current static recipe lacks
required libc/startup inputs. The implementation plan's section 0 audit records
the exact remaining gate. Resolve and qualify that finite build recipe before
another installation/calibration attempt. Do not guess new mounts, wrappers,
toolchain identities or a Stage-0 rebuild from these findings.

The next bounded diagnostic rejected the proposed final Cargo loader override:
the dependency-free build-script/proc-macro/C fixture compiled in an isolated
retained-platform namespace, but its ELF still named the platform interpreter
despite a trailing substrate-loader argument. Running it with an explicitly
selected loader did not prove the delivered ABI. Exact owned-bin selection is
now corrected in both native and Core builders (12 release closure tests pass).
Both release builders now normalize only copied unsigned final ELF products
before capture and record the transformation hashes. Shared recipe-owned GCC
specs supply host linkage with explicit Cargo target selection; retained Zig
supplies C compilation. The bounded dynamic fixture passed direct execution
without the build-platform mount, using retained DSOs at substrate ABI paths.
Static-link input closure remains unresolved; this is not installed-substrate
or Lillux proof. Preserve this distinction: compiler success, ABI validity,
Lillux qualification and publication acceptance are separate evidence gates.

Ownership remains explicit: `bundle-release` owns payload selection, build
recipes, output normalization and publication. The development bundle owns
toolchain/vendor input production. Missing static inputs must enter through a
declared development product, never acquisition embedded in release tooling.
Reusing a tiny development test fixture does not start the broader development
worker qualification campaign or require reproduction of unchanged Stage-0.

The supplementary static inputs are now measured against the same pinned
publisher image in `.ryeos/config/development/ryeos/static-link-inputs.yaml`.
The upstream `libm.a` is a linker script referring to `libm-2.41.a` and
`libmvec.a` by absolute distribution paths; retain its bytes and layout, and
prove lookup inside the supplementary sysroot rather than exposing host
`/usr/lib`. Eleven files (9,989,612 bytes) include the measured glibc notice.
These pins are not an imported or qualified product identity. Export,
development-owned production, admission and static compile/run evidence
remain outstanding; do not treat this inventory as completion.

Follow-up: verified supplementary inputs were exported to
`/tmp/ryeos-static-link-inputs`. The small dynamic/static release diagnostic
now passes with unchanged upstream archive/script bytes: explicit linker
`--sysroot=%R` resolves the absolute math-script members within the declared
supplementary tree. Its static executable runs without loader/library mounts.
Export and finite static recipe evidence are therefore complete, but retained
development-product production, import, qualification and release consumer
binding remain outstanding. The installed node and actual Core payloads have
not been proved by this diagnostic.

Current-node import now succeeded after disk capacity was restored. Verified
files reside under the existing admitted `release-inputs` root at
`static-link-inputs`; input manifest is
`e16652fd10ff718182fe2b09fd8a4c913fc8c994baacf833e3e6a29a69750ebf`
(`external_large_content_manifest`, 17 entries, 9,989,612 bytes).
The subsequent signed producer ran successfully at project snapshot
`d28b446c6c2f2c7490c41ce3edcbbbc0e1c4c56be77c4ec9046dfe812d1fa11f`.
Graph chain and terminal thread are both
`T-42b7ed0a-23b8-2faa-664a-f5a55c94f4a5`; product capture returned witness
`7f5f8e375ced4160dbf907b38d88b373c99c163e4806c2c3743b417f72b50a7e`
and coordinate
`6125d74e07597e6646fdf5516b3b4333e83b6d1f6867673ab933d4529c44b588`.
The product reproduces the imported manifest exactly. Bootstrap Python was
reused through its active retained binding, without acquisition. This proves
production and capture, not independent qualification or release admission.
The new Standard verifier still needs installation and exact selected bindings.
Do not rerun production merely because the verifier generation changes.

Qualification revealed that this first static witness retained only the
unqualified verifier relationship. A qualification policy must be present in
the captured producer recipe; a later consumer declaration cannot add it to
old testimony. Recipe v1.0.1 adds the exact policy-bearing native/core release
relationships. The corrected product is witness
`562606efca5076fa7ed77a03ccc20a888e156653e3ad481ad5b3aeefacfae93b`,
coordinate `7b6eb131aae8acda868bb03adc91997ee825cb912beebd9cb80fb7d19cc718ff`,
from graph `T-47e5fb4d-a93d-0380-c98a-e0e1a3166f99` at snapshot
`84d3ab11026bcd931b91a7844af5b7f6b087a1cc5e909e59eda6969aa9d746d5`.
It reproduces the same `e16652...` manifest. Use this witness for qualification;
the earlier witness is historical evidence only. This recapture was required
by changed recipe authority, not changed input bytes.

Live platform verifier `T-157f276c-6a5c-cfe5-0e4e-c50cac8af6dc` passed the
Cargo probe but failed because `collect2 --version` delegates to an absent
`ld`. Source v1.0.8 selects retained LLD explicitly with `-fuse-ld=lld` and
probe-local COMPILER_PATH, leaving PATH empty. Its isolated retained-platform
probe and 12 focused tests pass; install and repeat live qualification before
claiming platform acceptance. No compiler alias or Stage-0 rebuild is needed.

The v1.0.8 live run `T-a66eb988-da21-aa57-a620-ad102bb29e93` passed
collect2 but rejected GCC's invocation-dependent banner. Verifier v1.0.9
expects `gcc (Debian 14.2.0-19) 14.2.0`, matching retained `native/bin/gcc`,
not the publisher image's original executable basename. All seven identity
probes and the complete isolated diagnostic passed using retained bootstrap
Python and Stage-0 (19,551 entries, 1,026,378,565 bytes, 47 ELF closures).
Thirteen focused tests pass. This diagnostic is not authority-issued platform
qualification; install v1.0.9 and rerun the live verifier next.

After v1.0.9 installation, live thread
`T-5ea90cfa-19e8-f696-3d05-556bd6f58bb8` passed with both ABI and target
claims and 47 ELF closures. Issuing qualification exposed an output contract
error: those two claims were emitted target-first, while the authority requires
a sorted unique set. Verifier v1.0.10 emits the policy's ABI-first order;
the focused test checks it, all 13 tests pass, and both files are signed.
This correction requires source installation, a refreshed bootstrap Python
binding for the new consumer generation, and another live verifier execution
before qualification can be issued. Retain Stage-0 and its original witness.

That v1.0.10 installation and rerun are complete. Live thread
`T-9ca081eb-f134-ea3e-45a2-7b40b4081c52` passed with sorted ABI/target
claims and all 47 ELF closures. Authority issued qualification
`53857da6e4663bf2417ac807ed92957bcbd61efbf8a5da96a41cb3a674c80d31`
for the unchanged Stage-0 witness
`1dbfc122307ad9741ae776898b376f73ae6c05e5d1b7b7118f007cc38e5042fb`
under `platform_to_cargo_vendor_production`. This is current-node platform
qualification, not a Cargo-vendor or release-build qualification.

Static-input live verifier `T-8e99201c-2088-074e-2197-50b2a9dbbc27` completed
with exit zero. Qualification
`3b895459903f116ba7cf60fb20dba33ee7c7ef1ce506ded9d70df63e65e37e4e`
was issued for corrected witness `562606...`; both native and Core seed
relationship requests resolve idempotently to that evidence. It proves the
17-entry, 11-file, 9,989,612-byte checksum closure, not compiler execution.
The prior concurrent launch failed on fork-sensitive CAS guard quiescence;
its bound thread was confirmed terminal before this sequential retry. Keep
prerequisite admissions sequential; do not weaken descriptor safety or blindly
retry a delivery-uncertain launch.

The subsequent finite cc-rs diagnostic caught a separate release-recipe defect:
cc-rs appends the Rust target spelling, which Zig rejects. The shared recipe
now supplies final `CFLAGS` and `CXXFLAGS` with Zig's `x86_64-linux-gnu` spelling,
preserving ordinary cc-rs defaults without a compiler wrapper. Exact locked
cc/shlex/find-msvc-tools archives were checksum-verified and used as nonparallel
scratch path dependencies. Both dynamic and static C-linkage fixtures passed,
including retained GNU AR and host/target separation. This does not qualify
the vendor product, C++ ABI, actual Core payloads or installed substrate.

Platform production, capture and qualification are now durable. Changing the
verifier did not invalidate unchanged subject bytes. Historical binding
coordinates above must still be checked against the selected current identity.

At the earlier checkpoint, the release-authority node had neither the historical
`e8f5ded8d3327ed0ce91798f8f0264ac7bf4f120a85936d3a3dc675be7ad2dbe`
registry-input manifest nor a local-capture registry product witness. The
2026-09-07 registry qualification belongs to another node and an older source
generation; it is evidence, not transferable current authority. Cargo-vendor
continuation must therefore use the canonical bounded registry acquisition and
offline registry-production path to create a fresh retained product on this
node, then compose that exact unqualified registry product alongside the
qualified platform product. A fresh acquisition records full upstream index
response hashes, so unrelated registry changes may change its receipt and tree
manifest even with the same lock and archives. Measure and bind the actual
acquired tree, updating its signed declaration if needed; do not assume it
reproduces the historical `e8f5...` identity. This missing prerequisite does
not require reacquiring or rebuilding Stage 0.

The current-node registry path is now complete through production/capture.
The bounded acquisition imported manifest
`9de036779fbc33f8e33bc5068a286ac27813e80586d1b766ee7db99a1fa7a2e8`;
`graph:ryeos/development/registry-production` completed as thread
`T-dc0bb4c3-7444-bfe9-8dc1-2f81cb38f354` with 414 packages and no network
acquisition. Capture issued witness
`932a12d3f5eb733ddb2354e333f270d81652147966dce2b2f4e1a0526c52f207`
for output manifest
`c73499d571ab14a599d4a9f32d0d29942c079632d6c1762fc280ec63da460227`.
This registry witness is an exact unqualified input; it does not inherit the
older node's qualification.

Cargo-vendor composition selects qualified `platform` and exact
`registry-inputs`. The child Cargo Tool independently declares its pinned
platform; admission now deduplicates it only when the full retained identity
equals the inherited Graph realization, while rejecting same-ID disagreement
and mount overlap. Installed-node graph
`T-364d9357-8873-099f-0c7a-ad94793d0f4e` completed, including production
and lock retention. The retained `Cargo.lock` is 113,004 bytes with SHA-256
`9e8e1a93918f8e229cdbb8a037aa1a4fbbccbe5efe1257519396bb8fc3103f09`;
the producer reported `source_mutated: false`. Capture issued witness
`a77eb108d4f1667dbbba3f5c1b995ba0a11c348288ac5cfdb6f7750402d09323`,
manifest `eb30513b80548dbd9a28f97ec21078e87f673c642373f2678c351f9cf753843c`,
26,265 entries and 581,661,813 bytes. These coordinates preserve diagnostic
evidence, **not a qualified vendor product**.

The independent verifier `T-339c1724-f647-ea7c-8af2-25ad6fb36d30`
rejected that witness: `cc-1.2.60/.cargo-checksum.json` names four
`src/target/*.rs` files absent from the captured tree. A read-only retained
manifest scan found no other package mismatch. The release-authority policy's
component-wide `target/` ignore also applied to workspace-output capture,
silently stripping nested vendored source. Its signed source profile now uses
root-anchored `/target/`, which still excludes the project build directory but
retains nested package source; focused matcher and policy tests pass. Install
the corrected policy generation, take a new project snapshot under it, bind
the exact retained inputs to that generation, then reproduce/capture/verify a
new vendor product. Do not qualify or reuse the incomplete witness. This
policy correction does not require rebuilding Stage-0, registry inputs or the
daemon. The finalizer has a dedicated signed Tool entrypoint; it does not own
public-registry acquisition or Cargo vendoring.

Under the installed root-only policy, snapshot
`1633788e59e2ac266504f4fc7777c1bfc51f5984818bcfd50b0540acb0f96e43`
rebound the unchanged platform, registry and bootstrap Python identities.
Cargo-vendor thread `T-c7590324-c8e8-f4d7-b9e6-392a5fddd9e4` completed and
capture issued witness
`16967633e22f697993faf66ede6c93d2bd299497f4741cddc825861a6f09c005`,
manifest `ede513268c395bb79d21933e02fc317ccc9b56fbf18e00ae7d14b3efd10565c7`,
26,270 entries and 581,717,585 bytes. Its manifest includes all four
formerly missing `cc-1.2.60/src/target/*.rs` files. Independent verifier
`T-709a88d7-6320-08de-a4ac-631469656691` passed the lock-closure and
offline-checksum claims with 414 registry packages, 21,623 verified files,
579,399,937 verified bytes, no Git dependencies and no network contact.

Qualification issuance first refused an object closure of 671,156,525 bytes
against the release-authority policy's 640 MiB aggregate blob ceiling. A 768
MiB wire-transfer trial failed init because base64 and envelope overhead would
exceed the hard 1 GiB response maximum. The 704 MiB response-bounded policy
was installed, but retrying qualification refused at 742,904,407 bytes. These
failures report the first threshold crossing, not the complete closure.
Read-only inspection of the verifier's retained Python, vendor and platform
manifests found 40,537 distinct CAS blobs totaling 1,007,471,595 bytes.
This is local verification of one aggregate execution realization, not a
single remote transfer. The correction is a separately signed local
verification aggregate of 65,536 blobs and 1 GiB, while remote admission and
its response bound remain unchanged. Focused tests and compilation passed. An
initial daemon-only population left `ryeos init` and core-tools on the prior
policy schema. Policy-reader population now couples `ryeos-cli`, `ryeosd` and
`ryeos-core-tools`, with focused regression coverage. The exact host generation
is installed and the upgrade journal is clear. Qualification then issued
coordinate `beed07545f5b09fa99348e8831deb6feaac1621f64c29eea1870ac2ade822bc9`
and qualification
`5f37c3e8f795a65d8bdc32213d498279941744c6f7a707c76d4f63f4cc10b518`
from the retained witness and successful verifier. Do not split aggregate
verification into per-manifest passes or reproduce this qualified product.
Do not mistake successful verifier execution for issued product qualification,
and do not reproduce Stage-0, registry inputs or vendor output unless an exact
generation check requires it.

Current calibration is defined by
`crates/daemon/ryeos-app/src/bundle_publication/calibration.rs`:
`CalibrationEnvironmentSelection` requires Python, platform and Cargo-vendor
product selections. The portable build Graph's Python-only runtime does not
erase those authority requirements. Do not weaken calibration to obtain a
green portable-bundle test, or claim that source tests prove live activation.

Calibration and catalog bootstrap establish the initial authority. Routine
updates reuse its measurements while the selected identities and signed policy
remain admissible; invalidating changes require recalibration. A data-only
bundle uses the Python-only portable build graph. A binary-bearing bundle uses
its selected targets and qualified platform/vendor inputs; shared dependencies
may compile. Neither recurring path requires a new Stage-0 export, host-image
build or daemon build just because a bundle changed.

The previously installed release-authority app root is
`/home/leo/.local/share/ryeos-release-authority`. Recheck its status, installed
generation and selected policies before live work; its earlier successful
startup is not a claim about its current health. Consult installed command help
and current handlers before issuing import/binding commands. Keep checks focused;
no full Cargo/image rebuild or broad host-service cleanup is implied by this
checkpoint. Report the exact remaining gate instead of sending another guessed
sudo command.

- Command descriptors / local command help: routed without daemon alias
  parsing; project-aware tails auto-detect a cwd ancestor containing `.ryeos/`;
  `RYEOS_PROJECT_ROOT` / `RYEOS_PROJECT_PATH` are part of the runtime/env
  contract.
- **Runtime state-root override**: `ryeos execute <ref> --state-root /tmp/...`
  runs against the resolved project source while runtime state anchors under
  the override; both roots appear in the response's `execution` diagnostics.
  Live-fs only; a state root inside the project source is rejected.
- **Multi-item signing**: `ryeos sign` accepts a bounded set of changed
  bundle refs/paths in one invocation (`753d758e`), input hardened against
  escape (`c1751747`).
- **Bundle smoke command**: `ryeos bundle smoke` (service:bundle/smoke +
  command descriptor). Bundles declare a `smoke:` list in
  manifest.source.yaml; the service runs bundle preflight, then dispatches
  each entry as a normal synchronous wait-mode thread against the bundle source with state
  isolated under a temporary state root, and reports per-entry status,
  thread ids, and the state root (kept on failure or `keep_state`). See
  `crates/daemon/ryeos-api/src/handlers/bundle_smoke.rs` and
  `ryeos_bundle::manifest::SmokeDecl`.

## Development project versus node initialization

The repository-root `.ryeos/` is this project's development bundle: it owns
development Tools, environment composition, exact realization declarations and
development knowledge. `bundles/.ryeos/` is the shared installation source-root
metadata, not another workload bundle. It owns publisher trust and signed
`node/init/profiles/` seeds. Installers copy those seeds into the installation
source; explicit node initialization or policy-generation replacement selects
and node-signs a complete generation. Editing a seed does not change a live
node's authority.

The opt-in `development` profile admits compiler-sized external content.
The ordinary content tier retains its 10,000-entry / 1 MiB manifest bounds;
the large-content tier admits up to 65,536 tree entries while retaining its
8 MiB serialized manifest bound. The tier-neutral realization set independently
bounds the aggregate launch to 65,536 entries. Node policy may narrow these
structural limits, never widen them. A previously verified Stage-0 platform had
about 384 MB of small-file CAS content plus five large-store files; its development
profile therefore permits a 512 MiB aggregate CAS blob closure. Local binding,
verification and launch proof consume the selected node's `object_closure`
policy, not generic control-plane defaults. No policy entry selects a compiler
version or grants an unbound project access to that content.
Those historical measurements do not establish the corrected artifact's import
totals; measure the actual manifest before evaluating policy admission.

## Project capture policy

The signed node `ingest_ignore` policy owns the complete conventional pattern
set. There are no engine-provided `.git`, build-directory, `.env`, or project-
specific defaults. RyeOS separately rejects its own identity, auth, vault,
signing-key, state, cache, bundle-registry lock, and pull-transaction paths as
a non-bypassable structural floor.

Repository-specific exclusions are authored in the existing
`.ryeos/config/execution/project-snapshot.yaml` contract. It excludes local
qualification artifacts, nested worktrees, local nodes and each active source
bundle's generated `bin`, `objects` and `refs` trees. These compose with node
patterns. The root source-local development bundle's generated `.ryeos/bin`,
`.ryeos/objects` and `.ryeos/refs` are excluded by this same project policy, while its
authored Tools, config, knowledge and manifest source remain inputs.
`.gitignore` is not capture authority. RyeOS's current anchored-path
patterns are literal prefixes, so Git-style `bundles/*/...` patterns must not
be pasted into this policy. The focused source-policy test checks every bundle
in the development profile while retaining source, Tools and the public key
fixture. Preflight must still inspect the actual manifest for retired/untracked
directories before a real project is exposed to a worker.

An in-place checkout can contain retired bundle payloads and nested fixture-node
history that a fresh worktree never had. The project policy also excludes the
observed retired bundle directories, local smoke items, editor log, and generated
E2E runs/history. These exclusions preserve the files on disk and retain authored
fixture directives, Tools, knowledge, and reviewed qualification evidence. They
are project input selection, not new engine path rules. Check nested paths as
well as root `.ryeos/state` when inspecting the actual captured tree; a clean Git
status alone does not prove a clean project snapshot.

`.dev-keys/PUBLISHER_DEV.pem` is deliberately public, Git-tracked development
fixture material and remains part of a `full_project` snapshot. Its signature
does not represent owner, release, deployment, or publication authority.
Actual private operator/node/vault/release/deployment keys remain outside every
project generation.

This release makes `ingest_ignore` schema 2 a clean cut: it replaces the old
schema-1 `additional_patterns` extension with the complete `patterns` set.
An existing node therefore needs an explicit stopped-node generation
replacement during its first install of this version:

```bash
sudo scripts/pkg/install-local-direct.sh \
  --populate --all \
  --trust-source-publishers \
  --reset-node-policy-generation
```

The replacement selects the install's mapped signed profile and preserves
node/operator/vault identities, execution history, project heads, and all
non-policy state. Fresh nodes and nodes already on schema 2 omit the reset
flag. There is no schema-1 decoder or implicit migration.

## Repository project bundle

Node grant reconciliation is not project production. The ordinary
`ryeos authorize-client` command belongs to the configured-local-operator
`identity/authorize-client` service and shares the existing canonical grant
writer with the explicit external bootstrap entry. Do not restore a confined
Tool wrapper that reopens node identity files, mount private node directories
into a Tool, or treat this service as a worker grant. Exact remote origin,
same-class scope reconciliation and stopped-node semantic-conversion fencing
remain enforced by the existing identity owner.

The repository-root `.ryeos` tree is also the source-local `ryeos` project
bundle. Its signed `.ryeos/manifest.yaml` is generated from
`.ryeos/manifest.source.yaml`; both are exact-file project sync surfaces. The
manifest declares the `config`, `knowledge`, `tool`, and `graph` kind dependencies
and no runtime authority.

Project AI surfaces have an explicit shape:

- a `file` surface admits exactly the named regular file and never descendants;
- a `directory` surface admits the named subtree but not a directory entry as
  project-manifest content; and
- apply replaces or deletes every materialized surface under one existing
  rollback window before advancing the deployed project ref.

Development configuration uses the generic
`.ryeos/config/development/<project-namespace>/` surface. The RyeOS repository
therefore uses `.ryeos/config/development/ryeos/`; the state/engine path contains
no `ryeos-next` or development-provider branch. Only that namespace, the root
manifests, and `.ryeos/tools/ryeos/development/` are unignored in this repository.
Unrelated root `.ryeos` content remains private/ignored unless deliberately added
to the registered project surface and Git contract.

The generated manifest and executable development items are signed by the
public development publisher fixture. That binds reproducible development
identity only. It grants no operator, node, release, deployment, vault,
publication, or remote authority.

### Sign project items without exchanging the checkout

Use `.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh <changed-file> ...` for this repository's public
development publisher. Validate the selected items through normal resolution
and admission; source-wide `bundle-verify` is read-only. Item signatures and
the existing project snapshot commit the selected generation. Signing alone
is not validation or execution authority.

Do not point the whole-directory `build`, `bundle-sign` or binary-manifest
publication transaction at the working repository. That publisher copies and
atomically exchanges its complete input directory; project snapshot exclusions
do not govern its staging. It is appropriate for a detached, exclusively owned
bundle tree, not a live Git checkout with nested worktrees, caches and ongoing
edits. A full project-bundle publication check must use such a detached tree
constructed from an exact admitted source generation. Do not add a second
ignore list to the publisher or treat its staging as project capture.

### Node-owned bundle verification

Run "ryeos bundle verify /absolute/source" as the configured local operator.
The CLI uses the live daemon, or the same service through normal standalone
dispatch when that node is stopped. Source and explicit registry-root paths
must be absolute; the daemon never interprets them relative to its own cwd.

Verification retains the installed generation through preflight and executes
parser handlers under its existing isolation runtime. It is not an offline
Tool that receives node registrations, policies or private keys to bootstrap
another privileged engine. The registry_root and registry_roots parameters are
alternative selectors and cannot both be supplied. The direct
"ryeos-core-tools bundle-verify" maintainer/CI entry remains available in its
explicit host composition context; it is not a workload sandbox escape hatch.

Verification neither signs nor publishes the candidate and its report is not
an installation/admission receipt. For an immutable publication check use an
exact detached source generation.

## Locked registry input acquisition

`scripts/release/fetch-development-registry.py` currently provides the explicit
operator input-acquisition entry. Its reusable selection/checking/assembly now
has one canonical owner beside `tool:ryeos/development/registry-production/assemble`.
The script retains only host transport and input loading; both paths call
`registry-production/lib/registry_inputs.py`. It consumes the selected
`config:development/ryeos/registry-acquisition` and `Cargo.lock`, and obtains
only the locked public registry coordinates. It verifies archive checksums
against both the lock and selected index entries; it never executes Cargo,
unpacks crates, reads host Cargo credentials, or writes node state.

URLs, host selection and byte/time budgets are project-owned acquisition data,
not node egress permissions. The helper consumes operator-selected input files;
it does not verify their RyeOS signatures or turn them into node authority.
Host Python/PyYAML and curl are bootstrap dependencies only. Curl must support
streaming download bounds (version 8.4 or later, checked before acquisition).
User curl configuration, proxies and redirects are disabled. Each request is
independently process-supervised within both request and total time budgets.

The output uses Cargo's documented local-registry format: unchanged verified
crate archives plus plain index entries for selected locked versions. It does
not synthesize Cargo's private sparse-cache encoding. A sibling staging
directory prevents failed downloads from publishing a partial registry. The
operator must exclusively own the destination during acquisition; this helper
is not a concurrent no-replace transaction or a replacement for Lillux's
node-owned filesystem authorities.

The root `Cargo.lock` must name crates.io sources only: the acquisition
refuses any other source. The browser renderer, whose Rune dependencies come
from git, is therefore its own Cargo workspace with its own lock
(`crates/clients/rune`), outside what the release chain vendors.

Current release-authority acquisition (2026-12-07) used this entry and the
crates.io-only root lock (sha256 `7f20207939a39cc1321f471ed9316b10fb95417740d5df96ba158126b473f5a9`,
437 locked registry entries). A node import under a declared `release-imports`
root measured 1,199 entries, 75,087,660 bytes and manifest
`6e1612da6f9dad50f6926fb3127086709f466370bcf723495380cd3fba88ed97`
(request `08d40ba72a72624aa7a8133b9f6df9a4df649a17087540d1223520fd098557cf`,
staging `upload-18eeef319eaa8d52-7ae5-1`). The signed registry-production Tool
pins this measured input, and records the lock it was acquired for in a
`# registry-inputs lock_sha256:` line below its header. Any change to the root
lock's registry packages needs a new acquisition, import and pin.

The signed `registry-production/assemble` Tool takes the same lock and public
selection Config plus `config:development/ryeos/registry-production` for project
paths. It reuses the exact admitted Python runtime and reads only the bound
registry tree with captured filesystem and isolated network. Missing or changed
input fails; no transport is available. Its output retains verified archive
bytes and selected index rows. The new `registry-inputs.json` distinguishes
`public_https_acquisition` from `admitted_retained_inputs`; it is an audit
receipt, not a manifest, consumer binding or new acquisition claim. Historical
archives/receipts are preserved. Production does not unpack crates or run
Cargo; the existing Cargo Tool still owns vendoring.

Focused production tests live in `tests/e2e/registry-production`; tests of the
retained external curl boundary stay beside that script. Installed reproduction
and full input/output comparison are separate from source tests and from
hosted-worker development qualification. No new worker grant is implied.

Import/bind that input tree through ordinary external-content authority. The
admitted Stage-0 Cargo then owns final vendoring with isolated networking and
explicit source replacement. The finite `tool:ryeos/development/cargo-vendor`
selects that exact Cargo and input manifest, an empty executable search path,
and `--locked --frozen --offline --respect-source-config --versioned-dirs`.
It has no caller-selected arguments or root-worker grant. Its private Cargo
home lives under `/tmp`; the useful result is `products/cargo-vendor` in the
retained project generation. Both the descriptor and resolved project execution
configuration bound it to 300 seconds. Import its retained output through
`external-content import-result`. Source checks and successful acquisition
alone do not prove that the pinned Cargo accepted the format, produced the
required closure, or that repository build/test qualification passed. No
dependency manifest or build/test grant is invented before those gates.

Admitted isolated vendoring and exact retained-result import passed on
2026-09-06. Thread `T-137fee28-f0e1-afe6-5baf-e0acd428e682` completed with
`exit:0`; result snapshot
`8af6287a6eb131a36ef6b59f22aa1d4926dcac71f0b4ef137a7c36e26923907f`
retains `products/cargo-vendor`. Its observed large-content manifest is
`8dac785a06faad238b3210c79ba3ca7bee37dc211fe0e95acf80dff6500a75ac`
(25,804 entries / 575,879,606 bytes). This is a real input-production receipt,
not evidence that repository check/build/test operations have passed.

The upstream contracts are [Cargo source replacement](https://doc.rust-lang.org/cargo/reference/source-replacement.html)
and [cargo vendor](https://doc.rust-lang.org/cargo/commands/cargo-vendor.html).

## Development execution confinement

The project-owned `config:development/ryeos/worker-environment` selects the
independently qualified authoring product through its signed relationship and
requests structured-session workload invocation. It does not include a native
CLI realization or add one to executable search. Its finite
request contains `format-check`, `format-file`, `platform-inspect` and the
bounded `cargo-check`, `cargo-build`, `cargo-test` operations. Each
workspace-access assertion matches the corresponding
signed Tool. Compiler content is child-owned, not root-worker content. The
request does not itself grant authority: node policy, initiating principal,
parent delegation and resolved child contracts still intersect at admission.
The Codex bundle's general authoring environment remains client-free.

When one of those child operations declares product slots, its exact
destination-local selection is a root-launch input targeted at that admitted
workload execution. The portable environment continues to name only the
logical child ref and signed product relationship. Worker boot compiles the
operator-selected testimony into the callback grant, and the daemon injects it
as an ordinary root selection immediately before the existing child admission.
The workload wire has no product-selection field: a model or bridge cannot
name witness hashes, omit the retained selection, or substitute another
target. Selectors for a disabled or undeclared child surface fail launch
preparation instead of becoming inert admitted launch capsule data.

Native CLI ingress remains a separate explicit environment selection and
qualification lane under the same restricted invocation authority. Source
composition checks are not evidence of target-local product selection/binding,
a successful worker call, or qualification of the combined implementation.
Cargo dependency production now has an observed manifest. The finite
`cargo-check`, `cargo-build` and `cargo-test` Tools select that exact vendor
closure and the admitted platform. Their initial package allowlist is only
`lillux` and `ryeos-isolation-protocol`; tests require one exact nonempty test
name. They use offline locked resolution, two jobs, private Cargo/target state
and no caller-selected flags. A test process exiting successfully with zero
matched tests is not positive qualification evidence.

Installed, operator-driven Cargo qualification passed on 2026-09-07 against a
captured clean source checkout: check/build for both selected packages, and
one actual exact test in each. A separate one-file broken snapshot produced
the intended failing test and exit 101. Captures used signed node/project
policy; no host Cargo, network acquisition, operator vault, primary-node reset
or execution-driven HEAD publication was involved. See the exact evidence coordinates
in `tests/e2e/development-cargo/qualification.json`.

The Lillux test exposed an omitted link input in the original recipe. The
platform already contains `libc_nonshared.a`; its `libc.so` is a verified ELF
copy, not the publisher's absolute-path linker script. All three Cargo Tools
and the independent bootstrap probe now explicitly link that admitted archive.
This preserves glibc's nonshared input without a replacement implementation,
host library, new platform pin or executor branch. The corrected Lillux test
links and executes successfully. The strengthened bootstrap fixture is source
coverage; its complete publisher-image reproduction still needs qualification.

These finite operations are now requested by the signed development environment;
new snapshots still require exact target-local bindings and admission. This does
not qualify a worker-to-child invocation: the installed runs were operator-driven.
Worker edit/shared-child/restart/candidate and remote return/apply remain gates.
For exact project preflight, `ryeos validate <ref> --current-head
--no-operator-vault` now uses the existing snapshot/admission path rather than
live-source bindings. It borrows a read-only cache generation, retaining the
requested launch policy without allocating a never-launched CoW workspace.
The focused API check proves live drift cannot replace that generation and
neither a thread nor HEAD publication occurs. Installed worker qualification
remains separate. See `knowledge:ryeos/core/execution/threadless-validation`.
Broader workspace packages and native build dependencies are not implied by
this finite first selection. The approved eight-file worker fixture retains its
earlier three-operation grant until that separate fixture is explicitly updated.

The maintainer `ryeos verify` command also currently fails under this enforced
profile: its offline inspect bootstrap tries to reopen node bundle registrations
inside the restricted process. Signature generation/source-contract checks are
not a claim that this command passed. Complete that remaining preflight path
using retained engine authority, as node-owned bundle verification already does;
do not mount node-private configuration or disable isolation for inspection.

The development node's object-closure policy admits the approximately 576 MB
vendor tree with a 640 MiB aggregate blob ceiling; it still fits the existing
1 GiB response bound. No compiler-specific runtime limit or bypass is added.

Core carries one self-contained `linux-lillux` isolation adapter under the
clean-cut isolation-adapter v10 protocol. The backend is available signed data,
not ambient host setup: bundle membership does not activate it and every
ordinary init profile remains explicitly disabled. The separately selectable
`development` init profile maps to the `development` bundle set and enables
the backend plus a finite workload-client node ceiling. It is a policy choice,
not a duplicate bundle distribution. A fresh local development node selects it
with `--bundle-set development --node-profile development`; replacing an existing
policy generation additionally requires the explicit
`--reset-node-policy-generation` decision. Hosted-worker profiles retain their
independently selected network policy.

Policy v3 explicitly supplies the fixed-parent live-project selection and
construction limits. State supplies the existing protected-path floor; Lillux
creates only private connector mounts, preserving authorized source writes
outside those fixed-entry parents. See Standard execution-isolation knowledge
for the exact supported filesystem and symlink boundaries. Policy or runtime
history from the prior authority contract requires explicit scoped retirement,
not a decoder fallback or automatic install-time reset.

The v10 plan carries bounded fixed-parent views, a sorted collection of
daemon-created target channels and explicit PID-namespace and proc-filesystem
choices. The development profile selects fresh PID-local, read-only procfs for
ordinary compiler/executable self lookup, never the host proc mount. Lillux owns namespace, mount,
pivot-root, seccomp, descriptor, pidfd/procfs and process-settle mechanics.
RyeOS layers own only typed authorities, exact adapter identity and signed
policy/data. Do not recreate those OS mechanics in an executor, daemon,
release script, project tool, Python bootstrap, or compiler-specific wrapper.
The same source-to-target descriptor mapping is enforced when isolation is
disabled, and the daemon side remains a typed Lillux byte-stream endpoint.
There is no raw Unix-socket conversion escape hatch.

The scope-backed nested-sandbox cut adds explicit node permission and a
generation-qualified capability, not a workload-specific exemption. Only a
held launch retaining its journaled whole-execution scope can use the broader
`pid_namespace_nested` proc surface and construct child sandboxes. Ordinary
Tools/preparers remain strict-group, read-only task-only proc launches. The
broader mode exposes non-task kernel metadata, but no host processes or scope
controls; native root launch is refused. See Standard execution-isolation
knowledge for this policy/threat boundary. Host supervision must provision an
unprivileged controller with actual delegated scope authority; worker tests
and worker turns must not depend on an operator entering a sudo password.

Prospective bundle initialization validates signed definitions and runs their
ordinary validators under enforcement, but is not process-scope execution
admission. It retains the exact policy without opening/probing the supervised
controller's scope facility from the CLI. Its snapshot grants no scope
capabilities; actual execution still needs a separately qualified generation.
Do not fix this ordering by weakening policy, skipping bundle preflight, or
making ordinary initialization require a privileged supervisor placement.

Writable runtime workspaces use one detached view created and transferred by
the trusted backend before its creator exits. Each child attaches a clone of
that same view in its own isolation namespace; it does not construct another
overlay over the parent's backing directories. The original workspace lifeline
owns the descriptor, and the existing per-launch runtime rows retain exact
borrower membership. Capture quiesces every writer; close/recreation require
proved settlement, including pending dedicated-worker starts. Missing process
attachment is not proof of no contact. The installed v7 authoring graph now
passes actual assembly and independent verification in the same retained view;
the exact evidence is in `tests/e2e/authoring-environment/selection.json`.
Worker-to-child acceptance and restart remain gates before remote use.

Per-child filesystem and network denial are data driven. The signed Tool kind
projects composed `filesystem_authority` and `network_authority` into the
serialized execution plan. Development build/test items author
`captured_execution` and `isolated`; ordinary Tools use signed `node_policy`
defaults. Parent restrictions intersect irreversibly. The effective filesystem
ceiling is supplied before runtime compilation, so host-environment templates
and path mutations cannot capture ambient values before spawn filtering.
Execution-realization testimony records the same retained pair that launch
consumes. Neither restriction is silently accepted when isolation is disabled.
Generic dispatch never recognizes Cargo, Rust, Zig, Codex, or a project name.

Persistent sessions retain their signed protocol document, not merely its ref.
Admission intersects that protocol's workspace/network restrictions into the
plan before hashing. Recovery verifies the retained document against current
node trust and sealed identity; it never adopts a replacement descriptor from
the installed registry. Session testimony must not claim captured/isolated
authority simply because the process is a session.

Every external-content declaration and realized entry names a mandatory
`mount_root` and canonical relative `mount`. `project` targets the admitted
workspace; `execution_runtime` targets a strict child of the shared sandbox
namespace `/ryeos/realizations`. Allowed roots are signed kind/runtime data.
Tool, Worker and Config contracts permit both; Graph and launch-content
dependency contracts currently permit project roots only. Runtime mounts use
the existing descriptor-pinned read-only realization authority, reject mount
and workspace overlaps, and require enforced isolation. They never use the
disabled-mode project-copy path or enter project fold-back exclusions. Exact
realization-member command identity includes the root, path, manifest and
member digest through restart. No host path becomes portable authority.

Signed subprocess descriptors can project schema-validated scalar invocation
parameters through the existing bounded rye-expr/1 runtime template context,
for example one package name into one argv element. The value remains a single
argument; it is not reparsed as a command line. Prefer that ordinary data path
for finite project-tool selectors. Do not add a development argv builder,
shell/JSON shim, compiler-specific dispatcher, or command-multiplexer binary
when the existing Tool schema, config schema, and runtime template already
express the operation.

Tool subprocess protocol selection is likewise existing generic signed data.
Every executable Tool names one protocol admitted by the Tool kind's closed
allowlist. Development compiler/build/test tools select callback-free
`protocol:ryeos/core/opaque`, so their subprocess environment contains no
daemon callback or thread-auth bearer for build scripts to inherit. Tools that
need callbacks select `tool_callback` explicitly; command names never decide.

The native backend intentionally refuses aggregate resource isolation until
Lillux supplies a separately qualified aggregate-quota authority. Whole-execution
scope freeze/termination/recovery does not establish CPU, memory or process-count
ceilings. OS controller mechanics stay in Lillux; neither the presence of a
scope nor per-process rlimits may be represented as aggregate containment.

Initial confined build/test tools use the backend's existing private writable
`/tmp` for Cargo home, target output and compiler temporaries. Their exact
toolchain and dependency trees remain read-only realizations. Do not add a
durable runtime-view/cache authority merely to improve first-run performance;
such reuse requires an explicit lifecycle, recovery, quota and GC contract.

Multiple independent workers may consume the same immutable definitions,
toolchain/dependency identities and base project generation. Each owns its
writable workspace, command history and candidate. Identical content permits
storage reuse; it does not imply that every materializer already deduplicates
physical storage. Within one session, immutable child operations capture a
stable current generation and exclusive operations use its existing workspace
quiescence protocol. That protocol is not concurrent shared-directory editing
authority for unrelated workers. Cargo target directories remain private; there
is no implicit cross-worker writable build cache or automatic candidate merge.

RyeOS-specific environment composition belongs to this repository's development
configuration and Tools. Provider protocol and generic Codex integration remain
in the Codex bundle. Neither may supply node policy, target identity or
credential authority.

## Exact workload-client realization

This artifact serves explicitly selected native CLI ingress. The current
source-local Codex development environment selects structured-session protocol
invocation instead and does not carry this executable as an unused dependency.
The two interfaces share existing dispatch authority; qualifying one does not
qualify the other inside a nested sandbox.

The restricted workload client is an external realization, not a Core bundle
binary and not a file extracted from a runtime image. The official release's
single shared construction solve builds it as a fully static executable from
the exact release source and publishes a separate deterministic archive:

```text
ryeos-workload-client-<version>-x86_64-unknown-linux-gnu.tar.gz
```

The tree contains only `bin/ryeos`, the repository license, and canonical
`RYEOS-BUILD` testimony. The binary embeds the same testimony in a private ELF
section. Packaging and recovery verification require exact equality and bind
the explicit release version, full source revision, UTC build date,
source-date epoch, target, and release profile. An ordinary Cargo build is
marked `development` and cannot pass realization publication. Neither build
path consults Git to invent missing provenance.

The archive is portable content, not target authorization. A project-owned
worker environment or Tool first declares the real manifest digest produced
from this exact tree. Each target then uses the existing external-content
import and pinned-project consumer-binding path. Managed activation remains
restricted to trusted installed-bundle consumers; it is not widened for the
source-local project. Do not author a project environment, toolchain, or
dependency declaration with a placeholder digest. Those signed items land only
after the corresponding real tree has been produced and imported.

The verifier can publish the verified tree directly beneath an already-
admitted named-root directory. It stages beside the requested destination and
renames only the complete verified directory. It never provisions the named
root, changes node policy, or silently selects a fallback location:

```bash
scripts/release/verify-workload-client-realization.sh \
  --version "$version" \
  --source-revision "$source_revision" \
  --build-date "$build_date" \
  --source-date-epoch "$source_date_epoch" \
  --archive "$archive" \
  --checksum "$archive.sha256" \
  --materialize "$named_root/ryeos-workload-client-$version"
```

## Stage-0 platform payload

`.ryeos/config/development/ryeos/stage0-platform-x86_64-linux.yaml` is the
source-local signed input contract for the first compiler payload. It selects
the exact linux/amd64 publisher-image manifest, immutable dated Rust 1.95.0
component archives, Zig 0.15.2 archive, dated Rust manifest, byte bounds, hashes,
target and source-date epoch. It deliberately contains no output manifest
digest: that digest does not exist until the real tree is produced and
imported.

Stage-0 input schema v3 excludes the live Zig download catalog from acquisition.
That catalog is discovery evidence when selecting a version, not a reproducible
build input: unrelated nightly releases change its bytes. The authored versioned
archive URL, exact size and SHA-256 remain unchanged and mandatory. Never update
a catalog digest to whatever a build happens to download or consult a latest
catalog to replace a pinned archive. The old input schema is rejected, not
silently interpreted under the new contract.

`Dockerfile.development-realizations` runs the transparent publisher without a
package-manager step. The external acquisition entry downloads only the selected
upstream archives and captures exact selected publisher-image members. The
offline producer verifies that complete input directory, runs the upstream Rust
component installers into a private tree, extracts Zig into that same platform
payload, records the publisher/input/producer/program coordinates, inventories
every file, normalizes timestamps and emits one deterministic archive. Its signed
`image_member_*` rows additionally name exact canonical members of the pinned
publisher image: source path, destination member, mode, size and SHA-256.
These are explicit authoring sources, not execution-host discovery. They supply
the loader, glibc, libgcc, zlib, native linker support and license notices.
`runtime_alias_*` rows make regular copies of already verified tree members;
they do not introduce symlinks or custom executables. Zig is the native C
compiler/archiver; the upstream GCC driver and Rust LLD provide linking.
The producer explicitly retains the Rust archive-level license/copyright
notices that its component installer does not install. Installer logs,
uninstall scripts and installed-component manifests are excluded: they describe
a mutable installation and embed random authoring-directory paths. The verifier
requires the notices and rejects that bookkeeping in the immutable payload.
The retained input digest covers the canonical flat contract body, not its
replaceable signature header, so re-signing unchanged semantics does not alter
the produced tree.

The official GNU Rust host executables are dynamically linked. The separately
pinned upstream ELF authoring tool rewrites their interpreter and library paths
to `/ryeos/realizations/platform`, with default-library search disabled. The
Config parser, offline producer, runtime transformation/verifier helper and
bootstrap-artifact verifier now live under
`.ryeos/tools/ryeos/development/stage0-platform-production/`. The external
`scripts/release/acquire-development-toolchain-stage0.sh` boundary only obtains
the exact selected archives and publisher-image members, then atomically emits
an acquisition directory. Bootstrap passes that directory to the canonical
offline producer; a future admitted Stage1 run must call the same producer.
Source ownership does not itself claim admitted execution.

The Tool-owned `stage0-platform-production/lib/bootstrap.py` helper coordinates
the external publisher export and canonical artifact verification. Run it as
the ordinary user, elevating only the Buildx subprocess when required:

```sh
python3 .ryeos/tools/ryeos/development/stage0-platform-production/lib/bootstrap.py \
  --output /tmp/ryeos-development-stage0-verified \
  -- sudo /home/leo/.docker/cli-plugins/docker-buildx
```

The command prefix after `--` is explicit host bootstrap configuration; omit it
when the default `docker buildx` can access the Docker socket. The output
directory must not exist and its parent must exist. The helper saves the
selected source files, builds and verifies against those same bytes, and
accepts only the bounded archive/checksum pair from the Buildx tar export.
Only Buildx is elevated: output remains user-owned without a recursive ownership
change. Existing exports and the publisher's BuildKit cache are left intact.
Failure removes only the newly reserved output directory; success retains the
archive, checksum and exact `source/` inputs. This is seed-toolchain bootstrap,
not a command to repeat for each bundle update.

Verified export is not import, consumer binding, independent reproduction or
isolation qualification. Derive and import the actual external-content manifest
through RyeOS; never reuse a historical platform manifest after changing the
Stage-0 closure. Consumer binding remains scoped to the intended pinned project
snapshot. Production, capture, independent qualification and composition then
use the existing graphs. Current release-authority calibration requires
qualified Python, platform and Cargo-vendor evidence; the portable bundle
graph's smaller runtime requirements do not remove those calibration gates.
The bootstrap helper neither changes policy nor proves consumer activation.

Verifier ownership determines the consumer context. If a verifier Tool selects
a project-owned Config or relationship, its admitted consumer is the exact
pinned project generation even when the product bytes themselves were imported
from a local capture. Do not retry qualification as projectless merely because
that path is shorter: qualification must re-admit the verifier from the sealed
launch capsule's snapshot and retain the verified materialization for the
whole evidence check. Validate request shape and handler requirements from
the local contract before invoking live composition or qualification; rejected
pre-authorization payloads prove nothing about binding authority.

For lightweight service input schemas, a trailing `?` means the field may be
omitted; it does not mean a present value may be null. A DTO field using
required-nullable deserialization therefore needs the explicit `object|null`
form (or its matching nullable type), not `object?`. Keep these independent:
omission must not silently become projectless authority, and a pinned object
must still carry the exact canonical snapshot hash. Test the signed service
schema through the shared CLI input normalizer and the typed handler DTO before
calling a live node.

For durable input evidence, place the complete acquired directory at
`stage0-acquisition` in the selected project generation and execute
`graph:ryeos/development/stage0-acquisition-capture`. Its
`config:development/ryeos/stage0-acquisition-products` recipe uses the existing
`retained_project` source. The graph performs no action and authors no consumer
relationship: it records the exact retained tree but does not call acquisition,
produce a compiler, or grant later execution.
It records every pre/post digest in `RYEOS-ELF-TRANSFORMS`, records selected image
members in `RYEOS-RUNTIME-SOURCES`, and inventories final interpreter/DT_NEEDED
edges in `RYEOS-RUNTIME-DEPENDENCIES`. The verifier resolves every such edge
inside the final tree and refuses undeclared executable scripts. Upstream
GDB/GDBGUI/LLDB launchers are omitted from the finite development operation set.

The selected ELF tool must preserve section order (`--no-sort`). Qualification
found that its ordinary section sorting changed libgcc symbol section
references despite a passing execution smoke test. Every transformed ELF is
therefore also checked for unchanged symbol ownership and function coordinates;
the tool's exit status alone is insufficient. This is an authoring check, not
permission to repair arbitrary worker executables.

The artifact class is `runtime_closed_platform_candidate`, not launch authority.
Its signed `execution_gate` is
`target_local_binding_and_isolated_acceptance_required`. The ordinary target
import/binding and actual Lillux execution proof remain mandatory. Generic
runtime-root support supplies the mount boundary, not implicit bytes. Ambient
host `/lib`, `/lib64`, `/usr` or `/bin`, undeclared image members, and custom
compiler wrappers remain forbidden. Produced build-script/test executables must
use this same loader/library closure through declared compiler arguments;
checking the compiler's own ELF edges alone does not prove its descendants.

The verifier checks the closed archive shape, complete retained tree
inventory, dated Rust-manifest hash, build testimony, executable dependency
evidence and signed bounds before optionally publishing one sibling-staged
directory. It does not clear the execution gate:

```bash
bash "$stage0_source/.ryeos/tools/ryeos/development/stage0-platform-production/lib/verify-bootstrap-artifact.sh" \
  --inputs "$stage0_source/.ryeos/config/development/ryeos/stage0-platform-x86_64-linux.yaml" \
  --producer "$stage0_source/.ryeos/tools/ryeos/development/stage0-platform-production/lib/produce.sh" \
  --archive "$stage0_archive" \
  --checksum "$stage0_archive.sha256" \
  --materialize "$named_root/stage0-toolchain"
```

Here `stage0_source` is the verified export's retained `source/` directory,
`stage0_archive` is its exact archive, and `named_root` is an inspected,
operator-admitted import root. These are deliberately selected coordinates,
not permission to choose a host path or use the current checkout implicitly.

Independent Stage-0 archive-reproducibility qualification runs the pinned publisher twice into distinct output
directories (and preferably distinct empty caches), then passes both archive /
checksum pairs to
`tests/e2e/development-toolchain-stage0/test-artifact.sh`. The test requires
byte-identical archives and checksums before applying the full verifier once; it
does not build or acquire anything itself. The tracked artifact tests consume
already-built archives, do not compile RyeOS, and never manufacture substitute
binaries. Artifact production and those tests remain explicit qualification
steps rather than release-time fallback logic.

This separate reproducibility campaign is outside the current bundle-update
completion sequence. The current gate is independent live qualification of the
already retained platform product. It neither requires repeating this Docker
export sequence nor establishes two independent archive builds. Keep both
claims separate in evidence and status reports.

The offline producer requires an exact Bash/archive/helper process runtime.
Current admitted authoring build support supplies Bash and most helpers but not
`tar` or `gzip`. Until an existing environment-product owner supplies and
qualifies those programs and their complete closure, do not expose a Stage1
Tool/Graph, inherit host PATH, install packages during production, or substitute
a general-purpose toolbox. The acquisition tree can already be retained by its
return-only product Graph; the producer relationship remains intentionally
absent until this finite dependency is present. No new executor or content
authority is required.

## Import and target-local binding

Archive verification is not RyeOS launch authority. After materialization
beneath a node-policy named root, use the existing operator path to create the
ordinary content manifest:

```bash
ryeos external-content import \
  <named-root-id> <relative-tree> tree content <maximum-bytes>
```

Select `large_content` instead of `content` when the exact tree exceeds the
ordinary tier; the qualified Stage-0 compiler tree uses `large_content`.
The selected node must independently admit that tier and its actual totals.

The result supplies `staging_id`, `request_digest`, and the real
`manifest_hash`. Only then may the project Tool be authored with a locator-free
`mode: pinned` tree declaration naming that exact hash, an explicit permitted
`mount_root`, and a canonical relative `mount`. Sign the Tool, create the exact
project snapshot, and bind the staging
capability to that pinned project consumer:

```bash
ryeos --project <project-path> external-content bind-selected \
  <staging_id> <request_digest> <manifest_hash> \
  tool:ryeos/development/<tool> pinned_project \
  <project_snapshot_hash> --product-selections <json> \
  --product-owner-principal <fp:hash>
```

A Tool that declares no product selections is not a pinned-project consumer: a
`pinned_project` bind for it is refused ("pinned-project binding is only for a
consumer with product selections"). Bind it as a project product of the
project's identity (`pid:v1:<owner>/<name>`; the snapshot answer's
`owner_component` is `pid-v1-<owner hash>`), and launch the Tool pinned to the
snapshot so the session has that identity:

```bash
ryeos external-content bind \
  <staging_id> <request_digest> <manifest_hash> project_product \
  --project-identity pid:v1:<owner>/<name> --no-project
ryeos execute tool:<tool> --project <project-path> \
  --project-snapshot <project_snapshot_hash>
```

A launch of the same Tool against the live project is refused with
`external_content_project_identity_absent`.

A pinned-project bind (and the bindings listing and rebind that share it) is
accepted only for the snapshot that is the calling principal's current head for
the canonical project path: create the snapshot with `ryeos snapshot create`
for that path, then bind that exact `project_snapshot_hash`. Binding any other
snapshot with the path, including a historical one, is refused with
`SnapshotNotCurrentHead`, which names the path, the snapshot and the current
head; there is no fallback to a projectless resolution. The path is judged as
launch judges it: it must exist on the daemon host, and symlinked, relative and
dot-segment spellings of one project resolve to the same head (a lookalike
directory has no head and is refused). The logical project is what a
project-scoped signer is matched on, so a Tool signed by a key scoped to that
project is admitted only against the bytes its head currently names. The head is
read before the snapshot is materialized; that window is harmless because
snapshot content is immutable by hash.

The same sequence runs independently on every placement target. Portable
content may move through RyeOS object-closure transfer, but each node creates
its own operator-authorized binding. Managed activation remains restricted to
trusted installed-bundle consumers.

These declarative Tools have no separately executed source tree. Their binding
therefore retains explicit null source-closure evidence plus the mandatory
exact generation, verified publisher and effective-program digest. This does
not relax source admission for Python or worker programs that do execute a
source closure. Binding v3 / head epoch 4 expresses this distinction; use the
existing scoped binding reset for a predecessor installed namespace, not a
history reset, fabricated source closure or generic subprocess source policy.

The Stage-0 dependency realization cannot be authored honestly before the
compiler payload, its exact runtime-root dependencies, and their real RyeOS
manifests are admitted. Its producer is the later signed project Tool that
invokes the exact admitted Cargo with `vendor --locked --versioned-dirs`; its
build descendants use only the resulting exact offline tree with `--locked
--frozen --offline`. A shell process using publisher-image Cargo, an ambient
Cargo home, or a checked-in placeholder manifest would create a competing
bootstrap authority, so none is included here.

For ordinary Tools that need child executable search, use the existing
`env_config.env_paths` owner. Seed `env_config.env.PATH` with an explicit empty
string, then prepend only the declared realization directories. The seed
prevents host inheritance; the path operation supplies the existing typed
`RuntimePathMutation` provenance. Do not put `PATH` in `config.env`, which is
ordinary descriptor data and correctly refuses protected environment names.
Do not weaken the vault/environment contract, append host directories, or add
a parallel Tool environment field. The main command remains an exact
`realization:` command, and its captured-filesystem ceiling still confines
all descendants. Worker environments separately use their already-owned
`executable_search` contract.

The adjacent `authoring-environment-production` development knowledge owns
the producer's exact Python runtime, portable input-mode verification and
strict output receipts. Those operations use the same retained-result and
separate import/binding authorities, not a second environment bootstrap.

## Development operation and script ownership

The source-local Tools currently authored under `tools/ryeos/development/`
include `platform-inspect`, `format-check`, and `format-file`. They select the
real imported platform manifest, captured-filesystem execution and isolated
network. Inspection/checking borrow an immutable current generation;
formatting borrows the exclusive workspace. Target-local bindings and standalone
CLI platform-inspect/format-check have passed on the bounded fixture. The
worker's changed-generation negative check and shared-exclusive format/readback
remain unqualified. The three finite Cargo operations above have operator-driven
installed evidence against the observed vendor manifest, not worker-driven proof.

Resolved operation timeouts use the existing project execution configuration
at `.ryeos/config/execution/execution.yaml`. Its per-item selections override
bundle-wide defaults. A descriptor's `config.timeout_secs` is lower-precedence
input, not an immutable ceiling; do not infer an executed deadline from that
field alone. Inspect the admitted plan and its configuration provenance. Node
limits and parent workload-client lifetime/authority remain independent limits.

Source ownership and execution authorization are separate decisions.
**Not granted to a hosted worker does not mean belongs in scripts.** Operator-only
production, packaging, signing and verification may still be ordinary signed
Tools. A reusable operation has one canonical implementation beside its Tool;
project selections live in Config; composition lives in Graphs; qualification
fixtures and node/container acceptance live under tests/E2E.

External entrypoints are justified only by a specific pre-RyeOS, host-install,
or external-orchestration requirement. "Release", "bootstrap" and "not
worker-side" are not blanket exemptions. A first-bootstrap entry identifies
exactly which immutable inputs it seeds and calls the canonical implementation.
It must not become a second implementation after admitted execution exists.

The complete family inventory, actual disposition, dependency requirements and
completion criteria are in `development-operation-ownership.md`. The compiler
behavior fixture now lives in `tests/e2e/development-toolchain-stage0/`.
Relocation does not rebuild historical archives or change their recorded
producer hashes. Tests of genuinely external scripts can remain beside them.

The four `repository-validation/` Tools reuse the already admitted sealed-source
Python runtime and select rules from
`config:development/ryeos/repository-validation`. They require no Cargo,
shell/search executable, network, private node mount or additional worker grant.
The canonical checks are shared with explicit pre-install CI invocation;
host CI execution alone is not RyeOS admission evidence. Rule selection names
the current crate layout and refuses absent/empty inputs, rather than suppressing
search errors or treating obsolete roots as a successful check.

No ambient interpreter, shell, curl, Docker, TLS/resolver files or host libraries
may be hidden behind a Tool descriptor. Missing closure or acquisition authority
remains an explicit gate. Keep the verified authoring environment unchanged
while independently qualifying fresh utility build support and compilation.
Completed operator-driven Cargo evidence remains distinct from still-open
worker edit/child/completion-fence/candidate/restart/remote acceptance.

## Project snapshots: pinned is not necessarily read-only

Independent qualification must reject verifier runs whose sealed
`ExecutionProjectAuthority` is `PinnedGeneration` with `PinnedProjectRealization::Cow`,
even when `base_snapshot_hash`, `snapshot_hash`, and final
`result_project_snapshot_hash` are equal. A COW verifier could observe a
temporary input edit and restore the tree before terminal capture. A
`RetainCurrentHead` expected-hash fence constrains publication; it does not
attest that project bytes were immutable during execution.

The qualification bridge accepts only projectless or exact
`PinnedGeneration + ReadOnly` authority and resolves the admitted launch capsule's exact
snapshot through a retained RyeOS materialization lease. Do not broaden this
to COW, infer read-only from a pinned snapshot hash, or retry a failed
qualification against the same admitted launch capsule. Preserve the exact product and its
existing pinned consumer/bootstrap bindings; rerun the verifier read-only
against the same immutable snapshot (or against a separately captured COW
result if that result is intentionally the subject), verify the new admitted launch capsule's
realization, then qualify.

The authenticated `/execute` policy model and executor already support
`PinnedSource::Snapshot { hash }` with `PinnedRealization::ReadOnly`; this is
the required lane for re-running the verifier. The authenticated root CLI
selector is `ryeos execute --project-snapshot <hash> <item-ref> ...`: it retains the
project path as identity but sends the exact snapshot hash and read-only
realization through normal `/execute` admission. It rejects projectless use,
repeated snapshot selectors, conflicting pin selectors, and `--state-root`.
Use a newly admitted verifier capsule and inspect its recorded authority before qualification; do
not reuse a COW admitted launch capsule. Keep default live worker execution and existing COW
semantics unchanged. This source-control selector is not itself a qualification
or authority bypass.

## Recovering a scoped install without predecessor-state compatibility

The supervised package installer publishes a durable host-upgrade journal
before replacing binaries. An initialization, verification, or restart failure
can leave the node stopped and that journal active. Inspect the exact app-root
binding and journal before retrying. Never unlink or hand-edit supervisor
state: it retains the original desired state and inhibits unsafely early
restart. Complete recovery through RyeOS lifecycle operations and call
`host-upgrade finish` only after the exact installed daemon is ready and
observed.

An obsolete `runtime.sqlite3` schema is a separate boundary from package or
adapter compatibility. Normal startup must reject predecessor execution
authority without migration. If this node's local thread/execution history is
explicitly disposable, inspect the exact retirement scope with
`ryeos node reset execution-history --dry-run --app-root <app-root> --json`,
then, only after choosing that scope, use RyeOS's confirmed reset operation.
This cutover retires local thread-chain heads, runtime execution history,
thread artifacts, and scheduler fire history; incompatible-schema runtime-row
counts are intentionally unavailable. It preserves project HEADs unless
`--include-project-heads` is separately selected, as well as node identity,
trust, configuration, installed bundles, vault, and operational state. Never
delete the SQLite file directly or add an implicit migration to make startup
accept it. A successful reset invalidates prior thread IDs/admitted launch capsules as live
proof coordinates; capture a new clean source snapshot and re-admit any proof
that must continue.

### GNU Python qualification keeps project-owned relationship authority — 2026-09-28

The signed GNU Python verifier's `subject` slot references
`config:development/ryeos/gnu-python-products`, whose
`runtime_to_qualification_verifier` relationship binds the retained runtime
product to the verifier declaration. That relationship is development-project
source, not an installed Standard/Core consumer contract. A retained product
witness attests the producer capture and its relationship contents; it does not
replace the verifier's current consumer relationship lookup authority.

For retained manifest
`9bbe57a9fbde797bc0b99a09be779dd3462a4f46cbe569181af9d9ba14dc3ce8`, the live
release-authority node has a matching active `pinned_project` binding at source
snapshot `344a321f208044b33e352508102548f226c99931cdf4a0fe818f20cb78f1274a`.
The verifier's separate `installed_bundle` binding is for its bootstrap Python
(`800d496...`), not the selected subject. Therefore `--no-project` cannot
resolve this signed slot or authorize this subject; RyeOS correctly fails
closed with `effective item not found: config:development/ryeos/gnu-python-products`.

The live binding index was re-audited on 2026-09-28 after the newer import and
composition. All 43 active bindings for the exact subject manifest are
`pinned_project`; none is `installed_bundle`. The binding created for snapshot
`344a321...` is `a1ea7fd...` and its subject ID is
`cf759edc...`. Running the exact root selection with `--no-project` as the
unprivileged host user again failed at relationship resolution with the error
above, before the verifier ran. By contrast, an ordinary `execute` with the
pinned snapshot returned the expected probe claims; that is execution
evidence only, not a qualification admitted launch capsule or publication.

Run this qualification through the protected pinned read-only launch using the
exact existing project snapshot and its signed project-owned relationship.
The daemon must derive the inner Root `subject` selection from the signed
qualification policy and exact witness, while publishing only against the
outer policy-bearing `runtime_to_qualified_runtime` relationship. Do not copy
development product relationships into Standard/Core, mint a projectless
binding, treat a successful ordinary verifier execution as qualification, or
weaken D1/D2/current-binding checks. If a projectless verifier is desired in a
future design, first give it a genuinely non-project consumer relationship
authority and review that ownership change end-to-end.

### Pinned qualification retains selectors separately from D0 — 2026-09-28

The first live pinned `launch-product-qualification` attempt was terminally
refused before verifier execution with
`pinned qualification admission has no resolved Root product selection`.
This did not contradict the active pinned binding or successful ordinary
verifier run. `RootExecutionAdmission` intentionally retains raw
`ProductSelectionInputs` separately from its pre-selection `ResolutionOutput`
(D0); normal dispatch does not embed the resolved product projection in that
output during preflight. The qualification finalizer had incorrectly assumed
it would already be present there.

The corrected source finalizer re-resolves the one daemon-derived Root
selection through the ordinary product-composition path with the exact
admitted request Engine, read-only snapshot roots, pinned subject authority,
and authenticated operator. This rechecks the signed project relationship,
current pinned binding, witness, and consumer slot before continuing the
existing D1/D2 and qualification-policy checks. It does not use a
projectless fallback or alter the outer policy-bearing
`runtime_to_qualified_runtime` publication target. The candidate app release
check and focused daemon release build pass; the live install and fresh
qualification attempt remain pending. The last 2026-09-28 implementation
checkpoint in `.tmp/bundle-release-execution-closure-implementation-plan-20260921.md`
recorded candidate hashes and install status at that date; do not treat the earlier
ordinary verifier result as qualification evidence.
