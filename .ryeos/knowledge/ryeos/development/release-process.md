<!-- ryeos:signed:2026-12-28T08:06:01Z:6801947ac19cecd52d0a7cf02bbab3e24e1701839143d9d5ea8601f2695c3192:ed25519.YJl4uSlxEI7QGijHy6BRy2ghhvBse5yCcFgcgdF749Z50YughKisso5Ezevz+LVKjJO5Hx8TIXVND7pzRI99BQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: "ryeos/development"
name: "release-process"
title: "Release Process"
description: "Runbook for cutting ryeos releases from a release branch: freeze main, bump, dry run, release notes, Leo pushes the tag, publish runs by itself, merge back with -s ours"
entry_type: reference
version: "2.0.0"
```

# ryeos release process

Use this runbook when cutting a ryeos release tag.

A release is cut from a release branch, not from `next` or `main` directly.
`main` follows a green `next` through the Coordinator's daily `sync-main.sh`
and is frozen at its last sync for the length of a release. The version bump
is the only commit on the release branch, which is cut from main's frozen
commit. The release is the annotated tag Leo pushes on that branch's commit;
the tag push is the one human act, and the publish workflow then runs by
itself. Afterwards the release branch is merged back into `next` with
`-s ours`, and `main` is synced again.

| Branch | Role |
|---|---|
| `next` | Integration branch; keeps its own versions; never receives the version bump |
| `main` | Follows a green `next` by `sync-main.sh`; frozen during a release |
| `release/X.Y.Z[-rc.N]` | Cut from main's frozen commit; holds only the version-bump commit; the tag points at it |


The active distribution channel is GHCR. The release tag and Docker/GHCR
workflow are the shipping path. AUR files live in the repo as packaging
scaffolding, but AUR is not currently an active release channel.

## Future direction boundary

This runbook describes the image/tag release path; it is not the permanent
software-factory architecture. The scheduled direction in
[`native-bundle-publication-and-node-composition.md`](../future/native-bundle-publication-and-node-composition.md)
separates infrequent substrate-image releases from independently published
bundle generations and makes a ryeos development node the eventual release
executor. GitHub Actions becomes a temporary adapter and optional mirror.

Until that path passes its publication, restart, consumer-admission, activation,
and pre-commit recovery/post-execution rollback-refusal gates, do not substitute
the future design for this runbook or
claim that bundle-only releases are active. Conversely, new release behavior
should be implemented behind ryeos-owned commands, services, libraries, and
Graphs so GitHub workflow YAML does not become a second permanent authority.

As of the 2026-09-22 development checkpoint, native publication, calibration,
catalog and bundle-set transaction source exists, but the current campaign has
not yet demonstrated the complete cross-node release/activation path. Its
verified Stage-0 compiler artifact is a development prerequisite, not that
acceptance result. Continue from
[`source-local-bundle-development.md`](source-local-bundle-development.md)
and follow [`development-operation-ownership.md`](development-operation-ownership.md).
Do not restart the image/tag workflow merely to continue this proof, or require
the external compiler bootstrap for every future bundle change. The intended
normal path reuses qualified environment products, publishes the changed bundle
closure to the source node, and activates an admitted selection on consumers.

Continue the native sequence with qualified build inputs, current-policy
calibration and publication authority, catalog bootstrap, then data-only and
binary-bearing successor updates. Retained operational evidence supplies the
exact live coordinates; these durable gates define the required acceptance.
Calibration is reused while its measured identities and policy remain valid;
invalidating changes require recalibration. Portable production itself needs
only its qualified Python runtime, while native compilation needs the selected
platform and vendor products. Broader development-worker acceptance, Stage1
reproduction and self-hosted CI cutover are separate campaigns. Do not report
prerequisite qualification as completion of bundle publication or activation.

## Critical rules

### Protected release qualification

Release qualifier services use `external-content.launch-product-qualification`
through its existing owner. Their signed capability declarations and calling
Graphs explicitly include that capability in addition to their Tool and Config
requirements. The selected checker and parameters still come from the current
signed qualification policy; the release stage may only assert the expected
checker and complete composed inputs.

The stage captures and verifies the signed source/recipe overlay, binds its
complete subject and qualified Python inputs, then launches the protected
read-only verifier. Ordinary build/capture Graphs keep writable COW authority.
Publication consumes the exact retained successful verifier terminal and its
owner-bound qualification purpose. A direct checker result cannot bypass that
purpose or the current-policy checks.

Qualification launch IDs are stable for an exact recorded release operation
and its source tree, capture policy, recipe and selected products. Recapturing
identical source changes the snapshot creation timestamp but does not authorize
another launch. The chosen exact snapshot hash remains bound by the protected
launch. An uncertain acknowledgement reports the exact launch ID: query that
owner-bound `launch/status` coordinate before proceeding. Repeating it cannot
start a second verifier. A deliberate new recorded service invocation supplies
a fresh operation root for a new attempt or changed-policy requalification.
Internal callers without a recorded root retain one deterministic coordinate
for the exact stage; mutable policy changes alone do not remint that attempt.

After merging a checker, policy or admission change, assess exact artifact and
definition identities and requalify affected retained products. Recalibrate
dependent release authority when its measured inputs change. Preserve existing
evidence for the artifacts and contracts it actually tested. Source tests do
not establish installation, live qualification or cross-node activation; record
those stages and their exact retained evidence during operational integration.

- Release publication does not run repository, runtime, model, or image tests.
  Those belong to independent CI/qualification workflows and may report
  failures without blocking an explicitly authorized release. Publication
  still fails closed on source identity, artifact digests, signatures,
  attestations, immutable-tag conflicts, and required dependency availability.
- The node-binaries archive is built by the `node-binaries-artifact` Bake target
  from the `standard-pair` stage in that same solve; do not build it separately.
  It also carries `share/ryeos/binaries.yaml`, the signed record of its
  `ryeosd` (`ryeos binaries record`, run in that stage with the publisher key
  that signed the bundles); the build fails without it and `ryeos-install.sh`
  copies it beside the bundles.
  Under `controller/` it also holds the hosted-controller `ryeosd` and its own
  record, recorded in the same stage: `build-controller-from-release` takes both
  from the release, never compiling `ryeosd`, and verifies the record with
  `ryeos binaries verify` before they enter the image.
- One release uses one BuildKit Bake solve. Its internal, non-installable
  `release-artifacts` publication set compiles and signs the union required by
  the native archive and all release images exactly once. The archive,
  standalone workload-client realization, standard, central-host, and hosted-
  workflow outputs derive from that shared stage; each final image still
  copies only its exact deployable bundle set. The workload-client executable
  is published as external content, never mined from an image filesystem.
  Do not reintroduce independent per-image release builds.
- The release build date is the immutable tag commit time normalized to UTC;
  it and `SOURCE_DATE_EPOCH` therefore describe one coordinate. Never inherit
  the committer's local timezone or ask a build to infer either value from Git.
- Do **not** forget package version strings. The tag alone is not enough.
- Do **not** confuse a successful long projection rebuild with a daemon startup
  failure.
- Do **not** treat AUR as part of the release unless explicitly requested. The
  active release path is GHCR. If AUR is requested, follow §9: the `ryeos`
  package needs the signed bundle artifact as well as the tag archive, because
  raw tag archives do not contain the generated bundle artifacts from
  `scripts/populate-bundles.sh`.
- Do **not** stage unrelated untracked files, especially:
  - `.ryeos/knowledge/ryeos/future/portable-execution-white-paper-thesis.md`

## 0. Who does what

| Who | Does |
|---|---|
| Coordinator | Runs `sync-main.sh` (see section 1; and stops it for the freeze); cuts the release branch and its version-bump commit; sends Leo the exact tag command; merges the release back into `next` with `-s ours`; resumes `sync-main.sh` |
| Registry thread | Dispatches `publish-ryeosd.yml` with `dry_run=true` (the only publish dispatch anyone makes) and reports the run |
| Leo | Pushes the annotated tag from his terminal |

No thread pushes tags. No thread dispatches a publish with `dry_run=false`; a
dispatch only ever rehearses, and `dry_run=false` by dispatch is refused in the
first step of the workflow. A real publish comes only from the tag push.

## 1. Freeze main, cut the release branch, bump versions

`main` follows a green `next` through the Coordinator's daily `sync-main.sh`
(the Coordinator's script, kept in the plan repository's `tools/` directory,
not in this repository), a code sync whose merge message reads "Merge next into main: code sync to next
<sha> after full CI <run>, no release". When a release starts, `main` is frozen
at its last sync and is not synced again until the tag is pushed and the
release is merged back (section 6). Example: v0.6.0-rc.1 froze main at
62a12147e, which was next f1a75d570 after full CI 47247556563.

Create `release/X.Y.Z[-rc.N]` from main's frozen commit and commit only the
version bump on it. Example: `release/0.6.0-rc.1`, commit cb711e50a
"Prerelease 0.6.0-rc.1: bump release manifests and lockfiles", on 62a12147e.
`next` keeps its own versions.

`scripts/release/versioned-crates.txt` is the source of truth for the bump
list: every manifest listed there (the `Cargo.toml` files, and the lillux
`pyproject.toml`) must carry the release version, together with the matching
`Cargo.lock` entries. The publish workflow's `qualify` job checks the bump with

```bash
scripts/release/check-workspace-versions.py <version> --manifests scripts/release/versioned-crates.txt
```

and resolves the version with `scripts/release/resolve-version.sh`. That check
fails if any unlisted workspace crate carries a `0.X.Y` version with X >= 5, so
a new release-versioned crate is added to `versioned-crates.txt` in the same
change. The root `Cargo.toml` is a workspace manifest with no workspace package
version; do not invent one.

Do not hand-copy binaries into bundle trees or hand-edit signed bundle YAML as
a release fix. The release build populates and signs the bundles itself.

## 2. Dry run

Dispatch `publish-ryeosd.yml` on the release branch with `dry_run=true` and
`version=<X.Y.Z[-rc.N]>`. The Registry thread does this. The jobs are:

1. "Resolve release source" (`qualify`; this also runs the release-notes check
   `release-cuts.py check`, section 3);
2. "Rehearse the release with the development key";
3. "Rehearse the rollover gate";
4. "Verify the rehearsal archives".

Plan for the length: for v0.6.0-rc.1 (dry run 47268391830, green) the
rehearsal took about 1.5 hours and the rehearsed rollover gate about 2 hours.
Read the result per job ("<job> job green (id)") rather than per run.

## 3. Release notes

Before the tag, the files under `release-notes/pending/` must carry, under
`## Cuts`, an entry for every cut since the last release. A row adds its notes
and cut entries as a new file there (`release-notes/pending/<row>.md`, or
`<row>-<slug>.md`), never in another row's file, so two branches that each add a
note merge without a conflict. `000-carried-over.md` holds what was written
before notes had a file each. `release-cuts.py` reads the files by file name,
then in the order inside each file; `check` refuses a `## ` note heading or a
`### <id>` cut entry written in two files. `release-cuts.py report --to HEAD
--version <version>` lists them. For a stable release crossing a minor or major
version, one `### clean-cut` entry with the reinstall steps may cover the
range; an rc or patch range is refused that cover and needs per-cut entries.
The release workflow refuses a release that lacks them.

The GitHub release page body is the tagged tree's release notes: its
`release-notes/v<version>.md`, or the entries of `release-notes/pending/`
(from each file's first `## ` heading on, under the title `# ryeos <version>`) while
that file does not exist yet. The release job's "Publish immutable official
bundle assets" step builds it with `release-cuts.py notes-body` and creates the
release with `--notes-file`; a release that already exists is left as it is.
A body with no `## ` section fails the job, and GitHub's generated notes are
never used. A dry run shows the body under "Release body (as it will be
published)" in the qualify job's summary, so read it there before the tag.

After the merge-back in section 6, the Coordinator moves the released
entries to `release-notes/v<version>.md` on `next`. The released entries are
exactly what the tagged tree's pending file carries (`git ls-tree vX.Y.Z[-rc.N] release-notes/pending/`, each file read with
`git show`), not next's current pending files:
`next` keeps moving during the freeze, so its pending file also holds entries
for cuts merged after the freeze, which are not in this release. Those stay in
`next`'s `release-notes/pending/`, for the next release;
moving them would put them in the wrong release's notes, and the next rc's
check, which reads only pending and that rc's own notes file, would no longer
find them. The move is made on `next`, not on the release branch, because the
`-s ours` merge would discard a move made on the release branch. (v0.6.0-rc.1 skipped the move: `release-notes/pending/` did
not exist when rc.1 was cut.)

## 4. The tag is Leo's act

Never move a tag that was pushed. Once the tag is on origin, users and
automation may have fetched it and artifacts may have been built from it; a
problem after publication is fixed by a new version (a new rc number or the
next patch), not by moving the tag. A tag that is strictly local and unpushed
may be recreated; check with `git ls-remote --tags origin vX.Y.Z`.

The Coordinator sends Leo, through the watcher, the exact annotated-tag
command on the release branch's commit. Leo pushes it from his terminal.
Example: annotated `v0.6.0-rc.1`, tag object 5b27d0ab9 pointing at commit
cb711e50a, pushed by Leo about 12:31 NZ on 5 December. The tag must point at
the release branch's version-bump commit.

The repository's "Release tags" ruleset restricts creating, updating and
deleting tags matching `v*` and `substrate-v*`. Only the repository admin role
may bypass it, so only Leo can push a release tag. When he does, the push
output shows "Bypassed rule violations: creations restricted": that is the
admin bypass working as intended, not an error, and the tag is created. The
same rule refuses a release tag from any thread or automation.

## 5. What the tag push runs

The push of a `v*` tag runs `publish-ryeosd.yml` by itself; there is no
approval step and nothing else to start. Its jobs run in this order:

1. "Resolve release source" (`qualify`, no environment);
2. "Publish release artifacts";
3. "Rollover gate on the staged release": one real two-hour service window of
   a node on the staged release (a window of at most 2 h 10 min, set by
   `--bound-seconds 7800` in the workflow; job timeout 180 minutes);
4. "Publish the gated release".

The publishing jobs name `environment: release`, which they use only for its
secrets; no reviewer or approval is attached to it. They run only off the tag
push, never on a dry run. The publisher key (`RYEOS_PUBLISHER_KEY`) is a secret
of the `release` environment only, never a repository secret, and the
environment deploys only from `v*` and `substrate-v*` tags, so no branch run
can read it. The v0.6.0-rc.1 publish run is 47447197539.

Plan for three to four hours from the tag push to published: the build and
publish of the artifacts first (over an hour for v0.6.0-rc.1: its "Publish
release artifacts" job started 12:46 NZ and was still running at 13:50), then
the rollover gate's window of at most 2 h 10 min, then the final publish.

Release publication does not run repository, runtime, model or image tests;
CI and qualification are independent evidence. If a job fails, see
"Interrupted release recovery".

## 6. Merge the release back into `next` with `-s ours`

After the tag, the Coordinator merges the release branch into `next`, keeping
next's tree and versions, so the tag is reachable from `next` and the next
release's cut range starts at it:

Run it on a fresh clone:

```bash
git fetch origin
git checkout next
git merge -s ours origin/release/X.Y.Z[-rc.N] -m "Merge release/X.Y.Z[-rc.N] into next with -s ours: vX.Y.Z[-rc.N] (<commit>) reachable from next, next's versions and tree kept"
git push origin next
```

Example: 4d6fd3acb "Merge release/0.6.0-rc.1 into next with -s ours:
v0.6.0-rc.1 (cb711e50a) reachable from next, next's 0.6.0 versions and tree
kept". Verify with `git fetch origin && git merge-base --is-ancestor vX.Y.Z[-rc.N] origin/next && echo reachable`.

## 7. Unfreeze main

`sync-main.sh` resumes from a green `next`. `main` is not tagged and never
receives the version bump; the tag lives on the release branch's commit.

After the merge-back and the unfreeze:

```bash
git ls-remote --heads origin next main "release/X.Y.Z[-rc.N]"
git ls-remote --tags origin "vX.Y.Z[-rc.N]"
```

### Taking the release on an existing node

Nothing upgrades a node on its own: a new package or binary changes nothing on
an initialized node until its owner acts. One command takes a node from the
release it runs to the release just installed, and checks the way as it goes:
`ryeos node upgrade`. Each release's notes (`release-notes/v<version>.md`) say
what that release changes, first in its upgrade section (for example
"Upgrading an installed node from rc.1"), then in each `## Cuts` entry; the
command finds what applies to this node, so the notes are what to read, not
what to run by hand.

1. Install the new release's binaries and bundle tree (the package upgrade or
   the release archive). `ryeos node upgrade` reads the bundle tree beside the
   running `ryeos` (`<prefix>/share/ryeos` for `<prefix>/bin/ryeos`), or the
   one named with `--source`.
2. Stop the node (`ryeos stop`). The apply never stops a running daemon: it
   refuses `upgrade_node_running`.
3. Print the plan: `ryeos node upgrade --app-root <app> --dry-run`. The
   detectors only read. The plan lists, in a fixed order, the commands that
   bring this node onto the new install (retire and set up the host
   association, one `ryeos init` that replaces what the new install replaces,
   the runtime-store epoch reset, `ryeos node doctor`, `ryeos start`), with a
   plan digest `sha256:<hex>`. A dry run changes nothing, even with
   `--confirm`.
4. Apply exactly that plan: `ryeos node upgrade --app-root <app> --confirm
   sha256:<hex>`, plus any of these the plan's steps need. Each destructive or
   trust-bearing step has its own flag and is refused `upgrade_flag_required`
   without it: `--reset-execution-history` (discards the node's execution
   history), `--replace-node-policy-generation` (with `--keep-section` or
   `--reset-section` for each section the plan names) and
   `--replace-substrate-identity`. If the host association has to be set up
   again, the four values of that setup (`--node-memory-bytes`,
   `--node-processes`, `--controller-reserve-bytes`,
   `--controller-oom-score-adj`) go on this command; the node does not print
   them, so keep the values the first setup used. The apply holds the node's
   upgrade lock for its length. If the node changed since the plan was
   printed, the apply refuses `upgrade_plan_changed` and runs nothing: print
   the plan again.
5. The plan's last two steps are `ryeos node doctor` and `ryeos start`, so
   the apply ends with the node started and its health report printed. Read
   the report; a finding in it is the next thing to cure.

`ryeos start` runs the same detectors read-only before it does anything else.
A node that needs an upgrade does not start: it refuses `node_upgrade_required`
and names the first finding, so a node on old state is never started by
accident.

A node made with rc.1 is not upgraded this way: it has no genesis record, so
`ryeos node reset authorization` refuses `reset_genesis_missing`. It is set up
again, and the release notes name the steps for it.

## Interrupted release recovery

The release workflow never overwrites immutable image tags or GitHub release
assets. It may resume only when the existing artifact identity is independently
verified: an image must have the expected keyless workflow signature, source
provenance, and SBOM; an existing bundle archive and checksum are downloaded
and verified again; and an archive-only upload may remain canonical after its
officially signed bundle contents pass structural and cryptographic preflight.
Mutable `latest` tags move only after every immutable output passes again.

A failed publish run is re-run on the same tag (re-run its failed jobs); the
tag is never moved or re-pushed. The rollover gate is a real service window, so
a re-run after a gate failure repeats it.

A deployment pending when the `release` environment's rules change is
cancelled: for v0.6.0-rc.1, publish run 47447197539 attempt 1, job 145440776270
"Publish release artifacts", ran 0 steps after the required-reviewer rule was
removed. Re-run the failed jobs on the same run (`gh run rerun <id> --failed`).

Source/build-date-scoped candidate image tags are mutable staging, not recovery
authority. If an immutable image is absent, every retry re-exports that image to
its candidate tag and uses only the digest returned by the current authorized
Bake solve. It never adopts a candidate merely because the tag already exists.
This closes the crash window between registry export and signing without
weakening immutable image recovery.

Two ambiguous states require operator intervention:

- If an immutable image tag exists without the expected workflow signature,
  quarantine it. Confirm the exact digest and absence of the signature, then
  normally burn the incomplete version and cut a new release. Delete that
  registry version only when repository policy explicitly permits reuse and
  you have confirmed it is the incomplete unsigned digest. Never replace a
  signed immutable version.
- If a GitHub release has a checksum but no archive, remove only the confirmed
  orphan checksum through release asset controls and rerun. The checksum cannot
  establish which missing bytes should be restored. For the officially signed
  bundle archive only, an archive-first state can be recovered after its signed
  contents pass cryptographic preflight. The workload-client archive is not
  internally signed: an archive-only or checksum-only workload-client state is
  ambiguous and requires explicit operator cleanup or a new release version;
  its forgeable embedded build testimony cannot authorize reconstruction.

## 8. GHCR release channel

GHCR is the active deployment channel. The `Publish RyeOS release artifacts`
workflow builds from the immutable tagged repository state and runs
`scripts/populate-bundles.sh` inside the artifact/image builders with the
publisher key secret. Generated bundle binaries, CAS/refs/manifests, and trust
docs therefore come from the release workflow rather than the raw GitHub source
archive.

After pushing the tag, verify that the workflow succeeds and that all immutable
release outputs exist:

```text
GitHub release assets:
  ryeos-bundles-$new-x86_64.tar.gz
  ryeos-bundles-$new-x86_64.tar.gz.sha256
  ryeos-workload-client-$new-x86_64-unknown-linux-gnu.tar.gz
  ryeos-workload-client-$new-x86_64-unknown-linux-gnu.tar.gz.sha256

GHCR image tags:
  ghcr.io/leolilley/ryeos-standard:$new
  ghcr.io/leolilley/ryeos-central-host:$new
  ghcr.io/leolilley/ryeos-hosted-workflow:$new
```

The workflow asks BuildKit to construct the bundle archive, standalone static
workload-client realization, and three image candidates in one Bake invocation.
Their common published stage performs one host Cargo build, one static-worker
build closure, and one signed bundle publication. The six outputs then fan out
without recompiling ryeos. The workload-client archive carries canonical build
testimony both as a sidecar and embedded in the executable; recovery verifies
their exact equality against the tagged release coordinate. The workflow checks
provenance and SBOM attestations, verifies keyless signatures, promotes the
immutable version tags, and only then advances all three `latest` tags. Runtime
qualification is separate and non-gating. Verify the immutable tags, release
assets, and successful publication workflow run; do not use the mutable tags as
the release identity.

### Prerelease versions

A version with a prerelease suffix (`X.Y.Z-rc.N`) publishes the same immutable
version tags, digests, signatures and attestations, but never moves a `latest`
tag, and its GitHub release is created as a prerelease. Tagging the release
candidate and the final release on the same commit is not possible in this flow:
the stable release gets its own release branch and its own version-bump commit
(`release/X.Y.Z`, cut from main's frozen commit), because a stable tag on an
rc's bump commit fails the `qualify` job's version check.

The `qualify` job runs `scripts/release/check-workspace-versions.py`: every
manifest listed in `scripts/release/versioned-crates.txt` must equal the release
version, and every other workspace member must not carry a release-grammar
version (`0.X.Y` with X >= 5).

The shared GHA BuildKit cache is exported by the archive target only. Attaching
the same cache export to every image target would upload the common compilation
closure repeatedly. Interrupted-release recovery may omit outputs that already
exist; all requested missing outputs still resolve through the same shared
published stage.

## 9. AUR is deferred, not the active release channel

AUR is not currently used for shipping ryeos releases. Do not update AUR as part
of the standard release flow.

The checked-in PKGBUILDs under `deploy/aur/` are templates, not publishable
metadata: `pkgver` and the checksums are placeholders (`RELEASE_VERSION`,
`RELEASE_ARCHIVE_SHA256`, `RELEASE_BUNDLE_ARCHIVE_SHA256`). The `ryeos`
package has two immutable inputs, both listed in its `source=` with a pinned
`sha256sums` entry each:

- the signed-tag source archive (GitHub's tag archive), used to build the host
  binaries; and
- `ryeos-bundles-<version>-x86_64.tar.gz`, the release asset produced by the
  release workflow (`scripts/release/package-bundle-artifact.sh`) after
  populating and signing the release bundle sets with the official publisher
  key; the archive carries every bundle of every installable
  set (the sorted union over `ryeos_bundle_set_ids`; `modal-sandbox`, which
  no installable set names, is published but not archived).

The tag archive alone is not enough: it omits the ignored, generated bundle
artifacts produced by `scripts/populate-bundles.sh` (bundle-owned binaries,
CAS objects/refs, populated manifests, trust docs). The AUR build copies the
bundle artifact verbatim into `/usr/share/ryeos` and never regenerates or
re-signs it. `ryeos-mcp` has only the tag archive as input.

If an AUR publication is requested, render the metadata with
`scripts/release/prepare-aur.sh` (it verifies the signed tag and both archive
digests and fills in the checksums), publish only the generated package
directories, and validate with a clean `makepkg` build/install/init. See
`deploy/aur/README.md` for the full command.

### Installing the node from release files (no Docker, no Rust)

Each release also carries the node pair as a plain archive beside the bundles
archive:

- `ryeos-node-<version>-x86_64-unknown-linux-gnu.tar.gz`, holding
  `ryeos-node-<version>-x86_64-unknown-linux-gnu/bin/ryeosd`, `.../bin/ryeos`
  and `.../LICENSE`; and
- `ryeos-node-<version>-x86_64-unknown-linux-gnu.tar.gz.sha256`.

They are the very `ryeosd` and `ryeos` the standard image installs, taken from
the same compiled stage. `ryeos-core-tools` is not in the node archive: it is
a bundle payload and arrives in the bundles archive under
`core/.ryeos/bin/x86_64-unknown-linux-gnu/`. All compile stages use the
`rust:1.95-slim-bookworm` toolchain. Before publishing, the release build reads
the highest glibc symbol version every shipped binary needs and fails if any is
newer than the node's glibc floor (`GLIBC_FLOOR` in Lillux's `host_floor.rs`, the
same floor `ryeos init` and the daemon judge a host against), so the archive runs
on every host the node accepts. Its `node-binaries-verify` stage then unpacks the
archive into a stock `debian:trixie-slim` (no build libraries) and runs both
binaries there.

```sh
V=0.6.0   # the release version, no leading v
B=https://github.com/leolilley/ryeos/releases/download/v$V
curl -fLO $B/ryeos-node-$V-x86_64-unknown-linux-gnu.tar.gz
curl -fLO $B/ryeos-node-$V-x86_64-unknown-linux-gnu.tar.gz.sha256
curl -fLO $B/ryeos-bundles-$V-x86_64.tar.gz
curl -fLO $B/ryeos-bundles-$V-x86_64.tar.gz.sha256
sha256sum -c ryeos-node-$V-x86_64-unknown-linux-gnu.tar.gz.sha256 \
          ryeos-bundles-$V-x86_64.tar.gz.sha256
tar -xzf ryeos-node-$V-x86_64-unknown-linux-gnu.tar.gz
tar -xzf ryeos-bundles-$V-x86_64.tar.gz
export PATH=$PWD/ryeos-node-$V-x86_64-unknown-linux-gnu/bin:$PATH
ryeos init --source $PWD/ryeos-bundles-$V-x86_64 ...   # remaining flags as for any node
```

The release signs the bundles with the official publisher key, which the
binaries already trust, so no trust-file override is needed.

## 10. Local packaged-layout install validation

`scripts/pkg/install-local-direct.sh` is for fast local repair/testing. It
intentionally bypasses the package manager/AUR flow while installing the same
runtime layout:

- binaries to `/usr/bin`;
- selected bundle sources to `/usr/share/ryeos/<bundle>` (default: the standard
  set defined by `scripts/pkg/bundle-sets.sh`);
- initialized bundles under `~/.local/share/ryeos/.ryeos/bundles/...` after
  `ryeos init`.

Default behavior:

```bash
./scripts/pkg/install-local-direct.sh --trust-source-publishers
```

For an existing stopped development node when the release deliberately changes
the complete node-policy schema or selected bundle-set profile, perform the
explicit one-time cut in the same install:

```bash
./scripts/pkg/install-local-direct.sh \
  --trust-source-publishers --reset-node-policy-generation
```

Do not pass that flag for a fresh node. It replaces only the signed policy
generation; the following init aligns the trusted profile's prospective exact
bundle inventory and preserves all non-policy state.

The script will:

1. reuse already-built binaries and populated bundle sources by default;
2. stop an already-running daemon using `ryeos node status`;
3. install `ryeos` and `ryeosd` into `/usr/bin`;
4. optionally install `lillux` if it was built;
5. install the selected bundle sources under `/usr/share/ryeos`;
6. move stale PATH shadows of installed user-facing binaries from
   `/usr/local/bin`, `~/.local/bin`, and the invoking user's configured Cargo
   home `bin` directory, preserving the user-local entries in timestamped
   backups;
7. run `ryeos init --source /usr/share/ryeos ...`;
8. restart the daemon only if it was running before the install.

Bundle rebuilding/republishing is opt-in and expensive:

```bash
./scripts/pkg/install-local-direct.sh \
  --populate --all --trust-source-publishers
```

Use `--populate --crates "<Cargo package ...>"` for an explicit development
subset. The selected packages are rebuilt; unselected bundle payloads retain
their exact existing artifact generations. The publisher key defaults to
`.dev-keys/PUBLISHER_DEV.pem` only when population is requested.

Important caveats:

- `install-local-direct.sh` may print `complete` without starting a daemon if no
  daemon was running before the install.
- Always check runtime state explicitly:

  ```bash
  ryeos node status
  ```

- If needed, start manually:

  ```bash
  ryeos start
  ryeos node status
  ```

- Do not use `ryeos status` as the daemon status check. Use:

  ```bash
  ryeos node status
  ```

- The default deliberately installs the checkout's exact closed bundle
  generation without comparing it to mutable source mtimes. Pass
  `--populate --crates "<Cargo package ...>"` for focused regeneration;
  release/E2E qualification uses `--populate --all`.
- `--no-init` leaves initialized user state unchanged.
- `--no-daemon-restart` leaves any daemon restart to you.
- `--bundle-set core` intentionally installs only the `core` bundle; do not
  use it for full local release validation unless testing that lean layout.

## 11. Bundle signing implications

For bundle source changes or Rust changes that affect bundled binaries,
refresh/sign bundles as bundles:

```bash
./scripts/populate-bundles.sh \
  --key .dev-keys/PUBLISHER_DEV.pem \
  --owner "RyeOS Development" \
  --all
```

This builds release binaries, stages bundle bin trees, signs signable bundle
items, rebuilds CAS manifests, and emits trust documents. `--all` is required
(or `--crates "<Cargo package ...>"` for a development subset) — populate
refuses an implicit full build.

Do not:

- hand-edit signed bundle YAML and keep the old signature header;
- manually copy `target/release/*` into `bundles/*/.ryeos/bin/<triple>/`;
- add trust bypasses or raw YAML fallbacks to work around signing failures;
- commit private or newly-generated keys.

For project knowledge docs under `.ryeos/knowledge/...`, use project item signing
if required by the workflow:

```bash
ryeos sign knowledge:ryeos/development/release-process
```

Do not confuse project item signing with bundle signing.

## 12. Daemon startup and state-cutover validation

A release can pass `cargo check`, rebuild projection data, and still fail at
daemon startup. Validate startup explicitly.

Useful commands:

```bash
ryeos node status
ryeos start
ryeos node status
```

If startup is slow after a projection schema/epoch change, it may be doing a
healthy one-time rebuild from CAS/refs. Do not kill it just because it is taking
longer than a normal start.

An immutable authoritative execution schema mismatch is different: the current
release intentionally has no predecessor reader, and installation never
discards history automatically. Startup reports the explicit offline cutover.
Inspect it before confirming:

```bash
ryeos node gc \
  --discard-thread-history \
  --discard-project-heads \
  --dry-run

ryeos node gc \
  --discard-thread-history \
  --discard-project-heads \
  --confirm-discard-thread-history \
  --confirm-discard-project-heads

ryeos start
```

For an incompatible runtime schema, the dry-run marks runtime-row counts
unavailable rather than decoding rows or reporting a false zero; its other
retirement counts remain available for the decision. The confirmed report
retains that unavailable classification instead of reporting the empty
post-reset schema as an exact zero.

This retires the prior local execution-history/project-HEAD epoch while
preserving worktrees, bundles, vault values, trust, and node/signing identity.
Do not add compatibility readers or make the installer perform this destructive
decision implicitly.

Current startup/restart logic allows a long rebuild window.
`install-local-direct.sh` gives restart roughly 930 seconds so `ryeos start` can
report its own diagnostics.

Distinguish these cases:

| Symptom | Interpretation |
|---|---|
| Long rebuild, then `ryeos node status` says `running` | Successful startup |
| Exact-current-contract schema mismatch with cutover command | Explicit history retirement decision required |
| `ryeos start` exits early | Startup failure |
| No readiness after timeout | Investigate as failure |
| Cargo/tests pass but daemon will not start | Runtime/startup bug remains |

Check daemon startup stderr log when startup fails:

```bash
cat ~/.local/share/ryeos/.ryeos/state/ryeosd-start.stderr.log
```

or inspect its tail:

```bash
tail -200 ~/.local/share/ryeos/.ryeos/state/ryeosd-start.stderr.log
```

## 13. Final release checklist

Before the tag:

- [ ] `main` frozen at a green sync; `sync-main.sh` not run since.
- [ ] `release/X.Y.Z[-rc.N]` cut from main's frozen commit, holding only the
      version-bump commit.
- [ ] Every manifest in `scripts/release/versioned-crates.txt` and the matching
      `Cargo.lock` entries carry the release version
      (`check-workspace-versions.py` passes).
- [ ] Dry run on the release branch green in all four jobs: "Resolve release
      source", "Rehearse the release with the development key", "Rehearse the
      rollover gate", "Verify the rehearsal archives".
- [ ] `release-notes/pending/` has an entry under `## Cuts` for every cut
      since the last release (`release-cuts.py report --to HEAD --version <v>`).
- [ ] Leo has the exact annotated-tag command on the release branch's commit.

After the tag:

- [ ] Leo pushed the tag; the publish run proceeds through "Publish release
      artifacts", "Rollover gate on the staged release" and "Publish the gated
      release" without a further act.
- [ ] Release branch merged into `next` with `-s ours`; the tag is reachable
      from `next`.
- [ ] The entries the tagged tree's `release-notes/pending/` files carry moved
      to `release-notes/v<version>.md` on `next` after the merge-back; entries
      added to `next`'s pending after the freeze left in place.
- [ ] `sync-main.sh` resumed from a green `next`.

After local install validation:

- [ ] The applicable local install completes: a fresh/current-policy node uses
      `./scripts/pkg/install-local-direct.sh --trust-source-publishers`; an
      existing predecessor-policy node adds `--reset-node-policy-generation`.
- [ ] `ryeos node status` checked explicitly.
- [ ] If daemon was not running before install, `ryeos start` run manually if
  startup validation is needed.
- [ ] Long projection rebuild distinguished from actual startup failure.
- [ ] Startup stderr log checked if daemon fails to become ready.

## Common pitfalls from v0.5.4/v0.5.5

1. **Forgotten package versions**

   The release tag was not enough. All package version strings and `Cargo.lock`
   must reflect the new patch release.

2. **Syncing or releasing from the wrong branch**

   Do not run `sync-main.sh` while a release is in progress, and do not put
   the version bump on `next` or `main`: it lives only on the release branch.
   A tag that is not on the release branch's bump commit, or a release
   branch not merged back into `next` with `-s ours`, leaves the next
   release's cut range wrong.

3. **Local install status confusion**

   Use `ryeos node status`, not `ryeos status`. Also, `install-local-direct.sh`
   restarts only a daemon that was running before install; it does not always
   mean the daemon is now running.

4. **Projection rebuild mistaken for failure**

   A long first startup after schema/epoch changes can be a valid projection
   rebuild. Confirm with `ryeos node status` and startup logs before declaring
   failure.

5. **Successful rebuild mistaken for successful startup**

   Cargo checks, tests, and a long projection rebuild do not prove the daemon
   starts. Always validate daemon readiness separately.
