<!-- ryeos:signed:2026-12-22T08:07:30Z:0289d4bbf50e55a7e5f5a554780eecff297e47c4025ad3d23ea5eae104f2739a:ed25519.S9EIoU9MDET3Pa8UKVGO1UtlrV9IakBSk4YwH24XNe+VzBdDkGAKF4uKm5n+D3RpxkO3mpyOjsPRQLLJAgxOCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: "ryeos/development"
name: "build-and-test"
title: "Build, Test, and Local Install Runbook"
description: "LLM-facing commands for building, signing bundles, testing, and local packaged installs"
entry_type: reference
version: "1.4.4"
```

# Build, Test, and Local Install Runbook

Use this as the first operational reference when an agent needs to build,
test, refresh bundles, or install this checkout locally.

## Command matrix

| Goal | Command |
|---|---|
| Full gate | `./scripts/gate.sh` |
| Rebuild/sign bundles only | `./scripts/gate.sh --refresh-bundles --no-tests` |
| Rebuild/sign bundles, then run full gate | `./scripts/gate.sh --refresh-bundles` |
| Rebuild/sign bundles, then run only the serial crash-qualification matrices | `./scripts/gate.sh --refresh-bundles --crash-qualification-only` |
| Forward nextest args | `./scripts/gate.sh -p ryeos-cli` |
| Fresh repo-local daemon | initialize/start with `--app-root .local/ryeos` (commands below) |
| Fast packaged-layout install from already-built artifacts | `./scripts/pkg/install-local-direct.sh --trust-source-publishers` |
| Verify core and workflow source bundles | `target/release/ryeos-core-tools bundle-verify bundles/core --registry-root bundles/core`<br>`target/release/ryeos-core-tools bundle-verify bundles/graph --registry-root bundles/core`<br>`target/release/ryeos-core-tools bundle-verify bundles/knowledge --registry-root bundles/core`<br>`target/release/ryeos-core-tools bundle-verify bundles/directive --registry-root bundles/core --registry-root bundles/knowledge --registry-root bundles/graph` |
| Verify optional local-inference bundle | `target/release/ryeos-core-tools bundle-verify bundles/local-inference --registry-root bundles/core --registry-root bundles/knowledge --registry-root bundles/directive --registry-root bundles/graph` |
| Stronger-host build and configured-remote qualification | See `development/remote-development-and-qualification.md` |

Prereqs: Rust stable, `cargo-nextest`, Python 3, Linux, and usually `HOSTNAME`
set. The configured-remote qualification helper additionally uses Git,
`realpath`, and the standard GNU hashing/find utilities named in its runbook.

## Canonical gate

```bash
./scripts/gate.sh
```

`gate.sh` is the CI/human default for tests. By default it runs
`cargo nextest run --workspace --no-fail-fast` without rebuilding bundles.
Bundle authoring is intentionally explicit because it performs a full release
build and rewrites derived signed bundle state.

Use `--refresh-bundles` when the change affects bundle-owned source, binaries,
CAS state, or signatures. Add `--no-tests` only when you need that authoring
refresh without the test gate:

```bash
./scripts/gate.sh --refresh-bundles --no-tests
```

A full refreshed gate also runs the directive native-resume and explicit
cross-site worker-handoff crash matrices. The handoff matrix is deliberately
serial and takes roughly 40 minutes on the development host. CI therefore
runs the ordinary workspace suite and crash qualification as separate jobs:

```bash
./scripts/gate.sh --refresh-bundles --skip-crash-qualification
./scripts/gate.sh --refresh-bundles --crash-qualification-only
```

Both jobs remain mandatory. The split prevents either validation lane from
consuming the other's timeout; it does not reduce the matrix or its retained
qualification report.

## Bundle refresh rules

Run `scripts/populate-bundles.sh` through the explicit
`gate.sh --refresh-bundles` surface unless you have a reason to call it
directly:

```bash
./scripts/populate-bundles.sh \
  --key .dev-keys/PUBLISHER_DEV.pem \
  --owner "RyeOS Development" \
  --all
```

`--all` is required — populate refuses to rebuild the whole bundle set
implicitly (exits 2 otherwise). Use `--crates "<Cargo package ...>"` to rebuild
only selected packages (e.g. `--crates ryeosd`), and `--jobs N` to cap
parallelism if a full release build runs the machine out of memory.

It does all of this as one atomic authoring refresh:

1. builds release binaries owned by bundles;
2. deletes derived bundle state: `.ryeos/bin`, `.ryeos/objects`, `.ryeos/refs`, stale
   `PUBLISHER_TRUST.toml`;
3. stages binaries into `bundles/{core,knowledge,directive,graph}/.ryeos/bin/<triple>/`;
4. runs `ryeos-core-tools build` for each bundle in the set, which signs items and
   rebuilds CAS manifests.

Hard rules:

- Do not manually copy one binary into a bundle as a fix.
- Do not edit signed bundle YAML and leave the old signature.
- Do not verify source bundles without `--registry-root`; installed bundle
  registrations may be stale while you are repairing the source tree.
- Use the dev key for dev bundles (where it is and how to check it: the
  `## Dev key` section of `signing.md`). Do not use old `--seed 42` docs or
  ad-hoc keys.

## Init/reinit after bundle changes

After a merge or bundle/binary refresh, install the refreshed source bundles
into the system space actually used by the CLI/daemon.

Default user system space:

```bash
target/release/ryeos init \
  --source bundles \
  --node-profile standard --host-class local \
  --trust-file .dev-keys/PUBLISHER_DEV_TRUST.toml
```

Repo-local dev app root:

```bash
target/release/ryeos init \
  --app-root .local/ryeos \
  --source bundles \
  --node-profile standard --host-class local \
  --trust-file .dev-keys/PUBLISHER_DEV_TRUST.toml
target/release/ryeos start --app-root .local/ryeos
```

If a daemon is running against that system space, stop it before init and start
it after. A running daemon keeps the old in-memory engine/registries.

`--node-profile` is required on a fresh node, and `--host-class` goes with it.
Use a profile and class that match your node (`ryeos init --help`).

```bash
target/release/ryeos stop --force || true
target/release/ryeos init --source bundles --node-profile standard --host-class local \
  --trust-file .dev-keys/PUBLISHER_DEV_TRUST.toml
target/release/ryeos start
```

## Local packaged-layout install

Use this to install the current checkout into the same layout as a package,
without running `makepkg`/`yay`:

```bash
./scripts/pkg/install-local-direct.sh --trust-source-publishers
```

By default it uses already-built checkout artifacts: it stops a running daemon
before replacing files, installs `ryeos`/`ryeosd` to `/usr/bin`, installs bundle sources under
`/usr/share/ryeos/<bundle>` for every bundle in the selected set (the default is
the standard set defined by `scripts/pkg/bundle-sets.sh`), runs `ryeos init`,
verifies the initialized bundle state, and restarts the daemon if it was
running before.

To rebuild and republish the complete bundle set as part of the install, opt in
explicitly:

```bash
./scripts/pkg/install-local-direct.sh \
  --populate --all --trust-source-publishers
```

Use `--populate --crates "<Cargo package ...>"` when only selected packages
need rebuilding. This also covers node-only packages such as `ryeosd`; every
unselected bundle payload retains its existing exact artifact generation.

### Install build on GitHub (no local compile)

`.github/workflows/remote-node-build.yml` runs `scripts/populate-bundles.sh
--all` (the installer's default dev key and owner, release profile) for the
dispatched ref and bundle set, and uploads one artifact (kept 3 days):
`ryeos-node-<set>-<sha12>.tar.zst` holding `manifest.json` (commit, bundle set,
sha256 of each binary), `target/release/` (the binaries the installer copies)
and `bundle-state.tar.zst` (the populated bundle state). Dispatch only works
once the workflow file is on `main`. Inputs besides `bundle_set` and `label`:

- `base` (`runner`, the default, or `bookworm`). `runner` builds on the
  ubuntu-latest runner, so the binaries need that runner's glibc (2.39).
  `bookworm` runs the populate and every Rust build as root in the pinned
  `rust:1.95-slim-bookworm` image `Dockerfile.release` uses (checkout and target
  directory mounted, no sccache), then proves the packed binaries start in the
  pinned `debian:bookworm-slim` with no dev libraries (`ryeos --version`,
  `ryeosd build-info --revision` equal to the 12-character commit, each extra
  binary's `--help`) and that no shipped binary needs a glibc symbol newer
  than the node's floor (`GLIBC_FLOOR` in `crates/kernel/lillux/src/host_floor.rs`,
  checked by `ryeos_assert_glibc_floor` in `scripts/pkg/bundle-sets.sh`).
  Use `bookworm` for anything that runs in a Debian 12 container.
- `extra_bins` (default empty): space-separated cargo packages built with
  `cargo build --release -p <pkg>` in the same environment, for example
  `ryeos-chat-stub`. Each must produce a binary of its own name or the job
  fails. The binary rides in the same archive under `target/release/<name>` and
  is listed in `manifest.json` (which then also records `base` and
  `extra_bins`). After the unpack below, run `$d/target/release/ryeos-chat-stub
  <script.yaml>`.

The job summary also prints the glibc claim and the stub's location. Dispatch,
then find the run id:

```bash
gh workflow run remote-node-build.yml --repo leolilley/ryeos \
  --ref work/<branch> -f bundle_set=standard -f label=<thread>
# Debian 12 compatible binaries plus the stub model server:
#   -f base=bookworm -f extra_bins=ryeos-chat-stub
gh run list --repo leolilley/ryeos --workflow remote-node-build.yml -L 3
```

Download and unpack into a fresh directory (the job summary prints these with
the real run id and name):

```bash
d=$(mktemp -d)
gh run download <run-id> --repo leolilley/ryeos -n <artifact-name> -D "$d"
tar --zstd -xf "$d/<artifact-name>.tar.zst" -C "$d"
```

Install from a checkout of exactly the manifest commit (the installer reads
`bundles/` and `scripts/` from its own checkout), without `--populate`:

```bash
git worktree add --detach "$d/src" <commit-from-manifest>
cd "$d/src" && ./scripts/ci/unpack-bundle-state.sh "$d/bundle-state.tar.zst"
./scripts/pkg/install-local-direct.sh --bundle-set <set> \
  --cargo-target-dir "$d/target" --trust-source-publishers
```

Add the usual `--app-root`, `--host-class`, `--prefix` and
`--reset-node-policy-generation` flags exactly as for a local install.

### Clean-cut execution-state upgrades

The installer never silently discards authoritative execution history. If an
installed release advances an immutable thread/admitted-launch-capsule/project-authority
contract, restart can correctly refuse retained history from the predecessor
epoch. Inspect and apply the explicit offline cutover while the daemon is
stopped. The command is `ryeos node reset execution-history`; there are no
`ryeos node gc` flags for it.

```bash
# Inspect first.
ryeos node reset execution-history --dry-run

# Apply. Name the epochs the refusal printed to make the authorization exact.
ryeos node reset execution-history --confirm \
  --schema-cut-from <stored> --schema-cut-to <current>

ryeos node allow-restart
ryeos start
```

A cut that changes project-head keys (the epoch 144 owner+name cut is one)
also needs `--include-project-heads --confirm-project-heads`; the refusal and
the epoch's release note say which. Every other epoch cut leaves project HEADs
alone.

What the reset discards: every authoritative thread-chain head and so all
thread history, the execution recovery rows and files, the scheduler fire
history, every replay-index row (provider-call idempotence keys included, so an
interrupted provider call is no longer recognized as already made), and the
thread projection. With `--include-project-heads` it also removes principal and
deployed project HEADs and their head-advance records, so project heads that
were pushed to peers must be pushed again. The reset does not touch the node's
endorsement store or remote project bindings; they are redone only when the
cut itself changes how projects are named (the epoch 144 owner+name cut did:
its release note lists the re-bind and re-endorse steps). What survives: project worktrees, installed bundles, vault values,
trust, node and signing identity, node config, credential profiles, signed
schedule definitions, operational sync and admission state, the endorsement
store, and the accounting
ledger (which has its own refusal and is removed separately, never by this
reset). Run it with no execution in flight. Ordinary `ryeos maintenance gc`
afterwards reclaims the newly unreachable CAS storage. No reinstall is needed
after the cutover when the new binaries and bundles were already installed.

If the runtime schema is incompatible, dry-run reports runtime-row counts as
unavailable instead of decoding those rows or claiming a false zero; the other
retirement counts remain visible. The confirmed report preserves that
unavailable classification instead of presenting the empty post-reset schema
as an exact zero-row retirement.

A node whose runtime store is of an earlier operator epoch refuses to start
and names the reset (the refusal prints the stored and current epochs). The
reset never decodes a predecessor store's rows. A change to a stored launch
contract version without an epoch bump leaves a node that neither opens nor
resets, which a unit test pins.

Important: bundle-owned binaries (`ryeos-core-tools`, parsers, composers,
runtimes, `ryeos-tui`, etc.) belong inside signed bundle bin trees under
`/usr/share/ryeos/<bundle>/.ryeos/bin/<triple>/`; they should not be installed on
PATH.

Post-install smoke:

```bash
command -v ryeos                 # should be /usr/bin/ryeos
ryeos node status
ryeos node doctor --json
ryeos execute tool:ryeos/core/identity/public_key
script -q -c 'ryeos tui --mock' /tmp/ryeos-tui-smoke.log
```

The isolation mode comes from the init profile passed as `--node-profile`.
`install-local-direct.sh` passes its bundle set's profile (`standard` by default)
and a host class; the `local` lane of every packaged profile selects enforce,
and `--host-class local_unconfined` selects the explicit disabled opt-out.
`--node-profile development` also selects enforce. `node doctor` uses the
production policy loader; after changing mode or policy contents, restart the
node before judging execution behavior. See [Execution
Isolation](../../../../bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/execution-isolation.md).

If `ryeos tui` works but `ryeos help tui` fails, fix the CLI help path. Do not
work around it by adding kind-specific CLI dispatch logic.

## Daemon e2e: tools that call back into the daemon

A tool launched under the default `tool_callback` protocol can call the daemon
over its UDS callback channel (bundle events, item authoring). To test such a
callback end to end, use `ryeosd::test_support::callback_probe`
(`crates/bin/daemon/src/test_support/callback_probe.rs`). It plants one signed
project tool that makes exactly one named callback through the shipped runtime
client (the `ryeos-callback-probe` executable, a test-only binary of `ryeosd`)
and prints the result as JSON.

1. Choose the authority the tool may hold with `ProbeAuthority`
   (`bundle_event(kind, ops)`, `item_authoring(kind, namespace)`,
   `declared_cap(cap)`). Callback authority is minted only from a signed
   manifest, so `plant_probe_tool` also plants a signed project manifest
   declaring exactly that authority and the tool requests the same.
2. Plant it with `plant_probe_tool(project, &fixture.publisher,
   Path::new(env!("CARGO_BIN_EXE_ryeos-callback-probe")), &authority)`. The
   executable path comes from the integration test because only it sees
   `CARGO_BIN_EXE_*`. Start the daemon with `register_workflow_bundles` when
   the callback touches workflow kinds such as `graph`.
3. `run_callback(&h, &project, "bundle_events_append" | "bundle_events_read_chain"
   | "bundle_events_scan" | "author_item", params)` launches the tool as the
   harness principal and returns a `ProbeOutcome`: `Accepted(result)` (use
   `.accepted()`) or `Refused { code, message }` (use `.refusal_code()`).
   Each call is a separate thread, so a read-back after an append proves the
   event is durable state.

Assert refusal codes and trust classes (for example
`authored_capability_not_covered`, `runtime_authored`), not signer
fingerprints. Worked examples: `crates/bin/daemon/tests/node_misc/callback_probe_e2e.rs`.

## Common failures

| Symptom | Cause | Fix |
|---|---|---|
| `hash mismatch` | Bundle binary/CAS manifest stale | `./scripts/gate.sh --refresh-bundles --no-tests` |
| `no kind schema roots found` | Core bundle not initialized in active system space | `ryeos init --source bundles ...` |
| `signature ... not in trust store` | Wrong signing key or missing trust file | Repopulate with `.dev-keys/PUBLISHER_DEV.pem`, init with `PUBLISHER_DEV_TRUST.toml` |
| `failed to acquire state lock` | Another daemon owns state | `ryeos stop --force`, then retry |
| `unknown variant ... expected ...` during publish/verify | New descriptor language but old binaries, or missing Rust support | Build/fix Rust first, then repopulate; do not add YAML fallbacks |
| `PRECONDITION FAILED ... live HandlerRegistry must load` in a single-crate unit run with no built bundle bins | The test needs `bundles/{core,graph,directive}/.ryeos/bin/<triple>/` | Build the bins, or for a bundle-less container run only, run `RYEOS_TEST_SKIP_LIVE_BUNDLES=1 cargo test -p <crate> --lib -- --nocapture` so tests that begin with `skip_without_live_bundles!()` print a `SKIPPED` line and return; a run in this form prints every skipped test, and `target/ryeos-live-bundle-skips.txt` lists them after the run (delete it first); a crate run with any skip is not evidence for a review word: a review's run set always runs with the bundle bins present, and the variable is refused on CI (a repository check pins the exact lines allowed to name it in each allowlisted file, refuses any tracked `.cargo/config` `[env]` table and any CI or GITHUB_ACTIONS override, and the remote-cargo and gate inputs refuse cargo `--config`). New tests that reach the live registry must start with that macro. |

## Script intent

| Script | Use it for | Notes |
|---|---|---|
| `scripts/gate.sh` | canonical validation | nextest by default; builds/signs bundles first only with `--refresh-bundles` |
| `scripts/populate-bundles.sh` | bundle authoring refresh | derived state only; safe to rerun |
| `tests/e2e/configured-remote/qualify.sh` | generic full-project remote round-trip probe | requires an already-running, configured, exactly authorized remote with the exact binding; retains integrity-only operational evidence outside the project |
| `scripts/pkg/install-local-direct.sh` | fast local packaged install | uses `/usr/bin` + `/usr/share/ryeos`; populates only with explicit `--populate` |
| `tests/e2e/execute-stream/smoke.sh` | signed `/execute/stream` SSE smoke | needs URL, key, audience |
