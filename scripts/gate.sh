#!/usr/bin/env bash
# Workspace test gate.
#
# This intentionally does NOT rebuild/repopulate bundles by default. Bundle
# refresh is expensive and should be an explicit authoring/release action.
#
# Usage:
#     ./scripts/gate.sh                         # full workspace tests
#     ./scripts/gate.sh -p ryeosd               # forwarded to nextest
#     ./scripts/gate.sh --refresh-bundles       # explicit full bundle refresh, then tests
#     ./scripts/gate.sh --refresh-bundles --no-tests
#     ./scripts/gate.sh --refresh-bundles --crash-qualification-only
#     ./scripts/gate.sh --refresh-bundles --skip-crash-qualification
#     ./scripts/gate.sh --list-crash-binaries   # print the test binaries the crash phases run, one a line
#     ./scripts/gate.sh --bundle-set core --refresh-bundles
#
# CI-only split of the gate into one build and many shards (see
# .github/workflows/ci.yml). None of these change a plain local run:
#     ./scripts/gate.sh --nextest-archive FILE        # build the workspace test archive, run nothing
#     ./scripts/gate.sh --nextest-archive FILE --with-workspace-bins -p ryeosd --test NAME...
#                                                     # archive chosen test binaries; build every
#                                                     # workspace binary first so the extras carry
#                                                     # the siblings the tests run beside them
#     ./scripts/gate.sh --nextest-archive-shards DIR --archive-shards N
#                                                     # build once, then one archive per shard in
#                                                     # DIR/shard-K/workspace.tar.zst, cut by test
#                                                     # binary (runner-host/lib/test-archive-shards.py)
#     ./scripts/gate.sh --nextest-archive-shards DIR --archive-shards N --archive-select FILE
#                                                     # the same, for only the test binaries the classifier's
#                                                     # test_packages JSON in FILE selects: no shard takes "the
#                                                     # rest", and a shard the selection leaves empty has no archive
#     ./scripts/gate.sh --nextest-run-archive FILE [--partition hash:1/8]
#                                                     # run an archive (or a partition of it), no compiling
#     ./scripts/gate.sh --crash-archive FILE          # build the crash-qualification archive + CLI
#     ./scripts/gate.sh --crash-run-archive FILE --crash-phase NAME [--crash-partition M/N]
#                                                     # one serial crash phase from that archive
#   NAME: directive | handoff | schedule-deploy | reset-scheduler | child-lineage | pending-removal
#
# CI/release jobs that need regenerated bundle binaries/manifests must pass
# --refresh-bundles explicitly. Local UI/dev loops should not.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO="${CARGO:-cargo}"
gate_tty=0
# shellcheck source=scripts/lib/ryeos-terminal.sh
source "$ROOT/scripts/lib/ryeos-terminal.sh"
# shellcheck source=scripts/pkg/bundle-sets.sh
source "$ROOT/scripts/pkg/bundle-sets.sh"
ryeos_term_init
if ryeos_term_is_tty; then
    gate_tty=1
fi

gate_info() {
    if [[ "$gate_tty" == 1 ]]; then ryeos_term_info "$*"; else printf 'gate: %s\n' "$*"; fi
}

gate_fail() {
    if [[ "$gate_tty" == 1 ]]; then ryeos_term_fail "$*"; else printf 'gate: %s\n' "$*" >&2; fi
}

# The crash-qualification phases and the test binaries each one runs. The table
# sits above the custody scan so `--list-crash-binaries` can print it without
# any work: the CI e2e shard planner asks for it to learn which binaries the
# crash chain runs, instead of parsing this file.
crash_phases="directive compaction handoff schedule-deploy reset-scheduler child-lineage pending-removal supervision resume"
crash_phase_test() {
    case "$1" in
        directive) echo directive_crash_recovery_e2e ;;
        compaction) echo directive_compaction_crash_e2e ;;
        handoff) echo handoff_crash_recovery_e2e ;;
        schedule-deploy) echo project_schedule_deploy_e2e ;;
        reset-scheduler) echo execution_history_reset_scheduler_e2e ;;
        child-lineage) echo child_lineage_crash_e2e detached_birth_refusal_e2e ;;
        pending-removal) echo pending_removal_crash_e2e ;;
        supervision) echo supervision ;;
        resume) echo live_root_resume_e2e resume_grant_revoked_e2e run_deadline_restart_e2e ;;
        *) return 1 ;;
    esac
}
if [[ "${1:-}" == "--list-crash-binaries" && $# -eq 1 ]]; then
    for phase in $crash_phases; do
        crash_phase_test "$phase"
    done | tr ' ' '\n'
    exit 0
fi

# The custody token ban is a text scan: it runs before any build, whatever
# the options, so a banned token fails fast.
# Refuse what must never reach cargo before doing any work.
for gate_arg in "$@"; do
    if [[ "$gate_arg" == *RYEOS_TEST_SKIP_LIVE_BUNDLES* ]]; then
        gate_fail "RYEOS_TEST_SKIP_LIVE_BUNDLES is for local bundle-less runs and is never valid in the gate"
        exit 2
    fi
    if [[ "$gate_arg" == --config || "$gate_arg" == --config=* || "$gate_arg" == -Z* ]] \
        || [[ "$gate_arg" == *env.* && ( "$gate_arg" == *RYEOS* || "$gate_arg" == *CI* || "$gate_arg" == *GITHUB_ACTIONS* ) ]]; then
        gate_fail "cargo --config and -Z overrides are not accepted on CI runners ($gate_arg)"
        exit 2
    fi
done
gate_info "custody token ban"
if ! "$ROOT/scripts/ci/check-custody-tokens.sh"; then
    gate_fail "custody token ban refused"
    exit 1
fi

# Default publisher signing key + owner — used by populate-bundles.sh.
# Override with KEY=... OWNER=... if you have a different setup.
KEY="${KEY:-$ROOT/.dev-keys/PUBLISHER_DEV.pem}"
OWNER="${OWNER:-RyeOS Development}"

skip_tests=0
refresh_bundles=0
skip_crash_qualification=0
crash_qualification_only=0
# The gate refreshes the widest installable set, development (standard plus
# central-auth, environment-qualification and render-sandbox), so every test
# composition finds its prepared bundles.
bundle_set="development"
nextest_archive=""
nextest_run_archive=""
nextest_archive_shards=""
archive_select=""
archive_shards=""
crash_archive=""
crash_run_archive=""
crash_phase=""
crash_partition=""
with_workspace_bins=0
nextest_args=()
selected_packages=()
explicit_workspace=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-tests)
            skip_tests=1
            shift
            ;;
        --refresh-bundles)
            refresh_bundles=1
            shift
            ;;
        --skip-crash-qualification)
            skip_crash_qualification=1
            shift
            ;;
        --with-workspace-bins)
            with_workspace_bins=1
            shift
            ;;
        --crash-qualification-only)
            crash_qualification_only=1
            shift
            ;;
        --nextest-archive|--nextest-run-archive|--nextest-archive-shards|--archive-shards|--archive-select|--crash-archive|--crash-run-archive|--crash-phase|--crash-partition)
            [[ $# -ge 2 && -n "$2" ]] || { gate_fail "$1 requires a value"; exit 2; }
            case "$1" in
                --nextest-archive) nextest_archive="$2" ;;
                --nextest-archive-shards) nextest_archive_shards="$2" ;;
                --archive-shards) archive_shards="$2" ;;
                --archive-select) archive_select="$2" ;;
                --nextest-run-archive) nextest_run_archive="$2" ;;
                --crash-archive) crash_archive="$2" ;;
                --crash-run-archive) crash_run_archive="$2" ;;
                --crash-phase) crash_phase="$2" ;;
                --crash-partition) crash_partition="$2" ;;
            esac
            shift 2
            ;;
        --bundle-set)
            [[ $# -ge 2 ]] || { gate_fail "--bundle-set requires a value"; exit 2; }
            bundle_set="$2"
            shift 2
            ;;
        -p|--package)
            [[ $# -ge 2 && -n "$2" ]] || { gate_fail "$1 requires a package"; exit 2; }
            selected_packages+=("$2")
            nextest_args+=("$1" "$2")
            shift 2
            ;;
        --package=*)
            selected_packages+=("${1#--package=}")
            nextest_args+=("$1")
            shift
            ;;
        -p?*)
            selected_packages+=("${1#-p}")
            nextest_args+=("$1")
            shift
            ;;
        --workspace|--all)
            explicit_workspace=1
            nextest_args+=("$1")
            shift
            ;;
        *)
            nextest_args+=("$1")
            shift
            ;;
    esac
done

if [[ "$skip_crash_qualification" == "1" && "$crash_qualification_only" == "1" ]]; then
    gate_fail "--skip-crash-qualification conflicts with --crash-qualification-only"
    exit 2
fi
archive_modes=0
for mode_value in "$nextest_archive" "$nextest_archive_shards" "$nextest_run_archive" "$crash_archive" "$crash_run_archive"; do
    [[ -z "$mode_value" ]] || archive_modes=$((archive_modes + 1))
done
if (( archive_modes > 1 )); then
    gate_fail "only one of --nextest-archive, --nextest-archive-shards, --nextest-run-archive, --crash-archive, --crash-run-archive may be given"
    exit 2
fi
if (( archive_modes == 1 )); then
    if [[ "$refresh_bundles" == "1" || "$skip_tests" == "1" || "$crash_qualification_only" == "1" ]]; then
        gate_fail "archive modes take staged bundles from the checkout and conflict with --refresh-bundles, --no-tests and --crash-qualification-only"
        exit 2
    fi
fi
if [[ ( -n "$nextest_archive_shards" && ! "$archive_shards" =~ ^[1-9][0-9]*$ ) || ( -z "$nextest_archive_shards" && -n "$archive_shards" ) ]]; then
    gate_fail "--nextest-archive-shards needs --archive-shards N (N a positive count), and --archive-shards goes only with it"
    exit 2
fi
if [[ -n "$archive_select" && ( -z "$nextest_archive_shards" || ! -f "$archive_select" ) ]]; then
    gate_fail "--archive-select goes with --nextest-archive-shards and names an existing file"
    exit 2
fi
if [[ -n "$nextest_archive_shards" && ${#selected_packages[@]} -ne 0 ]]; then
    gate_fail "--nextest-archive-shards archives the whole workspace; it takes no -p"
    exit 2
fi
if [[ "$with_workspace_bins" == "1" && -z "$nextest_archive" ]]; then
    gate_fail "--with-workspace-bins goes with --nextest-archive"
    exit 2
fi
if [[ -n "$crash_run_archive" && -z "$crash_phase" ]] || [[ -z "$crash_run_archive" && ( -n "$crash_phase" || -n "$crash_partition" ) ]]; then
    gate_fail "--crash-phase and --crash-partition go with --crash-run-archive, which requires --crash-phase"
    exit 2
fi
if [[ "$crash_qualification_only" == "1" ]]; then
    if [[ "$skip_tests" == "1" ]]; then
        gate_fail "--crash-qualification-only conflicts with --no-tests"
        exit 2
    fi
    if [[ "$refresh_bundles" != "1" || "$bundle_set" != "development" ]]; then
        gate_fail "--crash-qualification-only requires --refresh-bundles with the development bundle set"
        exit 2
    fi
    if [[ ${#nextest_args[@]} -ne 0 ]]; then
        gate_fail "--crash-qualification-only does not accept forwarded nextest arguments"
        exit 2
    fi
fi

if [[ "$refresh_bundles" == "1" ]]; then
    if [[ ! -s "$KEY" ]]; then
        gate_fail "signing key not found at $KEY"
        gate_fail "set KEY=/path/to/PUBLISHER.pem (or create $KEY)"
        exit 2
    fi
    gate_info "explicitly refreshing bundles (bundle-set: $bundle_set)"
    # --all: gate is a deliberate full bundle-set refresh; populate-bundles.sh
    # refuses an implicit full build without it.
    if [[ -n "${GATE_BUNDLE_TARGET_DIR:-}" ]]; then
        gate_info "using disposable bundle-build target: $GATE_BUNDLE_TARGET_DIR"
        # The build graph is removed after population, so no daemon or CLI
        # built here outlives the run: build only the payload owners.
        mkdir -p "$GATE_BUNDLE_TARGET_DIR"
        : > "$GATE_BUNDLE_TARGET_DIR/.ryeos-disposable-bundle-target"
        # The selection is --all unless the caller names one: --retain-payloads
        # or --crates "<package ...>" when the payloads of the other packages
        # are already staged in the bundle trees.
        read -ra bundle_selection <<< "${GATE_BUNDLE_SELECTION:---all}"
        case "${bundle_selection[0]:-}" in
            --all|--retain-payloads|--crates) ;;
            *) gate_fail "GATE_BUNDLE_SELECTION must be --all, --retain-payloads or --crates \"<package ...>\""; exit 2 ;;
        esac
        if [[ "${bundle_selection[0]}" == --crates ]]; then
            bundle_selection=(--crates "${bundle_selection[*]:1}")
        fi
        # --payloads-only narrows what is built; --retain-payloads builds
        # nothing, and populate refuses the pair.
        if [[ "${bundle_selection[0]}" != --retain-payloads ]]; then
            bundle_selection+=(--payloads-only)
        fi
        gate_info "bundle selection: ${bundle_selection[*]}"
        CARGO_TARGET_DIR="$GATE_BUNDLE_TARGET_DIR" \
            "$ROOT/scripts/populate-bundles.sh" --key "$KEY" --owner "$OWNER" --bundle-set "$bundle_set" --build-profile test \
            "${bundle_selection[@]}"
        # Bundle binaries and signed manifests have been staged into their
        # source trees. The optimized build graph is no longer needed by the
        # test profile and must not compete with it for hosted-runner disk.
        # A caller that records what the build read (its dep-info) keeps the
        # target and removes it itself.
        if [[ "${GATE_BUNDLE_KEEP_TARGET:-0}" != 1 ]]; then
            "$CARGO" clean --target-dir "$GATE_BUNDLE_TARGET_DIR"
        fi
    else
        "$ROOT/scripts/populate-bundles.sh" --key "$KEY" --owner "$OWNER" --bundle-set "$bundle_set" --build-profile test --all
    fi
elif [[ "$skip_tests" == "1" ]]; then
    gate_fail "--no-tests without --refresh-bundles has nothing to do"
    gate_fail "pass --refresh-bundles --no-tests for explicit bundle preparation"
    exit 2
fi

if [[ "$skip_tests" == "1" ]]; then
    exit 0
fi

# A refresh has just built and staged the core bundle's release binaries. The
# publish idempotency tests need exactly those, and each nextest test is its
# own process, so name the staged directory rather than letting every such
# test run its own cold release build.
if [[ "$refresh_bundles" == "1" || -n "$nextest_run_archive" || -n "$crash_run_archive" ]]; then
    staged_core_bins="$ROOT/bundles/core/.ryeos/bin/x86_64-unknown-linux-gnu"
    if [[ -d "$staged_core_bins" ]]; then
        export RYEOS_TEST_HANDLER_BIN_DIR="$staged_core_bins"
    fi
fi

# Resource caps. The workspace has heavy integration tests (some spawn daemons),
# so running them at full parallelism can exhaust memory and lock up the machine.
# Default to half the available cores for both compilation and test execution.
# Override with GATE_TEST_THREADS / GATE_BUILD_JOBS, or set either to 0 to let
# cargo/nextest use their own defaults.
default_jobs="$(( $(nproc 2>/dev/null || echo 2) / 2 ))"
(( default_jobs < 1 )) && default_jobs=1
test_threads="${GATE_TEST_THREADS:-$default_jobs}"
build_jobs="${GATE_BUILD_JOBS:-$default_jobs}"

cargo_jobs_args=()
[[ "$build_jobs" != "0" ]] && cargo_jobs_args=(--build-jobs "$build_jobs")
test_threads_args=()
[[ "$test_threads" != "0" ]] && test_threads_args=(--test-threads "$test_threads")

# Cargo's target directory, for the CI archive modes.
gate_target_dir() {
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        printf '%s\n' "$CARGO_TARGET_DIR"
    else
        printf '%s\n' "$ROOT/target"
    fi
}

# Archive modes extract here. Nextest keeps the archived target tree under
# <dir>/target. The default is the checkout itself, so the target directory is
# the one the archive was built in: test sources bake absolute binary paths
# with env!("CARGO_BIN_EXE_*"), which only resolve at the original location.
archive_extract_dir="${GATE_ARCHIVE_EXTRACT_DIR:-$ROOT}"

# Extra files for an archive: nextest archives only the test binaries and the
# binaries each test names through CARGO_BIN_EXE, but tests also locate sibling
# workspace binaries beside their own executable. These ride in a tarball next
# to the archive, relative to the target directory. The packer writes a plain
# tar so a CI step can append to it; whoever finishes it compresses it with
# zstd to ARCHIVE.extras.tar.zst, which is what a run reads.
gate_pack_extras() {
    local out="$1"
    shift
    local tdir
    tdir="$(gate_target_dir)"
    (
        cd "$tdir"
        {
            find debug -maxdepth 1 -type f -perm -u+x -print0
            for extra in "$@"; do printf '%s\0' "$extra"; done
        } | tar --null --files-from=- -cf "$out"
    )
}

gate_unpack_extras() {
    local extras="$1"
    [[ -f "$extras" ]] || { gate_fail "missing archive companion $extras"; exit 1; }
    mkdir -p "$archive_extract_dir/target"
    tar --zstd -xf "$extras" -C "$archive_extract_dir/target"
}

# One serial crash-qualification phase. Each phase is one or more test binaries
# run on one test thread; in the archive modes each runs in its own job.
crash_features="scheduling,model-provider-setup,crash-qualification-test-support,handoff-test-support"
if [[ -n "$crash_archive" ]]; then
    crash_tests=()
    for phase in $crash_phases; do
        for crash_binary in $(crash_phase_test "$phase"); do
            crash_tests+=(--test "$crash_binary")
        done
    done
    gate_info "cargo nextest archive crash qualification (build_jobs=${build_jobs})"
    "$CARGO" nextest archive -p ryeosd --features "$crash_features" \
        "${crash_tests[@]}" "${cargo_jobs_args[@]}" --archive-file "$crash_archive"
    gate_info "building the crash-qualification ryeos CLI for scheduler reset cuts"
    cli_jobs_args=()
    [[ "$build_jobs" != "0" ]] && cli_jobs_args=(-j "$build_jobs")
    crash_cli_target="$(gate_target_dir)/crash-qualification"
    "$CARGO" build -p ryeos-cli \
        --target-dir "$crash_cli_target" \
        --features scheduling,model-provider-setup,ryeos-scheduler-service/crash-qualification-test-support \
        "${cli_jobs_args[@]}"
    gate_pack_extras "${crash_archive}.extras.tar" crash-qualification/debug/ryeos
    zstd -q -T0 --rm -f "${crash_archive}.extras.tar"
    exit 0
fi

if [[ -n "$crash_run_archive" ]]; then
    phase_test="$(crash_phase_test "$crash_phase")" || {
        gate_fail "unknown crash phase: $crash_phase"
        exit 2
    }
    phase_filter=""
    for crash_binary in $phase_test; do
        phase_filter="${phase_filter:+$phase_filter | }binary($crash_binary)"
    done
    gate_unpack_extras "${crash_run_archive}.extras.tar.zst"
    partition_args=()
    [[ -z "$crash_partition" ]] || partition_args=(--partition "$crash_partition")
    run_phase=("$CARGO" nextest run --archive-file "$crash_run_archive"
        --extract-to "$archive_extract_dir" --extract-overwrite --workspace-remap "$ROOT"
        -E "$phase_filter" "${partition_args[@]}" --test-threads 1)
    gate_info "qualifying crash phase $crash_phase${crash_partition:+ (partition $crash_partition)}"
    case "$crash_phase" in
        compaction|child-lineage|pending-removal)
            "${run_phase[@]}"
            ;;
        directive|supervision|schedule-deploy|reset-scheduler)
            RYEOS_TEST_CLI_BINARY="$archive_extract_dir/target/crash-qualification/debug/ryeos" \
                "${run_phase[@]}"
            ;;
        handoff)
            handoff_report_dir="$ROOT/target/qualification"
            mkdir -p "$handoff_report_dir"
            handoff_report="$handoff_report_dir/explicit-worker-handoff.json"
            handoff_report_candidate="$(mktemp "$handoff_report_dir/.explicit-worker-handoff.XXXXXX")"
            rm -f -- "$handoff_report" "$handoff_report_candidate"
            trap 'rm -f -- "$handoff_report_candidate"' EXIT
            RYEOS_HANDOFF_QUALIFICATION_REPORT="$handoff_report_candidate" \
                "${run_phase[@]}" --success-output immediate
            if [[ ! -f "$handoff_report_candidate" || ! -s "$handoff_report_candidate" ]]; then
                gate_fail "handoff qualification succeeded without a nonempty canonical report"
                exit 1
            fi
            mv -- "$handoff_report_candidate" "$handoff_report"
            trap - EXIT
            gate_info "retained explicit handoff qualification report: $handoff_report"
            ;;
    esac
    exit 0
fi

# Sets feature_args: the composition features of the selected packages, or of
# every package when the argument is 1. Cargo --workspace widens even an
# explicit -p selection, so package-scoped checks must also avoid features
# belonging to unselected packages.
gate_compute_features() {
    local all="$1" package package_selected selection composition_feature adapter_selected adapter_package
    gate_features=""
    for package in ryeos-handler-bins ryeosd ryeos-cli ryeos-api; do
        package_selected=0
        if [[ "$all" == 1 || ${#selected_packages[@]} -eq 0 || "$explicit_workspace" == 1 ]]; then
            package_selected=1
        else
            for selection in "${selected_packages[@]}"; do
                # Cargo accepts package globs and name@version selectors.
                # Match their name component; forward the original unchanged.
                # The unquoted pattern is deliberate: selections may be globs.
                # shellcheck disable=SC2254
                case "$package" in ${selection%@*}) package_selected=1 ;; esac
            done
        fi
        [[ "$package_selected" == 1 ]] || continue
        composition_feature="$(ryeos_bundle_set_cargo_features "$bundle_set" "$package")" || {
            gate_fail "unknown bundle-set composition: $bundle_set"
            exit 2
        }
        [[ -z "$composition_feature" ]] || gate_features+="${gate_features:+,}$composition_feature"
    done
    # The claude-code adapter's stub driver is opt-in and off in shipped
    # builds; the test build turns it on so the stub's own tests still run.
    adapter_selected=0
    if [[ "$all" == 1 || ${#selected_packages[@]} -eq 0 || "$explicit_workspace" == 1 ]]; then
        adapter_selected=1
    else
        adapter_package=ryeos-claude-code-adapter
        for selection in "${selected_packages[@]}"; do
            # A selection may be a package glob, so it is the pattern here.
            # shellcheck disable=SC2254
            case "$adapter_package" in ${selection%@*}) adapter_selected=1 ;; esac
        done
    fi
    [[ "$adapter_selected" == 0 ]] \
        || gate_features+="${gate_features:+,}ryeos-claude-code-adapter/stub-driver"
    feature_args=()
    [[ -z "$gate_features" ]] || feature_args=(--features "$gate_features")
    return 0
}

if [[ "$crash_qualification_only" != "1" ]]; then
    # The Core reporter revisions are stdlib-only Python with their own
    # unit tests; no cargo target runs them.
    if [[ "$skip_tests" != "1" && -z "$nextest_run_archive" ]]; then
        gate_info "running Core reporter unit tests"
        python3 -I -B "$ROOT/bundles/core/tests/reporter/test_reporter.py"
    fi
    if [[ -n "$nextest_run_archive" ]]; then
        # A shard archive carries the plan it was cut to; before any test runs,
        # check the archive holds every binary that plan gave it, so a shard
        # that lost a binary fails here instead of running fewer and passing.
        archive_dir="$(dirname "$nextest_run_archive")"
        if [[ -f "$archive_dir/planned-binaries" ]]; then
            verify_args=(--archive "$nextest_run_archive" --planned "$archive_dir/planned-binaries")
            [[ -f "$archive_dir/planned-rest" ]] && verify_args+=(--rest)
            python3 -I -B "$ROOT/.ryeos/tools/ryeos/development/runner-host/lib/test-archive-shards.py" verify "${verify_args[@]}" \
                || { gate_fail "the shard archive does not hold what its plan gave it"; exit 1; }
        elif [[ "${GATE_REQUIRE_ARCHIVE_PLAN:-0}" == 1 ]]; then
            gate_fail "no planned-binaries beside $nextest_run_archive, and this run requires one"
            exit 1
        fi
        gate_unpack_extras "${nextest_run_archive}.extras.tar.zst"
        gate_info "cargo nextest run --archive-file (test_threads=${test_threads}) ${nextest_args[*]:-}"
        "$CARGO" nextest run --archive-file "$nextest_run_archive" \
            --extract-to "$archive_extract_dir" --extract-overwrite --workspace-remap "$ROOT" \
            --no-fail-fast "${test_threads_args[@]}" "${nextest_args[@]}"
        exit 0
    fi
    workspace_args=()
    if [[ ${#selected_packages[@]} -eq 0 && "$explicit_workspace" == 0 ]]; then
        workspace_args=(--workspace)
    fi
    gate_compute_features 0
    if [[ -n "$nextest_archive" ]]; then
        if [[ "$with_workspace_bins" == "1" ]]; then
            selected_feature_args=("${feature_args[@]}")
            gate_compute_features 1
            bin_jobs_args=()
            [[ "$build_jobs" != "0" ]] && bin_jobs_args=(-j "$build_jobs")
            gate_info "cargo build --workspace --bins (build_jobs=${build_jobs})"
            "$CARGO" build --workspace --bins "${feature_args[@]}" "${bin_jobs_args[@]}"
            feature_args=("${selected_feature_args[@]}")
        fi
        gate_info "cargo nextest archive ${workspace_args[*]:-} (build_jobs=${build_jobs}) ${nextest_args[*]:-}"
        "$CARGO" nextest archive "${workspace_args[@]}" \
            "${feature_args[@]}" "${cargo_jobs_args[@]}" "${nextest_args[@]}" \
            --archive-file "$nextest_archive"
        gate_pack_extras "${nextest_archive}.extras.tar"
        exit 0
    fi
    if [[ -n "$nextest_archive_shards" ]]; then
        # Build once (the binaries listing compiles every test binary), plan
        # the shards by test binary, then archive each shard's binaries. The
        # extras (workspace executables) are shared by every shard.
        shard_tool="$ROOT/.ryeos/tools/ryeos/development/runner-host/lib/test-archive-shards.py"
        mkdir -p "$nextest_archive_shards/plan"
        gate_info "cargo nextest list --list-type binaries-only (build_jobs=${build_jobs})"
        "$CARGO" nextest list "${workspace_args[@]}" "${feature_args[@]}" "${cargo_jobs_args[@]}" "${nextest_args[@]}" \
            --list-type binaries-only --message-format json >"$nextest_archive_shards/plan/binaries.json"
        group_args=()
        while IFS= read -r group; do
            IFS=$'\t' read -r group_filterset group_ignored < <(python3 -I -B "$shard_tool" group "$group")
            gate_info "cargo nextest list for consumer group $group"
            "$CARGO" nextest list "${workspace_args[@]}" "${feature_args[@]}" "${cargo_jobs_args[@]}" "${nextest_args[@]}" \
                -E "$group_filterset" --run-ignored "$group_ignored" --message-format json \
                >"$nextest_archive_shards/plan/group-$group.json"
            group_args+=(--group-listing "$group=$nextest_archive_shards/plan/group-$group.json")
        done < <(python3 -I -B "$shard_tool" groups)
        # The binaries too heavy for one shard are cut into parts from this very build's test listing.
        split_filterset=""
        while IFS= read -r split_binary; do
            split_filterset+="${split_filterset:+ | }binary_id(=$split_binary)"
        done < <(python3 -I -B "$shard_tool" split-binaries)
        gate_info "cargo nextest list for the binaries that may be split"
        "$CARGO" nextest list "${workspace_args[@]}" "${feature_args[@]}" "${cargo_jobs_args[@]}" "${nextest_args[@]}" \
            -E "${split_filterset:-none()}" --message-format json >"$nextest_archive_shards/plan/split-tests.json"
        select_args=(--split-listing "$nextest_archive_shards/plan/split-tests.json")
        [[ -z "$archive_select" ]] || select_args+=(--select "$archive_select")
        python3 -I -B "$shard_tool" plan --binaries "$nextest_archive_shards/plan/binaries.json" \
            "${group_args[@]}" "${select_args[@]}" --shards "$archive_shards" --out-dir "$nextest_archive_shards/plan"
        archived_shards=()
        for ((shard = 1; shard <= archive_shards; shard++)); do
            # A selection can leave a shard with nothing to run: it gets no archive and no job.
            if [[ -n "$archive_select" && ! -s "$nextest_archive_shards/plan/shard-$shard.binaries" ]]; then
                gate_info "shard $shard/$archive_shards has no selected binary: no archive"
                continue
            fi
            archived_shards+=("$shard")
            mkdir -p "$nextest_archive_shards/shard-$shard"
            gate_info "cargo nextest archive shard $shard/$archive_shards ($(wc -l <"$nextest_archive_shards/plan/shard-$shard.binaries") binaries)"
            "$CARGO" nextest archive "${workspace_args[@]}" "${feature_args[@]}" "${cargo_jobs_args[@]}" "${nextest_args[@]}" \
                -E "$(cat "$nextest_archive_shards/plan/shard-$shard.filterset")" \
                --archive-file "$nextest_archive_shards/shard-$shard/workspace.tar.zst"
            # The shard's plan travels with its archive, for the check above.
            cp "$nextest_archive_shards/plan/shard-$shard.binaries" "$nextest_archive_shards/shard-$shard/planned-binaries"
            chmod 0644 "$nextest_archive_shards/shard-$shard/planned-binaries"
            # What the shard runs: its whole binaries and only its parts of a split binary.
            cp "$nextest_archive_shards/plan/shard-$shard.run-filterset" "$nextest_archive_shards/shard-$shard/run-filterset"
            chmod 0644 "$nextest_archive_shards/shard-$shard/run-filterset"
            verify_args=(--archive "$nextest_archive_shards/shard-$shard/workspace.tar.zst"
                --planned "$nextest_archive_shards/shard-$shard/planned-binaries")
            if ((shard == archive_shards)) && [[ -z "$archive_select" ]]; then
                : >"$nextest_archive_shards/shard-$shard/planned-rest"
                chmod 0644 "$nextest_archive_shards/shard-$shard/planned-rest"
                verify_args+=(--rest)
            fi
            python3 -I -B "$shard_tool" verify "${verify_args[@]}" \
                || { gate_fail "shard $shard's archive does not hold what the plan gave it"; exit 1; }
        done
        # A matrix over no shard is a workflow error, so a selection that archives nothing fails here, named.
        if [[ ${#archived_shards[@]} -eq 0 ]]; then
            gate_fail "the selection holds no test binary: no shard archive was made, and the shard jobs have nothing to run"
            exit 1
        fi
        shard_archives=()
        for shard in "${archived_shards[@]}"; do
            shard_archives+=("$nextest_archive_shards/shard-$shard/workspace.tar.zst")
        done
        union_select=()
        [[ -z "$archive_select" ]] || union_select=(--select "$archive_select")
        python3 -I -B "$shard_tool" union --binaries "$nextest_archive_shards/plan/binaries.json" "${union_select[@]}" \
            --split "$nextest_archive_shards/plan/split.json" "${shard_archives[@]}" \
            || { gate_fail "the shard archives together do not hold exactly the workspace's test binaries"; exit 1; }
        printf '%s\n' "${archived_shards[@]}" | python3 -I -c 'import json,sys; print(json.dumps([int(l) for l in sys.stdin.read().split()]))' \
            >"$nextest_archive_shards/plan/archived-shards.json"
        mkdir -p "$nextest_archive_shards/extras"
        gate_pack_extras "$nextest_archive_shards/extras/workspace.tar.zst.extras.tar"
        exit 0
    fi
    gate_info "cargo nextest run ${workspace_args[*]:-} --no-fail-fast (build_jobs=${build_jobs}, test_threads=${test_threads}) ${nextest_args[*]:-}"
    "$CARGO" nextest run "${workspace_args[@]}" --no-fail-fast \
        "${feature_args[@]}" \
        "${cargo_jobs_args[@]}" "${test_threads_args[@]}" "${nextest_args[@]}"
fi

# A production daemon must not expose the crash-cut endpoint, so this matrix
# cannot be part of the default-feature workspace binary. A full, explicitly
# refreshed source gate has the exact signed runtime bytes required by the
# process-kill qualification and must execute every durable cut before release.
if [[ "$refresh_bundles" == "1" \
    && "$bundle_set" == "development" \
    && "$skip_crash_qualification" != "1" \
    && ${#nextest_args[@]} -eq 0 ]]; then
    crash_qualification_features="scheduling,model-provider-setup,crash-qualification-test-support,handoff-test-support"
    # The offline reset runs in the CLI process, so the CLI beside ryeosd must
    # carry the selected scheduler participant and its reset crash cuts. It is
    # built into its own target directory so the normal CLI beside ryeosd is
    # not replaced, and the tests are pointed at it explicitly. The schedule
    # deploy phase also names it: its doctor reader runs the real CLI.
    gate_info "building the crash-qualification ryeos CLI for scheduler reset cuts"
    cli_jobs_args=()
    [[ "$build_jobs" != "0" ]] && cli_jobs_args=(-j "$build_jobs")
    crash_cli_target="$ROOT/target/crash-qualification"
    "$CARGO" build -p ryeos-cli \
        --target-dir "$crash_cli_target" \
        --features scheduling,model-provider-setup,ryeos-scheduler-service/crash-qualification-test-support \
        "${cli_jobs_args[@]}"
    gate_info "qualifying directive native-resume crash cuts"
    RYEOS_TEST_CLI_BINARY="$crash_cli_target/debug/ryeos" "$CARGO" nextest run -p ryeosd \
        --features "$crash_qualification_features" \
        --test directive_crash_recovery_e2e \
        --test supervision \
        "${cargo_jobs_args[@]}" --test-threads 1

    gate_info "qualifying directive compaction crash cuts"
    "$CARGO" nextest run -p ryeosd \
        --features "$crash_qualification_features" \
        --test directive_compaction_crash_e2e \
        "${cargo_jobs_args[@]}" --test-threads 1

    gate_info "qualifying explicit cross-site worker handoff crash cuts"
    handoff_report_dir="$ROOT/target/qualification"
    mkdir -p "$handoff_report_dir"
    handoff_report="$handoff_report_dir/explicit-worker-handoff.json"
    handoff_report_candidate="$(mktemp "$handoff_report_dir/.explicit-worker-handoff.XXXXXX")"
    rm -f -- "$handoff_report" "$handoff_report_candidate"
    cleanup_handoff_report_candidate() {
        rm -f -- "$handoff_report_candidate"
    }
    trap cleanup_handoff_report_candidate EXIT
    RYEOS_HANDOFF_QUALIFICATION_REPORT="$handoff_report_candidate" \
        "$CARGO" nextest run -p ryeosd \
        --features "$crash_qualification_features" \
        --test handoff_crash_recovery_e2e \
        "${cargo_jobs_args[@]}" --test-threads 1 --success-output immediate
    if [[ ! -f "$handoff_report_candidate" || ! -s "$handoff_report_candidate" ]]; then
        gate_fail "handoff qualification succeeded without a nonempty canonical report"
        exit 1
    fi
    mv -- "$handoff_report_candidate" "$handoff_report"
    trap - EXIT
    gate_info "retained explicit handoff qualification report: $handoff_report"

    gate_info "qualifying project schedule deploy crash cuts"
    RYEOS_TEST_CLI_BINARY="$crash_cli_target/debug/ryeos" "$CARGO" nextest run -p ryeosd \
        --features "$crash_qualification_features" \
        --test project_schedule_deploy_e2e \
        "${cargo_jobs_args[@]}" --test-threads 1

    gate_info "qualifying scheduler execution-history reset crash cuts"
    RYEOS_TEST_CLI_BINARY="$crash_cli_target/debug/ryeos" "$CARGO" nextest run -p ryeosd \
        --features "$crash_qualification_features" \
        --test execution_history_reset_scheduler_e2e \
        "${cargo_jobs_args[@]}" --test-threads 1

    gate_info "qualifying child admission lineage crash cuts"
    "$CARGO" nextest run -p ryeosd \
        --features "$crash_qualification_features" \
        --test child_lineage_crash_e2e \
        --test detached_birth_refusal_e2e \
        "${cargo_jobs_args[@]}" --test-threads 1

    gate_info "qualifying pending-transition quarantine crash cut"
    "$CARGO" nextest run -p ryeosd \
        --features "$crash_qualification_features" \
        --test pending_removal_crash_e2e \
        "${cargo_jobs_args[@]}" --test-threads 1
fi
