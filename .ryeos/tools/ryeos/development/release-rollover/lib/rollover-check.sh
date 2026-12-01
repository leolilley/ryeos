#!/usr/bin/env bash
# ryeos:signed:2026-11-30T17:48:17Z:cda24b86e152ea9dd9a63158333939b3424ac65f31ef2f0afa2ed6b222c3a1f7:FnfwS9Ouf+7fhdx9cCFc1niQ2STLCUQMJb1DEQK7ZG69TnNucmLVIqja8H1HgmHc0KvTa99hnM6Tkd1C+n57Bg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI and release helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Prove that a node initialised from a bundle tree survives one real orderly
# service-window rollover, run the way an operator runs it: as a native host
# service. The node is a throwaway: a fresh app root and key under --work, the
# shipped `standard` profile as it is (nothing is rewritten, so the window is
# the profile's own, two hours for every shipped profile), an explicit
# loopback bind. The standard profile's floor names per-scope guarantees that
# only a host-service association delegates (a writable cgroup subtree), so
# the binaries under test are installed root-owned in a directory of their
# own directly under / (host setup pins every directory up to the root as
# root-owned and not writable by others, which a runner's /opt is not), the
# node is
# associated with `ryeos node host setup --confirm`, started and supervised by
# runit, and retired with `ryeos node host retire --confirm` at the end. The
# runner is prepared first by prepare-runner.sh in this directory (runit
# included).
#
# Passes only when:
#   1. the service's node becomes ready, and its supervised log records the
#      orderly service-window rollover (`service_window_rollover`, the daemon's
#      exit 75) within --bound-seconds of its start;
#   2. runit starts the next incarnation and it becomes ready (a new pid);
#   3. the node's public identity is byte-for-byte the same;
#   4. `ryeos node doctor` passes on the restarted node;
#   5. the capacity account carried across: the restarted node reports the
#      epoch the rollover renewed to, one more than the epoch it ran in;
#   6. state this check wrote before the window survived it: a signed graph,
#      run through the service before the window, is read back after the
#      restart as the same thread with the same terminal status and result.
# The service is stopped and retired, the installed binaries and the node's
# directory removed, pass or fail.
#
# Checks 3 to 6 begin after the fixed line `ROLLOVER-CHECK: ASSERTIONS BEGIN`.
# `--red-expect-new-identity` inverts check 3; only the red twin passes it, and
# the red twin counts only when that line is followed by
# `ROLLOVER-CHECK FAILED: red twin: the node identity is unchanged across the
# rollover`. A red run that fails anywhere earlier proves nothing.
#
# `ryeos init` requires a substrate identity (`--substrate-image-digest`); this
# throwaway node is not a deployed substrate, so it is given the digest of the
# daemon binary under test. It satisfies init's input and decides nothing in
# any check below.
#
# A release passes no trust file: the binary's compiled-in pin verifies the
# tree. CI passes the dev publisher's trust file for its dev-signed tree.
#
# Every privileged step here is `sudo -n`. `ryeos node host setup` and
# `host retire` elevate through the product's own administrator path. It
# refuses to run outside a GitHub runner.
#
# Usage: rollover-check.sh --ryeos BIN --ryeosd BIN --source DIR --work DIR
#          [--trust-file FILE] [--bind ADDR] [--bound-seconds N]
#          [--red-expect-new-identity]

set -euo pipefail
export LC_ALL=C

ryeos_src=""
ryeosd_src=""
source_dir=""
work=""
trust_file=""
bind="127.0.0.1:7499"
bound_seconds=7800
red_identity=0
ready_seconds=300
node_memory_bytes=8589934592
node_processes=8192
service_log_root=/var/log/lillux-host-service

fail() {
    printf 'ROLLOVER-CHECK FAILED: %s\n' "$*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        --ryeos) ryeos_src="${2:-}"; shift 2 ;;
        --ryeosd) ryeosd_src="${2:-}"; shift 2 ;;
        --source) source_dir="${2:-}"; shift 2 ;;
        --work) work="${2:-}"; shift 2 ;;
        --trust-file) trust_file="${2:-}"; shift 2 ;;
        --bind) bind="${2:-}"; shift 2 ;;
        --bound-seconds) bound_seconds="${2:-}"; shift 2 ;;
        --red-expect-new-identity) red_identity=1; shift ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
[[ -x "$ryeos_src" && -x "$ryeosd_src" && -d "$source_dir/.ryeos" && -d "$work" ]] || {
    printf 'usage: %s --ryeos BIN --ryeosd BIN --source DIR --work DIR [--trust-file FILE] [--bind ADDR] [--bound-seconds N] [--red-expect-new-identity]\n' "$0" >&2
    exit 2
}
[[ "$bound_seconds" =~ ^[0-9]+$ ]] || { printf 'bound-seconds must be a whole number\n' >&2; exit 2; }
[[ -z "$trust_file" || -f "$trust_file" ]] || { printf 'no trust file at %s\n' "$trust_file" >&2; exit 2; }
[[ "${GITHUB_ACTIONS:-}" == true && -n "${RUNNER_TEMP:-}" ]] || {
    printf 'rollover-check: refused: this installs a root-owned host service on a disposable GitHub runner (GITHUB_ACTIONS and RUNNER_TEMP must be set)\n' >&2
    exit 2
}

umask 077
node_dir="$(mktemp -d "$work/rollover-node.XXXXXX")"
chmod 0700 "$node_dir"
app_root="$node_dir/app"
export RYEOS_APP_ROOT="$app_root"
install_root="/ryeos-rollover-$$"
bin_dir="$install_root/bin"
ryeos_bin="$bin_dir/ryeos"
ryeosd_bin="$bin_dir/ryeosd"
associated=0

cleanup() {
    local status=$?
    if ((associated)); then
        timeout 120 "$ryeos_bin" stop >/dev/null 2>&1 \
            || timeout 60 "$ryeos_bin" stop --force >/dev/null 2>&1 || true
        timeout 120 "$ryeos_bin" node host retire --confirm --app-root "$app_root" >&2 2>&1 \
            || printf 'rollover-check: host retire failed during teardown\n' >&2
    fi
    sudo -n rm -rf -- "$install_root" || true
    rm -rf "$node_dir"
    exit "$status"
}
trap cleanup EXIT

status_json() {
    timeout 30 "$ryeos_bin" node status --json --app-root "$app_root" 2>/dev/null || true
}

# The value at a key path of the status document's single variant, or empty.
status_field() {
    python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(0)
if not isinstance(doc, dict) or len(doc) != 1:
    sys.exit(0)
variant, body = next(iter(doc.items()))
if sys.argv[1] == "variant":
    print(variant)
    sys.exit(0)
value = body
for key in sys.argv[1].split("."):
    if not isinstance(value, dict) or key not in value:
        sys.exit(0)
    value = value[key]
print(value if not isinstance(value, (dict, list)) else json.dumps(value))
' "$1"
}

# The supervised log of this node's service: exactly one service is
# provisioned on the disposable runner.
service_log() {
    local dirs
    dirs="$(find "$service_log_root" -mindepth 1 -maxdepth 1 -type d 2>/dev/null || true)"
    [[ -n "$dirs" && "$(wc -l <<<"$dirs")" == 1 ]] || return 1
    printf '%s/current\n' "$dirs"
}

# The daemon's own error and its causes, then the log's end. A backtrace can
# be longer than the tail, so the error chain is printed first by itself.
show_service_log() {
    local log
    log="$(service_log)" || { printf 'rollover-check: no single service log under %s\n' "$service_log_root" >&2; return 0; }
    sed -n '/Error: /,/Stack backtrace:/p' "$log" | head -n 60 >&2 || true
    tail -n 80 "$log" >&2 || true
}

# Wait until the node reports Running with ready_at, under a pid other than
# $1 (empty: any pid). Prints the status document.
wait_ready() {
    local not_pid="$1" deadline=$((SECONDS + ready_seconds)) doc pid
    while ((SECONDS < deadline)); do
        doc="$(status_json)"
        pid="$(status_field metadata.pid <<<"$doc")"
        if [[ "$(status_field variant <<<"$doc")" == Running \
            && -n "$(status_field ready_at <<<"$doc")" \
            && -n "$pid" && "$pid" != "$not_pid" ]]; then
            printf '%s\n' "$doc"
            return 0
        fi
        sleep 2
    done
    show_service_log
    fail "the node did not become ready within ${ready_seconds}s"
}

# The thread's terminal status and its result, as one canonical line.
thread_state() {
    timeout 60 "$ryeos_bin" thread get --thread-id "$1" 2>/dev/null | python3 -I -c '
import json, sys
thread_id = sys.argv[1]
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(0)
status = None
def walk(node):
    global status
    if isinstance(node, dict):
        if status is None and node.get("thread_id") == thread_id and isinstance(node.get("status"), str):
            status = node["status"]
        for child in node.values():
            walk(child)
    elif isinstance(node, list):
        for child in node:
            walk(child)
walk(doc)
result = doc.get("result") if isinstance(doc, dict) else None
if status is not None:
    print(json.dumps({"status": status, "result": result}, sort_keys=True, separators=(",", ":")))
' "$1"
}

identity_digest() {
    sha256sum -- "$app_root/.ryeos/node/identity/public-identity.json" | awk '{print $1}'
}

# The binaries under test, root-owned, as host setup and runit require.
sudo -n install -d -o root -g root -m 0755 "$install_root" "$bin_dir"
sudo -n install -o root -g root -m 0755 "$ryeos_src" "$ryeos_bin"
sudo -n install -o root -g root -m 0755 "$ryeosd_src" "$ryeosd_bin"

# The standard profile installs services that exist only in a daemon built with
# the standard composition's features; say what this one carries, and stop now
# if it lacks them, rather than at the service catalog check after setup.
compiled="$("$ryeosd_bin" build-info --features 2>&1 | tr '\n' ' ')" || fail "ryeosd build-info failed: $compiled"
printf 'rollover-check: the daemon under test was built with: %s\n' "$compiled"
for feature in model-provider-setup scheduling; do
    grep -qw -- "$feature" <<<"$compiled" \
        || fail "the daemon under test lacks the standard composition feature $feature (it has: $compiled)"
done

printf 'rollover-check: initialising a throwaway standard node at %s\n' "$bind"
init_args=(init --non-interactive --app-root "$app_root" --source "$source_dir"
    --substrate-image-digest "sha256:$(sha256sum -- "$ryeosd_bin" | awk '{print $1}')"
    --substrate-protocol 1 --node-profile standard --host-class local_unconfined
    --bind "$bind")
[[ -z "$trust_file" ]] || init_args+=(--trust-file "$trust_file")
timeout 600 "$ryeos_bin" "${init_args[@]}" >"$node_dir/init.log" 2>&1 || {
    sed 's/^/    /' "$node_dir/init.log" >&2
    fail "init of the standard profile failed"
}
identity_before="$(identity_digest)"

printf 'rollover-check: associating the node with a native host service\n'
associated=1
timeout 180 "$ryeos_bin" node host setup --confirm --app-root "$app_root" \
    --node-memory-bytes "$node_memory_bytes" --node-processes "$node_processes" \
    >"$node_dir/host-setup.log" 2>&1 || {
    sed 's/^/    /' "$node_dir/host-setup.log" >&2
    fail "host setup failed"
}

started_at=$SECONDS
timeout 300 "$ryeos_bin" start >"$node_dir/start.log" 2>&1 || {
    sed 's/^/    /' "$node_dir/start.log" >&2
    show_service_log
    fail "the service did not start"
}
first="$(wait_ready "")"

# State written before the window: one signed graph run through the service.
project="$node_dir/project"
marker="rollover-state-$$-$RANDOM"
mkdir -p "$project/.ryeos/tools/rollover" "$project/.ryeos/graphs/rollover"
cat >"$project/.ryeos/tools/rollover/marker_runtime.yaml" <<'YAML'
category: rollover
version: "1.0.0"
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
description: One short subprocess run for the release rollover check
config:
  command: /bin/sh
  args: ["-c", "printf rollover-check-tool-ran"]
  timeout_secs: 60
YAML
cat >"$project/.ryeos/tools/rollover/marker.yaml" <<'YAML'
category: rollover
version: "1.0.0"
executor_id: "tool:rollover/marker_runtime"
execution_protocol: "protocol:ryeos/core/opaque"
description: The release rollover check's pre-window tool
YAML
cat >"$project/.ryeos/graphs/rollover/marker.yaml" <<YAML
version: "1.0.0"
category: rollover
description: Runs the pre-window tool once and returns this check's marker
requires:
  capabilities:
    declared:
      - ryeos.execute.tool.rollover/marker
config:
  start: run
  nodes:
    run:
      action: {item_id: "tool:rollover/marker", ref_bindings: {}}
      next: {type: unconditional, to: done}
    done:
      node_type: return
      output: {marker: "$marker"}
YAML
timeout 120 "$ryeos_bin" --project "$project" sign tool:rollover/marker_runtime tool:rollover/marker \
    graph:rollover/marker >"$node_dir/sign.log" 2>&1 || {
    sed 's/^/    /' "$node_dir/sign.log" >&2
    fail "signing the pre-window graph failed"
}
launch="$(timeout 120 "$ryeos_bin" --project "$project" execute --async graph:rollover/marker --json 2>"$node_dir/execute.log")" || {
    sed 's/^/    /' "$node_dir/execute.log" >&2
    fail "launching the pre-window graph failed"
}
thread_id="$(python3 -I -c '
import json, sys
def walk(node):
    if isinstance(node, dict):
        if isinstance(node.get("thread_id"), str):
            yield node["thread_id"]
        for child in node.values():
            yield from walk(child)
    elif isinstance(node, list):
        for child in node:
            yield from walk(child)
print(next(walk(json.loads(sys.stdin.read())), ""))
' <<<"$launch")"
[[ -n "$thread_id" ]] || fail "the pre-window launch returned no thread id: $launch"
state_deadline=$((SECONDS + 300))
while :; do
    state_before="$(thread_state "$thread_id")"
    case "$(python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["status"] if sys.argv[1] else "")' "$state_before")" in
        completed) break ;;
        failed|cancelled|killed) fail "the pre-window graph ended unsuccessfully: $state_before" ;;
    esac
    ((SECONDS < state_deadline)) || fail "the pre-window graph did not finish within 300s: ${state_before:-no state}"
    sleep 2
done
grep -Fq "$marker" <<<"$state_before" || fail "the pre-window result does not carry the marker: $state_before"
printf 'rollover-check: pre-window thread %s completed: %s\n' "$thread_id" "$state_before"
pid_before="$(status_field metadata.pid <<<"$first")"
epoch_before="$(status_field capacity.epoch <<<"$first")"
[[ "$epoch_before" =~ ^[0-9]+$ ]] || fail "the running node reports no capacity epoch"
log="$(service_log)" || fail "no single service log under $service_log_root"
printf 'rollover-check: ready in %ss as pid %s, epoch %s; waiting for the planned rollover (bound %ss)\n' \
    "$((SECONDS - started_at))" "$pid_before" "$epoch_before" "$bound_seconds"

# Check 1: the supervised log records the orderly rollover, inside the bound.
deadline=$((started_at + bound_seconds))
# One log line carries both the outcome field and the message, in either order.
rolled_over() {
    grep 'orderly stop complete' "$log" 2>/dev/null | grep -q 'service_window_rollover'
}
until rolled_over; do
    ((SECONDS < deadline)) || { show_service_log; fail "no rollover within ${bound_seconds}s of the start"; }
    sleep 15
done
printf 'rollover-check: the supervised log records the service-window rollover after %ss\n' \
    "$((SECONDS - started_at))"
grep 'service_window_rollover' "$log" | tail -n 3

# Check 2: runit starts the next incarnation.
second="$(wait_ready "$pid_before")"
pid_after="$(status_field metadata.pid <<<"$second")"
printf 'rollover-check: runit restarted the node as pid %s\n' "$pid_after"

printf 'ROLLOVER-CHECK: ASSERTIONS BEGIN\n'

# Check 3: the same node.
identity_after="$(identity_digest)"
if ((red_identity)); then
    [[ "$identity_after" != "$identity_before" ]] \
        || fail "red twin: the node identity is unchanged across the rollover"
else
    [[ "$identity_after" == "$identity_before" ]] \
        || fail "the node identity changed across the rollover"
fi

# Check 4: doctor passes.
timeout 120 "$ryeos_bin" node doctor --app-root "$app_root" >"$node_dir/doctor.log" 2>&1 || {
    sed 's/^/    /' "$node_dir/doctor.log" >&2
    fail "node doctor failed on the restarted node"
}

# Check 5: the capacity account carried across and renewed its epoch.
epoch_after="$(status_field capacity.epoch <<<"$second")"
[[ "$epoch_after" == "$((epoch_before + 1))" ]] \
    || fail "the restarted node is at epoch ${epoch_after:-none}, expected $((epoch_before + 1))"

# Check 6: the state written before the window is the same after it.
state_after="$(thread_state "$thread_id")"
[[ -n "$state_after" && "$state_after" == "$state_before" ]] \
    || fail "the pre-window thread $thread_id reads differently after the rollover: before $state_before, after ${state_after:-none}"

printf 'rollover-check: PASSED: supervised rollover after one window, runit restart (pid %s -> %s), same node, doctor clean, epoch %s -> %s, thread %s unchanged\n' \
    "$pid_before" "$pid_after" "$epoch_before" "$epoch_after" "$thread_id"
