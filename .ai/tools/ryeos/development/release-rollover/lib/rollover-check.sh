#!/usr/bin/env bash
# ryeos:signed:2026-11-30T08:33:59Z:bca765577d7a781fc5a6422f0f6637aae3b19514a07c95313eecb7904a10b028:tnAScIryLp85v48P2UG38T59UKJOmnfeFgaksXKCNgGXnjG/eAF1NuZKoNq0RKzl5t2GFhhsPwfil3Ip32Q/CA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI and release helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Prove that a node initialised from a bundle tree survives one real orderly
# service-window rollover. The node is a throwaway: a fresh app root and key
# under --work, the shipped `standard` profile as it is (nothing is rewritten,
# so the window is the profile's own, two hours for every shipped profile),
# an explicit loopback bind. The daemon runs in the foreground as this
# script's child, so its exit code is read directly.
#
# Passes only when:
#   1. the daemon becomes ready, then exits 75 (an orderly rollover) within
#      --bound-seconds of its start;
#   2. a second start becomes ready (a clean restart);
#   3. the node's public identity is byte-for-byte the same;
#   4. `ryeos node doctor` passes on the restarted node;
#   5. the capacity account carried across: the restarted node reports the
#      epoch the rollover renewed to, one more than the epoch it ran in.
# The node is stopped and its directory removed, pass or fail.
#
# `ryeos init` requires a substrate identity (`--substrate-image-digest`); this
# throwaway node is not a deployed substrate, so it is given the digest of the
# daemon binary under test. It satisfies init's input and decides nothing in
# any check below.
#
# A release passes no trust file: the binary's compiled-in pin verifies the
# tree. CI passes the dev publisher's trust file for its dev-signed tree.
# `--red-expect-new-identity` inverts check 3; only the red twin passes it, to
# show the check fails when its assertion does not hold.
#
# Usage: rollover-check.sh --ryeos BIN --ryeosd BIN --source DIR --work DIR
#          [--trust-file FILE] [--bind ADDR] [--bound-seconds N]
#          [--red-expect-new-identity]

set -euo pipefail
export LC_ALL=C

ryeos_bin=""
ryeosd_bin=""
source_dir=""
work=""
trust_file=""
bind="127.0.0.1:7499"
bound_seconds=7800
red_identity=0
ready_seconds=300

fail() {
    printf 'ROLLOVER-CHECK FAILED: %s\n' "$*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        --ryeos) ryeos_bin="${2:-}"; shift 2 ;;
        --ryeosd) ryeosd_bin="${2:-}"; shift 2 ;;
        --source) source_dir="${2:-}"; shift 2 ;;
        --work) work="${2:-}"; shift 2 ;;
        --trust-file) trust_file="${2:-}"; shift 2 ;;
        --bind) bind="${2:-}"; shift 2 ;;
        --bound-seconds) bound_seconds="${2:-}"; shift 2 ;;
        --red-expect-new-identity) red_identity=1; shift ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
[[ -x "$ryeos_bin" && -x "$ryeosd_bin" && -d "$source_dir/.ai" && -d "$work" ]] || {
    printf 'usage: %s --ryeos BIN --ryeosd BIN --source DIR --work DIR [--trust-file FILE] [--bind ADDR] [--bound-seconds N] [--red-expect-new-identity]\n' "$0" >&2
    exit 2
}
[[ "$bound_seconds" =~ ^[0-9]+$ ]] || { printf 'bound-seconds must be a whole number\n' >&2; exit 2; }
[[ -z "$trust_file" || -f "$trust_file" ]] || { printf 'no trust file at %s\n' "$trust_file" >&2; exit 2; }

umask 077
node_dir="$(mktemp -d "$work/rollover-node.XXXXXX")"
chmod 0700 "$node_dir"
app_root="$node_dir/app"
daemon_pid=""

cleanup() {
    local status=$?
    if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
        kill -TERM "$daemon_pid" 2>/dev/null || true
        for _ in $(seq 1 60); do
            kill -0 "$daemon_pid" 2>/dev/null || break
            sleep 1
        done
        kill -KILL "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
    fi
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

# The daemon's own error and its causes, then the log's end. A backtrace can
# be longer than the tail, so the error chain is printed first by itself.
show_daemon_log() {
    sed -n '/^Error: /,/^Stack backtrace:/p' "$node_dir/daemon.log" | head -n 60 >&2 || true
    tail -n 80 "$node_dir/daemon.log" >&2 || true
}

start_daemon() {
    "$ryeosd_bin" --app-root "$app_root" >>"$node_dir/daemon.log" 2>&1 &
    daemon_pid=$!
}

wait_ready() {
    local deadline=$((SECONDS + ready_seconds)) doc
    while ((SECONDS < deadline)); do
        kill -0 "$daemon_pid" 2>/dev/null || {
            show_daemon_log
            fail "the daemon exited before it became ready"
        }
        doc="$(status_json)"
        if [[ "$(status_field variant <<<"$doc")" == Running \
            && -n "$(status_field ready_at <<<"$doc")" ]]; then
            printf '%s\n' "$doc"
            return 0
        fi
        sleep 2
    done
    show_daemon_log
    fail "the daemon did not become ready within ${ready_seconds}s"
}

identity_digest() {
    sha256sum -- "$app_root/.ai/node/identity/public-identity.json" | awk '{print $1}'
}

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

started_at=$SECONDS
start_daemon
first="$(wait_ready)"
epoch_before="$(status_field capacity.epoch <<<"$first")"
[[ "$epoch_before" =~ ^[0-9]+$ ]] || fail "the running node reports no capacity epoch"
printf 'rollover-check: ready in %ss, epoch %s; waiting for the planned rollover (bound %ss)\n' \
    "$((SECONDS - started_at))" "$epoch_before" "$bound_seconds"

# Check 1: an orderly rollover, exit 75, inside the bound.
deadline=$((started_at + bound_seconds))
while kill -0 "$daemon_pid" 2>/dev/null; do
    ((SECONDS < deadline)) || fail "no rollover within ${bound_seconds}s of the start"
    sleep 15
done
set +e
wait "$daemon_pid"
exit_code=$?
set -e
daemon_pid=""
printf 'rollover-check: the daemon exited %s after %ss\n' "$exit_code" "$((SECONDS - started_at))"
((exit_code == 75)) || {
    show_daemon_log
    fail "the daemon exited $exit_code, not 75 (an orderly rollover)"
}

# Check 2: a clean restart.
start_daemon
second="$(wait_ready)"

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

printf 'rollover-check: PASSED: exit 75 after one window, clean restart, same node, doctor clean, epoch %s -> %s\n' \
    "$epoch_before" "$epoch_after"
