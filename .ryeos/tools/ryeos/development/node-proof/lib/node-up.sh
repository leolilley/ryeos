#!/usr/bin/env bash
# ryeos:signed:2026-12-01T17:18:54Z:ea972034e7b4fb6d2e8472793accf673f503f9d6688a4654c745ec23f909a744:VLVBTstaUFfvr6E3kidKlgSZYX4il4Yh/JOe0Tw0h9SM7GO8Y/tJLdEobkPJUNrqU/2yZLs+HEe7OlcqPKflAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle; lib/ is excluded from
# Tool resolution, so this is signed source, not an admitted Tool. It grants no
# RyeOS authority.
#
# Bring up one throwaway RyeOS node on a disposable GitHub runner, as a native
# host service supervised by runit, and leave it running and healthy. The
# runner is prepared first by release-rollover/lib/prepare-runner.sh (runit,
# a loop volume for the app root, user namespaces).
#
# Steps, in order: refuse a non-loopback bind; install the binaries under test
# root-owned in a directory of their own directly under / (host setup pins
# every directory up to the root as root-owned and not writable by others,
# which a runner's /opt is not); check the daemon carries the features the
# standard profile's services need; `ryeos init`; `ryeos node host setup
# --confirm`; `ryeos start`; wait for ready; `ryeos node doctor`. It ends with
# exactly one stdout line:
#
#   NODE-UP <name> <bind> <app-root>
#
# Everything else goes to stderr. The node's bookkeeping lives in
# <work>/node-up.state (shell-sourceable, mode 0600) and its logs as
# <work>/*.log. node-down.sh reads the state to stop and retire the node.
# When any step fails, node-up tears the node down itself before exiting
# non-zero, so a failed bring-up leaves no service behind.
#
# A trust file is optional: a release passes none and the binary's compiled-in
# pin verifies the tree; CI passes the dev publisher's trust file for its
# dev-signed tree.
#
# Every privileged step is `sudo -n`. It refuses to run outside a GitHub
# runner and refuses any bind that is not loopback.
#
# Usage: node-up.sh --name N --bind ADDR --profile P --host-class C
#          --source DIR --ryeos BIN --ryeosd BIN --work DIR [--trust-file FILE]
#   --work is an existing directory used as this node's own directory; the
#   app root is <work>/app.

set -euo pipefail
export LC_ALL=C

name=""
bind=""
profile=""
host_class=""
source_dir=""
trust_file=""
ryeos_src=""
ryeosd_src=""
work=""
ready_seconds=300
node_memory_bytes=8589934592
node_processes=8192
service_log_root=/var/log/lillux-host-service

fail() {
    printf 'NODE-UP FAILED: %s\n' "$*" >&2
    exit 1
}

usage() {
    printf 'usage: %s --name N --bind ADDR --profile P --host-class C --source DIR --ryeos BIN --ryeosd BIN --work DIR [--trust-file FILE]\n' "$0" >&2
    exit 2
}

while (($#)); do
    case "$1" in
        --name) name="${2:-}"; shift 2 ;;
        --bind) bind="${2:-}"; shift 2 ;;
        --profile) profile="${2:-}"; shift 2 ;;
        --host-class) host_class="${2:-}"; shift 2 ;;
        --source) source_dir="${2:-}"; shift 2 ;;
        --trust-file) trust_file="${2:-}"; shift 2 ;;
        --ryeos) ryeos_src="${2:-}"; shift 2 ;;
        --ryeosd) ryeosd_src="${2:-}"; shift 2 ;;
        --work) work="${2:-}"; shift 2 ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; usage ;;
    esac
done

# A loopback bind only: 127.0.0.0/8 with a port, or [::1] with a port. Checked
# before anything is installed or written.
is_loopback_bind() {
    local addr="$1" host port octet
    if [[ "$addr" =~ ^\[::1\]:([0-9]{1,5})$ ]]; then
        port="${BASH_REMATCH[1]}"
    elif [[ "$addr" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3}):([0-9]{1,5})$ ]]; then
        [[ "${BASH_REMATCH[1]}" == 127 ]] || return 1
        for octet in 2 3 4; do
            ((10#${BASH_REMATCH[octet]} <= 255)) || return 1
        done
        port="${BASH_REMATCH[5]}"
    else
        return 1
    fi
    ((10#$port >= 1 && 10#$port <= 65535))
}
[[ -n "$bind" ]] && is_loopback_bind "$bind" || {
    printf 'node-up: refused: the bind %q is not a loopback address (127.0.0.0/8 or [::1], with a port)\n' "$bind" >&2
    exit 2
}

# A bind something already listens on is refused here, before anything is
# installed, rather than surfacing later as a daemon that never becomes ready.
bind_in_use() {
    python3 -I -c '
import socket, sys
host, port = sys.argv[1].rsplit(":", 1)
host = host.strip("[]")
family = socket.AF_INET6 if ":" in host else socket.AF_INET
with socket.socket(family, socket.SOCK_STREAM) as s:
    s.settimeout(2)
    sys.exit(0 if s.connect_ex((host, int(port))) == 0 else 1)
' "$1"
}
if bind_in_use "$bind"; then
    printf 'node-up: refused: the bind %q is already in use by another listener\n' "$bind" >&2
    exit 2
fi

[[ "$name" =~ ^[a-z0-9-]+$ ]] || { printf 'node-up: --name must match ^[a-z0-9-]+$\n' >&2; exit 2; }
[[ -n "$profile" && -n "$host_class" ]] || usage
[[ -x "$ryeos_src" && -x "$ryeosd_src" && -d "$source_dir/.ryeos" && -d "$work" ]] || usage
[[ -z "$trust_file" || -f "$trust_file" ]] || { printf 'no trust file at %s\n' "$trust_file" >&2; exit 2; }
[[ "${GITHUB_ACTIONS:-}" == true && -n "${RUNNER_TEMP:-}" ]] || {
    printf 'node-up: refused: this installs a root-owned host service on a disposable GitHub runner (GITHUB_ACTIONS and RUNNER_TEMP must be set)\n' >&2
    exit 2
}

umask 077
work="$(cd "$work" && pwd)"
app_root="$work/app"
export RYEOS_APP_ROOT="$app_root"
install_root="/ryeos-node-$name-$$"
bin_dir="$install_root/bin"
ryeos_bin="$bin_dir/ryeos"
ryeosd_bin="$bin_dir/ryeosd"
state_file="$work/node-up.state"
associated=0
service_log_dir=""
identity_sha256=""
start_unix=""

# Rewrites the whole state file from the variables above, so a partial bring-up
# still tells node-down what exists.
save_state() {
    {
        printf 'name=%q\n' "$name"
        printf 'bind=%q\n' "$bind"
        printf 'app_root=%q\n' "$app_root"
        printf 'install_root=%q\n' "$install_root"
        printf 'ryeos_bin=%q\n' "$ryeos_bin"
        printf 'ryeosd_bin=%q\n' "$ryeosd_bin"
        printf 'associated=%q\n' "$associated"
        printf 'service_log_dir=%q\n' "$service_log_dir"
        printf 'identity_sha256=%q\n' "$identity_sha256"
        printf 'start_unix=%q\n' "$start_unix"
    } >"$state_file.new"
    chmod 0600 "$state_file.new"
    mv -f "$state_file.new" "$state_file"
}

ok=0
cleanup() {
    local status=$?
    if ((ok == 0)); then
        "$(dirname "$0")/node-down.sh" --work "$work" >&2 || true
    fi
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

show_service_log() {
    local log="$service_log_dir/current"
    [[ -n "$service_log_dir" && -f "$log" ]] || { printf 'node-up: no service log for %s\n' "$name" >&2; return 0; }
    sed -n '/Error: /,/Stack backtrace:/p' "$log" | head -n 60 >&2 || true
    tail -n 80 "$log" >&2 || true
}

service_log_dirs() {
    find "$service_log_root" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort || true
}

save_state

# The binaries under test, root-owned, as host setup and runit require.
sudo -n install -d -o root -g root -m 0755 "$install_root" "$bin_dir"
sudo -n install -o root -g root -m 0755 "$ryeos_src" "$ryeos_bin"
sudo -n install -o root -g root -m 0755 "$ryeosd_src" "$ryeosd_bin"

# The standard profile installs services that exist only in a daemon built with
# the standard composition's features; say what this one carries, and stop now
# if it lacks them, rather than at the service catalog check after setup.
if [[ "$profile" == standard ]]; then
    compiled="$("$ryeosd_bin" build-info --features 2>&1 | tr '\n' ' ')" || fail "ryeosd build-info failed: $compiled"
    printf 'node-up: the daemon under test was built with: %s\n' "$compiled" >&2
    for feature in model-provider-setup scheduling; do
        grep -qw -- "$feature" <<<"$compiled" \
            || fail "the daemon under test lacks the standard composition feature $feature (it has: $compiled)"
    done
fi

# Every init input is named, none left to a default or a prompt:
#   --non-interactive             no onboarding prompts on a runner
#   --app-root                    this node's own durable root
#   --source                      the bundle tree to install from
#   --substrate-image-digest      init requires a substrate identity; a
#                                 throwaway node is not a deployed substrate,
#                                 so it is given the digest of the daemon
#                                 binary under test. It satisfies init's input
#                                 and decides nothing afterwards
#   --substrate-protocol          the substrate protocol version init expects
#   --node-profile                the publisher-signed profile to initialise
#   --host-class                  the kind of host the node runs on
#   --bind                        the persisted loopback endpoint
#   --trust-file (when given)     the publisher trust for a dev-signed tree
printf 'node-up: initialising %s (%s, %s) at %s\n' "$name" "$profile" "$host_class" "$bind" >&2
init_args=(init --non-interactive --app-root "$app_root" --source "$source_dir"
    --substrate-image-digest "sha256:$(sha256sum -- "$ryeosd_bin" | awk '{print $1}')"
    --substrate-protocol 1 --node-profile "$profile" --host-class "$host_class"
    --bind "$bind")
[[ -z "$trust_file" ]] || init_args+=(--trust-file "$trust_file")
timeout 600 "$ryeos_bin" "${init_args[@]}" >"$work/init.log" 2>&1 || {
    sed 's/^/    /' "$work/init.log" >&2
    fail "init of the $profile profile failed"
}
identity_sha256="$(sha256sum -- "$app_root/.ryeos/node/identity/public-identity.json" | awk '{print $1}')"
save_state

printf 'node-up: associating %s with a native host service\n' "$name" >&2
logs_before="$(service_log_dirs)"
associated=1
save_state
timeout 180 "$ryeos_bin" node host setup --confirm --app-root "$app_root" \
    --node-memory-bytes "$node_memory_bytes" --node-processes "$node_processes" \
    >"$work/host-setup.log" 2>&1 || {
    sed 's/^/    /' "$work/host-setup.log" >&2
    fail "host setup failed"
}
# This node's supervised log is the directory host setup added.
service_log_dir="$(comm -13 <(printf '%s\n' "$logs_before") <(service_log_dirs) | head -n 1)"
save_state

start_unix="$(date +%s)"
save_state
timeout 300 "$ryeos_bin" start >"$work/start.log" 2>&1 || {
    sed 's/^/    /' "$work/start.log" >&2
    show_service_log
    fail "the service did not start"
}

deadline=$((SECONDS + ready_seconds))
while :; do
    doc="$(status_json)"
    if [[ "$(status_field variant <<<"$doc")" == Running && -n "$(status_field ready_at <<<"$doc")" ]]; then
        break
    fi
    ((SECONDS < deadline)) || {
        show_service_log
        fail "the node did not become ready within ${ready_seconds}s"
    }
    sleep 2
done

timeout 120 "$ryeos_bin" node doctor --app-root "$app_root" >"$work/doctor.log" 2>&1 || {
    sed 's/^/    /' "$work/doctor.log" >&2
    fail "node doctor failed on the started node"
}

ok=1
printf 'NODE-UP %s %s %s\n' "$name" "$bind" "$app_root"
