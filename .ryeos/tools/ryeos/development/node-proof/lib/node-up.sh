#!/usr/bin/env bash
# ryeos:signed:2026-12-07T07:03:30Z:669bb14bb08583ce04c5c5e27b46f5c815aefd0ca5c62f4b67b43352a39d27bd:enkMJJ4DZyH/a8VbqOwsOWvhWDoCH3ASG4oJp8/xmLfNNAja4yYLBMJm5MclkoYTqoAzxQds6UZ1eoyBkxURAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle; lib/ is excluded from
# Tool resolution, so this is signed source, not an admitted Tool. It grants no
# RyeOS authority.
#
# Bring up one throwaway RyeOS node on a disposable GitHub runner and leave it
# running and healthy. The runner is prepared first by
# release-rollover/lib/prepare-runner.sh (runit, a loop volume for the app
# root, user namespaces).
#
# Two modes, by --host-class:
#   local (and any class but hosted): a native host service supervised by
#     runit, as below.
#   hosted: the node's floor needs an enclosure whose init exits with it (its
#     jobs die with it), which a host service in the runner's own pid
#     namespace cannot give. The node runs as the only child of tini, pid 1 of
#     a private user, pid, mount and cgroup namespace with an identity map (the
#     shape of the shipped image), inside a cgroup of its own with finite
#     memory.max and pids.max; there is no host setup. As in the image, the
#     node is root, so every ryeos call for it runs as root: through the shim
#     <install-root>/bin/ryeos-as-node, recorded in the state file as `cli`.
#     The identity map gives no privilege separation: root inside the
#     namespace is root outside. This reproduces the hosted container's shape
#     for a proof; it is not an isolation claim. Every call into the node, and
#     the node itself, gets a cleared environment (env -i) with only PATH, HOME
#     (the node's own, <work>/home) and RYEOS_APP_ROOT, never the runner's
#     (no GITHUB_TOKEN or anything else); the shim also passes
#     RYEOS_CLIENT_KEY when the caller sets it, so a proof can sign as a
#     member's key rather than the node's operator.
#
# The release path (release-rollover/lib/rollover-check.sh) uses local mode
# only and never passes --host-class hosted.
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
# --node-key-password-file FILE (optional, local or hosted): FILE holds a node
# key password (at least 12 characters). It is copied to a 0600 file in the
# node's work directory, owned by the user the node runs as (root for a hosted
# node), absolute and outside the app root, and handed to `ryeos init
# --node-key-password-file` beside the platform unlock source. Init seals the
# node's identity, authoring and vault keys with both slots in one sealing, so
# the node starts without a person while the platform file is supplied and
# starts locked, opened by `ryeos node unlock`, while it is not. The copy is
# removed once init has read it.
#
# Usage: node-up.sh --name N --bind ADDR --profile P --host-class C
#          --source DIR --ryeos BIN --ryeosd BIN --work DIR [--trust-file FILE]
#          [--node-key-password-file FILE]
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
node_key_password_file=""
ready_seconds=300
node_memory_bytes=8589934592
node_processes=8192
# Memory kept for the daemon inside the ceiling, and its oom_score_adj.
controller_reserve_bytes=1073741824
controller_oom_score_adj=-500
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
        --node-key-password-file) node_key_password_file="${2:-}"; shift 2 ;;
        --node-memory-bytes) node_memory_bytes="${2:-}"; shift 2 ;;
        --controller-reserve-bytes) controller_reserve_bytes="${2:-}"; shift 2 ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; usage ;;
    esac
done
[[ "$node_memory_bytes" =~ ^[1-9][0-9]*$ && "$controller_reserve_bytes" =~ ^[1-9][0-9]*$ ]] \
    || { printf 'node-up: --node-memory-bytes and --controller-reserve-bytes must be positive byte counts\n' >&2; exit 2; }
(( controller_reserve_bytes < node_memory_bytes )) \
    || { printf 'node-up: the controller reserve must be below the node memory\n' >&2; exit 2; }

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
mode=local
[[ "$host_class" != hosted ]] || mode=hosted
# Proof only (the red twin): a hosted node brought up as a host service in the
# runner's own pid namespace, which its floor must refuse.
[[ "${NODE_UP_PLANT_NO_ENCLOSURE:-}" != 1 ]] || mode=local
# The cleared environment's PATH and HOME for a hosted node.
NODE_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
node_home="$work/home"
cli="$ryeos_bin"
cgroup=""
wrapper_pid=""
associated=0
service_log_dir=""
identity_sha256=""
start_unix=""
platform_unlock_file=""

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
        printf 'mode=%q\n' "$mode"
        printf 'cli=%q\n' "$cli"
        printf 'cgroup=%q\n' "$cgroup"
        printf 'wrapper_pid=%q\n' "$wrapper_pid"
        printf 'platform_unlock_file=%q\n' "$platform_unlock_file"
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

# The command for a ryeos call on this node, as an argument list `timeout` can
# run: as root with a cleared environment in hosted mode (the node is root
# there), the binary under test otherwise.
if [[ "$mode" == hosted ]]; then
    ryeos_cmd=(sudo -n env -i "PATH=$NODE_PATH" "HOME=$node_home" "RYEOS_APP_ROOT=$app_root" "$ryeos_bin")
else
    ryeos_cmd=("$ryeos_bin")
fi

status_json() {
    timeout 30 "${ryeos_cmd[@]}" node status --json --app-root "$app_root" 2>/dev/null || true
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
    if [[ "$mode" == hosted ]]; then
        [[ -f "$work/node.log" ]] || { printf 'node-up: no node log for %s\n' "$name" >&2; return 0; }
        sed -n '/Error: /,/Stack backtrace:/p' "$work/node.log" | head -n 60 >&2 || true
        tail -n 80 "$work/node.log" >&2 || true
        return 0
    fi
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
# A hosted node's own HOME, which every call into it uses from init on.
[[ "$mode" != hosted ]] || sudo -n install -d -o root -g root -m 0700 "$node_home"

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
#   --substrate-image-digest      the native substrate identity of the
#                                 ryeosd and ryeos binaries under test, as
#                                 `ryeos node substrate-digest` computes it;
#                                 `ryeos start` refuses a node whose binaries
#                                 no longer match the recorded identity
#   --substrate-protocol          the substrate protocol version init expects
#   --node-profile                the publisher-signed profile to initialise
#   --host-class                  the kind of host the node runs on
#   --bind                        the persisted loopback endpoint
#   --trust-file (when given)     the publisher trust for a dev-signed tree
# The platform unlock source: a random secret in a 0600 file under the job's
# work directory (outside the app root), owned by the user the node runs as
# (root for a hosted node). Init seals every key under it and the daemon opens
# them with it; it is never on a command line as a value or in the environment.
platform_unlock_file="$work/platform-unlock"
unlock_tmp="$(mktemp -- "$work/platform-unlock.XXXXXX")"
head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$unlock_tmp"
if [[ "$mode" == hosted ]]; then
    sudo -n install -o root -g root -m 0600 -- "$unlock_tmp" "$platform_unlock_file"
    rm -f -- "$unlock_tmp"
else
    chmod 0600 -- "$unlock_tmp"
    mv -f -- "$unlock_tmp" "$platform_unlock_file"
fi
save_state

# The node key password, when asked for: a 0600 copy in the work directory
# (absolute, outside the app root and so outside what a credential backup
# copies), owned by the user init runs as, which init reads once under the
# platform unlock file's checks. Init refuses keys that exist before it, so
# nothing is seeded under the app root here.
node_key_password_copy=""
if [[ -n "$node_key_password_file" ]]; then
    [[ -f "$node_key_password_file" ]] || fail "no password file at $node_key_password_file"
    pw_chars="$(head -n 1 -- "$node_key_password_file" | tr -d '\r\n' | wc -m)"
    ((pw_chars >= 12)) || fail "the node key password in $node_key_password_file has $pw_chars characters; init needs at least 12"
    node_key_password_copy="$work/node-key-password"
    case "$node_key_password_copy" in
        "$app_root"/*) fail "the node key password copy $node_key_password_copy would lie inside the app root" ;;
    esac
    pw_tmp="$(mktemp -- "$work/node-key-password.XXXXXX")"
    cat -- "$node_key_password_file" >"$pw_tmp"
    if [[ "$mode" == hosted ]]; then
        sudo -n install -o root -g root -m 0600 -- "$pw_tmp" "$node_key_password_copy"
        rm -f -- "$pw_tmp"
    else
        chmod 0600 -- "$pw_tmp"
        mv -f -- "$pw_tmp" "$node_key_password_copy"
    fi
fi

printf 'node-up: initialising %s (%s, %s) at %s\n' "$name" "$profile" "$host_class" "$bind" >&2
init_args=(init --non-interactive --app-root "$app_root" --source "$source_dir"
    --platform-unlock-file "$platform_unlock_file"
    --substrate-image-digest "$("$ryeos_bin" node substrate-digest --bin-dir "$bin_dir")"
    --substrate-protocol 1 --node-profile "$profile" --host-class "$host_class"
    --bind "$bind")
[[ -z "$trust_file" ]] || init_args+=(--trust-file "$trust_file")
[[ -z "$node_key_password_copy" ]] || init_args+=(--node-key-password-file "$node_key_password_copy")
init_rc=0
timeout 600 "${ryeos_cmd[@]}" "${init_args[@]}" >"$work/init.log" 2>&1 || init_rc=$?
if [[ -n "$node_key_password_copy" ]]; then
    if [[ "$mode" == hosted ]]; then
        sudo -n rm -f -- "$node_key_password_copy"
    else
        rm -f -- "$node_key_password_copy"
    fi
fi
((init_rc == 0)) || {
    sed 's/^/    /' "$work/init.log" >&2
    fail "init of the $profile profile failed"
}
if [[ -n "$node_key_password_copy" ]]; then
    # The banner's "node key password" row carries the notice that a node
    # losing both its platform source and this password cannot be recovered.
    grep -q 'node key password' "$work/init.log" \
        || fail "init was given a node key password but its output has no node key password notice"
    printf 'node-up: init sealed the identity, authoring and vault keys under the node key password beside the platform slot\n' >&2
fi
identity_sha256="$(sudo -n sha256sum -- "$app_root/.ryeos/node/identity/public-identity.json" | awk '{print $1}')"
save_state

if [[ "$mode" == hosted ]]; then
    # The node's administrator needs an identity id map for the namespace, and
    # tini is the enclosure's init: the release image's own build. Shipped node
    # policy trusts tini by name and digest, so the runner gets the Debian
    # package of the version Dockerfile.release pins, its binary checked
    # against the digest Dockerfile.release checks, at /usr/bin/tini.
    for file in /etc/subuid /etc/subgid; do
        sudo -n grep -qx 'root:0:65536' "$file" 2>/dev/null \
            || echo 'root:0:65536' | sudo -n tee -a "$file" >/dev/null
    done
    dockerfile="$(cd "$(dirname "$0")/../../../../../.." && pwd)/Dockerfile.release"
    [[ -f "$dockerfile" ]] || fail "no Dockerfile.release at $dockerfile"
    tini_version="$(sed -n 's/.*ca-certificates .* tini=\([^ ]*\).*/\1/p' "$dockerfile" | sort -u)"
    tini_digest="$(sed -n 's/^RUN echo "\([0-9a-f]\{64\}\)  \/usr\/bin\/tini" | sha256sum -c -$/\1/p' "$dockerfile" | sort -u)"
    [[ "$(wc -w <<<"$tini_version")" == 1 && "$(wc -w <<<"$tini_digest")" == 1 ]] \
        || fail "Dockerfile.release must pin one tini version and one digest"
    tini_work="$(mktemp -d -- "$work/tini.XXXXXX")"
    curl -fsSL --retry 4 -o "$tini_work/tini.deb" \
        "https://deb.debian.org/debian/pool/main/t/tini/tini_${tini_version}_amd64.deb" \
        || fail "could not fetch tini $tini_version"
    dpkg-deb -x "$tini_work/tini.deb" "$tini_work/root"
    echo "$tini_digest  $tini_work/root/usr/bin/tini" | sha256sum -c - >/dev/null \
        || fail "the fetched tini $tini_version is not the digest Dockerfile.release checks"
    sudo -n install -o root -g root -m 0755 -- "$tini_work/root/usr/bin/tini" /usr/bin/tini
    rm -rf -- "$tini_work"
    tini_bin="$(command -v tini)" || fail "tini is not installed"
    [[ "$(sha256sum -- "$tini_bin" | awk '{print $1}')" == "$tini_digest" ]] \
        || fail "the tini on PATH ($tini_bin) is not the pinned build"
    printf 'node-up: tini %s (%s) at %s\n' "$tini_version" "$tini_digest" "$tini_bin" >&2

    # The enclosing cgroup: finite memory and processes, the limits the floor's
    # limits:enclosure asks for, with the numbers host setup would give.
    cgroup="/sys/fs/cgroup/ryeos-node-$name-$$"
    save_state
    controllers="$(cat /sys/fs/cgroup/cgroup.controllers)"
    for controller in memory pids; do
        [[ " $controllers " == *" $controller "* ]] || fail "the root cgroup has no $controller controller"
    done
    echo '+memory +pids' | sudo -n tee /sys/fs/cgroup/cgroup.subtree_control >/dev/null
    sudo -n mkdir "$cgroup"
    echo "$node_memory_bytes" | sudo -n tee "$cgroup/memory.max" >/dev/null
    echo "$node_processes" | sudo -n tee "$cgroup/pids.max" >/dev/null
    [[ "$(cat "$cgroup/memory.max")" == "$node_memory_bytes" && "$(cat "$cgroup/pids.max")" == "$node_processes" ]] \
        || fail "the cgroup $cgroup did not take its limits (memory.max $(cat "$cgroup/memory.max"), pids.max $(cat "$cgroup/pids.max"))"
    printf 'node-up: cgroup %s: memory.max %s, pids.max %s\n' "$cgroup" "$(cat "$cgroup/memory.max")" "$(cat "$cgroup/pids.max")" >&2

    # The shim every later ryeos call for this node uses.
    sudo -n tee "$bin_dir/ryeos-as-node" >/dev/null <<SHIM
#!/bin/sh
# A caller signing as another key (RYEOS_CLIENT_KEY, a member's key file)
# keeps it; nothing else of the caller's environment reaches the CLI.
exec sudo -n env -i "PATH=$NODE_PATH" "HOME=$node_home" "RYEOS_APP_ROOT=\${RYEOS_APP_ROOT:-$app_root}" \${RYEOS_CLIENT_KEY:+"RYEOS_CLIENT_KEY=\$RYEOS_CLIENT_KEY"} "$ryeos_bin" "\$@"
SHIM
    sudo -n chmod 0755 "$bin_dir/ryeos-as-node"
    cli="$bin_dir/ryeos-as-node"
    save_state

    printf 'node-up: starting %s as the only child of tini in its own enclosure\n' "$name" >&2
    start_unix="$(date +%s)"
    "$(dirname "$0")/node-start.sh" --work "$work" --no-wait >&2 || fail "the node did not start"
    # node-start recorded the wrapper pid in the state file.
    # shellcheck disable=SC1090
    source "$state_file"
    grep -qx "$wrapper_pid" "$cgroup/cgroup.procs" \
        || fail "the enclosure wrapper (pid $wrapper_pid) is not in $cgroup"
else
printf 'node-up: associating %s with a native host service\n' "$name" >&2
logs_before="$(service_log_dirs)"
associated=1
save_state
timeout 180 "$ryeos_bin" node host setup --confirm --app-root "$app_root" \
    --platform-unlock-file "$platform_unlock_file" \
    --node-memory-bytes "$node_memory_bytes" --node-processes "$node_processes" \
    --controller-reserve-bytes "$controller_reserve_bytes" --controller-oom-score-adj "$controller_oom_score_adj" \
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
fi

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

timeout 120 "${ryeos_cmd[@]}" node doctor --app-root "$app_root" >"$work/doctor.log" 2>&1 || {
    sed 's/^/    /' "$work/doctor.log" >&2
    fail "node doctor failed on the started node"
}
if [[ "$mode" == hosted ]]; then
    # The hosted floor's enclosure names, as the node itself reports them.
    # Each must be proven, not merely named (doctor names an unproven one on a
    # "cannot prove" line).
    for needed in limits:enclosure recovery:enclosure_trusted_init termination:enclosure_trusted_init; do
        line="$(grep -m1 -E -- "^[[:space:]]*proves ${needed} " "$work/doctor.log" || true)"
        [[ -n "$line" ]] || fail "node doctor does not prove $needed: $(grep -m1 -F -- "$needed" "$work/doctor.log" || echo 'not mentioned')"
        printf 'node-up: doctor: %s\n' "$line" >&2
    done
fi

ok=1
printf 'NODE-UP %s %s %s\n' "$name" "$bind" "$app_root"
