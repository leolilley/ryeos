#!/usr/bin/env bash
# ryeos:signed:2026-12-31T18:16:01Z:45fd558dda2dc8e7a8cacc7bcd19a0c804593b221bc1dce298c22c5dbec6490a:ed25519.RWfYAdzo4uupz4/L/GpdwhtmiD4QfyDsfAeIjSTvKaC9eYvZymzXKNluLMrc0fv5tgTgU+uwzS5re8Hf5VqsAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle; lib/ is excluded from
# Tool resolution, so this is signed source, not an admitted Tool. It grants no
# RyeOS authority.
#
# Start again a node that node-up.sh brought up (and node-stop.sh stopped), on
# the same app root, and wait until it is Running with ready_at. The mode comes
# from <work>/node-up.state, never from a flag: local starts the host service
# with `ryeos start`; hosted launches the enclosure (tini as pid 1 of a private
# user, pid, mount and cgroup namespace with an identity map, inside the node's
# own cgroup) with a cleared environment and records the wrapper's pid in the
# state file. node-up.sh calls it with --no-wait for the first start.
#
# Two inputs, both environment variables, both empty by default, both for a
# hosted node only (a local node is started by its host service, whose launch
# no caller shapes) and both refused on a local one:
#   NODE_START_DAEMON     absolute path of the daemon binary the enclosure
#                         launches in place of the installed ryeosd (a proof of
#                         a case a differently built daemon exposes). Root runs
#                         it, so it is first installed root-owned beside the
#                         node's own binaries and that copy is launched;
#   NODE_START_EXTRA_ENV  one NAME=VALUE pair added to the enclosure's cleared
#                         environment for this one start; it may not be PATH,
#                         HOME or RYEOS_APP_ROOT, which the start sets itself.
# Every other start is the installed daemon with the cleared environment. Each
# hosted start prints one line naming the binary it launches and its sha256.
#
# Usage: node-start.sh --work DIR [--no-wait]

set -euo pipefail
export LC_ALL=C

work=""
wait_ready=1
ready_seconds=300
while (($#)); do
    case "$1" in
        --work) work="${2:-}"; shift 2 ;;
        --no-wait) wait_ready=0; shift ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
[[ -d "$work" && -f "$work/node-up.state" ]] || {
    printf 'node-start: refused: %s holds no node that node-up.sh brought up\n' "${work:-<no --work>}" >&2
    exit 2
}
# shellcheck disable=SC1090
source "$work/node-up.state"
NODE_PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
node_home="$work/home"

daemon_override="${NODE_START_DAEMON:-}"
extra_env="${NODE_START_EXTRA_ENV:-}"
if [[ -n "$daemon_override" || -n "$extra_env" ]]; then
    [[ "$mode" == hosted ]] || {
        printf 'node-start: refused: NODE_START_DAEMON and NODE_START_EXTRA_ENV are for a hosted node; %s is %s\n' "$name" "$mode" >&2
        exit 2
    }
fi
if [[ -n "$daemon_override" ]]; then
    [[ "$daemon_override" == /* && -f "$daemon_override" && -x "$daemon_override" ]] || {
        printf 'node-start: refused: NODE_START_DAEMON must be the absolute path of an executable file\n' >&2
        exit 2
    }
fi
if [[ -n "$extra_env" ]]; then
    case "${extra_env%%=*}" in
        PATH|HOME|RYEOS_APP_ROOT)
            printf 'node-start: refused: NODE_START_EXTRA_ENV may not set %s, which the start sets itself\n' "${extra_env%%=*}" >&2
            exit 2
            ;;
    esac
    [[ "$extra_env" =~ ^[A-Z][A-Z0-9_]*=[A-Za-z0-9_.:/-]*$ ]] || {
        printf 'node-start: refused: NODE_START_EXTRA_ENV must be one NAME=VALUE pair (upper-case name, value of letters, digits and _ . : / -)\n' >&2
        exit 2
    }
fi

if [[ "$mode" == hosted ]]; then
    [[ -z "$wrapper_pid" ]] || ! sudo -n kill -0 "$wrapper_pid" 2>/dev/null || {
        printf 'node-start: refused: the enclosure of %s is still running (pid %s)\n' "$name" "$wrapper_pid" >&2
        exit 1
    }
    [[ -n "$cgroup" && -d "$cgroup" ]] || { printf 'node-start: refused: no cgroup for %s\n' "$name" >&2; exit 1; }
    tini_bin="$(command -v tini)" || { printf 'node-start: tini is not installed\n' >&2; exit 1; }
    pid_file="$work/enclosure.pid"
    rm -f -- "$pid_file"
    launch_bin="$ryeosd_bin"
    if [[ -n "$daemon_override" ]]; then
        # Root launches the daemon, so a file the runner can write is not run:
        # a root-owned copy beside the node's own binaries is.
        launch_bin="$install_root/bin/ryeosd-override"
        sudo -n install -o root -g root -m 0755 -- "$daemon_override" "$launch_bin"
    fi
    printf 'node-start: %s launches %s sha256 %s\n' "$name" "$launch_bin" "$(sha256sum -- "$launch_bin" | cut -d' ' -f1)" >&2
    # The shell joins the node's cgroup, records its pid, then becomes the
    # wrapper; --kill-child ends the enclosure if the wrapper dies. Inside, as
    # in a container, cgroup2 is mounted at /sys/fs/cgroup from the enclosure's
    # own cgroup namespace, so the node sees its cgroup's memory.max and
    # pids.max as enclosing limits; that shell then becomes tini, pid 1. The
    # kernel will not mount cgroup2 straight onto its own mount there (busy), so
    # a tmpfs goes over the host's cgroup mount first and cgroup2, rooted at the
    # namespace's cgroup, onto that; mount sources are named apart from the
    # host's so mount(8) does not take them for an existing mount. The cgroup2
    # mount is read-only, as a container's is: a limit the node could write is
    # no limit (its floor refuses one), and a hosted node configures no
    # per-execution scopes.
    sudo -n env -i "PATH=$NODE_PATH" "HOME=$node_home" "RYEOS_APP_ROOT=$app_root" ${extra_env:+"$extra_env"} sh -c '
        umask 022
        echo $$ > "$1/cgroup.procs"
        echo $$ > "$2"
        exec unshare --user --map-users=0:0:65536 --map-groups=0:0:65536 \
            --pid --fork --kill-child --cgroup --mount-proc \
            sh -c "mount -t tmpfs enclosure-cgroup-root /sys/fs/cgroup && mount -t cgroup2 -o ro enclosure-cgroup2 /sys/fs/cgroup && exec \"\$0\" -- \"\$@\"" "$3" "$4" --app-root "$5"
    ' sh "$cgroup" "$pid_file" "$tini_bin" "$launch_bin" "$app_root" >>"$work/node.log" 2>&1 &
    for _ in $(seq 50); do [[ -s "$pid_file" ]] && break; sleep 0.2; done
    [[ -s "$pid_file" ]] || { printf 'node-start: the enclosure of %s did not start\n' "$name" >&2; tail -n 40 "$work/node.log" >&2 || true; exit 1; }
    wrapper_pid="$(cat "$pid_file")"
    sed -i "s/^wrapper_pid=.*/wrapper_pid=$wrapper_pid/" "$work/node-up.state"
    printf 'node-start: %s enclosure wrapper pid %s in %s\n' "$name" "$wrapper_pid" "$cgroup" >&2
else
    RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos_bin" start >>"$work/start.log" 2>&1 || {
        tail -n 40 "$work/start.log" >&2 || true
        printf 'node-start: ryeos start failed for %s\n' "$name" >&2
        exit 1
    }
fi

((wait_ready)) || exit 0
deadline=$((SECONDS + ready_seconds))
while :; do
    doc="$(RYEOS_APP_ROOT="$app_root" timeout 30 "$cli" node status --json --app-root "$app_root" 2>/dev/null || true)"
    if python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(1)
variant, body = next(iter(doc.items())) if isinstance(doc, dict) and len(doc) == 1 else ("", {})
sys.exit(0 if variant == "Running" and isinstance(body, dict) and body.get("ready_at") else 1)
' <<<"$doc"; then
        printf 'node-start: %s is Running and ready\n' "$name" >&2
        exit 0
    fi
    ((SECONDS < deadline)) || { printf 'node-start: %s did not become ready within %ss\n' "$name" "$ready_seconds" >&2; exit 1; }
    sleep 2
done
