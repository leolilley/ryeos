#!/usr/bin/env bash
# ryeos:signed:2026-12-25T02:15:59Z:9398353fab7c3b845486c68f208a43a74820a2bec43212958dfcdd211dd1b48a:ed25519.2S8eciTtsdd0G6Az1JYHsNmFf3n3ep4z8jm/bjp/jtwmXjR5FEjUT/AfC8x4RwoWHH7tXKxxrjH3Sp3oYzISCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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

if [[ "$mode" == hosted ]]; then
    [[ -z "$wrapper_pid" ]] || ! sudo -n kill -0 "$wrapper_pid" 2>/dev/null || {
        printf 'node-start: refused: the enclosure of %s is still running (pid %s)\n' "$name" "$wrapper_pid" >&2
        exit 1
    }
    [[ -n "$cgroup" && -d "$cgroup" ]] || { printf 'node-start: refused: no cgroup for %s\n' "$name" >&2; exit 1; }
    tini_bin="$(command -v tini)" || { printf 'node-start: tini is not installed\n' >&2; exit 1; }
    pid_file="$work/enclosure.pid"
    rm -f -- "$pid_file"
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
    sudo -n env -i "PATH=$NODE_PATH" "HOME=$node_home" "RYEOS_APP_ROOT=$app_root" sh -c '
        umask 022
        echo $$ > "$1/cgroup.procs"
        echo $$ > "$2"
        exec unshare --user --map-users=0:0:65536 --map-groups=0:0:65536 \
            --pid --fork --kill-child --cgroup --mount-proc \
            sh -c "mount -t tmpfs enclosure-cgroup-root /sys/fs/cgroup && mount -t cgroup2 -o ro enclosure-cgroup2 /sys/fs/cgroup && exec \"\$0\" -- \"\$@\"" "$3" "$4" --app-root "$5"
    ' sh "$cgroup" "$pid_file" "$tini_bin" "$ryeosd_bin" "$app_root" >>"$work/node.log" 2>&1 &
    for _ in $(seq 50); do [[ -s "$pid_file" ]] && break; sleep 0.2; done
    [[ -s "$pid_file" ]] || { printf 'node-start: the enclosure of %s did not start\n' "$name" >&2; tail -n 40 "$work/node.log" >&2 || true; exit 1; }
    wrapper_pid="$(cat "$pid_file")"
    sed -i "s/^wrapper_pid=.*/wrapper_pid=$wrapper_pid/" "$work/node-up.state"
    printf 'node-start: %s enclosure wrapper pid %s in %s\n' "$name" "$wrapper_pid" "$cgroup" >&2
else
    # PROBE: dump what the node and its start are doing 45 s in, while the start runs on.
    (
        sleep 40
        {
            printf 'PROBE %s: 45 s into start, processes:\n' "$name"
            ps -eo pid,ppid,stat,etime,wchan:20,comm,args 2>/dev/null | grep -E 'ryeos|tini' | grep -v grep | cut -c1-220 | sed 's/^/PROBE   /'
            for p in $(pgrep -f "ryeosd" | head -n 4); do
                printf 'PROBE   pid %s status: %s\n' "$p" "$(grep -E 'State|Threads' /proc/$p/status 2>/dev/null | tr '\n' ' ')"
                for th in /proc/$p/task/*; do printf 'PROBE     thread %s %s %s\n' "$(basename "$th")" "$(cat "$th/comm" 2>/dev/null)" "$(cat "$th/wchan" 2>/dev/null)"; done | head -n 30
            done
            printf 'PROBE   node status: %s\n' "$(RYEOS_APP_ROOT="$app_root" timeout 20 "$ryeos_bin" node status --json --app-root "$app_root" 2>&1 | tr '\n' ' ' | head -c 500)"
            printf 'PROBE   start.log tail:\n'; tail -n 25 "$work/start.log" 2>/dev/null | sed 's/^/PROBE   | /'
            printf 'PROBE   host service log (svlogd current):\n'
            for lf in /var/log/lillux-host-service/ryeos-*/current; do { sudo -n tail -n 40 "$lf" 2>&1 || tail -n 40 "$lf" 2>&1; } | sed 's/^/PROBE   | /'; done
            printf 'PROBE   daemon log files:\n'; ls -la "$app_root/.ryeos/state/daemon" 2>/dev/null | sed 's/^/PROBE   /'
            for lf in "$app_root"/.ryeos/state/daemon/*.log "$work/node.log"; do [[ -f "$lf" ]] && { printf 'PROBE   %s:\n' "$lf"; tail -n 25 "$lf" | sed 's/^/PROBE   | /'; }; done
        } >&2
    ) &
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
