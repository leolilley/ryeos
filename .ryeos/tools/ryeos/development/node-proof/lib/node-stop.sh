#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:704f85eaae09c1ee290573cb8272365f7a10679b425976fd954a9c25d28ef15e:ed25519.7kMzOL/zUjw5OYBgcqJuAqFTlTTA2s0r04PdJF7uY7P/mvvHfJsig0JZigmRRTaCaeP4giSvHPiR9wo3MKeBDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle; lib/ is excluded from
# Tool resolution, so this is signed source, not an admitted Tool. It grants no
# RyeOS authority.
#
# Stop a node that node-up.sh brought up and wait until it is gone, leaving it
# ready for node-start.sh (its install, state and, in hosted mode, its cgroup
# stay). The mode comes from <work>/node-up.state, never from a flag: local
# stops the host service with `ryeos stop` (then --force); hosted asks the node
# to stop with `ryeos stop`, then sends SIGTERM to the enclosure's tini (which
# passes it to the node), waits for the wrapper to exit and kills it only after
# that bound. Exit 1 when the node is still running at the end.
#
# Usage: node-stop.sh --work DIR

set -euo pipefail
export LC_ALL=C

work=""
while (($#)); do
    case "$1" in
        --work) work="${2:-}"; shift 2 ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
[[ -d "$work" && -f "$work/node-up.state" ]] || {
    printf 'node-stop: refused: %s holds no node that node-up.sh brought up\n' "${work:-<no --work>}" >&2
    exit 2
}
# shellcheck disable=SC1090
source "$work/node-up.state"

if [[ "$mode" != hosted ]]; then
    [[ -x "$ryeos_bin" ]] || exit 0
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos_bin" stop >/dev/null 2>&1 \
        || RYEOS_APP_ROOT="$app_root" timeout 60 "$ryeos_bin" stop --force >/dev/null 2>&1 || true
    exit 0
fi

alive() { [[ -n "$wrapper_pid" ]] && sudo -n kill -0 "$wrapper_pid" 2>/dev/null; }
wait_gone() {
    local seconds="$1" deadline=$((SECONDS + $1))
    while alive; do ((SECONDS < deadline)) || return 1; sleep 1; done
}
alive || { printf 'node-stop: %s is not running\n' "$name" >&2; exit 0; }
[[ -x "$cli" ]] && RYEOS_APP_ROOT="$app_root" timeout 120 "$cli" stop >/dev/null 2>&1 || true
if ! wait_gone 30; then
    tini_pid="$(sudo -n pgrep -P "$wrapper_pid" | head -n 1 || true)"
    [[ -z "$tini_pid" ]] || sudo -n kill -TERM "$tini_pid" 2>/dev/null || true
    if ! wait_gone 60; then
        printf 'node-stop: %s did not stop within its bounds; killing the enclosure wrapper %s\n' "$name" "$wrapper_pid" >&2
        sudo -n kill -KILL "$wrapper_pid" 2>/dev/null || true
        wait_gone 15 || { printf 'node-stop: the enclosure wrapper %s of %s is still alive\n' "$wrapper_pid" "$name" >&2; exit 1; }
    fi
fi
printf 'node-stop: %s stopped\n' "$name" >&2
