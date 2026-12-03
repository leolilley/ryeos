#!/usr/bin/env bash
# ryeos:signed:2026-12-01T10:07:29Z:ce9a14dea7e2639ea3403a8378b86497aa4c391a7a4c61c7a0d6230056a42c7f:RFB33GZ20pyb/h9noV/kUxn0J9hQC60DkCAhXCBoFF602TAO6zlOF1bCoeBfCPGHg3ry9Baj/PhBqL1sqMr0CA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle; lib/ is excluded from
# Tool resolution, so this is signed source, not an admitted Tool. It grants no
# RyeOS authority.
#
# Stop and retire a node that node-up.sh brought up, and remove the root-owned
# binaries node-up installed. The node's own directory (app root and keys) is
# left for the caller to remove. Safe to run twice and after a partial
# bring-up: it acts on what <work>/node-up.state says exists.
#
# With --logs DIR it first copies this node's logs into DIR/<name>/: the
# bring-up logs (init, host setup, start, doctor) and the supervised service
# log. Nothing else is copied: never the app root and never a key directory.
#
# Exit 0 when everything that existed was stopped and retired, 1 when the host
# retire failed. Every privileged step is `sudo -n`.
#
# Usage: node-down.sh --work DIR [--logs DIR]

set -euo pipefail
export LC_ALL=C

work=""
logs=""

while (($#)); do
    case "$1" in
        --work) work="${2:-}"; shift 2 ;;
        --logs) logs="${2:-}"; shift 2 ;;
        *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
    esac
done
[[ -d "$work" ]] || { printf 'usage: %s --work DIR [--logs DIR]\n' "$0" >&2; exit 2; }

state_file="$work/node-up.state"
[[ -f "$state_file" ]] || { printf 'node-down: no node state under %s; nothing to do\n' "$work" >&2; exit 0; }
# The state file is written by node-up.sh in this same work directory as
# printf %q assignments.
# shellcheck disable=SC1090
source "$state_file"

copy_logs() {
    [[ -n "$logs" ]] || return 0
    local dest="$logs/$name" file
    install -d -m 0755 "$dest"
    for file in init host-setup start doctor; do
        [[ ! -f "$work/$file.log" ]] || install -m 0644 "$work/$file.log" "$dest/$file.log"
    done
    if [[ -n "$service_log_dir" && -f "$service_log_dir/current" ]]; then
        install -m 0644 "$service_log_dir/current" "$dest/service.log"
    fi
}

retire_failed=0
export RYEOS_APP_ROOT="$app_root"
if [[ "$associated" == 1 && -x "$ryeos_bin" ]]; then
    timeout 120 "$ryeos_bin" stop >/dev/null 2>&1 \
        || timeout 60 "$ryeos_bin" stop --force >/dev/null 2>&1 || true
    # After the stop, so the log ends with the orderly stop; before the retire,
    # which may remove the service's directories.
    copy_logs
    timeout 120 "$ryeos_bin" node host retire --confirm --app-root "$app_root" >&2 2>&1 || {
        printf 'node-down: host retire failed during teardown for %s\n' "$name" >&2
        retire_failed=1
    }
else
    copy_logs
fi
sudo -n rm -rf -- "$install_root" || true
# Retired: a second run has nothing left to stop or retire.
((retire_failed)) || sed -i 's/^associated=.*/associated=0/' "$state_file"
exit "$retire_failed"
