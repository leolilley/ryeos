#!/usr/bin/env bash
# ryeos:signed:2026-12-21T12:50:29Z:32efb951c47fb0562eebab6d99a2e11e8295607f2403e8d436302d89463885af:ed25519.VIoS6upafM+OfI0gauOvEhhtfwKiBosDr3V5SCPGlyaOoLVK8eqnSgBlgWgDAvfwKduKg/+IZQAaLi4LfBpvAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
# bring-up logs (init, host setup, start, doctor), the supervised service log
# (local) or the enclosure's node log (hosted). Nothing else is copied: never
# the app root and never a key directory.
#
# Local mode: stop, then retire the host service. A node whose start was
# refused is restarted by runit meanwhile, and its retire answers that the node
# is running; the stop and retire are tried again a bounded number of times.
# Hosted mode: node-stop.sh, then the node's cgroup must be empty and is
# removed; a cgroup that keeps processes, or refuses removal, is a failure
# naming them, never left behind silently.
#
# Exit 0 when everything that existed was stopped and retired, 1 when the host
# retire, the stop or the cgroup removal failed. Every privileged step is
# `sudo -n`.
#
# With NODE_DOWN_HOLD_UNTIL_RESTARTED=1 (a proof of the retry above) the first
# stop waits until the supervisor has restarted the refused service once more
# (one more bind refusal in its log), and only then the stop and the retire
# run, so the retry is reached on every run, not by a race. Only a node whose start was refused for its bind
# can be held this way; any other node never restarts and the wait times out
# after 60 s and the retire runs as usual.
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
    for file in init host-setup start doctor node; do
        [[ ! -f "$work/$file.log" ]] || install -m 0644 "$work/$file.log" "$dest/$file.log"
    done
    if [[ -n "$service_log_dir" && -f "$service_log_dir/current" ]]; then
        install -m 0644 "$service_log_dir/current" "$dest/service.log"
    fi
}

retire_failed=0
export RYEOS_APP_ROOT="$app_root"
mode="${mode:-local}"
if [[ "$mode" == hosted ]]; then
    "$(dirname "$0")/node-stop.sh" --work "$work" >&2 || retire_failed=1
    copy_logs
    if [[ -n "${cgroup:-}" && -d "$cgroup" ]]; then
        deadline=$((SECONDS + 30))
        while [[ -s "$cgroup/cgroup.procs" ]] && ((SECONDS < deadline)); do sleep 1; done
        if [[ -s "$cgroup/cgroup.procs" ]]; then
            printf 'node-down: the cgroup %s of %s still holds processes: %s\n' "$cgroup" "$name" "$(tr '\n' ' ' <"$cgroup/cgroup.procs")" >&2
            retire_failed=1
        elif ! sudo -n rmdir "$cgroup"; then
            printf 'node-down: the cgroup %s of %s could not be removed\n' "$cgroup" "$name" >&2
            retire_failed=1
        else
            sed -i 's/^cgroup=.*/cgroup=/' "$state_file"
        fi
    fi
elif [[ "$associated" == 1 && -x "$ryeos_bin" ]]; then
    attempt=0
    while :; do
        attempt=$((attempt + 1))
        bind_refusals_before=0
        if ((attempt == 1)) && [[ "${NODE_DOWN_HOLD_UNTIL_RESTARTED:-}" == 1 && -f "$service_log_dir/current" ]]; then
            bind_refusals_before="$(grep -c 'failed to bind' "$service_log_dir/current" || true)"
        fi
        if ((attempt == 1)) && [[ "${NODE_DOWN_HOLD_UNTIL_RESTARTED:-}" == 1 && -f "$service_log_dir/current" ]]; then
            hold_deadline=$((SECONDS + 60))
            while (($(grep -c 'failed to bind' "$service_log_dir/current" || true) <= bind_refusals_before)) \
                && ((SECONDS < hold_deadline)); do
                sleep 1
            done
            if (($(grep -c 'failed to bind' "$service_log_dir/current" || true) > bind_refusals_before)); then
                printf 'node-down: the supervisor restarted %s after bind refusal %s; stopping it now\n' "$name" "$bind_refusals_before" >&2
            else
                printf 'node-down: %s was not restarted within 60 s of bind refusal %s\n' "$name" "$bind_refusals_before" >&2
            fi
        fi
        timeout 120 "$ryeos_bin" stop >/dev/null 2>&1 \
            || timeout 60 "$ryeos_bin" stop --force >/dev/null 2>&1 || true
        # After the stop, so the log ends with the orderly stop; before the
        # retire, which may remove the service's directories.
        ((attempt > 1)) || copy_logs
        if retire_out="$(timeout 120 "$ryeos_bin" node host retire --confirm --app-root "$app_root" 2>&1)"; then
            printf '%s\n' "$retire_out" >&2
            break
        fi
        printf '%s\n' "$retire_out" >&2
        # runit restarts a node whose start was refused; stop it again.
        if ((attempt < 5)) && grep -q 'the node is running' <<<"$retire_out"; then
            printf 'node-down: %s was restarted by its supervisor; stopping it again (attempt %s)\n' "$name" "$((attempt + 1))" >&2
            sleep 2
            continue
        fi
        printf 'node-down: host retire failed during teardown for %s\n' "$name" >&2
        retire_failed=1
        break
    done
else
    copy_logs
fi
sudo -n rm -rf -- "$install_root" || true
# Retired: a second run has nothing left to stop or retire.
((retire_failed)) || sed -i 's/^associated=.*/associated=0/' "$state_file"
exit "$retire_failed"
