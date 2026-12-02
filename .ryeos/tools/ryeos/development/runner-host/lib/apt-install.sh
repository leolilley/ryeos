#!/usr/bin/env bash
# ryeos:signed:2026-12-02T09:53:48Z:0a31bddcfea2ba2e45642f0b9f736ff443732c16d6b7b1e4ec056c0b8e7555d9:zFzPpuQJMuX8v2zZbMOob9Zx96YK6Bu0JIKbbXA/YcT89j64295X6Pj1hG4liEiDyn9KtPxk5fgAlGxqRNwHCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Install apt packages on a hosted runner, retrying the package-list refresh
# and the install together. apt-update.sh retries `apt-get update` alone, but a
# mirror can answer the update and then fail the install (a 503 on one .deb),
# or leave an index missing so the install says "Unable to locate package";
# either way the next attempt refreshes the lists and installs again.
#
# Usage: .ryeos/tools/ryeos/development/runner-host/lib/apt-install.sh PACKAGE...
#
# After a successful install the package names are appended, one per line, to
# $APT_INSTALL_RECORD (default $RUNNER_TEMP/apt-install-packages on a runner):
# bundle-bin-cache.py reads that record to name the versions of the system
# packages a build in this job could link, so the two never keep separate lists.
# Once the cache has read the record it leaves "<record>.taken"; an install
# after that would make the recorded key short, so it is refused (exit 3).
#
# Overrides, used only by test-apt-install.sh:
#   APT_INSTALL_UPDATE         the refresh command, default apt-update.sh beside this file
#   APT_INSTALL_APT_GET        default apt-get
#   APT_INSTALL_RETRY_SECONDS  seconds slept per attempt number, default 15
#   APT_INSTALL_SUDO           privilege prefix when not root, default "sudo -n"; empty for none
set -euo pipefail

record=${APT_INSTALL_RECORD:-${RUNNER_TEMP:+$RUNNER_TEMP/apt-install-packages}}

[[ $# -gt 0 ]] || { echo "usage: apt-install.sh PACKAGE..." >&2; exit 2; }
if [[ -n "$record" && -e "$record.taken" ]]; then
    echo "apt-install.sh: refused: the bundle binary cache already read this job's package record; install before the cache step" >&2
    exit 3
fi
here="$(cd "$(dirname "$0")" && pwd)"
update=${APT_INSTALL_UPDATE:-$here/apt-update.sh}
apt_get=${APT_INSTALL_APT_GET:-apt-get}
retry_seconds=${APT_INSTALL_RETRY_SECONDS:-15}

sudo=()
if [[ "$(id -u)" != 0 ]]; then
    read -r -a sudo <<<"${APT_INSTALL_SUDO-sudo -n}"
fi

attempts=4
for attempt in $(seq 1 "$attempts"); do
    if "$update" && "${sudo[@]}" "$apt_get" install -y --no-install-recommends "$@"; then
        if [[ -n "$record" ]]; then
            printf '%s\n' "$@" >> "$record"
        fi
        exit 0
    fi
    if [[ "$attempt" -lt "$attempts" ]]; then
        echo "apt package install failed (attempt $attempt of $attempts); refreshing the lists and retrying" >&2
        sleep $((attempt * retry_seconds))
    fi
done
echo "apt package install failed after $attempts attempts" >&2
exit 1
