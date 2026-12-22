#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:22Z:208b41562c9dcae3db6dc5c0d904d0ae94e89302bdd650021b81eca01ca60274:ed25519./2Tp8B5ERYvuP12gMCPqw76c2l22JsS3I3b346VCtIrxhZIb9KVQvidrXdrsFlOVe4MXyk4Nz4OIolxaNY+oCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
# Usage: .ryeos/tools/ryeos/development/runner-host/lib/apt-install.sh [--runtime-only] PACKAGE...
#        .ryeos/tools/ryeos/development/runner-host/lib/apt-install.sh --check-runtime-only PACKAGE...
#
# --runtime-only installs packages that no build reads (tools a test runs, such
# as tini) without recording them, so they do not enter the bundle binary
# cache's key. A package that is plainly a build input (a -dev package or the
# toolchain) is refused (exit 4); --check-runtime-only applies that refusal
# alone, for the static check that lists every use.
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

build_inputs=(gcc g++ cpp clang lld mold binutils pkg-config pkgconf libc6-dev make cmake)
refuse_build_inputs() {
    local name bad=()
    for name in "$@"; do
        if [[ "$name" == *-dev || " ${build_inputs[*]} " == *" $name "* ]]; then
            bad+=("$name")
        fi
    done
    if [[ ${#bad[@]} -gt 0 ]]; then
        echo "apt-install.sh: refused: --runtime-only for a build input: ${bad[*]} (install it plainly so the cache records it)" >&2
        return 4
    fi
}

runtime_only=false
case "${1:-}" in
    --check-runtime-only)
        shift
        refuse_build_inputs "$@" || exit $?
        exit 0
        ;;
    --runtime-only)
        runtime_only=true
        shift
        ;;
esac

[[ $# -gt 0 ]] || { echo "usage: apt-install.sh [--runtime-only] PACKAGE..." >&2; exit 2; }
if $runtime_only; then
    refuse_build_inputs "$@" || exit $?
fi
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
        if [[ -n "$record" ]] && ! $runtime_only; then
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
