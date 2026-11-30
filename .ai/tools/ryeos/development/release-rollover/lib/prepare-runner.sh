#!/usr/bin/env bash
# ryeos:signed:2026-11-30T07:47:57Z:0c18f312de48e30e36c775b3fd3a6c349b2bdf895d2769569d1827ba037439f4:TeEPKMAD+bAcHPATjZey/maz8DWsfxDjALCo36pS1AEicHGwBrDcploiyAksllZSma7Ea9S9XpHK/XOQqCFEDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked release helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Prepare a hosted GitHub runner for the release rollover jobs, which run one
# service window of the staged node. It does three things and nothing else:
#   1. frees the preinstalled SDKs' disk;
#   2. places TMPDIR on a loop-mounted ext4 volume distinct from / (the node's
#      durable-root probe refuses an app root on the root disk);
#   3. allows unprivileged user namespaces (the node's sandbox probe maps one;
#      this selects the runner's baseline on a disposable VM).
# It installs no service manager: the rollover runs the daemon in the
# foreground as rollover-check.sh's child.
#
# Every privileged step is `sudo -n`, so it fails rather than prompts. It
# refuses to run outside a GitHub runner.
#
# Usage: prepare-runner.sh   (GITHUB_ACTIONS, RUNNER_TEMP and GITHUB_ENV set)
set -euo pipefail

[[ "${GITHUB_ACTIONS:-}" == true && -n "${RUNNER_TEMP:-}" && -n "${GITHUB_ENV:-}" ]] || {
    echo "prepare-runner: refused: this prepares a disposable GitHub runner (GITHUB_ACTIONS, RUNNER_TEMP and GITHUB_ENV must be set)" >&2
    exit 2
}
[[ $# -eq 0 ]] || { echo "prepare-runner: takes no arguments" >&2; exit 2; }

sudo -n rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc /usr/local/.ghcup /opt/hostedtoolcache/CodeQL
df -h /

volume=/var/tmp/ryeos-volume.img
mount_point=/mnt/ryeos-tmp
sudo -n fallocate -l 12G "$volume"
sudo -n mkfs.ext4 -q -F "$volume"
sudo -n mkdir -p "$mount_point"
sudo -n mount -o loop "$volume" "$mount_point"
sudo -n chown "$(id -u):$(id -g)" "$mount_point"
findmnt --target "$mount_point"
echo "TMPDIR=$mount_point" >> "$GITHUB_ENV"

sudo -n sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
