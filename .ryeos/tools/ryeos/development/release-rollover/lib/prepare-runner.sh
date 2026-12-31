#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:760b7fdb98d6716ad20c80a9093968b28dd59f07c71f420d49d34dcdbbc02bf8:ed25519.dtZtfqH4r+j5IMIRB9vP452Z9riNtHGyMbBrIMp+avFE8LEGT0a3QuCiVwwQfOfsuykRcWJE5PRG2oz5RA9zAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked release helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Prepare a hosted GitHub runner for the release rollover jobs, which run one
# service window of the staged node. It does four things and nothing else:
#   1. frees the preinstalled SDKs' disk;
#   2. places TMPDIR on a loop-mounted ext4 volume distinct from / (the node's
#      durable-root probe refuses an app root on the root disk);
#   3. allows unprivileged user namespaces (the node's sandbox probe maps one;
#      this selects the runner's baseline on a disposable VM);
#   4. installs runit and makes sure a runsvdir supervises
#      /etc/runit/runsvdir/default. The rollover runs the node as a native
#      host service (`ryeos node host setup`), because the shipped standard
#      profile's floor needs the cgroup subtree a host service delegates.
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

root="$(cd "$(dirname "$0")/../../../../../.." && pwd)"
"$root/.ryeos/tools/ryeos/development/runner-host/lib/apt-update.sh"
sudo -n apt-get install -y --no-install-recommends runit
for tool in sv chpst svlogd runsvdir runsv; do
    command -v "$tool" || { echo "prepare-runner: runit tool missing: $tool" >&2; exit 1; }
done
sudo -n mkdir -p /etc/runit/sv /etc/runit/runsvdir/default
if ! pgrep -af runsvdir | grep -E -- '/etc/(runit/runsvdir/default|service)'; then
    sudo -n systemd-run --unit=ryeos-runsvdir --collect \
        /usr/bin/runsvdir -P /etc/runit/runsvdir/default
fi
pgrep -af runsvdir
