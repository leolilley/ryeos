#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:17Z:88373513d9dd63eb99a3da3b487131b8bb602ada82b5eff952e689eedc6945ca:ed25519.qIj9ogRHpiFXjJVy8TsMYX+Rx/qfse8LbqraVO+rtF+pQRiKTYxP/GHOU8HPlw1zX/bWfp+YbNUZKqmHAlq0DA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# release-memory-check.sh <ceiling-bytes> <needed-available-bytes> [meminfo]
#
# Refuses a node's host setup at <ceiling-bytes> unless the machine shows at
# least <needed-available-bytes> of MemAvailable right now. The release
# rehearsal's release node is the one node on this shared machine allowed a
# 4 GiB ceiling, and only when 5 GiB is available: the ceiling plus room for
# the daemon and the desktop. A refusal names the figures; nothing falls back
# to a smaller ceiling. [meminfo] replaces /proc/meminfo for the tests only.
set -euo pipefail
ceiling=${1:?ceiling bytes}
needed=${2:?needed available bytes}
meminfo=${3:-/proc/meminfo}
[[ $ceiling =~ ^[1-9][0-9]*$ && $needed =~ ^[1-9][0-9]*$ ]] || {
    echo "release-memory-check: ceiling and needed bytes must be positive integers" >&2; exit 2; }
kib="$(awk '$1 == "MemAvailable:" && $3 == "kB" { print $2; found=1 } END { exit !found }' "$meminfo")" || {
    echo "release-memory-check: no MemAvailable line in kB in $meminfo" >&2; exit 2; }
[[ $kib =~ ^[0-9]+$ ]] || { echo "release-memory-check: MemAvailable is not a number: $kib" >&2; exit 2; }
available=$(( kib * 1024 ))
if (( available < needed )); then
    echo "release-memory-check: refused: host setup at a ${ceiling}-byte ceiling needs MemAvailable of at least ${needed} bytes on this shared machine (the ceiling plus room for the daemon and desktop); it shows ${available}. Free memory and run the step again; no smaller ceiling is used." >&2
    exit 3
fi
echo "release-memory-check: MemAvailable ${available} bytes covers ${needed} for a ${ceiling}-byte ceiling"
