#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:18Z:3be1900832e9f066080298a8808416ee6b23de89eb20cbee2d23468526c1aae4:ed25519.Ja510BC1zsXm4+jtenjYhqSh2dCmM57/09d5YNvQAL9d9eTcjozFosXQcO7HEihUCwiP2c2WnJRwn8AWoMoZBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# test-release-memory-check.sh: offline cases of release-memory-check.sh
# against fixture meminfo files. Touches nothing outside its temporary
# directory.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
check="$here/release-memory-check.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail=0
meminfo() { printf 'MemTotal:       16000000 kB\nMemFree:          100000 kB\nMemAvailable:   %s kB\n' "$1" > "$tmp/meminfo"; }
expect() { # name expected-exit args...
    local name=$1 want=$2 got=0; shift 2
    bash "$check" "$@" >"$tmp/out" 2>&1 || got=$?
    if [[ $got == "$want" ]]; then echo "ok: $name"; else echo "FAIL: $name: exit $got, wanted $want"; cat "$tmp/out"; fail=1; fi
}
ceiling=4294967296 needed=5368709120
meminfo 5242880;  expect "exactly 5 GiB available passes" 0 "$ceiling" "$needed" "$tmp/meminfo"
meminfo 8000000;  expect "8 GB available passes" 0 "$ceiling" "$needed" "$tmp/meminfo"
meminfo 5242879;  expect "1 KiB short of 5 GiB is refused" 3 "$ceiling" "$needed" "$tmp/meminfo"
grep -q "needs MemAvailable of at least 5368709120 bytes" "$tmp/out" && grep -q "no smaller ceiling is used" "$tmp/out" \
    && echo "ok: the refusal names the figure and that nothing falls back" || { echo "FAIL: refusal text"; cat "$tmp/out"; fail=1; }
meminfo 1000000;  expect "1 GB available is refused" 3 "$ceiling" "$needed" "$tmp/meminfo"
printf 'MemTotal: 1 kB\n' > "$tmp/meminfo"; expect "no MemAvailable line is refused" 2 "$ceiling" "$needed" "$tmp/meminfo"
expect "a non-numeric ceiling is refused" 2 "4GiB" "$needed" "$tmp/meminfo"
exit $fail
