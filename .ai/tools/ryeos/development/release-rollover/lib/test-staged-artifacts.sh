#!/usr/bin/env bash
# ryeos:signed:2026-11-29T23:12:16Z:681b947fccb73b52fb43c7ac936a88c04d9af45581f12a4d510488a1be5cebee:ItJM1z7RiGt+WNz6P1NHs2iqyK1u1YjmcQ80JHrGSAdMoedZHI6PnatVXagTVABroGAb2lYHuzCgOYp7Uj0eCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle; lib/ is excluded from
# Tool resolution, so this is signed source, not an admitted Tool. It grants no
# RyeOS authority.
#
# Hermetic cases for staged-artifacts.sh: a clean stage checks; a changed file,
# a wrong digest and a missing directory fail; a private-key header fails as a
# file, and inside a large archive where it comes first.

set -euo pipefail
export LC_ALL=C
helper="$(cd "$(dirname "$0")" && pwd)/staged-artifacts.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

must_fail() {
    if "$@" >/dev/null 2>&1; then
        echo "expected a refusal: $*" >&2
        exit 1
    fi
}

mkdir -p "$tmp/a/sub" "$tmp/b"
printf 'archive\n' > "$tmp/a/one.tar.gz.sha256"
printf 'nested\n' > "$tmp/a/sub/two"
tar -czf "$tmp/b/clean.tar.gz" -C "$tmp/a" one.tar.gz.sha256
digest="$("$helper" stage "$tmp/out" "$tmp/a" "$tmp/b" 2>/dev/null)"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
"$helper" check "$tmp/out" "$digest" >/dev/null
must_fail "$helper" check "$tmp/out" "$(printf '0%.0s' {1..64})"
printf 'changed\n' >> "$tmp/out/a/sub/two"
must_fail "$helper" check "$tmp/out" "$digest"

# A missing archive directory is never staged as an empty one.
must_fail "$helper" stage "$tmp/out-missing" "$tmp/a" "$tmp/absent"

# The key headers are assembled at run time so the repository itself holds
# no literal private-key header for the secret scan to find.
begin='-----BEGIN'

# A key header as a plain file.
mkdir "$tmp/key"
printf -- '%s PRIVATE KEY-----\nx\n' "$begin" > "$tmp/key/leaked.pem"
must_fail "$helper" stage "$tmp/out-key" "$tmp/key"

# A key header first in a large archive: the scan must not stop early.
mkdir "$tmp/big-src" "$tmp/big"
printf -- '%s OPENSSH PRIVATE KEY-----\n' "$begin" > "$tmp/big-src/a-key"
head -c 33554432 /dev/urandom | base64 > "$tmp/big-src/b-filler"
tar -czf "$tmp/big/large.tar.gz" -C "$tmp/big-src" a-key b-filler
must_fail "$helper" stage "$tmp/out-big" "$tmp/big"

echo "staged-artifacts cases passed"
