#!/usr/bin/env bash
# ryeos:signed:2026-12-21T13:54:30Z:c8d95e98846b32b44a77d0af89ba6485e9e235b1462b5b8955a266775a2b1ad2:ed25519.FE9LOAJ6bY4LC8EojVTth0twRGTCY808abVA5Cc4OQL//RW5cYnGimNTWLn8yjE3UvdNlB7ErLNDRC214ZegBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked maintainer helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Test of `sign-dev.sh --check`. It shows the check:
#   - passes for the checked-in dev key;
#   - fails with its own line when the key file is missing, when the file is
#     not an Ed25519 key, when it is a different Ed25519 key, and when
#     RYEOS_DEV_KEY points nowhere;
#   - never prints key material.
# Throwaway keys are made in a temporary directory; nothing is signed.
#
# Usage: .ryeos/tools/ryeos/development/maintainer/lib/test-sign-dev-check.sh
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
helper="$here/sign-dev.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() { echo "test-sign-dev-check: FAIL: $*" >&2; exit 1; }

# run_check <expected exit> <expected line fragment> [env assignments...]
run_check() {
  local want="$1" fragment="$2" rc=0 output
  shift 2
  output="$(env "$@" bash "$helper" --check 2>&1)" || rc=$?
  [[ "$rc" -eq "$want" ]] || fail "expected exit $want, got $rc ($output)"
  if [[ -n "$fragment" ]]; then
    [[ "$(printf '%s\n' "$output" | wc -l)" -eq 1 ]] || fail "expected one line, got: $output"
    [[ "$output" == *"$fragment"* ]] || fail "expected '$fragment', got: $output"
  else
    [[ -z "$output" ]] || fail "expected no output, got: $output"
  fi
  [[ "$output" != *"PRIVATE KEY"* && "$output" != *"BEGIN"* ]] || fail "printed key material"
}

# The checked-in key matches its trust file.
run_check 0 "" "RYEOS_DEV_KEY=$here/../../../../../../.dev-keys/PUBLISHER_DEV.pem"

# A missing file, and a variable pointing nowhere, fail with the missing line.
run_check 1 "the dev key file is missing" "RYEOS_DEV_KEY=$work/absent.pem"
run_check 1 "the dev key file is missing" "RYEOS_DEV_KEY=/nonexistent/dir/key.pem"

# A file that is not a key.
printf 'not a key\n' > "$work/garbage.pem"
run_check 1 "not an Ed25519 key" "RYEOS_DEV_KEY=$work/garbage.pem"

# A key of another type.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/rsa.pem" 2>/dev/null
run_check 1 "not an Ed25519 key" "RYEOS_DEV_KEY=$work/rsa.pem"

# A different Ed25519 key is the wrong key.
openssl genpkey -algorithm ed25519 -out "$work/other.pem" 2>/dev/null
run_check 1 "not the trusted dev fingerprint" "RYEOS_DEV_KEY=$work/other.pem"

echo "test-sign-dev-check: ok"
