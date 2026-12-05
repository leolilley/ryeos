#!/usr/bin/env bash
# ryeos:signed:2026-12-02T14:11:45Z:9a901346f6d0a5466daef672ea5a61ad82a6dd595c4112844f4a79496af72d23:rhuajLUYu8nJWy5hkEuktnULcYTQ/3qoLuRI8nYu9LytR63hwvDOLhLpBECemw+MoggU3HaHs7LDyd9ux1vxCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# test-rm-node-members.sh: offline tests of the registered-test-key check
# against fixture grant files and a fixture registry. Needs no node.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/rm-node-members.sh"
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
fp() { printf '%064d' "$1" | tr 0 "$2"; }
FP_A="$(fp 1 a)" FP_B="$(fp 1 b)" FP_C="$(fp 1 c)"
reg="$w/registry.md"
cat > "$reg" <<R
Prose before the table.

| Role | Fingerprint | Admitting node track |
|---|---|---|
| test-person | $FP_A | g0-std |
| test-stranger | $FP_B | g0-std |

| Role | Fingerprint | Admitting node track |
|---|---|---|
| roadmap-operator | $FP_C | a later table never counts |
R
auth="$w/auth"; mkdir "$auth"
grant() { # <file> <fingerprint> <granted_by>
    cat > "$auth/$1.toml" <<G
schema_version = 3
principal_class = "local_client"
fingerprint = "$2"
public_key = "ed25519:AAAA"
scopes = ["ryeos.execute.service.objects/has"]
granted_by = "$3"
G
}
fail=0
check() { [[ $2 == "$3" ]] || { echo "FAIL $1: got [$2] want [$3]"; fail=1; }; }
rc_of() { local rc=0; "$@" >/dev/null 2>&1 || rc=$?; echo "$rc"; }

check "registry lists only the first table" "$(registry_fingerprints "$reg" | tr '\n' ' ')" "$FP_A $FP_B "
check "an empty node passes" "$(rc_of members_check "$auth" "$reg")" 0
grant operator "$FP_C" "$FP_C"
check "an operator grant not issued by a token is never judged" "$(rc_of members_check "$auth" "$reg")" 0
grant person "$FP_A" "admission:aaaaaaaaaaaa"
grant stranger "$FP_B" "admission:bbbbbbbbbbbb"
check "only registered token-admitted keys passes" "$(rc_of members_check "$auth" "$reg")" 0
out="$(members_check "$auth" "$reg" 2>&1)"
check "logs each token hash, class and key" "$(grep -c '^token ' <<<"$out")" 2
check "the log line shape" "$(grep -c "^token aaaaaaaaaaaa principal_class local_client key $FP_A\$" <<<"$out")" 1
grant other "$(fp 2 d)" "admission:cccccccccccc"
check "one unregistered token-admitted key refuses" "$(rc_of members_check "$auth" "$reg")" 5
check "the refusal names the key" "$(members_check "$auth" "$reg" 2>&1 | grep -c "unregistered key $(fp 2 d)")" 1
rm "$auth/other.toml"
printf 'not = [toml' > "$auth/broken.toml"
check "a grant that does not parse refuses" "$(rc_of members_check "$auth" "$reg")" 4
rm "$auth/broken.toml"
printf '| Role | Fingerprint | Admitting node track |\n|---|---|---|\n| test-person | nothex | g0 |\n' > "$w/bad.md"
check "a malformed registry row refuses" "$(rc_of members_check "$auth" "$w/bad.md")" 4
printf 'no table here\n' > "$w/none.md"
check "no registry table refuses" "$(rc_of members_check "$auth" "$w/none.md")" 3
printf '| Role | Fingerprint | Admitting node track |\n|---|---|---|\n| head-of-state | %s | g0 |\n' "$FP_A" > "$w/role.md"
check "an unknown role refuses" "$(rc_of members_check "$auth" "$w/role.md")" 4

(( fail == 0 )) && echo "test-rm-node-members: ok" || { echo "test-rm-node-members: FAILED"; exit 1; }
