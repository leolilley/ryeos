#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:18Z:3531d8d26146b2e292c10fd7b5dd6cdf94412da1d6ecb15ee12e202a682b7d38:ed25519.zWn8BHdTpQ7eW2TAfUPnGCJPebTvTsDeo4iKwZ54KIZMIph1Ej/zeMCm3dtRT2zklXHe8iVXuTyEon4qACfpBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
grant() { # <file> <fingerprint> <evidence, or a key that passed it on>
    local issued
    if [[ $3 == admission:* ]]; then
        issued="kind = \"admission\"
evidence = \"$3\""
    else
        issued="kind = \"passed_on\"
key = \"fp:$3\""
    fi
    cat > "$auth/$1.toml" <<G
schema_version = 4
principal_class = "local_client"
fingerprint = "$2"
public_key = "ed25519:AAAA"

[[capabilities]]
name = "ryeos.execute.service.objects/has"
scope = "any"

[issued]
$issued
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
