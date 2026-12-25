#!/usr/bin/env bash
# ryeos:signed:2026-12-25T10:57:46Z:4731031584d604446a486dadeb453fe86d7c81bd09bb99b0e94bf23471ba0abd:ed25519.fj9QI0EGUvtR0brYHN0Z3Gy6Rkuve/ARqEX+Km6BCjPUIs+KXX5HoB8wnrrvywTStiDZw6OFWeaygGD1FD68Aw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# The product-qualification launch is judged by its capability and nothing
# else. One node; the node's operator key (which holds every capability
# through the full role), a member `holder` whose role carries only
# `ryeos.execute.service.external-content/launch-product-qualification`, and a
# member `outsider` whose role carries no such capability. Each call is made as
# a key, through the shipped CLI, to the service by its ref.
#
#   1. The operator, who holds the capability, is not refused by the gate or
#      by any operator check: the answer is the launch's own, about a witness
#      this node does not hold. (The launch record of a started verifier is
#      shown by the e2e harness's launch of the same service, which settles a
#      real root; this node holds no captured product to start one from.)
#   2. The outsider is refused by the capability gate with the typed code
#      `missing_required_capability`, never `operator_key_required`, and the
#      launch id it named is still free: the operator's later call with it is
#      not answered "launch_id is unavailable", and no thread of the outsider
#      exists.
#   3. (Another row's: the live-grant owner row.) The holder, who holds the
#      capability but is not the operator key or an operator signer, passes
#      the gate; the answer is printed, and is refused by the receiver's own
#      operator step, which that row removes. It must not be the gate's code.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to
# $NODE_PROOF_LOGS/launch-product-qualification.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/launch-product-qualification.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
expect_contains() { # label want-text got-line
    [[ "$3" == *"$2"* ]] && pass "$1: ${3:0:240}" || fail_check "$1: got '${3:0:400}', want text '$2'"
}
expect_lacks() { # label unwanted-text got-line
    [[ "$3" != *"$2"* ]] && pass "$1: ${3:0:240}" || fail_check "$1: got '${3:0:400}', which names '$2'"
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

json_of() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }

service="external-content/launch-product-qualification"
cap="ryeos.execute.service.$service"
note "launch-product-qualification: the capability is the whole gate"
note "service: service:$service; capability: $cap"

make_key holder
make_key outsider
# Role `member` carries one read of a member's own threads and nothing that
# launches a qualification. `holder` is admitted with the launch capability as
# a direct entry beside the role (a token's scopes are direct entries at scope
# any); `outsider` has the role alone.
member_role "ryeos.execute.service.threads/get@own"
stopped true
admit_member holder "$cap"
admit_member outsider "ryeos.execute.service.threads/get"

launch_input() { # LAUNCH_ID
    python3 -I -c 'import json,sys; print(json.dumps({"launch_id":sys.argv[1],"witness_hash":"0"*64,"witness_source":{"kind":"local_capture"},"relationship_name":"proof-no-such-relationship","project_context":None}))' "$1"
}
new_id() { printf 'L-%s' "$(openssl rand -hex 16)"; }

# 2 first. Nothing is written: no launch record exists for the id the outsider
# named, read through the owner-bound status service as the operator would
# read an id of its own (a launch record is owner-bound, so the operator reads
# its own ids only; the outsider's id is absent for it either way, which is why
# the check is the operator's reuse of the id after).
id_outsider="$(new_id)"
got="$(as_key outsider "$service" "$(launch_input "$id_outsider")")"
expect_contains "2. the outsider is refused by the gate's typed code" missing_required_capability "$got"
expect_lacks "2. and not by an operator check" operator_key_required "$got"
got="$(as_key operator "$service" "$(launch_input "$id_outsider")")"
expect_lacks "2. the launch id the outsider named is still free after its refusal" "launch_id is unavailable" "$got"
expect_lacks "2. the operator's own answer is not the gate's" missing_required_capability "$got"

# 1. The operator is admitted by the capability and by nothing else.
id_operator="$(new_id)"
got="$(as_key operator "$service" "$(launch_input "$id_operator")")"
expect_lacks "1. the operator is not refused by the gate" missing_required_capability "$got"
expect_lacks "1. nor by an operator check" operator_key_required "$got"
expect_contains "1. the answer is the launch's own refusal of the witness this node does not hold" "qualification preparation refused" "$got"
# The launch is a real record: the id is reserved to the operator, and the
# owner-bound status answers it. A repeat of the same id is not run again.
got="$(as_key operator launch/status "$(json_of launch_id "$id_operator")")"
[[ "$got" == 200\ * ]] && pass "1. the launch id is a stored record the operator reads back: ${got:0:240}" \
    || fail_check "1. no launch record for the operator's id: ${got:0:400}"
got="$(as_key operator "$service" "$(launch_input "$id_operator")")"
expect_contains "1. the same id is not launched again" "launch_id is unavailable" "$got"

# 3. Another row's: a holder who is no operator signer.
id_holder="$(new_id)"
got="$(as_key holder "$service" "$(launch_input "$id_holder")")"
note "3 (the live-grant owner row's, not this row's): holder answer: ${got:0:400}"
expect_lacks "3. the holder passes the gate" missing_required_capability "$got"

if ((failed)); then note "FAILED"; exit 1; fi
note "launch-product-qualification: all checks passed"
