#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:b657013c72ae2762d4a06572703799a74a69bf9c64682560eccbba6ae8d74611:ed25519.6+wohQz2Q5HwkuNI2cA4tFi9BNIlNGOM67btV7Qp2OtLydpuIyqnX7ueXsM0eb0U3QLe9DZxegBF6NIqjXDnBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A grant passed on is judged live against its issuer, on a running node.
# The operator grants key A (`authorize-client`), which passes the operator's
# capabilities on; A passes `threads/list` on to key B through
# `identity/authorize-key`. Then:
#
#   B lists threads                                   200
#   the operator re-grants A without threads/list     B is refused 403
#                                                     `issuer_not_holding`
#   the operator grants A threads/list again          B lists threads, 200
#   A passes on a scope it does not hold              refused at issue, 403
#                                                     (its request's own scopes
#                                                     lack it, so the subset
#                                                     check refuses first)
#
# Cost: with FILLER other grants on the node, the proof times the same call
# end to end through the CLI for the operator (a genesis grant, no walk) and
# for B (a chain of two links, read from the grant files at each request),
# ROUNDS each, alternating, and prints both medians and the 99th percentile.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/issuer-live.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/issuer-live.txt"
: >"$transcript"
filler="${ISSUER_LIVE_FILLER:-50}"
rounds="${ISSUER_LIVE_ROUNDS:-20}"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
expect_prefix() { # label want-prefix got
    [[ "$3" == "$2"* ]] && pass "$1: ${3:0:200}" || fail_check "$1: got '${3:0:300}', want '$2...'"
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

json_list() { python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@"; }

note "issuer live: a passed-on grant works only while its issuer holds what it passed on"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"

list_scope="ryeos.execute.service.threads/list"
issue_scope="ryeos.execute.service.identity/authorize-key"
other_scope="ryeos.execute.service.vault/list"
op_grant() { # NAME SCOPES_CSV
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" authorize-client --custody file --public-key "$(public_key_b64 "$1")" \
        --scopes "$2" --label "issuer-live-$1" </dev/null >"$work/$1.grant.json" 2>"$work/$1.grant.err" \
        || { note "FAIL grant for $1: $(tail -c 400 "$work/$1.grant.err")"; exit 1; }
}

make_key a
make_key b
op_grant a "$issue_scope,$list_scope"
note "A granted by the operator: $(tr -d '\n' <"$work/a.grant.json" | cut -c1-300)"
for i in $(seq 1 "$filler"); do
    make_key "filler$i"
    op_grant "filler$i" "$other_scope"
done
note "filler grants: $filler"

pass_on_to_b() { # SCOPE
    as_key a identity/authorize-key "$(python3 -I -c 'import json,sys; print(json.dumps({"public_key": "ed25519:" + sys.argv[1], "label": "issuer-live-b", "scopes": [sys.argv[2]], "custody": "file"}))' "$(public_key_b64 b)" "$1")"
}
expect_prefix "A passes threads/list on to B" "200 " "$(pass_on_to_b "$list_scope")"
expect_prefix "B lists threads while A holds threads/list" "200 " "$(as_key b threads/list '{}')"

op_grant a "$issue_scope"
got="$(as_key b threads/list '{}')"
[[ "$got" == 403\ *issuer_not_holding* ]] \
    && pass "B is refused issuer_not_holding once A no longer holds threads/list: ${got:0:300}" \
    || fail_check "B after A lost threads/list: '${got:0:300}'"

op_grant a "$issue_scope,$list_scope"
expect_prefix "B lists threads again once A holds threads/list again" "200 " "$(as_key b threads/list '{}')"

make_key c
got="$(as_key a identity/authorize-key "$(python3 -I -c 'import json,sys; print(json.dumps({"public_key": "ed25519:" + sys.argv[1], "label": "issuer-live-c", "scopes": [sys.argv[2]], "custody": "file"}))' "$(public_key_b64 c)" "$other_scope")")"
[[ "$got" == 403\ * ]] \
    && pass "A may not pass on vault/list, which it does not hold: ${got:0:300}" \
    || fail_check "A passing on vault/list: '${got:0:300}'"

# Cost: the same call, end to end, alternating operator and B.
: >"$work/operator.ms"
: >"$work/b.ms"
time_call() { # NAME OUT
    local start end
    start=$(date +%s%N)
    as_key "$1" threads/list '{}' >/dev/null
    end=$(date +%s%N)
    printf '%s\n' "$(( (end - start) / 1000000 ))" >>"$2"
}
for _ in $(seq 1 "$rounds"); do
    time_call operator "$work/operator.ms"
    time_call b "$work/b.ms"
done
stats() { python3 -I -c '
import statistics, sys
v = sorted(int(x) for x in open(sys.argv[1]) if x.strip())
p99 = v[min(len(v) - 1, int(round(0.99 * (len(v) - 1))))]
print(f"n={len(v)} median={statistics.median(v)} ms p99={p99} ms min={v[0]} max={v[-1]}")
' "$1"; }
note "cost with $filler filler grants, $rounds rounds each, alternating, end to end through the CLI:"
note "  operator (genesis grant, no walk): $(stats "$work/operator.ms")"
note "  B (passed on, two links walked):   $(stats "$work/b.ms")"

if ((failed)); then
    note "issuer live proof FAILED"
    exit 1
fi
note "issuer live proof passed"
