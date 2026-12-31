#!/usr/bin/env bash
# ryeos:signed:2026-12-30T17:52:02Z:d99498adbd7240be5135f7973cb7494649ee2c003f7b95a878586d75aaaf89bd:ed25519.HLSJpRVHRBUzi1nTomTrMLyKLh2BIYARHbooJK/Mgrw1QnjmUk5ODw34NFEPh5BvN23MDFwOomNlEXHwy8i/Dw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# A schedule runs under the grant of the person who registered it, judged at
# each fire. On a real node a person is granted the scheduling scopes, registers an
# interval schedule that runs the node doctor tool, and the proof reads one
# dispatched fire. The operator then revokes the person's grant on the
# running node (`identity/revoke-key`, no restart). The schedule is paused
# with the typed reason `authority_revoked`, and it fires no more: after a
# further interval the fire history still holds the one dispatched fire.
#
# Runs against node 1 of the node-proof workflow (profile core-scheduling).
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/two-fire-grant.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
node_work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/two-fire-grant.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

note "two-fire grant proof: a grant revoked between fires stops the schedule"
note "ryeos: $("$ryeos" --version 2>&1 | head -n 1)"

scopes="ryeos.execute.service.scheduler/register,ryeos.execute.service.scheduler/explain,ryeos.execute.service.scheduler/show_fires,ryeos.execute.tool.ryeos/core/node/doctor,ryeos.read.project.live"
make_key maker
RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" authorize-client --custody file \
    --public-key "$(public_key_b64 maker)" --scopes "$scopes" --label "two-fire-grant-maker" \
    </dev/null >"$work/maker.grant.json" 2>"$work/maker.grant.err" \
    || { note "FAIL grant for the maker: $(tail -c 400 "$work/maker.grant.err")"; exit 1; }
note "maker granted: $(tr -d '\n' <"$work/maker.grant.json" | cut -c1-300)"
fingerprint="$(openssl pkey -in "$work/maker.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64)"
note "maker: fp:$fingerprint"

# The node doctor tool reads a small source tree: the same probe fixture the
# daemon e2e uses, so a fire has something to run on.
project="$node_work/proof-project"
probe="$project/.ryeos/fixtures/authority-probe/.ryeos"
mkdir -p "$probe"
printf 'name: two-fire-grant-project\nversion: "0.1.0"\n' >"$project/.ryeos/manifest.source.yaml"
printf 'name: authority-probe\nversion: "0.1.0"\n' >"$probe/manifest.source.yaml"
# The checkout is registered to the maker's identity, as the daemon e2e
# registers its checkout for the schedule's owner. A key with no principal
# record speaks for its own solo principal, the digest of its inception.
printf 'name: two-fire-grant-project\nversion: "0.1.0"\n' >"$project/.ryeos/manifest.yaml"
principal="$(python3 -I - "$fingerprint" <<'PY'
import hashlib, json, sys
solo = json.dumps({"key_fingerprint": sys.argv[1], "kind": "key", "schema": "ryeos/principal-inception/v1"},
                  separators=(",", ":"), sort_keys=True)
print("pid:v1:" + hashlib.sha256(solo.encode()).hexdigest())
PY
)"
note "maker principal: $principal"
register_checkout() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$project" --owner "$principal" \
        --app-root "$app_root" </dev/null >"$work/checkout.out" 2>&1
}
if stopped register_checkout; then
    note "checkout registered to the maker's identity: $(tr -d '\n' <"$work/checkout.out" | cut -c1-300)"
else
    note "FAIL registering the checkout: $(tail -c 600 "$work/checkout.out")"
    exit 1
fi
spec="$(python3 -I - "$project" "$app_root/.ryeos/bundles/core" <<'PY'
import json, sys
print(json.dumps({
    "schedule_id": "two-fire-grant",
    "project_root": sys.argv[1],
    "item_ref": "tool:ryeos/core/node/doctor",
    "ref_bindings": {},
    "schedule_type": "interval",
    "expression": "5",
    "params": {"source": ".ryeos/fixtures/authority-probe", "registry_roots": [sys.argv[2]]},
    "timezone": "UTC",
    "misfire_policy": "skip",
    "overlap_policy": "skip",
    "lateness_grace_secs": 60,
    "enabled": True,
    "capabilities": ["ryeos.execute.tool.ryeos/core/node/doctor", "ryeos.read.project.live"],
    "execution_policy": {
        "schema_version": 2,
        "ownership": "daemon_owned",
        "recovery": "restart_recoverable",
        "response": "accepted",
        "target": {"kind": "here"},
        "environment": {"kind": "none"},
        "project": {"kind": "live_direct", "access": "read_only", "child_policy": {"kind": "inherit"}},
    },
}))
PY
)"
registered="$(as_key maker scheduler/register "$spec")"
note "registered: ${registered:0:300}"
[[ "${registered%% *}" == 200 ]] && pass "the maker registers the schedule under the maker's grant" \
    || { fail_check "register: ${registered:0:400}"; exit 1; }

# fires_summary: "<count> <dispatched count> <refused count>" read by the operator.
fires_summary() {
    as_key operator scheduler/show_fires '{"schedule_id":"two-fire-grant"}' | python3 -I -c '
import json, sys
_, _, body = sys.stdin.read().partition(" ")
fires = json.loads(body)["fires"] if body.strip() else []
dispatched = sum(1 for f in fires if f.get("status") in ("dispatched", "completed"))
refused = sum(1 for f in fires if f.get("outcome") == "authority_revoked")
print(len(fires), dispatched, refused)
'
}

deadline=$((SECONDS + 120)) summary=""
while ((SECONDS < deadline)); do
    summary="$(fires_summary || true)"
    [[ -n "$summary" && "$(awk '{print $2}' <<<"$summary")" -ge 1 ]] && break
    sleep 3
done
read -r count dispatched refused <<<"${summary:-0 0 0}"
((dispatched >= 1)) && pass "a fire was dispatched under the grant as issued ($count fires)" \
    || {
        fail_check "no dispatched fire within 120 s (summary: ${summary:-none})"
        note "fires: $(as_key operator scheduler/show_fires '{"schedule_id":"two-fire-grant"}' | cut -c1-1800)"
        thread="$(as_key operator scheduler/show_fires '{"schedule_id":"two-fire-grant"}' | python3 -I -c 'import json,sys; _,_,b=sys.stdin.read().partition(" "); f=json.loads(b)["fires"]; print(f[0]["thread_id"] if f else "")' || true)"
        [[ -z "$thread" ]] || note "thread: $(as_key operator threads/get "{\"thread_id\":\"$thread\"}" | cut -c1-1500)"
        note "explain: $(as_key operator scheduler/explain '{"schedule_id":"two-fire-grant"}' | cut -c1-1200)"
        exit 1
    }

revoked="$(as_key operator identity/revoke-key "$(python3 -I -c 'import json,sys; print(json.dumps({"fingerprint": sys.argv[1], "reason": "two-fire-grant proof"}))' "$fingerprint")")"
note "grant revoked on the running node, no restart: ${revoked:0:300}"
grep -q authority_revoked <<<"$revoked" && pass "the revocation names the schedule paused with authority_revoked" \
    || fail_check "the revocation did not name authority_revoked: ${revoked:0:400}"

explained="$(as_key operator scheduler/explain '{"schedule_id":"two-fire-grant"}')"
python3 -I - "$explained" <<'PY' | tee -a "$transcript" || failed=1
import json, sys
_, _, body = sys.argv[1].partition(" ")
data = json.loads(body)
def find(node, key):
    if isinstance(node, dict):
        if key in node:
            return node[key]
        for value in node.values():
            found = find(value, key)
            if found is not None:
                return found
    return None
enabled, reason = find(data, "enabled"), find(data, "paused_reason")
assert enabled is False, f"enabled: {enabled}"
assert reason == "authority_revoked", f"paused_reason: {reason}"
print("PASS the schedule is paused with paused_reason authority_revoked")
PY

before="$(fires_summary)"
sleep 15
after="$(fires_summary)"
note "fires (total dispatched refused) before waiting: $before; after three intervals: $after"
read -r a_count _ _ <<<"$after"
read -r b_count _ _ <<<"$before"
((a_count == b_count)) && pass "no fire after the revocation: the history is unchanged over three intervals" \
    || fail_check "the history changed after the revocation: $before -> $after"

((failed == 0)) || { note "proof failed"; exit 1; }
note "proof passed"
