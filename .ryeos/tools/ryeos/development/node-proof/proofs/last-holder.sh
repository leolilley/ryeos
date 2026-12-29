#!/usr/bin/env bash
# ryeos:signed:2026-12-29T01:44:19Z:98d64c3dead45a78f0108a1629893a5e7ac22e5cef4c692c373418db81de425f:ed25519.ECfQZbZ/5t9g47Va+qGxQLp0wZjlnC3ie6mHbQDC66Kw/UtHC5hT5rreWO2fY7swAqEgKT0KFtyA+Z6701tMDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A node keeps a live holder of each of its two powers, issuing grants and
# changing roles, unless one act seals it on purpose. On the proof's own
# node, every act is the person's own signed request through the shipped CLI:
#
#   setup      role `member` in the node's own space gives
#              ryeos.offline.node.role-change only; a second key, `holder`,
#              is admitted with it, so the operator alone can issue grants
#              and both of them can change roles;
#   1. the operator ending its own grant is refused authority_last_holder
#      (409), naming issue_grants and not change_roles, and changes nothing;
#   2. the same end asking to seal, on the shipped policy
#      (node_may_be_sealed: false), is refused authority_seal_not_allowed;
#   3. after a stopped policy apply setting node_may_be_sealed: true, the
#      sealing end is admitted, and the authority log's grant_end entry
#      records seal: true and sealed: [issue_grants];
#   4. on the stopped node, the operator (whose grant now has an end, so it
#      no longer counts as a holder, though it may still act) signs an edit
#      of role `member` that drops role-change, the holder's last way to
#      change roles: `ryeos node sign-edit` refuses it at once with
#      authority_last_holder and leaves the file as it was. A holder cannot
#      sign that edit itself: the start judges the signer by the role as
#      edited;
#   5. the same edit signed with `--seal` is taken at the next start, and the
#      log's role_change entry records seal: true and sealed: [change_roles].
#
# Local host class; the node is this run's own. Reads NODE_PROOF_1_APP_ROOT,
# NODE_PROOF_1_WORK, NODE_PROOF_RYEOS, NODE_PROOF_RYEOS_BIN and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/last-holder.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
# policy-apply is an item of the installed package, so it runs from the
# installed binary, whose package sits beside it.
ryeos_bin="${NODE_PROOF_RYEOS_BIN:-$ryeos}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/last-holder.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work" 2>/dev/null || sudo -n rm -rf "$work" 2>/dev/null || true' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

role_file="$app_root/.ryeos/node/roles/member.yaml"
policy="$app_root/.ryeos/node/policies/authority_change.yaml"
role_change="ryeos.offline.node.role-change"

note "last holder: a node keeps a holder of each power unless one act seals it"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $app_root"

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }
stop_node() { "$here/../lib/node-stop.sh" --work "$node_work" >>"$work/node.log" 2>&1; }
start_node() { "$here/../lib/node-start.sh" --work "$node_work" >>"$work/node.log" 2>&1; }
read_root() { cat -- "$1" 2>/dev/null || sudo -n cat -- "$1"; }
digest_of() { read_root "$1" | sha256sum | cut -c1-64; }

# The operator's key fingerprint, as the node's genesis record names it.
operator_fp="$(read_root "$app_root/.ryeos/node/genesis.json" | python3 -I -c '
import json, sys
record = json.load(sys.stdin)
body = record.get("body", record)
full = [h["key"].removeprefix("fp:") for h in body["holders"] if h.get("role") == "full"]
print(full[0] if len(full) == 1 else "")
')"
[[ "$operator_fp" =~ ^[0-9a-f]{64}$ ]] || { note "FAIL the genesis record does not name one full holder"; exit 1; }
operator_grant="$app_root/.ryeos/node/auth/authorized_keys/$operator_fp.toml"
note "operator: $operator_fp"

# log_entries: every authority log entry the operator reads, one JSON per line.
log_entries() {
    as_key operator authority-log/read '{}' | python3 -I -c '
import json, sys
status, _, body = sys.stdin.read().partition(" ")
if status != "200":
    sys.exit("authority-log/read answered " + status + " " + body[:300])
for entry in json.loads(body)["entries"]:
    print(json.dumps(entry, sort_keys=True))
'
}
# sealed_entry KIND POWERS: the last entry of KIND records seal: true and
# sealed: POWERS (a JSON list).
sealed_entry() {
    local kind="$1" powers="$2" step="$3"
    local found
    found="$(log_entries 2>"$work/log.err" | python3 -I -c '
import json, sys
kind, powers = sys.argv[1], json.loads(sys.argv[2])
last = None
for line in sys.stdin:
    entry = json.loads(line)
    if entry["envelope"]["kind"] == kind:
        last = entry
if last is None:
    print("none")
    raise SystemExit
act = ((last.get("body") or {}).get("body") or {}).get("act") or {}
ok = act.get("seal") is True and act.get("sealed") == powers
print(("ok " if ok else "differs ") + json.dumps({"seq": last["envelope"].get("seq"), "seal": act.get("seal"), "sealed": act.get("sealed")}))
' "$kind" "$powers")" || found="unread: $(tail -c 300 "$work/log.err")"
    if [[ "$found" == ok* ]]; then
        pass "$step: the $kind entry records the seal: ${found#ok }"
    else
        fail_check "$step: the last $kind entry does not record seal true and sealed $powers: $found"
    fi
}
# end_self SEAL: the operator's own signed end-grant of its grant, two days on.
end_self() {
    local ends_at
    ends_at="$(date -u -d '+2 days' +%Y-%m-%dT%H:%M:%SZ)"
    as_key operator identity/end-grant \
        "{\"fingerprint\":\"$operator_fp\",\"ends_at\":\"$ends_at\",\"seal\":$1}"
}
# expect_refusal STEP ANSWER STATUS CODE: ANSWER is "<status> <body>".
expect_refusal() {
    local step="$1" answer="$2" status="$3" code="$4"
    if [[ "${answer%% *}" == "$status" && "$answer" == *"$code"* ]]; then
        pass "$step: refused $status $code: ${answer:0:400}"
    else
        fail_check "$step: wanted $status $code, got ${answer:0:600}"
    fi
}

# Setup: `holder` is admitted with role `member`, then the operator's signed
# edit of the role, logged at a restart, makes it give role-change only. A
# token cannot pass a stopped-node capability on, so the role carries it:
# the node reads the role live.
member_role "ryeos.execute.service.node/status"
stopped true || exit 1
make_key holder
admit_member holder "ryeos.execute.service.node/status" \
    || { note "FAIL admitting the holder: $(tail -c 400 "$work/holder.claim.json" 2>/dev/null)"; exit 1; }
holder_fp="$(openssl pkey -in "$work/holder.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64)"
[[ -n "$(read_root "$app_root/.ryeos/node/auth/authorized_keys/$holder_fp.toml" 2>/dev/null)" ]] \
    || { note "FAIL no grant for the holder after its claim"; exit 1; }
member_role "$role_change"
stopped true || exit 1
note "holder: $holder_fp, role member ($role_change)"

# 1. The last issuer ending its own grant.
grant_before="$(digest_of "$operator_grant")"
entries_before="$(log_entries 2>/dev/null | wc -l)"
answer="$(end_self false)"
expect_refusal "1. the last issuer's end" "$answer" 409 authority_last_holder
if [[ "$answer" == *issue_grants* && "$answer" != *change_roles* ]]; then
    pass "1. the refusal names issue_grants and not change_roles, which the holder keeps"
else
    fail_check "1. the refusal does not name issue_grants alone: ${answer:0:400}"
fi
[[ "$(digest_of "$operator_grant")" == "$grant_before" ]] && pass "1. the operator's grant file is unchanged" \
    || fail_check "1. the operator's grant file changed"
[[ "$(log_entries 2>/dev/null | wc -l)" == "$entries_before" ]] && pass "1. the authority log has no new entry ($entries_before)" \
    || fail_check "1. the authority log gained an entry"

# 2. Asking to seal where the shipped policy does not allow it.
note "shipped authority_change: $(read_root "$policy" | grep -v '^# ryeos:signed:' | tr '\n' ' ' | cut -c1-300)"
expect_refusal "2. the sealing end on node_may_be_sealed: false" "$(end_self true)" 403 authority_seal_not_allowed
[[ "$(digest_of "$operator_grant")" == "$grant_before" ]] && pass "2. the operator's grant file is unchanged" \
    || fail_check "2. the operator's grant file changed"

# 3. The policy allows sealing; the sealing end is admitted and logged.
read_root "$policy" | grep -v '^# ryeos:signed:' | python3 -I -c '
import json, sys, yaml
body = yaml.safe_load(sys.stdin)
body["node_may_be_sealed"] = True
print(json.dumps(body))
' >"$work/authority_change.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos_bin" --app-root "$app_root" \
    --section authority_change --source "$work/authority_change.json" --work "$node_work" \
    >"$work/apply.json" 2>"$work/apply.err" \
    || { note "FAIL policy-apply authority_change: $(tail -c 600 "$work/apply.err")"; exit 1; }
note "policy-apply authority_change (node_may_be_sealed: true): $(tr -d '\n' <"$work/apply.json" | cut -c1-300)"
expect_refusal "3. the unsealed end on a sealable node" "$(end_self false)" 409 authority_last_holder
answer="$(end_self true)"
if [[ "${answer%% *}" == 200 ]]; then
    pass "3. the sealing end is admitted: ${answer:0:300}"
else
    fail_check "3. the sealing end was refused: ${answer:0:600}"
fi
sealed_entry grant_end '["issue_grants"]' "3."

# 4. The edit that leaves nobody able to change roles.
stop_node || { note "FAIL the node did not stop"; exit 1; }
member_role "ryeos.execute.service.node/status"
rm -f "$(member_role_marker)"
file_before="$(digest_of "$role_file")"
if op node sign-edit "$role_file" --app-root "$app_root" --json \
    >"$work/sign-plain.json" 2>"$work/sign-plain.err"; then
    fail_check "4. sign-edit signed the edit that empties change_roles: $(tr -d '\n' <"$work/sign-plain.json" | cut -c1-300)"
else
    said="$(tr -d '\n' <"$work/sign-plain.err")"
    if [[ "$said" == *authority_last_holder* && "$said" == *change_roles* ]]; then
        pass "4. sign-edit refuses it at once: ${said:0:400}"
    else
        fail_check "4. sign-edit refused it without authority_last_holder for change_roles: ${said:0:600}"
    fi
fi
[[ "$(digest_of "$role_file")" == "$file_before" ]] && pass "4. the role file is as it was" \
    || fail_check "4. the refused sign-edit changed the role file"

# 5. The same edit asking to seal.
if op node sign-edit "$role_file" --app-root "$app_root" --seal --json \
    >"$work/sign-seal.json" 2>"$work/sign-seal.err"; then
    pass "5. sign-edit --seal signs it: $(tr -d '\n' <"$work/sign-seal.json" | cut -c1-300)"
else
    fail_check "5. sign-edit --seal was refused: $(tail -c 600 "$work/sign-seal.err")"
fi
head -n 1 "$role_file" 2>/dev/null | grep -q '^# ryeos:edit-signed-seal:' \
    && pass "5. the file carries a sealing edit line" \
    || fail_check "5. the file's first line is not a sealing edit line"
if start_node; then
    pass "5. the node takes the sealing edit at its start"
    # The log keeps a role's digest, not its text, so what the edited role
    # gave before is not known: each power its grants could have held and
    # nobody holds after is counted as taken, here issue_grants as well.
    sealed_entry role_change '["issue_grants", "change_roles"]' "5."
else
    fail_check "5. the node did not start with the sealing edit: $(tail -c 600 "$work/node.log")"
fi

if ((failed)); then
    note "last holder proof FAILED"
    exit 1
fi
note "last holder proof PASSED"
