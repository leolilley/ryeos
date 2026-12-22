#!/usr/bin/env bash
# ryeos:signed:2026-12-22T20:40:44Z:366ed35749e37ccdef9901d7a1548dcc5d3f5ec8e7fbf94d1c28b4a81eb038ce:ed25519.B5klpc0KN7sQfwFgDBJnwDnI1VnSjemy+w9Z5vivFV2kydDzgNPoIMXwg1s3hwaDi2q4HyLmMwIe2SMFYOlQCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# One place applies every act, on a real node:
#   1. a stopped-node role edit by file: a role file written by hand under
#      the node's roles directory stops the next start, the service log
#      naming the file as not logged; the edit signed with `ryeos node
#      sign-edit` by a key whose grant lacks the role-change capability stops
#      it again, named as not granted; signed by the operator, the node
#      starts and its authority log holds exactly one more entry, the edit;
#   2. a rollback: a client pins the log's head after a second operator
#      edit, the node's authority log and role files are restored from a
#      copy taken before that edit, and `ryeos node authority-log check`
#      reports authority_log_rollback.
#
# Local host class. Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK,
# NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its transcript to
# $NODE_PROOF_LOGS/act-applier.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
node_work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/act-applier.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work" 2>/dev/null || sudo -n rm -rf "$work" 2>/dev/null || true' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

role_rel=".ryeos/node/roles/proof-editors.yaml"
role_file="$app_root/$role_rel"
pin="$work/pin.json"

note "act applier: stopped-node edits and a rollback on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $app_root"

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }
stop_node() { "$here/../lib/node-stop.sh" --work "$node_work" >>"$work/node.log" 2>&1; }
start_node() { "$here/../lib/node-start.sh" --work "$node_work" >"$work/start.log" 2>&1; }

# check: the client's check of the log against its pin; prints the JSON
# report on stdout (the check exits non-zero on a rollback, which is read
# from the report, not the status).
check() {
    op node authority-log check --app-root "$app_root" --pin-file "$pin" --json 2>"$work/check.err" || true
}
# field EXPR: EXPR over the first JSON document on stdin (a refused check
# prints its report, then the command's own error document).
field() { python3 -I -c 'import json,sys; d=json.JSONDecoder().raw_decode(sys.stdin.read().lstrip())[0]; print(eval(sys.argv[1], {"d": d}))' "$1"; }
pinned() { check | field '(d.get("detail") or {}).get("pinned", (d.get("detail") or {}).get("seq", "unread: " + str(d.get("code"))))' || echo unread; }

# The supervised daemon's own log: a refused start is told there, by each
# restart the supervisor makes.
service_log="$(source "$node_work/node-up.state" && printf '%s' "${service_log_dir:-}")/current"
service_text() { cat "$service_log" 2>/dev/null || sudo -n cat "$service_log" 2>/dev/null || true; }
service_lines() { service_text | wc -l; }

# refused STEP CODE: the start after STEP does not reach ready, and the
# service log written since names CODE for the edited role file.
refused() {
    local step="$1" code="$2" mark
    mark="$(service_lines)"
    if start_node; then
        fail_check "$step: the node started"
        stop_node || true
        return
    fi
    local said
    said="$(service_text | tail -n "+$((mark + 1))" | grep -m 1 "$code" || true)"
    if grep -q "$role_rel" <<<"$said"; then
        pass "$step: the start is refused, naming $role_rel: ${said#*"$code"}"
    else
        fail_check "$step: the start is refused but the service log since names no $code for $role_rel: $(tail -c 600 "$work/start.log")"
    fi
    stop_node || true
}

# authorize NAME: grant NAME's key one read on the stopped node, through the
# identity service run standalone. That path writes no authority-log entry
# yet, so the grant is not counted in the head checks below.
authorize() {
    make_key "$1"
    op authorize-client --custody file --public-key "$(public_key_b64 "$1")" \
        --scopes ryeos.execute.service.node/status --label "act-applier-$1" \
        >"$work/$1.grant.json" 2>"$work/$1.grant.err"
}

# 1. The stopped-node role edit.
# The check reads the log through the running node, so the head is pinned
# before the stop; the standalone grant below adds no entry to it.
before="$(pinned)"
note "pinned head before the stop and the edit: $before"
stop_node || { note "FAIL the node did not stop"; exit 1; }
authorize other || { note "FAIL authorizing the non-holder: $(tail -c 400 "$work/other.grant.err")"; exit 1; }
mkdir -p "$(dirname "$role_file")"
printf '%s\n' \
    "capabilities:" \
    "  - name: ryeos.execute.service.trust/list" \
    "    scope: any" \
    "expiry_required: true" >"$role_file"
touch "$work/edited"
note "wrote $role_rel by hand (one capability)"
refused "unsigned edit" node_space_role_not_logged
if op node sign-edit "$role_file" --app-root "$app_root" --key "$work/other.pem" --json \
    >"$work/sign-other.json" 2>"$work/sign-other.err"; then
    note "signed the edit with a key whose grant lacks the role-change capability"
    refused "edit signed by a non-holder" node_space_edit_not_granted
else
    note "sign-edit with the non-holder's key: $(tail -c 300 "$work/sign-other.err")"
    refused "edit signed by a non-holder" node_space_edit_not_granted
fi
if op node sign-edit "$role_file" --app-root "$app_root" --json >"$work/sign-op.json" 2>"$work/sign-op.err"; then
    note "signed the edit with the operator key"
else
    fail_check "the operator's sign-edit failed: $(tail -c 400 "$work/sign-op.err")"
fi
if start_node; then
    pass "edit signed by a holder: the node starts"
    after="$(pinned)"
    # The two refused starts wrote nothing; the accepted edit is one entry.
    if [[ "$after" =~ ^[0-9]+$ && "$before" =~ ^[0-9]+$ && $((after - before)) -eq 1 ]]; then
        pass "the log holds exactly one entry for the edit (head $before, then the edit: $after)"
    else
        fail_check "the log head moved from $before to $after, not by the edit alone"
    fi
else
    fail_check "edit signed by a holder: the node did not start: $(tail -c 600 "$work/start.log")"
fi

# 2. The rollback.
held="$(pinned)"
note "pinned head before the backup: $held"
stop_node || { note "FAIL the node did not stop"; exit 1; }
# The copy is the log and the role files it records, the state a rollback
# puts back; the rest of the node (its capacity issuance among it) stays.
backup="$work/backup"
saved=(.ryeos/node/authority-log .ryeos/node/roles)
mkdir -p "$backup/.ryeos/node"
for part in "${saved[@]}"; do
    cp -a "$app_root/$part" "$backup/$part" 2>/dev/null || sudo -n cp -a "$app_root/$part" "$backup/$part"
done
note "copied the stopped node's authority log and role files"
printf '%s\n' \
    "capabilities:" \
    "  - name: ryeos.execute.service.trust/list" \
    "    scope: any" \
    "  - name: ryeos.execute.service.vault/list" \
    "    scope: any" \
    "expiry_required: true" >"$role_file"
op node sign-edit "$role_file" --app-root "$app_root" --json >"$work/sign-later.json" 2>"$work/sign-later.err" \
    || fail_check "the operator's second sign-edit failed: $(tail -c 400 "$work/sign-later.err")"
start_node || { note "FAIL the node did not start after the act: $(tail -c 600 "$work/start.log")"; exit 1; }
moved="$(pinned)"
if [[ "$moved" =~ ^[0-9]+$ && $((moved - held)) -eq 1 ]]; then
    pass "the client pins the head after the act: $moved"
else
    fail_check "the pin after the act is $moved, not one past $held"
fi
stop_node || { note "FAIL the node did not stop"; exit 1; }
for part in "${saved[@]}"; do
    { rm -rf "$app_root/$part" && cp -a "$backup/$part" "$app_root/$part"; } 2>/dev/null \
        || { sudo -n rm -rf "$app_root/$part" && sudo -n cp -a "$backup/$part" "$app_root/$part"; }
done
note "restored the authority log and role files from the copy taken before the act: the rollback the client must catch (a whole-volume restore is not proven here; the capacity issuance refuses it)"
start_node || { note "FAIL the restored node did not start: $(tail -c 600 "$work/start.log")"; exit 1; }
report="$(check)"
note "check after the restore: $report"
code="$(field 'd["code"]' <<<"$report" 2>/dev/null || echo unreadable)"
if [[ "$code" == authority_log_rollback ]]; then
    pass "the client reports authority_log_rollback"
else
    fail_check "the client reports $code, not authority_log_rollback"
fi

if ((failed)); then
    note "act applier: FAILED"
    exit 1
fi
note "act applier: every check passed"
