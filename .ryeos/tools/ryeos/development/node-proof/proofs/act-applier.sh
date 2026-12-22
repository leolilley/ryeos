#!/usr/bin/env bash
# ryeos:signed:2026-12-22T17:36:24Z:d2d24f2082e309c89d15cf4de060ec1e2a3089b7728ababaa1abc2bc08b5194a:ed25519.T82S+Pq9EVKLIzMRnZRfdIShFb030bwfQcYTtaaJmyWiHRCyrg+e4W4wfUek3zhx9Z52tUeyCwST73BJigCsBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# One place applies every act, on a real node:
#   1. a stopped-node role edit by file: a role file edited by hand stops the
#      next start, naming the file; the edit signed with `ryeos node
#      sign-edit` by a key whose grant lacks the role-change capability stops
#      it again; signed by the operator, the node starts and its authority
#      log holds exactly one more entry for the edit;
#   2. a rollback: a client pins the log's head after an act taken through
#      the applier (an offline authorize-client on the stopped node), the
#      node is restored from a copy of its state taken before that act, and
#      `ryeos node authority-log check` reports authority_log_rollback.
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

role_rel=".ryeos/node/roles/mcp-server.yaml"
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
field() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
pinned() { check | field 'd["detail"].get("pinned", d["detail"].get("seq"))'; }

# refused STEP: the start after STEP does not reach ready, and what it left
# (its own output and the node's logs) names the edited role file.
refused() {
    local step="$1"
    if start_node; then
        fail_check "$step: the node started"
        stop_node || true
        return
    fi
    local said
    said="$(cat "$work/start.log"; find "$node_work" -name '*.log' -newer "$work/edited" -exec tail -n 200 {} + 2>/dev/null || true)"
    if grep -q "mcp-server.yaml" <<<"$said"; then
        pass "$step: the start is refused, naming $role_rel"
    else
        fail_check "$step: the start is refused but does not name $role_rel: $(tail -c 600 "$work/start.log")"
    fi
    stop_node || true
}

# authorize NAME: grant NAME's key one read on the stopped node, through the
# offline authorize-client operation (an act the applier takes).
authorize() {
    make_key "$1"
    op authorize-client --custody file --public-key "$(public_key_b64 "$1")" \
        --scopes ryeos.execute.service.node/status --label "act-applier-$1" \
        >"$work/$1.grant.json" 2>"$work/$1.grant.err"
}

# 1. The stopped-node role edit.
before="$(pinned)"
note "pinned head before the edits: $before"
stop_node || { note "FAIL the node did not stop"; exit 1; }
authorize other || { note "FAIL authorizing the non-holder: $(tail -c 400 "$work/other.grant.err")"; exit 1; }
python3 -I - "$role_file" <<'PY'
import sys
path = sys.argv[1]
text = open(path).read()
marker = "expiry_required: false\n"
if text.count(marker) != 1:
    sys.exit("the role file has no single expiry line to edit before")
text = text.replace(marker, (
    "  - name: ryeos.execute.service.node/status\n"
    "    scope: own\n"
    "    conditions:\n"
    "      - fact: custody\n"
    "        accepted: [file, hardware_store, node_volume_file]\n"
) + marker)
open(path, "w").write(text)
PY
touch "$work/edited"
note "edited $role_rel by hand (one capability added)"
refused "unsigned edit"
if op node sign-edit "$role_file" --app-root "$app_root" --key "$work/other.pem" --json \
    >"$work/sign-other.json" 2>"$work/sign-other.err"; then
    note "signed the edit with a key whose grant lacks the role-change capability"
    refused "edit signed by a non-holder"
else
    note "sign-edit with the non-holder's key: $(tail -c 300 "$work/sign-other.err")"
    refused "edit signed by a non-holder"
fi
if op node sign-edit "$role_file" --app-root "$app_root" --json >"$work/sign-op.json" 2>"$work/sign-op.err"; then
    note "signed the edit with the operator key"
else
    fail_check "the operator's sign-edit failed: $(tail -c 400 "$work/sign-op.err")"
fi
if start_node; then
    pass "edit signed by a holder: the node starts"
    after="$(pinned)"
    # The non-holder's grant is one act, the edit the other.
    if [[ "$after" =~ ^[0-9]+$ && "$before" =~ ^[0-9]+$ && $((after - before)) -eq 2 ]]; then
        pass "the log holds exactly one entry for the edit (head $before, then the grant, then the edit: $after)"
    else
        fail_check "the log head moved from $before to $after, not by the grant and the edit alone"
    fi
else
    fail_check "edit signed by a holder: the node did not start: $(tail -c 600 "$work/start.log")"
fi

# 2. The rollback.
held="$(pinned)"
note "pinned head before the backup: $held"
stop_node || { note "FAIL the node did not stop"; exit 1; }
backup="$work/backup"
mkdir -p "$backup"
cp -a "$app_root/.ryeos" "$backup/" 2>/dev/null || sudo -n cp -a "$app_root/.ryeos" "$backup/"
note "copied the stopped node's state"
authorize later || fail_check "authorizing a key after the backup: $(tail -c 400 "$work/later.grant.err")"
start_node || { note "FAIL the node did not start after the act: $(tail -c 600 "$work/start.log")"; exit 1; }
moved="$(pinned)"
if [[ "$moved" =~ ^[0-9]+$ && $((moved - held)) -eq 1 ]]; then
    pass "the client pins the head after the act: $moved"
else
    fail_check "the pin after the act is $moved, not one past $held"
fi
stop_node || { note "FAIL the node did not stop"; exit 1; }
{ rm -rf "$app_root/.ryeos" && cp -a "$backup/.ryeos" "$app_root/"; } 2>/dev/null \
    || { sudo -n rm -rf "$app_root/.ryeos" && sudo -n cp -a "$backup/.ryeos" "$app_root/"; }
note "restored the node's state from the copy taken before the act"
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
