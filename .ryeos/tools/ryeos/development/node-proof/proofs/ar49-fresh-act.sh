#!/usr/bin/env bash
# ryeos:signed:2026-12-25T05:18:07Z:ded8ff87fc647fdf1775471414fe2860d8d38fb0a2514b5a5305319d30e74b0c:ed25519.oUnSD8yvHYEBzBYjcnDGJeRv0ZVqwiysaQlgUkkxTWKO12Ri26sLXJzXxiknIsDGuEybNXqJsLPPMHHN4hvyDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# A run cannot perform an act that needs the person's own request, and the
# node's authority log shows it on a real node (a real node has a signed
# head; the fast fixture of the e2e tests has none):
#   1. the operator reads the authority log's signed head;
#   2. the operator launches a graph whose one step calls
#      `identity/revoke-key`; the run's step is refused `fresh_request_required`;
#   3. the head is read again and is the same: the refused act logged nothing;
#   4. control: the operator's own direct request for a different act,
#      `identity/authorize-key`, is admitted, and the head then moved, so an
#      unchanged head in step 3 was a real answer.
#
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes
# its transcript to $NODE_PROOF_LOGS/ar49-fresh-act.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
transcript="$logs/ar49-fresh-act.txt"
: >"$transcript"

failed=0
note() { printf '%s\n' "$*" | tee -a "$transcript"; }
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# call SERVICE JSON: the operator calls SERVICE. Leaves the answer in
# $tmp/call.out and prints the exit status.
call() {
    local rc=0
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" execute "service:$1" \
        --no-project --no-stream --input "$2" >"$tmp/call.out" 2>"$tmp/call.err" </dev/null || rc=$?
    printf '%s' "$rc"
}

# head: the authority log's signed head as the operator reads it, as one
# canonical JSON line (the read's clocks removed), or "none".
head() {
    local rc
    rc="$(call authority-log/read '{"limit":1}')"
    [[ "$rc" == 0 ]] || { note "FAIL reading the authority log: exit $rc: $(tail -c 300 "$tmp/call.err")"; exit 1; }
    python3 -I - "$tmp/call.out" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc.get("result", doc)
found = body.get("head") if isinstance(body, dict) else None
print(json.dumps(found, sort_keys=True, separators=(",", ":")) if found is not None else "none")
PY
}

# 1. The head before.
before="$(head)"
[[ "$before" != none ]] || { note "FAIL the authority log has no head to compare"; exit 1; }
note "head before: ${before:0:200}"

# 2. A run whose step calls a fresh-act service.
project="$tmp/project"
mkdir -p "$project/.ryeos/graphs"
printf 'name: ar49-fresh-act-proof\nversion: "0.1.0"\n' >"$project/.ryeos/manifest.source.yaml"
cat >"$project/.ryeos/graphs/probe.yaml" <<'YAML'
category: proof
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.service.identity/revoke-key
config:
  start: act
  nodes:
    act:
      action:
        item_id: "service:identity/revoke-key"
        ref_bindings: {}
        params:
          fingerprint: "fp:0000000000000000000000000000000000000000000000000000000000000000"
          reason: "a run's own step"
      next:
        type: unconditional
        to: done
    done:
      node_type: return
YAML
rc=0
(cd "$project" && RYEOS_APP_ROOT="$app_root" timeout 180 "$ryeos" sign graph:probe --project "$project" \
    >"$tmp/sign.out" 2>"$tmp/sign.err" </dev/null) || rc=$?
((rc == 0)) || { note "FAIL the operator could not sign the graph: $(tail -c 300 "$tmp/sign.err")"; exit 1; }
rc=0
(cd "$project" && RYEOS_APP_ROOT="$app_root" timeout 180 "$ryeos" execute graph:probe --project "$project" --no-stream \
    >"$tmp/run.out" 2>"$tmp/run.err" </dev/null) || rc=$?
note "run: exit $rc: $(tr -d '\n' <"$tmp/run.out" | cut -c1-300) $(tail -c 300 "$tmp/run.err")"
if grep -q "dispatch failed: fresh_request_required: " "$tmp/run.out" "$tmp/run.err"; then
    pass "2. the run's step is refused fresh_request_required"
else
    fail_check "2. the run's step was not refused fresh_request_required"
fi

# 3. The head after.
after="$(head)"
if [[ "$after" == "$before" ]]; then
    pass "3. the head is the same after the refused act"
else
    fail_check "3. the head moved after the refused act: ${after:0:200}"
fi

# 4. The control: a direct request for another act moves the head.
rc="$(call identity/authorize-key "$(python3 -I -c 'import base64, json, os; print(json.dumps({"public_key": "ed25519:" + base64.b64encode(os.urandom(32)).decode(), "label": "ar49-control", "scopes": ["ryeos.execute.service.threads/get"], "custody": "file"}))')")"
note "control: exit $rc: $(tr -d '\n' <"$tmp/call.out" | cut -c1-200) $(tail -c 300 "$tmp/call.err")"
moved="$(head)"
if [[ "$rc" == 0 && "$moved" != "$before" ]]; then
    pass "4. the operator's own request is admitted and moves the head"
else
    fail_check "4. the control did not move the head (exit $rc)"
fi

if ((failed)); then
    note "ar49 fresh act proof FAILED"
    exit 1
fi
note "ar49 fresh act proof PASSED"
