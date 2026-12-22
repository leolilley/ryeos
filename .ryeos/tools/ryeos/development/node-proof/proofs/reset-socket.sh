#!/usr/bin/env bash
# ryeos:signed:2026-12-22T19:14:11Z:a2097acd962beff608a17bf98a3f2bd16a3b9f0f3355089946136875105516c8:ed25519.DaVI46qZfG/KKXcX/pYmuVV1pbO+I5yv6wMm69qs0bdNMOEJHGqASARg2QwQ7Dqb1NUofmRBjJAdNZLOPz91BQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A reset is asked for on the node's own machine, on a real throwaway node:
#   1. the operator signs `node.reset.authorization` (an operation whose
#      grant entry carries the `local_socket` condition) against the node's
#      facts;
#   2. delivering it over HTTP is refused `condition_unmet` naming
#      `local_socket`, and nothing is queued;
#   3. delivering the same request over the operator socket queues it, and
#      the node keeps running;
#   4. the node is stopped and started again, and the request is applied: the
#      ledger holds a receipt for its digest and the inbox is empty.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/reset-socket.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/reset-socket.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

operation="node.reset.authorization"
node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"

note "reset over the operator socket: a request that needs the machine, on a real node"
note "node: $bind ($app_root)"

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }

# 1. Sign against the node's facts, with the operator's own key.
if ! op node offline-operation sign --operation "$operation" --from-node "$app_root" \
    --app-root "$app_root" --out "$work/delivery.json" >"$work/sign.out" 2>"$work/sign.err"; then
    note "FAIL signing $operation: $(tail -c 600 "$work/sign.err")"
    exit 1
fi
named="$(python3 -I - "$work/delivery.json" <<'PY'
import hashlib, json, sys
delivery = json.load(open(sys.argv[1]))
print(delivery["request"]["body"]["operation"])
PY
)"
[[ "$named" == "$operation" ]] || { note "FAIL the delivery names $named"; exit 1; }
note "signed $operation against the node's facts"

# state: what the node's volume holds, queued and receipted, as JSON.
state() {
    op node offline-operation list --app-root "$app_root" --json
}
count_of() {
    python3 -I - "$1" "$2" <<'PY'
import json, sys
report = json.loads(sys.argv[1])
key, operation = sys.argv[2].split(":", 1)
print(sum(1 for item in report.get(key, []) if item.get("operation") == operation))
PY
}

# 2. Over HTTP: refused, and nothing is queued.
rc=0
op node offline-operation submit --file "$work/delivery.json" --url "http://$bind" \
    --app-root "$app_root" --json >"$work/http.out" 2>"$work/http.err" || rc=$?
http_text="$(cat "$work/http.out" "$work/http.err")"
if ((rc != 0)) && [[ "$http_text" == *condition_unmet* && "$http_text" == *local_socket* ]]; then
    note "PASS over HTTP the reset is refused condition_unmet naming local_socket"
else
    note "FAIL over HTTP wanted a condition_unmet refusal naming local_socket, got rc=$rc ${http_text:0:500}"
    failed=1
fi
if [[ "$(count_of "$(state)" "queued:$operation")" == 0 ]]; then
    note "PASS nothing is queued after the refused delivery"
else
    note "FAIL the refused delivery left a request queued"
    failed=1
fi

# 3. Over the operator socket: queued, and the node keeps running.
rc=0
RYEOS_TRANSPORT=socket op node offline-operation submit --file "$work/delivery.json" \
    --app-root "$app_root" --json >"$work/socket.out" 2>"$work/socket.err" || rc=$?
if ((rc == 0)) && [[ "$(count_of "$(state)" "queued:$operation")" == 1 ]]; then
    note "PASS over the operator socket the reset is queued"
else
    note "FAIL over the operator socket wanted the reset queued, got rc=$rc $(tail -c 500 "$work/socket.err")"
    failed=1
fi

# 4. A stop and a start apply it.
if "$here/../lib/node-stop.sh" --work "$node_work" >&2 \
    && "$here/../lib/node-start.sh" --work "$node_work" >&2; then
    after="$(state)"
    if [[ "$(count_of "$after" "queued:$operation")" == 0 \
        && "$(count_of "$after" "receipts:$operation")" == 1 ]]; then
        note "PASS the node applied the reset at its next start (one receipt, nothing queued)"
    else
        note "FAIL after the restart wanted one receipt and nothing queued, got ${after:0:500}"
        failed=1
    fi
else
    note "FAIL the node did not stop and start again"
    failed=1
fi

if ((failed)); then
    note "reset over the operator socket FAILED"
    exit 1
fi
note "reset over the operator socket PASSED"
