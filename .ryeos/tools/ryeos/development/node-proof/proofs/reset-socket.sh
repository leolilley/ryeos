#!/usr/bin/env bash
# ryeos:signed:2026-12-22T20:46:59Z:d223632dda5f7f741d198713853bdd35e383c90b6c85620f2af1f5adc96b9c46:ed25519.BEzatBkdg3gdZ/sWk3elzH8UrzCfs84kB8qXdWSncANf75Tp1En5yzS3YGvTgOpCLPr8/xfpMpTtKVmnYz/CBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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

# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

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
# item_of REPORT KEY DIGEST: the one item under KEY (queued, receipts) whose
# request_digest is DIGEST, as JSON, or nothing when there is none. More than
# one is an error.
item_of() {
    python3 -I - "$1" "$2" "$3" <<'PY'
import json, sys
report, key, digest = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3]
found = [item for item in report.get(key, []) if item.get("request_digest") == digest]
if len(found) > 1:
    sys.exit("more than one %s item for %s" % (key, digest))
if found:
    print(json.dumps(found[0], sort_keys=True))
PY
}

# The request's own digest, as the node computes it: the answer of the first
# delivery to the node names it.
request_digest=""

# The receipt of this operation is appended before its effect runs, with the
# result {"effect":"follows this receipt"} (the ReceiptThenEffect arm of
# apply.rs): it carries no outcome on success, and a receipt alone does not
# show the swap happened. The effect's own witness is the authorized-key
# directory: before it holds at least two grants (one is planted when the node
# starts with fewer); after it holds only the first holder's grant, named by
# that key's fingerprint, and the swap's staging directory is gone.
keys_dir="$app_root/.ryeos/node/auth/authorized_keys"
[[ -d "$keys_dir" ]] || { note "FAIL no authorized-key directory at $keys_dir"; exit 1; }
grant_names() { find "$1" -mindepth 1 -maxdepth 1 -type f -printf '%f\n' | sort; }
signer="$(python3 -I - "$work/delivery.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["request"]["body"]["signer_fingerprint"])
PY
)"
[[ -f "$keys_dir/$signer.toml" ]] || { note "FAIL the signer $signer holds no grant file"; exit 1; }

# The reset must have something to discard: plant a second grant with the real
# verb when the node holds only one.
if (($(grant_names "$keys_dir" | wc -l) < 2)); then
    make_key planted
    op authorize-client --custody file --public-key "$(public_key_b64 planted)" \
        --scopes "ryeos.execute.service.trust/list" --label "reset-socket-planted" \
        >"$work/planted.json" 2>"$work/planted.err" \
        || { note "FAIL planting a second grant: $(tail -c 400 "$work/planted.err")"; exit 1; }
fi
before="$(grant_names "$keys_dir")"
if (($(printf '%s\n' "$before" | wc -l) < 2)); then
    note "FAIL the reset needs at least two grants to discard, found: $before"
    exit 1
fi
note "grants before the reset: $(printf '%s ' $before)"

# 2. Over HTTP: refused by the node with the condition's own reason, and
# nothing is queued.
rc=0
op node offline-operation submit --file "$work/delivery.json" --url "http://$bind" \
    --app-root "$app_root" --json >"$work/http.out" 2>"$work/http.err" || rc=$?
verdict="$(python3 -I - "$work/http.out" "$work/http.err" <<'PY'
import json, sys
text = open(sys.argv[1]).read() + "\n" + open(sys.argv[2]).read()
decoder, body, at = json.JSONDecoder(), None, 0
while body is None:
    at = text.find("{", at)
    if at < 0:
        break
    try:
        found, _ = decoder.raw_decode(text[at:])
    except ValueError:
        found = None
    if isinstance(found, dict) and "reason" in found:
        body = found
    at += 1
if body is None:
    print("no JSON refusal body")
    sys.exit(0)
reason, message = body.get("reason"), str(body.get("message", ""))
if reason == "condition_unmet" and "local_socket" in message:
    print("ok")
else:
    print("reason=%r message=%r" % (reason, message[:200]))
PY
)"
if ((rc != 0)) && [[ "$verdict" == ok ]]; then
    note "PASS over HTTP the node refuses the reset condition_unmet naming local_socket"
else
    note "FAIL over HTTP wanted the node's condition_unmet refusal naming local_socket, got rc=$rc $verdict $(tail -c 300 "$work/http.err")"
    failed=1
fi

# 3. Over the operator socket: queued under its digest, and the node keeps
# running.
rc=0
RYEOS_TRANSPORT=socket op node offline-operation submit --file "$work/delivery.json" \
    --app-root "$app_root" --json >"$work/socket.out" 2>"$work/socket.err" || rc=$?
request_digest="$(python3 -I - "$work/socket.out" <<'PY' 2>/dev/null || true
import json, sys
print(json.load(open(sys.argv[1])).get("request_digest", ""))
PY
)"
if ((rc == 0)) && [[ -n "$request_digest" ]] \
    && [[ -n "$(item_of "$(state)" queued "$request_digest")" ]]; then
    note "PASS over the operator socket the reset is queued as $request_digest"
else
    note "FAIL over the operator socket wanted the reset queued, got rc=$rc $(tail -c 500 "$work/socket.err")"
    failed=1
fi

# 4. A stop and a start apply it: one receipt under that digest, whose
# result records no refusal, and nothing left queued.
if "$here/../lib/node-stop.sh" --work "$node_work" >&2 \
    && "$here/../lib/node-start.sh" --work "$node_work" >&2; then
    after="$(state)"
    receipt="$(item_of "$after" receipts "$request_digest" || true)"
    queued="$(item_of "$after" queued "$request_digest" || true)"
    applied="$(python3 -I - "${receipt:-null}" <<'PY'
import json, sys
item = json.loads(sys.argv[1])
print("yes" if item and item.get("operation") == "node.reset.authorization"
      and not item.get("code") and item.get("outcome") != "refused" else "no")
PY
)"
    after_names="$(grant_names "$keys_dir")"
    staged="$(find "$(dirname "$keys_dir")" -maxdepth 1 -name '.authorized_keys.offline-reset*' | wc -l)"
    if [[ -n "$request_digest" && -z "$queued" && "$applied" == yes \
        && "$after_names" == "$signer.toml" && "$staged" == 0 ]]; then
        note "grants after the reset: $after_names"
        note "PASS the node applied the reset at its next start: receipt $receipt, nothing queued, only the first holder's grant $signer.toml left, no staging left"
    else
        note "FAIL after the restart wanted a receipt for $request_digest with no code, nothing queued, only the first holder's grant ($signer.toml) and no staging left; got receipt=${receipt:-none} queued=${queued:-none} grants=$(printf '%s ' $after_names) staging=$staged"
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
