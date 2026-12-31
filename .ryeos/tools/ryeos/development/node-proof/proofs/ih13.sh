#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:629cd0d0e2f35b666a0e66b4c089f718b59dd732c1c5e12f5c9fc82997b37e70:ed25519.hPjlFyJgaqgp7B/94jKtwajrH1GmAjIP/WmdKMUWzssV2AGdNOw5RkTCQOHvwwHWoqOu0/+XQ5tzdIRMyH8gAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# The client address on a real node, through the shipped client_address
# policy. The operator installs a policy that trusts 127.0.0.2 as a proxy
# using X-Forwarded-For, the node restarts on it, and three requests show:
#
#   (a) a request from the trusted proxy with no usable forwarding header is
#       refused 400 `client_address_unresolved` (also with a header whose only
#       hop is the proxy itself, and with a malformed one);
#   (b) a direct caller (127.0.0.3, not a trusted proxy) that sends a forged
#       header naming the trusted address is answered as normal: its header
#       is ignored, not refused;
#   (c) a request from the trusted proxy with a proper header is answered.
#
# The handler-side reading of the resolved address is proved in-process by
# crates/daemon/ryeos-api/tests/client_address_dispatch.rs; nothing on the
# node answers with the resolved address, so this proof shows the refusal and
# the pass-through only.
#
# Runs against node 1 of the node-proof workflow (profile member, host class
# hosted). Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS
# and NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ih13.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/ih13.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

note "IH-13 client address proof"
note "ryeos: $("$ryeos" --version 2>&1 | head -n 1)"
note "node: $bind ($app_root)"

cat >"$work/client-address.json" <<'JSON'
{"schema": 1, "trusted_proxies": ["127.0.0.2/32"], "header": "x_forwarded_for"}
JSON
note "policy: $(cat "$work/client-address.json")"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" \
    --work "${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}" \
    --section client_address --source "$work/client-address.json" >"$work/apply.json"
note "applied: $(cat "$work/apply.json")"

# One GET /health from SOURCE, with an X-Forwarded-For value when given.
# Prints "<status> <code or ->".
probe() {
    python3 -I - "$bind" "$1" "${2-}" "${3-absent}" <<'PY'
import http.client, json, sys
bind, source, header, mode = sys.argv[1:5]
host, port = bind.rsplit(":", 1)
conn = http.client.HTTPConnection(host, int(port), timeout=30, source_address=(source, 0))
headers = {} if mode == "absent" else {"X-Forwarded-For": header}
conn.request("GET", "/health", headers=headers)
response = conn.getresponse()
body = response.read()
try:
    code = json.loads(body).get("code") or "-"
except Exception:
    code = "-"
print(response.status, code)
PY
}

failed=0
expect() {
    local label="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then
        note "PASS $label: $got"
    else
        note "FAIL $label: got '$got', want '$want'"
        failed=1
    fi
}

expect "(a) trusted proxy, no header" "400 client_address_unresolved" "$(probe 127.0.0.2)"
expect "(a) trusted proxy, header naming only the proxy" "400 client_address_unresolved" \
    "$(probe 127.0.0.2 127.0.0.2 present)"
expect "(a) trusted proxy, malformed header" "400 client_address_unresolved" \
    "$(probe 127.0.0.2 'not an address' present)"
expect "(b) direct caller, no header" "200 -" "$(probe 127.0.0.3)"
expect "(b) direct caller, forged header naming the trusted address" "200 -" \
    "$(probe 127.0.0.3 127.0.0.2 present)"
expect "(c) trusted proxy, proper header" "200 -" "$(probe 127.0.0.2 127.0.0.3 present)"

if ((failed)); then
    note "IH-13 proof FAILED"
    exit 1
fi
note "IH-13 proof passed"
