#!/usr/bin/env bash
# ryeos:signed:2026-12-02T05:00:06Z:de8ecdbaefca4aff64cfe64a96acd6fa47b9de0439f33f3cca697d5ffb039a14:m1DaeIuTw51sqe7a0mtVUJnbPZiKfZJXkYU+Kl09e9oMKKfmloriF/esPzEJGC8VPyHf3W+Z+NeRVr0dkHSXDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle, for node proofs; it
# grants no RyeOS authority.
#
# Replace one section of a running node's policy the way an operator does: stop
# the node, install the operator-authored section with `ryeos node
# policy-apply` (validated, node-signed, published as a new generation), start
# the node again, and wait until it reports ready. Prints the apply result's
# JSON on stdout.
#
#   policy-restart.sh --ryeos BIN --app-root DIR --section NAME --source FILE
#
# The node must be associated with its host service already (node-up.sh does
# that), since `ryeos stop` and `ryeos start` act through it.

set -euo pipefail
export LC_ALL=C

usage() {
    printf 'usage: policy-restart.sh --ryeos BIN --app-root DIR --section NAME --source FILE\n' >&2
    exit 2
}

ryeos="" app_root="" section="" source=""
while (($#)); do
    case "$1" in
        --ryeos) ryeos="${2:-}"; shift 2 ;;
        --app-root) app_root="${2:-}"; shift 2 ;;
        --section) section="${2:-}"; shift 2 ;;
        --source) source="${2:-}"; shift 2 ;;
        *) usage ;;
    esac
done
[[ -x "$ryeos" && -d "$app_root" && -f "$source" ]] || usage
[[ "$section" =~ ^[a-z_]+$ ]] || { printf 'policy-restart: --section must match ^[a-z_]+$\n' >&2; exit 2; }
export RYEOS_APP_ROOT="$app_root"

fail() {
    printf 'policy-restart: %s\n' "$1" >&2
    exit 1
}

timeout 120 "$ryeos" stop >&2 || fail "the node did not stop"
timeout 120 "$ryeos" node policy-apply "$section" "$source" --app-root "$app_root" --json \
    || fail "policy-apply of $section was refused"
timeout 300 "$ryeos" start >&2 || fail "the node did not start again"

deadline=$((SECONDS + 300))
while :; do
    doc="$(timeout 30 "$ryeos" node status --json --app-root "$app_root" 2>/dev/null || true)"
    if python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(1)
if not isinstance(doc, dict) or len(doc) != 1:
    sys.exit(1)
variant, body = next(iter(doc.items()))
sys.exit(0 if variant == "Running" and isinstance(body, dict) and body.get("ready_at") else 1)
' <<<"$doc"; then
        break
    fi
    ((SECONDS < deadline)) || fail "the node did not become ready within 300s after the restart"
    sleep 2
done
