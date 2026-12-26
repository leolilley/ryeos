#!/usr/bin/env bash
# ryeos:signed:2026-12-26T00:47:47Z:52f51a19a994b900432aa5352f9c036d882c3c6ef377999994f7de8a70631b05:ed25519.s3JDrBAIz782NA43jdPrKX6ob2LBrlrqrtZ4sHEb05nfrBfA67cfvHlH5hH3GKeJKg0s454Ef7m1IOQ3RH/BCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# `ryeos node rename` against a node that is running is refused and leaves the
# node's signed public identity untouched; the same command on the stopped node
# renames it, and the next start serves the new name. One node under its host
# service (local host class).
#
#   1. With the node running, `ryeos node rename` exits non-zero and says why
#      (the node holds the state lock), and says nothing of a rename.
#   2. The public identity document's bytes are identical before and after, and
#      the node is still running and ready.
#   3. After `ryeos node stop`, the same rename succeeds and the document names
#      the new name; a plain `ryeos start` brings the node up again.
#
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS, NODE_PROOF_LOGS. The node was
# brought up by the workflow; this script runs no `ryeos init`. Writes its
# transcript to $NODE_PROOF_LOGS/ih105-rename-running.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih105-rename-running.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
work="$(mktemp -d)"
trap 'rc=$?; rm -rf "$work"; ((rc == 0)) || printf "FAIL the proof stopped with exit %s\n" "$rc" | tee -a "$transcript" >&2' EXIT

node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
[[ -f "$node_work/node-up.state" ]] || { note "FAIL no node-up.state under $node_work"; exit 1; }
# shellcheck disable=SC1091
source "$node_work/node-up.state"
[[ "$mode" != hosted ]] || { note "FAIL this proof needs a node under a host service, not a hosted enclosure"; exit 1; }
installed="${ryeos_bin:-${NODE_PROOF_RYEOS_BIN:-$ryeos}}"
identity="$app_root/.ryeos/node/identity/public-identity.json"

note "ih105 rename while running: refused, and the node's signed identity is untouched"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"

read_identity() { { cat "$identity" 2>/dev/null || sudo -n cat "$identity"; }; }
status_json() { RYEOS_APP_ROOT="$app_root" timeout 60 "$ryeos" node status --json --app-root "$app_root" 2>&1 </dev/null || true; }
wait_ready() {
    local deadline=$((SECONDS + 240)) doc
    while :; do
        doc="$(status_json)"
        python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(1)
variant, body = next(iter(doc.items())) if isinstance(doc, dict) and len(doc) == 1 else ("", {})
sys.exit(0 if variant == "Running" and isinstance(body, dict) and body.get("ready_at") else 1)
' <<<"$doc" && return 0
        ((SECONDS < deadline)) || return 1
        sleep 2
    done
}

wait_ready || { note "FAIL the node under proof is not running and ready"; exit 1; }
before="$(read_identity | sha256sum | awk '{print $1}')"
note "node running and ready; identity document sha256 $before"

# --- 1. refused while running -------------------------------------------------
rc=0
RYEOS_APP_ROOT="$app_root" timeout 120 "$installed" node rename kitchen --app-root "$app_root" >"$work/running.out" 2>&1 </dev/null || rc=$?
out="$(cat "$work/running.out")"
if ((rc != 0)) && [[ "$out" =~ [Ll]ock|[Rr]unning|stop ]] && [[ "$out" != *"now named"* ]]; then
    pass "1: rename against the running node exited $rc and said why: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
else
    fail_check "1: rename against the running node exit $rc; output: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-500)"
fi

# --- 2. nothing changed -------------------------------------------------------
after="$(read_identity | sha256sum | awk '{print $1}')"
if [[ "$before" == "$after" ]]; then
    pass "2: the public identity document is byte-identical after the refused rename ($after)"
else
    fail_check "2: the public identity document changed ($before -> $after)"
fi
wait_ready && pass "2: the node is still running and ready" || fail_check "2: the node is no longer running and ready"

# --- 3. stopped, the rename takes ---------------------------------------------
"$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; exit 1; }
rc=0
RYEOS_APP_ROOT="$app_root" timeout 120 "$installed" node rename kitchen --app-root "$app_root" >"$work/stopped.out" 2>&1 </dev/null || rc=$?
if ((rc == 0)) && read_identity | grep -q '"node_name"[[:space:]]*:[[:space:]]*"kitchen"'; then
    pass "3: on the stopped node the rename exited 0 and the signed identity names kitchen"
else
    fail_check "3: stopped-node rename exit $rc; output: $(tr '\n' ' ' <"$work/stopped.out" | cut -c1-400)"
fi
rc=0
RYEOS_APP_ROOT="$app_root" timeout 300 "$installed" start >"$work/start.out" 2>&1 </dev/null || rc=$?
if ((rc == 0)) && wait_ready; then
    pass "3: a plain ryeos start brought the node up again with the new name"
else
    fail_check "3: start after the rename exit $rc; output: $(tr '\n' ' ' <"$work/start.out" | cut -c1-400)"
fi

note "result: $([[ $failed == 0 ]] && echo all claims passed || echo a claim failed)"
exit "$failed"
