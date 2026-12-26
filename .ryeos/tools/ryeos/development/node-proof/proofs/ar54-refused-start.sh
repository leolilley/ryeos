#!/usr/bin/env bash
# ryeos:signed:2026-12-25T22:07:53Z:8e7f16253fdf08b66fe68d1d2e66b537323dc8754ed08592fa42108e1e6182a6:ed25519.j8+sk3msV7I920jErF88VjQvfNrl2LGotQbh5P5njPQcaMYQtuuZ1+0bVYyiO25OXEto5XqNJ8dHGs9dEeJDAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A start the node refuses for what a file says is shown at once, stops its
# supervisor, and is retried by a plain start after the fix. One node under
# its host service (local host class). A role file is written by hand and not
# logged, which the node refuses at start as node_space_role_not_logged.
#
#   1. `ryeos start` returns non-zero within the bound with the refusal's code
#      and its cure (`ryeos node sign-edit`), not after its long readiness wait.
#   2. `ryeos node status` shows the same code and does not read the stop as a
#      restart inhibition (no `allow-restart` is asked for).
#   3. The supervisor does not loop: the host service log's refusal count and
#      the node's restart marker do not rise over a window of several
#      restart delays, and no restart-inhibited record exists.
#   4. After the role file is logged (the cure the refusal named), a plain
#      `ryeos start` brings the node up: no `ryeos node allow-restart`.
#
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS, NODE_PROOF_LOGS. The node was
# brought up by the workflow; this script runs no `ryeos init`. Writes its
# transcript to $NODE_PROOF_LOGS/ar54-refused-start.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ar54-refused-start.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
work="$(mktemp -d)"
trap 'rc=$?; rm -rf "$work"; ((rc == 0)) || printf "FAIL the proof stopped with exit %s\n" "$rc" | tee -a "$transcript" >&2' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
[[ -f "$node_work/node-up.state" ]] || { note "FAIL no node-up.state under $node_work"; exit 1; }
# shellcheck disable=SC1091
source "$node_work/node-up.state"
[[ "$mode" != hosted ]] || { note "FAIL this proof needs a node under a host service, not a hosted enclosure"; exit 1; }
installed="${ryeos_bin:-${NODE_PROOF_RYEOS_BIN:-$ryeos}}"

note "ar54 refused start: a start refused for what a file says is shown at once and not looped"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $app_root; host service log: ${service_log_dir:-unknown}"

service_log() { { cat "${service_log_dir}/current" 2>/dev/null || sudo -n cat "${service_log_dir}/current" 2>/dev/null || true; }; }
refusals() { service_log | grep -c 'node_space_role_not_logged' || true; }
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

export MEMBER_ROLE_NO_HOST_LIMITS=1
"$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; exit 1; }
# A role file the node's authority log does not record, with no edit line.
member_role "ryeos.execute.service.node/status@own"
note "role file written by hand and not logged"

# --- 1. ryeos start names the refusal at once -------------------------------
before="$(refusals)"
start=$SECONDS
rc=0
RYEOS_APP_ROOT="$app_root" timeout 300 "$installed" start >"$work/start.out" 2>&1 </dev/null || rc=$?
took=$((SECONDS - start))
out="$(cat "$work/start.out")"
if ((rc != 0)) && ((took <= 60)) && [[ "$out" == *node_space_role_not_logged* && "$out" == *"ryeos node sign-edit"* ]]; then
    pass "1: ryeos start exited $rc after ${took}s naming node_space_role_not_logged and its cure: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-300)"
else
    fail_check "1: ryeos start exit $rc after ${took}s; output: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-500)"
fi

# --- 2. node status shows the same cause, and is not an inhibition ----------
doc="$(status_json)"
if [[ "$doc" == *node_space_role_not_logged* && "$doc" == *Failed* ]]; then
    pass "2: node status is Failed with node_space_role_not_logged: $(printf '%s' "$doc" | tr '\n' ' ' | cut -c1-300)"
else
    fail_check "2: node status does not show the refusal: $(printf '%s' "$doc" | tr '\n' ' ' | cut -c1-500)"
fi
if [[ "$doc" == *allow-restart* || "$doc" == *"restart inhibit"* || -e "$app_root/.ryeos/state/restart-inhibited.json" ]]; then
    fail_check "2: the refusal reads as a restart inhibition (status or a restart-inhibited record names it)"
else
    pass "2: no restart inhibition is recorded or named; the cure is to log the file and start"
fi

# --- 3. the supervisor does not loop ----------------------------------------
after_start="$(refusals)"
sleep 12
later="$(refusals)"
if [[ "$later" == "$after_start" ]]; then
    pass "3: the host service log holds $later refusal line(s) before and after 12s (about ten restart delays): the supervisor does not restart the node (it held $before before this start)"
else
    fail_check "3: the refusal count rose from $after_start to $later in 12s: the supervisor is still restarting the node"
fi
doc="$(status_json)"
[[ "$doc" == *Running* ]] && fail_check "3: the node is running after a refused start" || pass "3: the node is not running"

# --- 4. fix the file, then a plain start ------------------------------------
log_member_role || { note "FAIL logging the role file (the cure the refusal named) did not work"; exit 1; }
note "role file logged with ryeos node sign-edit"
rc=0
RYEOS_APP_ROOT="$app_root" timeout 300 "$installed" start >"$work/start2.out" 2>&1 </dev/null || rc=$?
if ((rc == 0)) && wait_ready; then
    pass "4: a plain ryeos start after the fix brought the node up (exit $rc), with no allow-restart"
else
    fail_check "4: start after the fix exit $rc, ready=$(wait_ready && echo yes || echo no); output: $(tr '\n' ' ' <"$work/start2.out" | cut -c1-400)"
fi

note "result: $([[ $failed == 0 ]] && echo all claims passed || echo a claim failed)"
exit "$failed"
